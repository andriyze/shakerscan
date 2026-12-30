"""Canonical adapters for bounded inline HTTP and TLS Hunt actions."""

from __future__ import annotations

import math
import asyncio
from dataclasses import replace
import time
from typing import Any, Awaitable, Callable, Mapping

from hunt.capability_executor import CapabilityAdapterResult, Cancelled, Heartbeat
from runtime.capability_registry import CapabilitySpec
from runtime.hunt_http_contract import WRITE_METHODS, measure_http_dispatches


InlineOperation = Callable[[], Awaitable[Mapping[str, Any]]]


def _blocked_error(exc: BaseException) -> str:
    """Return one bounded, operator-actionable guard reason.

    FastAPI's HTTPException keeps the intended public explanation in
    ``detail``.  Persist that explanation for idempotent action replays instead
    of reducing every safety block to the exception class name.  Arbitrary
    structured details are deliberately not serialized here.
    """
    detail = getattr(exc, "detail", None)
    if isinstance(detail, str) and detail.strip():
        return detail.strip()[:500]
    if isinstance(detail, Mapping):
        # A coded refusal keeps its code, never a Python repr of the whole detail (D34).
        code = detail.get("reason_code") or detail.get("error")
        if isinstance(code, str) and code.strip():
            return code.strip()[:500]
    message = str(exc).strip()
    return message[:500] if message else f"blocked:{type(exc).__name__}"


class _InlineAdapter:
    def __init__(
        self,
        *,
        specification: CapabilitySpec,
        operation: InlineOperation,
        requested_budget: Mapping[str, int],
        redacted_execution: Mapping[str, Any],
    ) -> None:
        self.capability_name = specification.name
        self.adapter_name = specification.adapter
        self.adapter_version = specification.adapter_version
        self._specification = specification
        self._operation = operation
        self._requested_budget = {
            str(key): int(value)
            for key, value in dict(requested_budget).items()
        }
        self._redacted_execution = dict(redacted_execution)
        self.result: dict[str, Any] = {}

    def _wall_budget(self, started: float, *, execution_started: bool) -> dict[str, int]:
        if not execution_started or "tool_wall_seconds" not in self._requested_budget:
            return {}
        return {
            "tool_wall_seconds": min(
                int(self._requested_budget["tool_wall_seconds"]),
                max(1, math.ceil(time.perf_counter() - started)),
            )
        }


class HttpRequestExecutionAdapter(_InlineAdapter):
    """Normalize one same-origin, frozen-address HTTP probe."""

    async def execute(
        self,
        *,
        heartbeat: Heartbeat,
        cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        del heartbeat
        started = time.perf_counter()
        with measure_http_dispatches() as usage:
            operation = asyncio.create_task(self._operation())
        try:
            while not operation.done():
                await asyncio.wait({operation}, timeout=0.1)
                if not operation.done() and cancelled():
                    operation.cancel()
                    try:
                        await operation
                    except asyncio.CancelledError:
                        pass
                    actual = {**self._requested_budget, **self._wall_budget(started, execution_started=True)}
                    if usage.measured:
                        for key, amount in (("http_requests", usage.requests), ("state_changing_requests", usage.writes)):
                            if key in actual:
                                actual[key] = amount
                    return CapabilityAdapterResult(status="cancelled", errors=("cancelled",),
                        execution_started=not usage.measured or usage.requests > 0,
                        actual_budget=actual,
                        redacted_execution={**self._redacted_execution, "usage_uncertain": not usage.measured})
            result = dict(await operation)
        finally:
            if not operation.done():
                operation.cancel()
                try:
                    await operation
                except asyncio.CancelledError:
                    pass
        self.result = result
        request_view = result.get("request") if isinstance(result.get("request"), Mapping) else {}
        usage.reconcile(result, write=str(request_view.get("method") or "").upper() in WRITE_METHODS)
        execution_started = usage.requests > 0
        # The wall it took, at least a second, whether or not a request was sent: a request
        # refused before sending (scope, approval) is charged that second rather than leaving the
        # whole hold on the clock, as an omitted dimension would.
        actual = self._wall_budget(started, execution_started=True)
        if "http_requests" in self._requested_budget:
            actual["http_requests"] = min(int(self._requested_budget["http_requests"]), usage.requests)
        if "state_changing_requests" in self._requested_budget:
            # Charge an attempted write even if its response was lost.
            actual["state_changing_requests"] = usage.writes
        error = str(result.get("error") or "").strip()
        blocked = bool(
            result.get("needs_approval")
            or error.startswith("scope:")
            or "unavailable" in error
        )
        status = "success" if result.get("ok") else "blocked" if blocked else "failed"
        observations = ()
        if execution_started:
            obs = {
                "kind": "http_observation",
                "request": dict(result.get("request") or {}),
                "response": dict(result.get("response") or {}),
                "redirect_chain": list(result.get("redirect_chain") or ()),
            }
            if result.get("headers_rejected"):
                obs["headers_rejected"] = dict(result["headers_rejected"])
            if result.get("header_rejection_warning"):
                obs["header_rejection_warning"] = str(result["header_rejection_warning"])
            observations = (obs,)
        return CapabilityAdapterResult(
            status=status,
            observations=observations,
            errors=(error,) if error else (),
            actual_budget=actual,
            execution_started=execution_started,
            parser_version=self._specification.output_schema,
            redacted_execution=dict(self._redacted_execution),
        )


class _MeasuredObservationExecutionAdapter(_InlineAdapter):
    """Normalize one inline operation with explicit budget and observation."""

    async def execute(
        self,
        *,
        heartbeat: Heartbeat,
        cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        del heartbeat, cancelled
        result = dict(await self._operation())
        self.result = result
        measured = (
            dict(result.get("budget_consumed") or {})
            if isinstance(result.get("budget_consumed"), Mapping)
            else {}
        )
        # An operation may say whether it reached the target when its measured dimensions cannot
        # (a Hunt's TLS handshakes to a port it already attempted reserve and report no port).
        execution_started = result["execution_started"] if isinstance(result.get("execution_started"), bool) else any(
            int(measured.get(dimension) or 0) > 0
            for dimension in (
                "http_requests", "tcp_ports_attempted", "hosts_attempted",
            )
        )
        status_value = str(result.get("status") or "").lower()
        status = (
            "partial"
            if status_value == "partial" or result.get("partial")
            else
            "success"
            if result.get("ok") or status_value == "success"
            else "blocked"
            if status_value == "blocked"
            else "failed"
        )
        observation = result.get("observation")
        observations = (
            tuple(
                dict(item) for item in result.get("observations") or ()
                if isinstance(item, Mapping)
            )
            if isinstance(result.get("observations"), (list, tuple))
            else ()
        )
        if isinstance(observation, Mapping):
            observations = (*observations, dict(observation))
        errors = tuple(
            str(item)[:500] for item in result.get("errors") or () if str(item)
        ) if isinstance(result.get("errors"), (list, tuple)) else ()
        if result.get("error"):
            errors = (*errors, str(result["error"])[:500])
        return CapabilityAdapterResult(
            status=status,
            observations=observations[:10_000],
            errors=errors[:100],
            actual_budget={
                str(key): int(value)
                for key, value in measured.items()
            },
            execution_started=execution_started,
            parser_version=self._specification.output_schema,
            redacted_execution=dict(self._redacted_execution),
        )


class TlsInspectionExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize one frozen-address TLS handshake."""


class DnsInspectionExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize one fixed-plan, target-name-bound DNS inspection."""


class ScanOriginSelectionExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize the measured scheme selection within a Scan binding."""

    manages_cancellation = True

    async def execute(
        self, *, heartbeat: Heartbeat, cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        operation = asyncio.create_task(super().execute(heartbeat=heartbeat, cancelled=cancelled))
        while not operation.done():
            await asyncio.wait({operation}, timeout=0.1)
            if not operation.done() and cancelled():
                operation.cancel()
                try:
                    await operation
                except asyncio.CancelledError:
                    pass
                return CapabilityAdapterResult(
                    status="cancelled", errors=("cancelled",), execution_started=True,
                    actual_budget=dict(self._requested_budget),
                    redacted_execution={**self._redacted_execution, "usage_uncertain": True},
                )
        return await operation


class InfrastructureInspectionExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize bounded registration and network context observations."""


class TakeoverCheckExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize a passive takeover check: DNS evidence, bound-origin fingerprint only."""


class ReconActiveExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize one bounded recon_active operation that checks cancellation itself.

    The operation receives the cancellation predicate and stops between bounded batches, so a
    cancelled run settles what it actually spent and keeps the leads it had already measured.
    """

    manages_cancellation = True

    async def execute(
        self, *, heartbeat: Heartbeat, cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        operation = self._operation
        self._operation = lambda: operation(cancelled)  # type: ignore[misc, call-arg]
        try:
            result = await super().execute(heartbeat=heartbeat, cancelled=cancelled)
        finally:
            self._operation = operation
        status = str(self.result.get("status") or "")
        if status == "cancelled":
            return replace(result, status="cancelled", partial=True,
                           errors=(*result.errors, "cancelled"))
        if status == "partial" or self.result.get("partial"):
            return replace(result, status="partial", partial=True)
        return result


class ArtifactInspectionExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize one bounded target-pinned artifact read or static analysis."""


class AuthSessionExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize a worker-private credential exchange to content-free evidence."""


class AuthzVerificationExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize one cross-principal authorization differential."""


class HttpConcurrentBatchExecutionAdapter(_MeasuredObservationExecutionAdapter):
    """Normalize one synchronized concurrent HTTP batch observation with cooperative cancellation."""

    manages_cancellation = True

    async def execute(
        self, *, heartbeat: Heartbeat, cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        operation = self._operation
        self._operation = lambda: operation(cancelled)  # type: ignore[misc, call-arg]
        try:
            result = await super().execute(heartbeat=heartbeat, cancelled=cancelled)
        finally:
            self._operation = operation
        status = str(self.result.get("status") or "")
        if status == "cancelled":
            return replace(
                result,
                status="cancelled",
                partial=bool(result.execution_started),
                errors=result.errors or ("cancelled",),
            )
        return result


class ControlPlaneExecutionAdapter(_InlineAdapter):
    """Normalize one bounded, target-owned control-plane capability."""

    def __init__(
        self,
        *,
        specification: CapabilitySpec,
        operation: InlineOperation,
        requested_budget: Mapping[str, int],
        redacted_execution: Mapping[str, Any],
        blocked_exceptions: tuple[type[BaseException], ...],
        conservative_full_budget: bool = False,
        unstarted_exceptions: tuple[type[BaseException], ...] = (),
        measured_wall: bool = False,
        settle: Callable[[Mapping[str, Any]], Mapping[str, int] | None] | None = None,
    ) -> None:
        super().__init__(
            specification=specification,
            operation=operation,
            requested_budget=requested_budget,
            redacted_execution=redacted_execution,
        )
        self._blocked_exceptions = blocked_exceptions
        # Corrects the settled charge from a completed result (an existing record wrote nothing).
        self._settle = settle
        self._conservative_full_budget = conservative_full_budget
        # With a conservative traffic hold, still settle wall time to what elapsed (verification).
        self._measured_wall = measured_wall
        # Blocks the operation guarantees it raised before reaching the target. They are the
        # one case a conservative operation can prove it consumed nothing.
        self._unstarted_exceptions = unstarted_exceptions
        self.blocked_exception: BaseException | None = None

    async def execute(
        self,
        *,
        heartbeat: Heartbeat,
        cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        del heartbeat, cancelled
        started = time.perf_counter()
        try:
            result = dict(await self._operation())
        except self._blocked_exceptions as exc:
            self.blocked_exception = exc
            result = {}
        self.result = result
        succeeded = bool(
            result.get("ok")
            or str(result.get("status") or "").strip().lower() == "success"
        )
        unstarted = bool(self._unstarted_exceptions) and isinstance(
            self.blocked_exception, self._unstarted_exceptions,
        )
        # A conservative control-plane operation may have emitted traffic or
        # mutated verifier state before returning a failure/blocked result.
        # Once invoked, settle its complete hold rather than claiming the
        # unobservable partial execution consumed nothing -- unless it refused
        # with an exception it raises only before any traffic. ``measured_wall``
        # (candidate verification) keeps the traffic hold but settles wall time,
        # which is always observable, to what elapsed: the reservation only gates
        # admission (D26: a verification that ran 3 s held its whole 180 s against
        # the Hunt's duration).
        if unstarted:
            # Proven to have consumed nothing: release every hold explicitly, because the ledger
            # keeps the hold of any dimension a settlement leaves out.
            actual: dict[str, int] = {str(dimension): 0 for dimension in self._requested_budget}
        elif self._conservative_full_budget:
            actual = dict(self._requested_budget)
            if self._measured_wall:
                actual.update(self._wall_budget(started, execution_started=True))
        else:
            actual = self._wall_budget(started, execution_started=succeeded)
        if self._settle is not None and self.blocked_exception is None:
            correction = self._settle(result) or {}
            actual.update({
                key: min(int(value), int(self._requested_budget.get(key) or 0))
                for key, value in correction.items() if key in self._requested_budget
            })
        status = (
            "blocked"
            if self.blocked_exception is not None
            else "success"
            if succeeded
            else "failed"
        )
        observation_value = result.get("observation")
        observation: dict[str, Any] = (
            dict(observation_value)
            if isinstance(observation_value, Mapping)
            else {
                "kind": "request_collection_observation",
                "capability": self.capability_name,
                "status": status,
            }
        )
        for key in ("collection_id", "selection_id", "count", "finding_id"):
            if result.get(key) is not None and key not in observation:
                observation[key] = result[key]
        error = (
            _blocked_error(self.blocked_exception)
            if self.blocked_exception is not None
            else str(result.get("error") or "").strip()
        )
        return CapabilityAdapterResult(
            status=status,
            observations=(observation,),
            errors=(error,) if error else (),
            actual_budget=actual,
            execution_started=(
                False if unstarted
                else True if self._conservative_full_budget
                else succeeded
            ),
            parser_version=self._specification.output_schema,
            redacted_execution=dict(self._redacted_execution),
        )


class DeviceExecutionAdapter(_InlineAdapter):
    """Normalize one canonical device control, HTTP, queue, or SSH action."""

    def __init__(
        self,
        *,
        specification: CapabilitySpec,
        operation: InlineOperation,
        requested_budget: Mapping[str, int],
        redacted_execution: Mapping[str, Any],
        state: Mapping[str, Any],
        blocked_exceptions: tuple[type[BaseException], ...],
    ) -> None:
        super().__init__(
            specification=specification,
            operation=operation,
            requested_budget=requested_budget,
            redacted_execution=redacted_execution,
        )
        self._state = state
        self._blocked_exceptions = blocked_exceptions
        self._http_before = int(state.get("device_http_requests_used") or 0)
        self._queues_before = int(state.get("scans_queued") or 0)
        self.blocked_exception: BaseException | None = None

    async def execute(
        self,
        *,
        heartbeat: Heartbeat,
        cancelled: Cancelled,
    ) -> CapabilityAdapterResult:
        del heartbeat, cancelled
        started = time.perf_counter()
        try:
            result = dict(await self._operation())
        except self._blocked_exceptions as exc:
            self.blocked_exception = exc
            result = {}
        self.result = result
        http_attempts = max(
            0,
            int(self._state.get("device_http_requests_used") or 0)
            - self._http_before,
        )
        queues = max(
            0,
            int(self._state.get("scans_queued") or 0)
            - self._queues_before,
        )
        result_status = str(result.get("status") or "").strip().lower()
        if result_status == "queued" or isinstance(result.get("queued"), Mapping):
            queues = max(queues, 1)
        succeeded = bool(
            result.get("ok") or result_status in {"success", "queued"}
        )
        execution_started = bool(http_attempts or queues or succeeded)
        actual = self._wall_budget(
            started,
            execution_started=execution_started,
        )
        measured = (
            dict(result.get("budget_consumed") or {})
            if isinstance(result.get("budget_consumed"), Mapping)
            else {}
        )
        for dimension, amount in measured.items():
            if dimension in self._requested_budget:
                actual[str(dimension)] = int(amount)
        if http_attempts:
            for dimension in ("http_requests", "device_fragility_points"):
                if dimension in self._requested_budget:
                    actual[dimension] = min(
                        int(self._requested_budget[dimension]), http_attempts,
                    )
        if queues:
            for dimension in (
                "tcp_ports_attempted",
                "udp_ports_attempted",
                "device_fragility_points",
            ):
                if dimension in self._requested_budget:
                    actual[dimension] = int(self._requested_budget[dimension])

        status = (
            "blocked"
            if self.blocked_exception is not None
            else "success"
            if succeeded
            else "blocked"
            if result.get("blocked")
            else "failed"
        )
        observation: dict[str, Any] = {
            "kind": "device_capability",
            "capability": self.capability_name,
            "status": status,
        }
        if result.get("evidence_ref"):
            observation["evidence_ref"] = str(result["evidence_ref"])
        queued = result.get("queued")
        if isinstance(queued, Mapping):
            observation["queued"] = {
                key: str(value) if value is not None else None
                for key, value in dict(queued).items()
                if key in {"scan_id", "job_id", "run_kind", "status"}
            }
        if result.get("requires_user_confirmation"):
            observation["requires_user_confirmation"] = True
        error = (
            _blocked_error(self.blocked_exception)
            if self.blocked_exception is not None
            else str(result.get("error") or "").strip()
        )
        return CapabilityAdapterResult(
            status=status,
            observations=(observation,),
            errors=(error,) if error else (),
            actual_budget=actual,
            execution_started=execution_started,
            parser_version=self._specification.output_schema,
            redacted_execution=dict(self._redacted_execution),
        )
