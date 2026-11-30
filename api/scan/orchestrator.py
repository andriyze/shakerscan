"""One dependency-aware scheduler for local, broker, and parallel Scan actions."""

from __future__ import annotations

import asyncio
import os
import sys
from dataclasses import dataclass
from types import MappingProxyType
from typing import Awaitable, Callable, Mapping

from .action_plan import SCAN_ACTION_PLAN_SCHEMA, ScanAction, ScanActionPlan
from .capability_result import (
    CapabilityResultReason,
    CapabilityResultReference,
    CapabilityResultStatus,
    placement_from_stored_result,
)
from .execution_backend import (
    ActionAlreadyTerminal,
    ActionAuthorityWithdrawn,
    ActionLeaseLost,
    ScanActionExecutor,
    ScanExecutionBackend,
    ScanExecutionBackendError,
    validate_action_lease,
)


_TERMINAL_STATUSES = frozenset(item.value for item in CapabilityResultStatus)
# A timed-out action that produced usable output satisfies a dependency, exactly as a
# partial one does -- "preserve trustworthy partial output on timeout where safe" is the
# rule the whole engine is built on, and a timeout is how a partial batch most often ends.
# Omitting it mattered the moment batch receipts stopped overwriting `timed_out` with
# False: `verify.sqli` had always been timing out, and once it said so, `prove.sqli` was
# blocked as dependency_failed and Juice Shop lost its one verified SQLi. The dependency
# gate was reading a flag that used to be a lie.
_DEPENDENCY_SATISFIED = frozenset({
    CapabilityResultStatus.SUCCESS,
    CapabilityResultStatus.PARTIAL,
    CapabilityResultStatus.TIMED_OUT,
})


class ScanOrchestrationError(RuntimeError):
    """The immutable action graph cannot make safe scheduler progress."""


@dataclass(frozen=True)
class ScanOrchestrationResult:
    scan_id: str
    plan_digest: str
    action_results: Mapping[str, CapabilityResultReference]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "action_results",
            MappingProxyType(dict(self.action_results)),
        )

    @property
    def action_ids(self) -> tuple[str, ...]:
        return tuple(self.action_results)

    @property
    def status_matrix(self) -> Mapping[str, str]:
        return MappingProxyType({
            action_id: result.status.value
            for action_id, result in self.action_results.items()
        })


def resumable_action_ids(
    *,
    plan_action_ids: tuple[str, ...],
    terminal_receipts: Mapping[str, str],
) -> tuple[str, ...]:
    """Return only actions without a recognized terminal result."""
    return tuple(
        action_id
        for action_id in plan_action_ids
        if str(terminal_receipts.get(action_id) or "").strip().lower()
        not in _TERMINAL_STATUSES | {"completed"}
    )


class ScanOrchestrator:
    """Execute one persisted action DAG using a placement-neutral backend."""

    plan_schema_version = SCAN_ACTION_PLAN_SCHEMA

    def __init__(
        self,
        *,
        backend: ScanExecutionBackend,
        executor: ScanActionExecutor,
        event_callback: Callable[
            [ScanAction, str, CapabilityResultReference | None], Awaitable[None]
        ] | None = None,
        max_concurrency: int | None = None,
    ) -> None:
        self._backend = backend
        self._executor = executor
        self._event_callback = event_callback
        if max_concurrency is None:
            raw_conc = os.environ.get("SHAKERSCAN_SCAN_DAG_CONCURRENCY", "4").strip()
            try:
                max_concurrency = int(raw_conc)
            except ValueError:
                max_concurrency = 4
        self._max_concurrency = max(1, min(int(max_concurrency), 16))

    async def _emit(
        self,
        action: ScanAction,
        event: str,
        result: CapabilityResultReference | None = None,
    ) -> None:
        """Emit best-effort observability without changing execution authority."""
        if self._event_callback is None:
            return
        try:
            await self._event_callback(action, event, result)
        except Exception:
            # A log/progress sink must never change deterministic Scan results.
            return

    @staticmethod
    def _validate_result(action: ScanAction, result: CapabilityResultReference) -> None:
        placement_from_stored_result(action=action, stored=result)
        expected_adapter = str(action.placement.get("adapter_name") or "")
        expected_version = str(action.placement.get("adapter_version") or "")
        if (
            result.adapter_name != expected_adapter
            or result.adapter_version != expected_version
        ):
            raise ScanOrchestrationError(
                f"result adapter identity differs from action {action.action_id}"
            )
        if dict(result.budget_reserved) != dict(action.requested_budget):
            raise ScanOrchestrationError(
                f"result reservation differs from action {action.action_id}"
            )

    async def _load_terminal_results(
        self, plan: ScanActionPlan,
    ) -> dict[str, CapabilityResultReference]:
        results: dict[str, CapabilityResultReference] = {}
        for action in plan.actions:
            result = await self._backend.load_result(action.action_id)
            if result is None:
                continue
            self._validate_result(action, result)
            results[action.action_id] = result
        return results

    async def _settle_without_execution(
        self,
        *,
        plan: ScanActionPlan,
        action: ScanAction,
        status: CapabilityResultStatus,
        reason: CapabilityResultReason,
        charge_full: bool = False,
    ) -> CapabilityResultReference:
        try:
            lease = await self._backend.acquire_action(action)
        except ActionAlreadyTerminal:
            stored = await self._backend.load_result(action.action_id)
            if stored is None:
                raise ScanOrchestrationError(
                    "backend reported terminal action without a result"
                )
            self._validate_result(action, stored)
            return stored
        validate_action_lease(lease, plan=plan, action=action)
        result = await self._executor.terminal_without_execution(
            action,
            lease,
            status=status.value,
            reason_code=reason.value,
            charge_full_reservation=charge_full,
        )
        settled = await self._backend.settle(lease, result)
        self._validate_result(action, settled)
        return settled

    async def _execute_action(
        self,
        *,
        plan: ScanActionPlan,
        action: ScanAction,
    ) -> CapabilityResultReference:
        try:
            lease = await self._backend.acquire_action(action)
        except ActionAlreadyTerminal:
            stored = await self._backend.load_result(action.action_id)
            if stored is None:
                raise ScanOrchestrationError(
                    "backend reported terminal action without a result"
                )
            self._validate_result(action, stored)
            return stored
        validate_action_lease(lease, plan=plan, action=action)
        await self._emit(action, "running")
        try:
            try:
                await self._backend.heartbeat(lease)
                withdrawn = None
            except ActionAuthorityWithdrawn as exc:
                withdrawn = exc.reason
            if withdrawn is not None:
                # Withdrawn before it started: blocked with the reason, nothing charged.
                result = await self._executor.terminal_without_execution(
                    action,
                    lease,
                    status=CapabilityResultStatus.BLOCKED.value,
                    reason_code=withdrawn,
                    charge_full_reservation=False,
                )
            else:
                result = await self._executor.execute(
                    action,
                    lease,
                    lambda: self._backend.heartbeat(lease),
                )
                try:
                    await self._backend.heartbeat(lease)
                except ActionAuthorityWithdrawn:
                    # The action has finished: its receipt is settled, and the control plane
                    # records it with the authorization stop.
                    pass
        except ActionAuthorityWithdrawn as exc:
            # A withdrawal that escaped the executor (which turns one seen while the action
            # runs into a partial receipt) keeps its authorization reason, but the action may
            # already have sent traffic: an unknown outcome fails and keeps its full
            # reservation. Only a withdrawal before execution is blocked and uncharged.
            result = await self._executor.terminal_without_execution(
                action,
                lease,
                status=CapabilityResultStatus.FAILED.value,
                reason_code=exc.reason,
                charge_full_reservation=True,
            )
        except ActionLeaseLost:
            result = await self._executor.terminal_without_execution(
                action,
                lease,
                status=CapabilityResultStatus.FAILED.value,
                reason_code=CapabilityResultReason.ADAPTER_FAILED.value,
                charge_full_reservation=True,
            )
        except Exception as exc:
            # Adapter exception text is intentionally not copied to durable state.
            # The exception TYPE carries no target data and is the only signal an
            # operator gets: without it a failed action reports a bare
            # "adapter_failed" that cannot be diagnosed from the receipt or logs.
            print(
                f"[scan] action {action.action_id} adapter raised "
                f"{type(exc).__name__}",
                file=sys.stderr, flush=True,
            )
            result = await self._executor.terminal_without_execution(
                action,
                lease,
                status=CapabilityResultStatus.FAILED.value,
                reason_code=CapabilityResultReason.ADAPTER_FAILED.value,
                charge_full_reservation=True,
            )
        settled = await self._backend.settle(lease, result)
        self._validate_result(action, settled)
        return settled

    async def run(self, plan: ScanActionPlan) -> ScanOrchestrationResult:
        if not isinstance(plan, ScanActionPlan):
            raise ScanOrchestrationError("ScanOrchestrator requires a canonical action plan")
        results = await self._load_terminal_results(plan)
        health_actions = {action.action_id for action in plan.actions if "authentication_profile_ref" in action.capability_args}
        for action in plan.actions:
            if action.action_id in results:
                await self._emit(action, "restored", results[action.action_id])
        preexisting = frozenset(results)
        unavailable_private_state: set[str] = set()
        restore = getattr(self._executor, "restore_terminal_state", None)
        if restore is not None and len(results) < len(plan.actions):
            for action in plan.actions:
                result = results.get(action.action_id)
                if (
                    result is None
                    or result.status not in _DEPENDENCY_SATISFIED
                    or action.action_id not in preexisting
                ):
                    continue
                try:
                    restored = bool(await restore(action, result))
                except Exception:
                    restored = False
                if not restored:
                    unavailable_private_state.add(action.action_id)

        while len(results) < len(plan.actions):
            pending = [
                action for action in plan.actions if action.action_id not in results
            ]
            if await self._backend.cancellation_requested():
                for action in pending:
                    results[action.action_id] = await self._backend.cancel_action(
                        action,
                    )
                    self._validate_result(action, results[action.action_id])
                    await self._emit(
                        action, "settled", results[action.action_id],
                    )
                break

            ready: list[tuple[ScanAction, list[CapabilityResultReference]]] = []
            for action in pending:
                dependencies = [results.get(item) for item in action.dependencies]
                if any(item is None for item in dependencies):
                    continue
                ready.append((action, [item for item in dependencies if item is not None]))

            if not ready:
                raise ScanOrchestrationError(
                    "Scan action graph cannot progress from its durable terminal state"
                )

            async def _run_one(
                action: ScanAction,
                dependencies: list[CapabilityResultReference],
            ) -> tuple[ScanAction, CapabilityResultReference]:
                if action.admission_status == "skipped":
                    reason = CapabilityResultReason(str(action.reason_code))
                    result = await self._settle_without_execution(
                        plan=plan,
                        action=action,
                        status=CapabilityResultStatus.SKIPPED,
                        reason=reason,
                    )
                elif (
                    action.action_id != "finalize.report"
                    and any(
                        dependency in unavailable_private_state
                        for dependency in action.dependencies
                    )
                ):
                    result = await self._settle_without_execution(
                        plan=plan,
                        action=action,
                        status=CapabilityResultStatus.BLOCKED,
                        reason=CapabilityResultReason.DEPENDENCY_PRIVATE_STATE_UNAVAILABLE,
                    )
                elif action.action_id != "finalize.report" and (unmet := [
                    (dependency_id, item)
                    for dependency_id, item in zip(action.dependencies, dependencies)
                    if (
                        item.status not in _DEPENDENCY_SATISFIED or (
                            dependency_id in health_actions
                            and item.status != CapabilityResultStatus.SUCCESS
                        )
                    )
                ]):
                    nothing_to_do = all(
                        dependency_id not in health_actions
                        and item.status is CapabilityResultStatus.SKIPPED
                        and item.reason_code is CapabilityResultReason.NOT_APPLICABLE
                        for dependency_id, item in unmet
                    )
                    satisfied_sibling = nothing_to_do and any(
                        item.status in _DEPENDENCY_SATISFIED
                        and (dependency_id not in health_actions
                             or item.status is CapabilityResultStatus.SUCCESS)
                        for dependency_id, item in zip(action.dependencies, dependencies)
                    )
                    if satisfied_sibling:
                        result = await self._execute_action(plan=plan, action=action)
                    else:
                        result = await self._settle_without_execution(
                            plan=plan,
                            action=action,
                            status=(
                                CapabilityResultStatus.SKIPPED if nothing_to_do
                                else CapabilityResultStatus.BLOCKED
                            ),
                            reason=(
                                CapabilityResultReason.NOT_APPLICABLE if nothing_to_do
                                else CapabilityResultReason.DEPENDENCY_FAILED
                            ),
                        )
                else:
                    result = await self._execute_action(
                        plan=plan, action=action,
                    )
                return action, result

            if len(ready) == 1 or self._max_concurrency <= 1:
                wave_results = [await _run_one(ready[0][0], ready[0][1])]
            else:
                semaphore = asyncio.Semaphore(self._max_concurrency)

                async def _bounded(
                    action: ScanAction,
                    dependencies: list[CapabilityResultReference],
                ) -> tuple[ScanAction, CapabilityResultReference]:
                    async with semaphore:
                        return await _run_one(action, dependencies)

                wave_results = list(
                    await asyncio.gather(*(_bounded(a, deps) for a, deps in ready))
                )

            for action, result in wave_results:
                self._validate_result(action, result)
                results[action.action_id] = result
                await self._emit(action, "settled", result)

        ordered = {
            action.action_id: results[action.action_id] for action in plan.actions
        }
        return ScanOrchestrationResult(
            scan_id=plan.scan_id,
            plan_digest=str(plan.plan_digest),
            action_results=ordered,
        )
