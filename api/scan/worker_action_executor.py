"""Canonical receipt-producing action driver shared by local and broker workers."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Mapping, Protocol

try:  # Preserve one class identity for host package imports.
    from ..runtime.receipts import CapabilityReceipt
except (ImportError, ModuleNotFoundError):  # top-level worker imports
    from runtime.receipts import CapabilityReceipt
try:
    from scanner_tools import traffic_attribution
except ModuleNotFoundError:  # package imports in host-side tests
    from scanner.scanner_tools import traffic_attribution

from .action_plan import ScanAction
from .capability_result import CapabilityResultReference, CapabilityResultReason
from .execution_backend import ActionAuthorityWithdrawn, ActionHeartbeat, ActionLease, ActionLeaseLost
from .action_interruption import ActionInterruption, interruption_scope
from .scan_deadline import SCAN_TIME_LIMIT, ScanDeadline
from .action_authority_guard import authority_exempt
from .authority_deadline import (  # noqa: F401  (the tolerance constants are re-exported)
    AUTHORITY_CHECK_RETRY_DELAYS,
    AUTHORITY_UNVERIFIED_AFTER_SECONDS,
    HARD_STOP_GRACE_SECONDS,
    check_before_start,
    stop_task,
    stop_tasks,
    watch_authorization,
)


class WorkerActionExecutionError(RuntimeError):
    """A worker dispatcher did not return a canonical action receipt."""


ActionDispatcher = Callable[
    [ScanAction, ActionLease, ActionHeartbeat],
    Awaitable[CapabilityReceipt | Mapping[str, Any]],
]


class ActionAuthority(Protocol):
    """Target authorization re-checked around each action (``action_authority_guard``).

    ``check`` runs before dispatch and ``poll`` every ``poll_seconds`` while the action runs;
    each returns ``None`` while authorized, else a ``CapabilityResultReason`` value, and raises
    when it cannot tell.
    """

    poll_seconds: float

    async def check(self, action: ScanAction) -> str | None: ...

    async def poll(self, action: ScanAction) -> str | None: ...


def with_authority_interruption(receipt: CapabilityReceipt, reason: str, observed_at: str | None) -> CapabilityReceipt:
    """The receipt of an action whose target authorization was withdrawn while it ran.

    What it observed before the stop is kept; the receipt is partial and names ``reason`` first.
    A stop the receipt already reported (a fleet node's own) is kept as
    ``reported_target_authority_interruption``; ``target_authority_interruption`` is always
    this decision, so a receipt cannot pre-empt it by naming a stop of its own.
    """
    stopped = {"reason_code": reason, "observed_at": observed_at}
    execution = dict(receipt.redacted_execution)
    reported = execution.pop("target_authority_interruption", None)
    if reported is not None and reported != stopped:
        execution["reported_target_authority_interruption"] = reported
    return replace(receipt, status="partial", partial=True,
        errors=(reason, *tuple(error for error in receipt.errors if error not in {"cancelled", reason})),
        observations=(*receipt.observations, {"kind": "target_authority_interruption", **stopped}),
        redacted_execution={**execution, "target_authority_interruption": stopped})


def with_time_limit_interruption(receipt: CapabilityReceipt, observed_at: str | None) -> CapabilityReceipt:
    """The receipt of an action stopped because the Scan reached its time limit.

    What it observed before the stop is kept; the receipt is partial and names
    ``scan_time_limit`` first. It is not a timeout of the action's own wall.
    """
    stopped = {"reason_code": SCAN_TIME_LIMIT, "observed_at": observed_at}
    return replace(receipt, status="partial", partial=True, timed_out=False,
        errors=(SCAN_TIME_LIMIT, *tuple(error for error in receipt.errors
                                        if error not in {"cancelled", SCAN_TIME_LIMIT})),
        redacted_execution={**dict(receipt.redacted_execution), "scan_time_limit": stopped})


def scan_traffic_attribution(options: Mapping[str, Any]) -> bool | None:
    """The Scan's own choice: True attributed (the declared run header), False stealth, None
    (an older Scan that recorded neither) the install's mode when each action starts."""
    value = options.get("traffic_attribution")
    return value if isinstance(value, bool) else None


class ReceiptScanActionExecutor:
    """Turn canonical capability dispatch into lease-bound receipts.

    The dispatcher is the sole placement-specific seam.  Both local and broker
    workers use this class above the same capability adapters and registry.
    """

    def __init__(
        self,
        *,
        scan_id: str,
        target_id: str,
        worker_id: str,
        dispatcher: ActionDispatcher,
        scope_receipt_id: str | None = None,
        approval_receipt_id: str | None = None,
        credential_check: Callable[[ScanAction], Awaitable[str | None]] | None = None,
        user_cancelled: Callable[[], bool] = lambda: False,
        authority: ActionAuthority | None = None,
        deadline: ScanDeadline | None = None,
        traffic_attribution: bool | None = None,
    ) -> None:
        self._scan_id = str(scan_id)
        # The Scan's own choice (options.traffic_attribution): attributed, stealth, or None for
        # the install's mode.
        self._traffic_attribution = traffic_attribution if isinstance(traffic_attribution, bool) else None
        self._target_id = str(target_id)
        self._worker_id = str(worker_id)
        self._dispatcher = dispatcher
        self._scope_receipt_id = scope_receipt_id
        self._approval_receipt_id = approval_receipt_id
        self._credential_check = credential_check
        self._user_cancelled = user_cancelled
        self._authority = authority
        self._deadline = deadline

    async def execute(
        self,
        action: ScanAction,
        lease: ActionLease,
        heartbeat: ActionHeartbeat,
    ) -> CapabilityReceipt:
        # Everything this action sends names its Scan (traffic_attribution).
        with traffic_attribution.bound_run("scan", self._scan_id, enabled=self._traffic_attribution):
            return await self._execute(action, lease, heartbeat)

    async def _execute(
        self,
        action: ScanAction,
        lease: ActionLease,
        heartbeat: ActionHeartbeat,
    ) -> CapabilityReceipt:
        deadline = self._deadline if action.action_id != "finalize.report" else None
        if deadline is not None and deadline.reached():
            # The Scan's time is up before this action started: it is not started, and
            # nothing is charged. The finalizer reports it as work the limit cut off.
            deadline.record_not_run(action.action_id)
            return await self.terminal_without_execution(action, lease,
                status="timed_out", reason_code=SCAN_TIME_LIMIT, charge_full_reservation=False)
        stop_heartbeats = asyncio.Event()

        signal = ActionInterruption()
        authority_interruption: str | None = None
        # Cancels a dispatch that keeps running after its authorization was withdrawn, once
        # it has had ``HARD_STOP_GRACE_SECONDS`` to stop through its own checks.
        hard_stop: Any = None
        # The hard stop can be moved only while the dispatch runs inside it; a stop observed
        # after the dispatch returned changes nothing about what the action did.
        dispatch_open = dispatch_done = False
        grace = float(getattr(self._authority, "hard_stop_grace_seconds", HARD_STOP_GRACE_SECONDS))

        def authority_stopped(reason: str) -> None:
            nonlocal authority_interruption
            authority_interruption = reason
            if hard_stop is not None and dispatch_open:
                hard_stop.reschedule(asyncio.get_running_loop().time() + grace)

        # Set when the Scan's time limit stopped this action while it ran.
        time_limit_interruption = False
        time_limit_grace = float(getattr(deadline, "stop_grace_seconds", grace))

        def time_limit_stopped() -> None:
            nonlocal time_limit_interruption
            if authority_interruption is not None or time_limit_interruption or dispatch_done:
                return  # an authorization stop governs this action, or it already finished
            time_limit_interruption = True
            signal.record(SCAN_TIME_LIMIT)
            if hard_stop is not None and dispatch_open:
                hard_stop.reschedule(asyncio.get_running_loop().time() + time_limit_grace)

        async def watch_deadline() -> None:
            assert deadline is not None
            while not stop_heartbeats.is_set():
                remaining = deadline.remaining_seconds()
                if remaining <= 0:
                    time_limit_stopped()
                    return
                try:
                    await asyncio.wait_for(stop_heartbeats.wait(), timeout=min(remaining, 5.0))
                except asyncio.TimeoutError:
                    pass

        lease_lost_error: ActionLeaseLost | None = None

        async def guarded_heartbeat() -> bool:
            """Heartbeat the lease; ``False`` once the action's authorization was withdrawn.

            A withdrawal stops the action as the authority monitor would (the tool sees
            ``action_interrupted``) and its receipt is settled as an authorization stop. It is
            never raised into the adapter, which would turn it into an adapter failure, and
            after it the control plane is not asked again.
            """
            if authority_interruption is not None or lease_lost_error is not None:
                return False
            try:
                await heartbeat()
                return True
            except ActionAuthorityWithdrawn as exc:
                if signal.reason is None:
                    signal.record(exc.reason)
                    authority_stopped(exc.reason)
                return False

        async def adapter_heartbeat() -> None:
            await guarded_heartbeat()

        async def keep_lease_alive() -> None:
            nonlocal lease_lost_error
            interval = max(1.0, min(15.0, float(lease.lease_seconds) / 6.0))
            retry_interval = min(5.0, interval)
            next_wait = interval
            while not stop_heartbeats.is_set():
                try:
                    await asyncio.wait_for(stop_heartbeats.wait(), timeout=next_wait)
                    return
                except asyncio.TimeoutError:
                    try:
                        if not await guarded_heartbeat():
                            return
                        next_wait = interval
                    except ActionLeaseLost as exc:
                        lease_lost_error = exc
                        if signal.reason is None:
                            signal.record("action_lease_lost")
                        if dispatch_open and not dispatch_done and hard_stop is not None:
                            hard_stop.reschedule(asyncio.get_running_loop().time())
                        return
                    except Exception:
                        # Transient DB/pool hiccup under heavy parallel load: retry quickly
                        # instead of terminating the heartbeat loop and letting the lease expire.
                        next_wait = retry_interval

        heartbeat_task = asyncio.create_task(keep_lease_alive())
        monitor = None
        authority_monitor = None
        deadline_monitor = None
        check = self._credential_check if action.action_id != "finalize.report" else None
        authority = self._authority if not authority_exempt(action) else None

        async def check_authority():
            assert check is not None
            try:
                reason = await check(action)
                reason = CapabilityResultReason(reason).value if reason is not None else None
            except Exception:
                reason = CapabilityResultReason.AUTHENTICATION_UNCERTAIN.value
            signal.record(reason)
            return reason

        async def observe_authority():
            assert check is not None
            while not stop_heartbeats.is_set() and signal.reason is None:
                try:
                    await asyncio.wait_for(stop_heartbeats.wait(), timeout=0.5)
                except asyncio.TimeoutError:
                    await check_authority()

        def authorization_interrupted(reason: str) -> None:
            authority_stopped(reason)

        hard_stopped = False
        try:
            denial = None
            confirmed_at = 0.0
            if authority is not None:
                # Bounded in time as a whole (``authority_deadline``): a check that stalls is
                # cancelled at the deadline and the action is blocked, unverified.
                denial, confirmed_at = await check_before_start(authority, action)
            if denial is None and check is not None:
                denial = await check_authority()
            if denial is not None:
                reason = CapabilityResultReason(denial).value
                result = await self.terminal_without_execution(action, lease,
                    status="blocked", reason_code=reason, charge_full_reservation=False)
            else:
                with interruption_scope(signal):
                    if check is not None:
                        monitor = asyncio.create_task(observe_authority())
                    if authority is not None:
                        # The deadline runs from the last confirmation, and a poll that does
                        # not answer cannot hold the interruption back.
                        authority_monitor = asyncio.create_task(watch_authorization(
                            authority, action, confirmed_at=confirmed_at, stopped=stop_heartbeats,
                            signal=signal, on_interrupt=authorization_interrupted))
                    if deadline is not None:
                        deadline_monitor = asyncio.create_task(watch_deadline())
                    try:
                        async with asyncio.timeout(None) as hard_stop:
                            dispatch_open = True
                            try:
                                if authority_interruption is not None:  # stopped before dispatch
                                    authority_stopped(authority_interruption)
                                elif time_limit_interruption:
                                    hard_stop.reschedule(
                                        asyncio.get_running_loop().time() + time_limit_grace)
                                result = await self._dispatcher(action, lease, adapter_heartbeat)
                            finally:
                                dispatch_open, dispatch_done = False, True
                    except TimeoutError:
                        if hard_stop is None or not hard_stop.expired():
                            raise  # the adapter's own timeout, not this stop
                        if lease_lost_error is not None:
                            raise lease_lost_error
                        # The adapter ignored the stop: what it did is unknown, so the action
                        # fails with the stop's reason and keeps its full reservation.
                        hard_stopped = True
                        result = await self.terminal_without_execution(action, lease,
                            status="failed",
                            reason_code=str(authority_interruption or SCAN_TIME_LIMIT),
                            charge_full_reservation=True)
                    # The time limit concerns the dispatch only: the closing checks below must
                    # not relabel an action that finished in time.
                    await stop_task(deadline_monitor)
                    deadline_monitor = None
                    if check is not None and not hard_stopped:
                        await check_authority()
        finally:
            stop_heartbeats.set()
            try:
                await stop_tasks(monitor, authority_monitor, deadline_monitor)
            finally:
                await heartbeat_task
        if isinstance(result, CapabilityReceipt):
            receipt = result
        elif isinstance(result, Mapping):
            try:
                receipt = CapabilityReceipt.from_dict(result)
            except (TypeError, ValueError) as exc:
                raise WorkerActionExecutionError(
                    "worker dispatcher returned an invalid capability receipt"
                ) from exc
        else:
            raise WorkerActionExecutionError(
                "worker dispatcher must return a capability receipt"
            )
        if (
            receipt.scan_id != self._scan_id
            or receipt.target_id != self._target_id
            or receipt.worker_id != self._worker_id
            or receipt.input_digest != action.action_digest
            or receipt.capability_name != action.capability_name
            or receipt.adapter_name != str(action.placement.get("adapter_name") or "")
            or receipt.adapter_version != str(action.placement.get("adapter_version") or "")
            or dict(receipt.budget_reserved) != dict(action.requested_budget)
        ):
            raise WorkerActionExecutionError(
                "worker receipt differs from immutable action authority"
            )
        stopped_at_time_limit = (
            time_limit_interruption and signal.reason == SCAN_TIME_LIMIT and denial is None
        )
        if stopped_at_time_limit and deadline is not None:
            deadline.record_interrupted(action.action_id)
        if hard_stopped:
            pass  # settled failed with the reason and its full reservation, as an unknown outcome
        elif stopped_at_time_limit:
            # The Scan reached its time limit while the action ran: what it observed before
            # the stop is kept, and the receipt says it is partial and why.
            receipt = with_time_limit_interruption(receipt, signal.observed_at)
        elif authority_interruption is not None and signal.reason == authority_interruption and denial is None:
            # Authorization was withdrawn while the action ran: what it observed before the
            # stop is kept, and the receipt says it is partial and why.
            receipt = with_authority_interruption(receipt, authority_interruption, signal.observed_at)
        elif signal.reason is not None and denial is None and not self._user_cancelled():
            interruption = {"reason_code": signal.reason, "last_authority_check_at": signal.last_confirmed_at,
                "observed_at": signal.observed_at, "continuous_identity_proven": False}
            receipt = replace(receipt, status="partial", partial=True,
                errors=(signal.reason, *tuple(error for error in receipt.errors if error != "cancelled")),
                observations=(*receipt.observations, {"kind": "identity_authority_interruption", **interruption}),
                redacted_execution={**dict(receipt.redacted_execution), "identity_interruption": interruption})
        return receipt

    async def restore_terminal_state(
        self,
        action: ScanAction,
        result: CapabilityResultReference,
    ) -> bool:
        """Restore worker-private prerequisites without repeating target traffic."""
        restore = getattr(self._dispatcher, "restore_terminal_state", None)
        if restore is None:
            return True
        return bool(await restore(action, result))

    async def terminal_without_execution(
        self,
        action: ScanAction,
        lease: ActionLease,
        *,
        status: str,
        reason_code: str,
        charge_full_reservation: bool,
    ) -> CapabilityReceipt:
        now = datetime.now(timezone.utc).isoformat()
        consumed = (
            dict(action.requested_budget)
            if charge_full_reservation
            else {name: 0 for name in action.requested_budget}
        )
        return CapabilityReceipt(
            capability_name=action.capability_name,
            adapter_name=str(action.placement.get("adapter_name") or ""),
            adapter_version=str(action.placement.get("adapter_version") or ""),
            target_id=self._target_id,
            scan_id=self._scan_id,
            worker_id=self._worker_id,
            scope_receipt_id=self._scope_receipt_id,
            approval_receipt_id=self._approval_receipt_id,
            status=status,
            input_digest=str(action.action_digest),
            parser_version="scan-orchestrator/v1",
            started_at=now,
            finished_at=now,
            budget_reserved=action.requested_budget,
            budget_consumed=consumed,
            redacted_execution={
                "action_id": action.action_id,
                "execution_started": False,
                "lease_id": lease.lease_id,
            },
            observations=(),
            errors=(reason_code,),
        )
