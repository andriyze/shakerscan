"""One dependency-aware scheduler for local, broker, and parallel Scan actions."""

from __future__ import annotations

import asyncio
import hashlib
import os
import sys
import uuid
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Awaitable, Callable, Mapping

from .action_plan import SCAN_ACTION_PLAN_SCHEMA, ScanAction, ScanActionPlan
from .capability_result import (
    CapabilityReceiptReference,
    CapabilityResultReason,
    CapabilityResultReference,
    CapabilityResultStatus,
    placement_from_stored_result,
)
from .execution_backend import (
    ActionAlreadyTerminal,
    ActionAuthorityWithdrawn,
    ActionLeaseLost,
    ActionRecoveredAsStale,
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


_DEFAULT_WAVE_CONCURRENCY = 4
_MAX_WAVE_CONCURRENCY = 16


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        parsed = int(str(value).strip()) if isinstance(value, str) else int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed > 0 else None


def resolve_wave_concurrency(
    *, max_concurrency: int | None = None, max_workers: int | None = None,
) -> int:
    """Return how many ready actions of one Scan may run at the same time.

    The operator setting (``SHAKERSCAN_SCAN_DAG_CONCURRENCY``, or an explicit
    ``max_concurrency``) is a ceiling, and the Scan budget's ``max_workers`` is
    authority: a budget of one worker (including ``force_single_worker``) runs
    strictly one action at a time. A malformed setting falls back to the default
    instead of failing the Scan. When neither a caller ceiling nor a budget is
    supplied the orchestrator does not guess: it runs sequentially.
    """
    if max_concurrency is None:
        raw = os.environ.get("SHAKERSCAN_SCAN_DAG_CONCURRENCY")
        setting = _positive_int(raw) if raw is not None else None
        if setting is None:
            setting = _DEFAULT_WAVE_CONCURRENCY
        if max_workers is None:
            return 1
    else:
        setting = _positive_int(max_concurrency) or 1
    ceiling = max(1, min(setting, _MAX_WAVE_CONCURRENCY))
    if max_workers is not None:
        ceiling = min(ceiling, _positive_int(max_workers) or 1)
    return ceiling


def scan_wave_worker_ceiling(
    options: Mapping[str, Any] | None, *, budget_max_workers: int | None = None,
) -> int:
    """Return the worker ceiling one Scan's action waves must respect.

    A shard runs under its own sub-budget (one worker per shard), so a parent
    that runs ``shard_concurrency <= max_workers`` shards at once keeps the
    total number of concurrent actions within the parent's ``max_workers``.
    A missing or unreadable budget is treated as one worker.
    """
    options = options if isinstance(options, Mapping) else {}
    ceilings: list[int | None] = [_positive_int(budget_max_workers)] if (
        budget_max_workers is not None
    ) else []
    plan = options.get("scan_execution_plan")
    budget = plan.get("budget") if isinstance(plan, Mapping) else None
    if isinstance(budget, Mapping) and "max_workers" in budget:
        ceilings.append(_positive_int(budget.get("max_workers")))
    shard = options.get("canonical_shard_authority")
    if shard is not None:
        sub_budget = shard.get("sub_budget") if isinstance(shard, Mapping) else None
        ceilings.append(
            _positive_int(sub_budget.get("max_workers"))
            if isinstance(sub_budget, Mapping) else None
        )
    if not ceilings or any(item is None for item in ceilings):
        return 1
    return min(item for item in ceilings if item is not None)


# Stages that share one bound target origin's rate limit, TargetBackoff hold, target_pacing
# window, and additive Scan tool_wall_seconds budget once the target pushes back.
_SINGLE_LANE_TARGET_STAGES = frozenset({
    "deterministic_active",
    "verify_candidates",
    "prove_candidates",
})
# Heavy HTTP discovery crawlers/fuzzers compete for the same target rate limit and 5-minute
# target_pacing window; lightweight baseline, spec, identity, and network probes never queue.
_HEAVY_DISCOVERY_HTTP_BINARIES = frozenset({"katana", "ffuf", "nuclei"})
# A settled action whose reason says the service itself stopped serving (408, 429, 502-504 or
# no answer to a proof). A 403 refusal (an ownership check as often as a WAF) and an endpoint
# too slow for the passive pack are not the target asking for less traffic; a WAF ban and a
# 429 reach the lanes through the probe (runtime/target_friction).
_FRICTION_REASONS = frozenset({CapabilityResultReason.TARGET_UNAVAILABLE})

#: Async callable naming why an action's target has pushed back (a 429, a WAF ban, a pacing
#: slowdown seen during this Scan), or None. Advisory: an error counts as no evidence.
FrictionProbe = Callable[[ScanAction], Awaitable[str | None]]
#: Async callable giving the seconds left of a live 429 or WAF-ban hold on an action's target
#: (0.0 when none). Advisory: an error counts as no hold.
HoldProbe = Callable[[ScanAction], Awaitable[float]]
# The longest one action waits, in all, for its target's holds before it starts anyway (its
# tunnel still holds each request). Longer than the longest single hold TargetBackoff sets.
MAX_HOLD_WAIT_SECONDS = 330.0
HOLD_POLL_SECONDS = 5.0


def _network_requirements(action: ScanAction) -> Mapping[str, Any] | None:
    """The placement requirements of an action that may reach the target, else None."""
    if action.admission_status == "skipped":
        return None
    requirements = action.placement.get("requirements")
    if not isinstance(requirements, Mapping):
        return {}
    if not requirements.get("network_reachability", True):
        return None
    return requirements


def _rate_limited_tool_key(action: ScanAction) -> str | None:
    """Name the paced external tool an action runs against its target, if any.

    Every external scanner binary (nuclei, katana, ffuf, ...) applies its own
    per-process request rate. Every action of one plan targets the same bound
    target, so two processes of one tool in the same wave would multiply that
    tool's rate against the same origin. Such actions are serialized per tool,
    whatever their stage: the passive template pack and an active template batch
    are both nuclei and never run together.
    """
    requirements = _network_requirements(action)
    if not requirements:
        return None
    binary = str(requirements.get("binary") or "").strip()
    if not binary:
        return None
    return f"{binary}@{action.target_binding_digest}"


def _target_lane(action: ScanAction) -> str | None:
    """The per-target lane an action joins once its target has pushed back, if any.

    Active, verification and proof actions share one lane; heavy HTTP discovery
    crawlers share another. Until the target shows friction (TargetLanes) a lane
    does not queue anything.
    """
    requirements = _network_requirements(action)
    if requirements is None:
        return None
    if action.stage in _SINGLE_LANE_TARGET_STAGES:
        return f"target-active@{action.target_binding_digest}"
    binary = str(requirements.get("binary") or "").strip()
    if action.stage == "discover_surface" and binary in _HEAVY_DISCOVERY_HTTP_BINARIES:
        return f"target-discover-http@{action.target_binding_digest}"
    return None


class TargetLanes:
    """Adaptive per-target concurrency for one Scan: parallel until the target pushes back.

    A target that answers normally keeps the ready wave's concurrency (only two processes of
    one tool are serialized, ``_rate_limited_tool_key``). Once the target shows friction --
    a settled action stopped for a reason the target caused (``_FRICTION_REASONS``), or the
    ``probe`` reports a 429, WAF ban or pacing slowdown seen during this Scan -- every later
    action of a lane (``_target_lane``) runs alone in that lane for the rest of the Scan:
    it first takes the lane, then waits until the lane's members already running in parallel
    have finished, then takes a worker slot and runs (``run``). The switch is one-way and is checked before
    each lane action starts, so a later wave, a continuation round given the same instance,
    or a resumed Scan whose restored results carry the reason, stays serialized.

    Waiting happens before the action acquires its lease, so a queued action holds no
    reservation and no budget, and nothing is charged twice. Every member takes its tool
    lock, then its lane, then a worker slot, in that order, so no two waiters can hold what
    the other needs; parallel members never wait on a lane, so the drain ends when they
    finish.

    While the target holds the Scan off -- a 429's ``Retry-After`` or a WAF ban, live
    (``hold``) -- no network action of that target starts: each waits, holding no lock beyond
    its tool lock, no worker slot and no lease, until the hold ends (``wait_out_hold``; at most
    ``MAX_HOLD_WAIT_SECONDS`` per action, never past a cancellation, and never past the Scan's
    time limit, ``time_limit``: the action then starts and is settled as cut off by it). The
    tools already running are paused by their worker (``target_backoff.ToolPause``).

    What reaches the probe over HTTPS: the external tools reach an HTTPS target through the
    pinned SOCKS tunnel, which cannot read their encrypted answers live. What does: the
    engine's own HTTP requests (baseline probes, built-in verifiers and proofs through
    ``capabilities.http``), which feed ``TargetBackoff`` on any scheme; ``target_pacing``,
    which reads those requests' archived statuses; the answers each tool recorded itself,
    read when its attempt ends (``target_backoff.observe_tool_answers``); and settled
    ``target_unavailable`` results. Over cleartext HTTP the tunnels feed it live too.
    """

    def __init__(
        self, probe: FrictionProbe | None = None, *, hold: HoldProbe | None = None,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
        time_limit: Any = None,
    ) -> None:
        self._probe = probe
        self._hold = hold
        self._sleep = sleep
        # The Scan's ScanDeadline (``remaining_seconds``), or None without a time limit.
        self._deadline = time_limit
        self.held_waits = 0
        self._serialized: dict[str, str] = {}
        self._locks: dict[str, asyncio.Lock] = {}
        self._parallel: dict[str, int] = {}
        self._idle: dict[str, asyncio.Event] = {}

    def serialized_reason(self, target_binding_digest: str) -> str | None:
        """Why the target's lanes are serialized, or None while it runs in parallel."""
        return self._serialized.get(target_binding_digest)

    def serialize(self, target_binding_digest: str, reason: str) -> None:
        if target_binding_digest in self._serialized:
            return
        self._serialized[target_binding_digest] = reason
        # The reason is a stable token (a reason code or a friction kind), never target data.
        print(
            f"[scan] target pushed back ({reason}): its active and heavy discovery "
            "actions now run one at a time",
            file=sys.stderr, flush=True,
        )

    def observe_result(self, action: ScanAction, result: CapabilityResultReference) -> None:
        if result.reason_code in _FRICTION_REASONS:
            reason = result.reason_code
            self.serialize(
                action.target_binding_digest,
                reason.value if isinstance(reason, CapabilityResultReason) else str(reason),
            )

    async def _refresh(self, action: ScanAction) -> None:
        if self._probe is None or action.target_binding_digest in self._serialized:
            return
        try:
            reason = await self._probe(action)
        except Exception:
            # Friction evidence is advisory: a failed probe keeps the current mode.
            return
        if reason:
            self.serialize(action.target_binding_digest, str(reason))

    async def _held_seconds(self, action: ScanAction) -> float:
        if self._hold is None or _network_requirements(action) is None:
            return 0.0
        try:
            return max(0.0, float(await self._hold(action) or 0.0))
        except Exception:
            # Hold evidence is advisory: a failed probe starts the action (its tunnel still
            # holds each request).
            return 0.0

    async def wait_out_hold(
        self, action: ScanAction, *, stop: Callable[[], Awaitable[bool]] | None = None,
    ) -> float:
        """Wait, before the action starts, while its target holds the Scan off; returns the
        seconds waited. Only network actions wait; ``stop`` (the Scan's cancellation) ends the
        wait early, as does the Scan's time limit (``time_limit``), and no action waits longer
        than ``MAX_HOLD_WAIT_SECONDS`` in all."""
        waited = 0.0
        while waited < MAX_HOLD_WAIT_SECONDS:
            left = await self._held_seconds(action)
            if left <= 0:
                break
            time_left = self._deadline_left()
            if time_left is not None and time_left <= 0:
                break
            if waited == 0.0:
                self.held_waits += 1
                print(
                    f"[scan] target holds the Scan off ({left:.0f} s left): action "
                    f"{action.action_id} waits before it starts",
                    file=sys.stderr, flush=True,
                )
            if stop is not None:
                try:
                    if await stop():
                        break
                except Exception:
                    pass
            step = min(left, HOLD_POLL_SECONDS, MAX_HOLD_WAIT_SECONDS - waited)
            if time_left is not None:
                step = min(step, time_left)
            await self._sleep(step)
            waited += step
        return waited

    def _deadline_left(self) -> float | None:
        if self._deadline is None:
            return None
        try:
            return float(self._deadline.remaining_seconds())
        except Exception:
            return None

    def _idle_event(self, lane: str) -> asyncio.Event:
        event = self._idle.get(lane)
        if event is None:
            event = self._idle[lane] = asyncio.Event()
            event.set()
        return event

    async def run(
        self,
        action: ScanAction,
        lane: str | None,
        slots: asyncio.Semaphore,
        call: Callable[[], Awaitable[tuple[ScanAction, CapabilityResultReference]]],
        *,
        stop: Callable[[], Awaitable[bool]] | None = None,
    ) -> tuple[ScanAction, CapabilityResultReference]:
        """Run ``call`` for one action in its lane's current mode, inside a worker slot.

        An action counts as a parallel member of its lane only while it holds a worker slot
        and runs, so a member still queued for a slot when the target pushes back runs
        serialized, not in parallel. A serialized member takes the lane lock, waits (holding
        no slot) until the parallel members already running have finished, then takes a slot.
        The caller holds the action's tool lock; lock order is always tool, lane, slot, and a
        parallel member holds no lane lock, so no waiter can hold what another needs.
        A network action first waits out its target's live hold (``wait_out_hold``), holding
        no slot.
        """
        await self.wait_out_hold(action, stop=stop)
        if lane is None:
            async with slots:
                return await self._settle(action, call)
        while True:
            await self._refresh(action)
            if action.target_binding_digest in self._serialized:
                break
            async with slots:
                # Checked again with the slot held, then counted with no await in between:
                # a switch while this action queued for a slot cannot slip past it.
                await self._refresh(action)
                if action.target_binding_digest not in self._serialized:
                    self._parallel[lane] = self._parallel.get(lane, 0) + 1
                    self._idle_event(lane).clear()
                    try:
                        return await self._settle(action, call)
                    finally:
                        self._parallel[lane] -= 1
                        if self._parallel[lane] == 0:
                            self._idle_event(lane).set()
            # The target pushed back while this action waited: the slot is released and the
            # action takes the serialized path.
        async with self._locks.setdefault(lane, asyncio.Lock()):
            while self._parallel.get(lane, 0):
                await self._idle_event(lane).wait()
            # A hold that began while this action queued for the lane is waited out too.
            await self.wait_out_hold(action, stop=stop)
            async with slots:
                return await self._settle(action, call)

    async def _settle(
        self,
        action: ScanAction,
        call: Callable[[], Awaitable[tuple[ScanAction, CapabilityResultReference]]],
    ) -> tuple[ScanAction, CapabilityResultReference]:
        settled = await call()
        # Seen before the lane and slot are released, so the next member already runs in
        # the mode this result calls for.
        self.observe_result(*settled)
        return settled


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
        max_workers: int | None = None,
        target_lanes: TargetLanes | None = None,
    ) -> None:
        self._backend = backend
        self._executor = executor
        self._event_callback = event_callback
        self._max_concurrency = resolve_wave_concurrency(
            max_concurrency=max_concurrency, max_workers=max_workers,
        )
        # One instance per Scan, shared by its continuation rounds, keeps a target that
        # pushed back serialized for the rest of the Scan.
        self._target_lanes = target_lanes if target_lanes is not None else TargetLanes()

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

    @staticmethod
    def _recovered_stale_result(action: ScanAction) -> CapabilityResultReference:
        """Build a settled FAILED coverage-gap reference for an action already recovered by the
        control-plane stale-reservation reaper so downstream stages and finalization continue."""
        digest = hashlib.sha256(
            f"stale-recovered:{action.action_id}:{action.action_digest}".encode("utf-8")
        ).hexdigest()
        receipt_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"shakerscan:stale:{action.action_digest}"))
        return CapabilityResultReference(
            action_id=action.action_id,
            action_digest=str(action.action_digest),
            capability_name=action.capability_name,
            adapter_name=str(action.placement.get("adapter_name") or ""),
            adapter_version=str(action.placement.get("adapter_version") or ""),
            output_schema=str(action.output_schema),
            status=CapabilityResultStatus.FAILED,
            partial=False,
            timed_out=False,
            reason_code=CapabilityResultReason.ADAPTER_FAILED,
            receipt_ref=CapabilityReceiptReference(
                receipt_id=receipt_id,
                receipt_hash=digest,
            ),
            observation_manifest_ref=None,
            budget_reserved=dict(action.requested_budget),
            budget_consumed=dict(action.requested_budget),
        )

    async def _load_terminal_results(
        self, plan: ScanActionPlan,
    ) -> dict[str, CapabilityResultReference]:
        results: dict[str, CapabilityResultReference] = {}
        for action in plan.actions:
            try:
                result = await self._backend.load_result(action.action_id)
            except ActionRecoveredAsStale:
                if action.action_id == "finalize.report":
                    raise
                print(
                    f"[scan] action {action.action_id} was recovered as stale; "
                    "recording coverage gap and continuing scan",
                    file=sys.stderr, flush=True,
                )
                result = self._recovered_stale_result(action)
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
        try:
            settled = await self._backend.settle(lease, result)
        except ActionRecoveredAsStale:
            if action.action_id == "finalize.report":
                raise
            print(
                f"[scan] action {action.action_id} lost lease and was recovered as stale; "
                "recording coverage gap and continuing scan",
                file=sys.stderr, flush=True,
            )
            settled = self._recovered_stale_result(action)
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
        cancelled: asyncio.CancelledError | None = None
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
        except asyncio.CancelledError as exc:
            # A sibling failed (or the Scan itself was stopped) while this action ran.
            # Settle it so its lease is released at once instead of being held until
            # it expires; it may already have sent traffic, so the outcome is unknown
            # and keeps its full reservation.
            cancelled = exc
            result = await self._executor.terminal_without_execution(
                action,
                lease,
                status=CapabilityResultStatus.FAILED.value,
                reason_code=CapabilityResultReason.CANCELLED.value,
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
        try:
            settled = await self._backend.settle(lease, result)
        except ActionRecoveredAsStale:
            if action.action_id == "finalize.report" or cancelled is not None:
                raise
            print(
                f"[scan] action {action.action_id} lost lease and was recovered as stale; "
                "recording coverage gap and continuing scan",
                file=sys.stderr, flush=True,
            )
            settled = self._recovered_stale_result(action)
        self._validate_result(action, settled)
        if cancelled is not None:
            # The wave that cancelled this action never sees its result: say so here.
            await self._emit(action, "settled", settled)
            raise cancelled
        return settled

    async def _run_wave(
        self,
        ready: list[tuple[ScanAction, list[CapabilityResultReference]]],
        run_one: Callable[
            [ScanAction, list[CapabilityResultReference]],
            Awaitable[tuple[ScanAction, CapabilityResultReference]],
        ],
    ) -> list[tuple[ScanAction, CapabilityResultReference]]:
        """Run one ready wave within the Scan's worker ceiling.

        If any action raises, its still-running siblings are cancelled and awaited
        (so none keeps sending traffic or holding a lease after the Scan has
        failed), the siblings that did settle still emit their ``settled`` event,
        and the first error is re-raised.
        """
        semaphore = asyncio.Semaphore(self._max_concurrency)
        tool_locks: dict[str, asyncio.Lock] = {}

        async def bounded(
            action: ScanAction, dependencies: list[CapabilityResultReference],
        ) -> tuple[ScanAction, CapabilityResultReference]:
            # Tool first, then the target lane, then a worker slot (TargetLanes.run): every
            # action takes them in this order, so a queued action never holds a worker slot
            # and no two waiters can each hold what the other needs.
            key = _rate_limited_tool_key(action)
            lanes = self._target_lanes
            lane = _target_lane(action)

            def call() -> Awaitable[tuple[ScanAction, CapabilityResultReference]]:
                return run_one(action, dependencies)

            stop = self._backend.cancellation_requested
            if key is None:
                pair = await lanes.run(action, lane, semaphore, call, stop=stop)
            else:
                async with tool_locks.setdefault(key, asyncio.Lock()):
                    pair = await lanes.run(action, lane, semaphore, call, stop=stop)
            # Validate and publish after releasing the tool and lane, without waiting for slower siblings.
            self._validate_result(action, pair[1])
            await self._emit(action, "settled", pair[1])
            return pair

        tasks = [
            asyncio.ensure_future(bounded(action, dependencies))
            for action, dependencies in ready
        ]
        try:
            done, pending = await asyncio.wait(
                tasks, return_when=asyncio.FIRST_EXCEPTION,
            )
        except BaseException:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise
        failure: BaseException | None = None
        for task in tasks:
            if task in done and not task.cancelled() and task.exception() is not None:
                failure = task.exception()
                break
        if failure is None:
            return [task.result() for task in tasks]
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        raise failure

    async def run(self, plan: ScanActionPlan) -> ScanOrchestrationResult:
        if not isinstance(plan, ScanActionPlan):
            raise ScanOrchestrationError("ScanOrchestrator requires a canonical action plan")
        results = await self._load_terminal_results(plan)
        health_actions = {action.action_id for action in plan.actions if "authentication_profile_ref" in action.capability_args}
        for action in plan.actions:
            if action.action_id in results:
                self._target_lanes.observe_result(action, results[action.action_id])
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

            serial = len(ready) == 1 or self._max_concurrency <= 1
            if serial:
                await self._target_lanes.wait_out_hold(
                    ready[0][0], stop=self._backend.cancellation_requested,
                )
                wave_results = [await _run_one(ready[0][0], ready[0][1])]
                self._target_lanes.observe_result(*wave_results[0])
            else:
                wave_results = await self._run_wave(ready, _run_one)

            for action, result in wave_results:
                self._validate_result(action, result)
                results[action.action_id] = result
                if serial:
                    await self._emit(action, "settled", result)

        ordered = {
            action.action_id: results[action.action_id] for action in plan.actions
        }
        return ScanOrchestrationResult(
            scan_id=plan.scan_id,
            plan_digest=str(plan.plan_digest),
            action_results=ordered,
        )
