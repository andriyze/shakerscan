"""Pure queue-selection policy for isolated ShakerScan worker roles."""

from __future__ import annotations

import asyncio
from collections.abc import Callable


async def heartbeat_worker_build_report(
    reporter: Callable[[], None], *, interval_seconds: float,
) -> None:
    """Refresh identity independently of queue work so busy workers do not age out."""
    while True:
        await asyncio.sleep(interval_seconds)
        await asyncio.to_thread(reporter)


async def finish_cancelled_task(task: asyncio.Task[object]) -> None:
    """Join a background task after its owner has requested cancellation."""
    try:
        await task
    except asyncio.CancelledError:
        pass


def worker_role(
    *, device_only: bool, agent_tool_only: bool,
) -> tuple[str, str]:
    """Return the public worker kind and its isolated build registry key."""
    if sum((bool(device_only), bool(agent_tool_only))) > 1:
        raise ValueError("a worker may hold at most one dedicated role")
    if device_only:
        return "device", "shakerscan:device_worker_build"
    if agent_tool_only:
        return "agent_tool", "shakerscan:agent_tool_worker_build"
    return "web_dast", "shakerscan:worker_build"


def worker_tool_commands(default: dict[str, str]) -> dict[str, str]:
    """The tool->command table one worker role reports from."""
    return dict(default)


# Short Hunt capability calls are queued on their own lane, beside the agent-tool queue, so a
# backlog of long actions on the agent-tool queue never stops a worker leasing them.
AGENT_TOOL_SHORT_LANE_SUFFIX = ":short"


def agent_tool_short_lane(agent_tool_queue: str) -> str:
    return f"{agent_tool_queue}{AGENT_TOOL_SHORT_LANE_SUFFIX}"


def base_worker_queue_keys(
    *,
    device_only: bool,
    agent_tool_only: bool,
    device_queue_enabled: bool,
    scan_queue: str,
    retest_queue: str,
    broker_queue: str,
    device_queue: str,
    agent_tool_queue: str,
) -> list[str]:
    """Return the queues one worker role is allowed to consume.

    External agent scanners are intentionally isolated from ordinary Web DAST workers.
    """
    worker_role(
        device_only=device_only,
        agent_tool_only=agent_tool_only,
    )
    if device_only:
        selected = [device_queue]
    elif agent_tool_only:
        # The short lane first (hunt.agent_job_concurrency): short Hunt calls never queue behind
        # long actions waiting in the long lane.
        selected = [agent_tool_short_lane(agent_tool_queue), agent_tool_queue]
    else:
        selected = [scan_queue, retest_queue, broker_queue]
        if device_queue_enabled:
            selected.append(device_queue)
    return list(dict.fromkeys(selected))
