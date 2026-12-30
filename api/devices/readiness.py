"""Operator-facing network capacity states, independent of scan authorization."""
import os
import time

STARTED_AT = time.monotonic()
STARTUP_GRACE_SECONDS = 120
# Live device jobs require these together. Reading saved evidence has no worker dependency.
DEVICE_WORKER_TOOLS = ("naabu", "nmap")


def _worker_remedy(reports):
    current = [report["tools"] for report in reports
               if report["build_current"] is True and isinstance(report.get("tools"), list)]
    if not current:
        return 'Run shakerscan devices restart. If it remains unavailable, check shakerscan devices logs.'
    missing = [name.capitalize() for name in DEVICE_WORKER_TOOLS if all(name not in tools for tools in current)]
    if missing:
        problem = f'Current workers are missing {" and ".join(missing)}.'
    else:
        names = ' and '.join(name.capitalize() for name in DEVICE_WORKER_TOOLS)
        problem = f'Live scans require {names} on the same worker.'
    return f'{problem} Check the network worker image and run shakerscan devices logs.'


def capacity_state(*, enabled, configured, reports, capable_count, elapsed=None):
    """Startup is bounded; a missing heartbeat after grace is an actionable fault."""
    if os.environ.get("SHAKERSCAN_WORKER_TARGET") == "worker-no-nmap":
        return dict(status='disabled', reason='worker_without_nmap',
                    message='The Nmap-free build disables live device scans. Saved services and results remain available.',
                    remedy='To restore live device scans, run ./scanner.sh start --local --with-nmap.')
    if not enabled:
        return dict(status='disabled', reason='feature_disabled',
                    message='Network scanning is disabled by your operator.',
                    remedy='Set DEVICE_POSTURE_ENABLED=true and run shakerscan restart.')
    if capable_count:
        return dict(status='ready', reason=None, message='Network scanning is ready.', remedy=None)
    if not configured:
        return dict(status='disabled', reason='network_worker_disabled',
                    message='Network scanning capacity is disabled on this installation.',
                    remedy='Run shakerscan devices start to enable it.')
    if reports:
        # Keep the existing stale-build reason for clients even when other
        # workers have a current build but lack one of the live dependencies.
        stale = any(report['build_current'] is False for report in reports)
        remedy = _worker_remedy(reports)
        if stale and any(report['build_current'] is True for report in reports):
            remedy = f'At least one worker has an outdated build. {remedy}'
        return dict(status='not_ready',
                    reason='device_worker_build_stale' if stale else 'device_worker_missing_nmap_naabu_or_build_identity',
                    message='Network scanning is unavailable. You can still review saved services and results.',
                    remedy=remedy)
    elapsed = time.monotonic() - STARTED_AT if elapsed is None else elapsed
    if elapsed < STARTUP_GRACE_SECONDS:
        return dict(status='starting', reason='network_worker_starting',
                    message='Network scanning is starting. This page will update automatically.', remedy=None)
    return dict(status='not_ready', reason='no_fresh_device_worker',
                message='Network scanning is unavailable. Your saved targets and results are still accessible.',
                remedy='Run shakerscan devices start. If startup fails, check shakerscan devices logs.')
