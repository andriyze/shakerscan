"""Declared identification on every request a Scan, retest or Hunt sends.

A target's security team must be able to tell ShakerScan traffic from an attacker's: when AI
tooling makes reconnaissance cheap, an operator's own authorized testing would otherwise look
like one more anonymous scanner in the logs. Every request carries:

- the header ``X-ShakerScan-Run: <kind>:<id>`` naming the run (``scan:<uuid>`` for a Scan or a
  retest, ``hunt:<uuid>`` for a Hunt). The id is the engine's own record id: it identifies the
  run to whoever operates the engine and reveals nothing else (never a token, a credential or a
  target value);
- a ``ShakerScan`` token appended to the User-Agent of the engine's own HTTP clients (the
  external tools keep their own User-Agent and carry the header).

``SHAKERSCAN_TRAFFIC_ATTRIBUTION=off`` turns the header off for the whole install, and a Scan
whose options set ``traffic_attribution: false`` sends none (an authorized engagement that must
not announce itself). ``SHAKERSCAN_TRAFFIC_USER_AGENT_TOKEN`` replaces the User-Agent token
(empty: no token).

The run is bound per task with :func:`bound_run` (a context variable, so concurrent actions of
different runs in one worker never mix); a subprocess that cannot see the variable reads
``SHAKERSCAN_TRAFFIC_RUN`` from its environment (:func:`subprocess_environment`).
"""
from __future__ import annotations

import contextlib
import contextvars
import os
import re
from typing import Iterator, Mapping

HEADER = "X-ShakerScan-Run"
ENABLED_ENV = "SHAKERSCAN_TRAFFIC_ATTRIBUTION"
USER_AGENT_ENV = "SHAKERSCAN_TRAFFIC_USER_AGENT_TOKEN"
RUN_ENV = "SHAKERSCAN_TRAFFIC_RUN"
DEFAULT_USER_AGENT_TOKEN = "ShakerScan"
# Standard modern desktop browser User-Agent and headers used when traffic attribution is
# turned off (stealth / unattributed browser mode) so authorized tests do not send scanner
# tokens or library UAs (python-httpx, shakerscan-sqlmap, curl ShakerScan, etc.).
STEALTH_BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
STEALTH_BROWSER_HEADERS: Mapping[str, str] = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
    "Accept-Encoding": "gzip, deflate, br",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Ch-Ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Upgrade-Insecure-Requests": "1",
}
_SCANNER_UA_MARKERS = (
    "shakerscan", "securityscanner", "security scanner", "headlesschrome",
    "python-httpx", "python-urllib", "python-requests", "aiohttp", "curl",
    "go-http-client", "sqlmap", "nuclei", "katana", "httpx", "ffuf", "dalfox",
    "wget", "scrapy",
)
_REAL_BROWSER_TOKENS = ("chrome/", "firefox/", "safari/", "edg/", "opr/")


def _is_scanner_or_truncated_ua(user_agent: str | None) -> bool:
    base = str(user_agent or "").strip()
    if not base:
        return True
    lower = base.lower()
    if any(marker in lower for marker in _SCANNER_UA_MARKERS):
        return True
    # Bare "Mozilla/5.0" or truncated AppleWebKit UAs without a real browser engine token
    # are flagged by modern WAF/bot protection rules.
    if lower.startswith("mozilla/") and not any(tok in lower for tok in _REAL_BROWSER_TOKENS):
        return True
    return False
RUN_KINDS = frozenset({"scan", "hunt"})

_LABEL = re.compile(r"^(scan|hunt):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+()-]{0,63}$")
_OFF = {"0", "off", "false", "no", "disabled"}

# None: no run bound; "" : a run is bound but its attribution is switched off.
_current: contextvars.ContextVar[str | None] = contextvars.ContextVar("shakerscan_traffic_run", default=None)


def run_label(kind: str, run_id: object) -> str | None:
    """``scan:<uuid>`` / ``hunt:<uuid>``, or None for anything that is not a run id."""
    label = f"{str(kind or '').strip().lower()}:{str(run_id or '').strip().lower()}"
    return label if _LABEL.fullmatch(label) else None


def install_enabled(environ: Mapping[str, str] | None = None) -> bool:
    raw = str((os.environ if environ is None else environ).get(ENABLED_ENV) or "").strip().lower()
    return raw not in _OFF


def user_agent_token(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    if USER_AGENT_ENV not in env:
        return DEFAULT_USER_AGENT_TOKEN
    raw = str(env.get(USER_AGENT_ENV) or "").strip()
    return raw if _TOKEN.fullmatch(raw) else ""


@contextlib.contextmanager
def bound_run(kind: str, run_id: object, *, enabled: bool = True) -> Iterator[str | None]:
    """Bind the run for everything this task sends; ``enabled=False`` binds it silenced."""
    label = run_label(kind, run_id)
    token = _current.set((label or "") if enabled else "")
    try:
        yield label if enabled else None
    finally:
        _current.reset(token)


def current_label(environ: Mapping[str, str] | None = None) -> str | None:
    """The bound run's label when attribution applies, else None."""
    env = os.environ if environ is None else environ
    if not install_enabled(env):
        return None
    bound = _current.get()
    if bound is not None:
        return bound or None
    raw = str(env.get(RUN_ENV) or "").strip().lower()
    return raw if _LABEL.fullmatch(raw) else None


def headers(label: str | None = None) -> dict[str, str]:
    """The identification headers to add (empty when attribution does not apply)."""
    value = label if label is not None else current_label()
    return {HEADER: value} if value and _LABEL.fullmatch(value) else {}


def is_stealth(environ: Mapping[str, str] | None = None) -> bool:
    """True when traffic attribution is disabled globally or for the currently bound run."""
    env = os.environ if environ is None else environ
    if not install_enabled(env):
        return True
    bound = _current.get()
    if bound is not None:
        return bound == ""
    raw = str(env.get(RUN_ENV) or "").strip().lower()
    return raw in _OFF


def browser_user_agent() -> str:
    """Standard desktop browser User-Agent used in stealth (unattributed) mode."""
    return STEALTH_BROWSER_USER_AGENT


def stealth_headers(present_lower: set[str] | frozenset[str] | None = None) -> dict[str, str]:
    """Browser-like baseline headers added in stealth mode for keys the caller did not set."""
    if not is_stealth():
        return {}
    seen = present_lower or frozenset()
    out: dict[str, str] = {}
    if "user-agent" not in seen:
        out["User-Agent"] = STEALTH_BROWSER_USER_AGENT
    for name, value in STEALTH_BROWSER_HEADERS.items():
        if name.lower() not in seen:
            out[name] = value
    return out


def control_path_prefix() -> str:
    """Absence-canary path prefix: neutral non-dotfile in stealth mode, attributed otherwise."""
    return "not-found-" if is_stealth() else ".shakerscan-absent-"


def probe_domain(kind: str) -> str:
    """RFC 6761 .invalid probe domain: neutral in stealth mode, attributed otherwise."""
    slug = re.sub(r"[^a-z0-9-]+", "-", str(kind or "probe").strip().lower()).strip("-") or "probe"
    return f"{slug}-probe.invalid" if is_stealth() else f"shakerscan-{slug}-probe.invalid"


def probe_control_header() -> str:
    """Control header name for host-override checks: neutral in stealth mode."""
    return "X-Request-Control" if is_stealth() else "X-Shakerscan-Control"


def trace_test_header() -> str:
    """Header name for HTTP TRACE echo checks: neutral in stealth mode."""
    return "X-Request-Trace" if is_stealth() else "X-ShakerScan-Trace-Test"


def multipart_boundary(suffix: str = "") -> str:
    """Multipart form boundary: standard WebKit prefix in stealth mode."""
    clean = str(suffix or "").strip()
    return f"----WebKitFormBoundary{clean}" if is_stealth() else f"----shakerscan{clean}"


def sanitize_outbound_headers(
    headers: Mapping[str, str] | None = None,
    *,
    client_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Normalize outbound request headers in stealth mode:
    - removes any X-ShakerScan-* headers,
    - replaces scanner, library, or truncated User-Agent strings with the desktop browser UA,
    - adds missing browser-baseline headers without overriding caller-supplied values.
    """
    out: dict[str, str] = {}
    client_seen: set[str] = set()
    client_ua: str | None = None
    for k, v in (client_headers or {}).items():
        kl = str(k).strip().lower()
        if kl.startswith("x-shakerscan-"):
            continue
        if kl == "user-agent":
            client_ua = str(v)
        else:
            client_seen.add(kl)
    req_ua_key: str | None = None
    req_ua_val: str | None = None
    for k, v in (headers or {}).items():
        ks = str(k).strip()
        kl = ks.lower()
        if kl.startswith("x-shakerscan-"):
            continue
        if kl == "user-agent":
            req_ua_key = ks
            req_ua_val = str(v)
        out[ks] = str(v)
    present = client_seen | {k.lower() for k in out}
    if req_ua_key is not None:
        if _is_scanner_or_truncated_ua(req_ua_val):
            out[req_ua_key] = STEALTH_BROWSER_USER_AGENT
    elif _is_scanner_or_truncated_ua(client_ua):
        out["User-Agent"] = STEALTH_BROWSER_USER_AGENT
    for name, value in STEALTH_BROWSER_HEADERS.items():
        if name.lower() not in present:
            out[name] = value
    return out


def with_user_agent(user_agent: str | None, environ: Mapping[str, str] | None = None) -> str | None:
    """Append the token to a User-Agent the engine sets itself (once), or return a clean
    browser User-Agent when running in stealth (unattributed) mode."""
    if is_stealth(environ):
        base = str(user_agent or "").strip()
        if _is_scanner_or_truncated_ua(base):
            return STEALTH_BROWSER_USER_AGENT
        return base
    token = user_agent_token(environ)
    if not token:
        return user_agent
    base = str(user_agent or "").strip()
    if token in base.split():
        return base
    return f"{base} {token}".strip()


def subprocess_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The variables a child process needs to inherit run attribution or stealth mode."""
    if is_stealth(environ):
        return {RUN_ENV: "off"}
    label = current_label(environ)
    return {RUN_ENV: label} if label else {}


def curl_arguments(cmd: list[str]) -> list[str]:
    """``cmd`` with the run header added and the User-Agent token appended, for curl only.
    In stealth mode omits ``X-ShakerScan-Run`` and sets a standard browser User-Agent."""
    if not cmd or os.path.basename(str(cmd[0])) != "curl":
        return cmd
    if is_stealth():
        out = list(cmd)
        # Strip any X-ShakerScan-* header if present, normalize User-Agent, and add missing browser headers.
        cleaned: list[str] = []
        idx = 0
        has_ua = False
        present_headers: set[str] = set()
        while idx < len(out):
            val = out[idx]
            if val in {"-H", "--header"} and idx + 1 < len(out):
                hdr = str(out[idx + 1])
                name, _, agent = hdr.partition(":")
                name_low = name.strip().lower()
                if name_low.startswith("x-shakerscan-"):
                    idx += 2
                    continue
                if name_low == "user-agent":
                    cleaned.extend([val, f"{name}: {with_user_agent(agent.strip())}"])
                    has_ua = True
                    present_headers.add("user-agent")
                    idx += 2
                    continue
                if name_low:
                    present_headers.add(name_low)
            if val in {"-A", "--user-agent"} and idx + 1 < len(out):
                cleaned.extend([val, with_user_agent(str(out[idx + 1])) or STEALTH_BROWSER_USER_AGENT])
                has_ua = True
                present_headers.add("user-agent")
                idx += 2
                continue
            cleaned.append(val)
            idx += 1
        insert_args: list[str] = []
        if not has_ua:
            insert_args.extend(["-A", STEALTH_BROWSER_USER_AGENT])
        for h_name, h_val in STEALTH_BROWSER_HEADERS.items():
            if h_name.lower() not in present_headers:
                insert_args.extend(["-H", f"{h_name}: {h_val}"])
        if insert_args:
            cleaned[1:1] = insert_args
        return cleaned
    label = current_label()
    out = list(cmd)
    token = user_agent_token()
    if token:
        for index, value in enumerate(out[:-1]):
            if value in {"-H", "--header"} and str(out[index + 1]).lower().startswith("user-agent:"):
                name, _, agent = str(out[index + 1]).partition(":")
                out[index + 1] = f"{name}: {with_user_agent(agent.strip())}"
                break
            if value in {"-A", "--user-agent"}:
                out[index + 1] = with_user_agent(str(out[index + 1])) or out[index + 1]
                break
        else:
            out[1:1] = ["-A", f"curl {token}"]
    if label and not any(str(v).lower().startswith(HEADER.lower() + ":") for v in out):
        out[1:1] = ["-H", f"{HEADER}: {label}"]
    return out


# How each external tool takes an extra request header.
TOOL_HEADER_FLAGS = {
    "nuclei": "-H", "katana": "-H", "katana_headless": "-H", "httpx": "-H",
    "ffuf": "-H", "dalfox": "--header",
}


def tool_arguments(tool: str, label: str | None = None) -> list[str]:
    """Header arguments for an external tool (sqlmap merges into its ``--headers``).
    In stealth mode sends browser-like headers and omits ``X-ShakerScan-Run``."""
    flag = TOOL_HEADER_FLAGS.get(str(tool or "").lower())
    if not flag:
        return []
    value = headers(label)
    if value:
        return [flag, f"{HEADER}: {value[HEADER]}"]
    if label is None and is_stealth():
        args = [flag, f"User-Agent: {STEALTH_BROWSER_USER_AGENT}"]
        for h_name, h_val in STEALTH_BROWSER_HEADERS.items():
            args.extend([flag, f"{h_name}: {h_val}"])
        return args
    return []
