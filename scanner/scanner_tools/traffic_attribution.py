"""Declared identification on every request a Scan, retest or Hunt sends, or stealth.

A target's security team must be able to tell ShakerScan traffic from an attacker's: when AI
tooling makes reconnaissance cheap, an operator's own authorized testing would otherwise look
like one more anonymous scanner in the logs. In the default **attributed** mode every request
carries:

- the header ``X-ShakerScan-Run: <kind>:<id>`` naming the run (``scan:<uuid>`` for a Scan or a
  retest, ``hunt:<uuid>`` for a Hunt). The id is the engine's own record id: it identifies the
  run to whoever operates the engine and reveals nothing else (never a token, a credential or a
  target value);
- a ``ShakerScan`` token appended to the User-Agent of the engine's own HTTP clients (the
  external tools keep their own User-Agent and carry the header).

**Stealth** mode is the opposite, for an authorized engagement that must not announce itself
(a red-team exercise, a WAF or bot-defence evaluation): no ``X-ShakerScan-*`` header at all, and
every User-Agent that names a bot, a scanner, a tool or a library (``ShakerScan``, ``nuclei``,
``sqlmap``, ``python-httpx``, ``curl``, ``HeadlessChrome``...) is replaced with a current desktop
browser's. It is best effort: request timing, TLS fingerprints, out-of-band callback domains
and payloads still differ from a person's browser.

Where the mode comes from, most specific first:

1. ``SHAKERSCAN_TRAFFIC_ATTRIBUTION=off`` on the API and workers: stealth for the whole install,
   whatever else says (the operator's environment is the outermost switch);
2. a Scan's own ``options.traffic_attribution`` (``false``: stealth, ``true``: attributed),
   frozen at submission from the install mode when the request leaves it out;
3. the install mode an operator sets in the UI, ``PUT /settings/traffic-identity``,
   ``shakerscan traffic`` or MCP ``shakerscan_system action=traffic``: durable in Postgres
   (``app_settings``) and cached in Redis (:data:`REDIS_KEY`), which workers read when an action
   starts. Without a readable value the mode is attributed (the default).

``SHAKERSCAN_TRAFFIC_USER_AGENT_TOKEN`` replaces the attributed User-Agent token (empty: no
token); ``SHAKERSCAN_STEALTH_USER_AGENT`` replaces the stealth browser User-Agent.

The run is bound per task with :func:`bound_run` (a context variable, so concurrent actions of
different runs in one worker never mix); a subprocess that cannot see the variable reads
``SHAKERSCAN_TRAFFIC_RUN`` or ``SHAKERSCAN_TRAFFIC_STEALTH`` from its environment
(:func:`subprocess_environment`). :func:`install_client_hooks` makes the Python HTTP clients
(httpx, aiohttp, urllib) and Playwright follow the mode for requests they send while a run is bound.
"""
from __future__ import annotations

import contextlib
import contextvars
import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Iterator, Mapping

HEADER = "X-ShakerScan-Run"
HEADER_PREFIX = "x-shakerscan-"
ENABLED_ENV = "SHAKERSCAN_TRAFFIC_ATTRIBUTION"
USER_AGENT_ENV = "SHAKERSCAN_TRAFFIC_USER_AGENT_TOKEN"
STEALTH_USER_AGENT_ENV = "SHAKERSCAN_STEALTH_USER_AGENT"
RUN_ENV = "SHAKERSCAN_TRAFFIC_RUN"
STEALTH_ENV = "SHAKERSCAN_TRAFFIC_STEALTH"
DEFAULT_USER_AGENT_TOKEN = "ShakerScan"
RUN_KINDS = frozenset({"scan", "hunt"})

MODE_ATTRIBUTED = "attributed"
MODE_STEALTH = "stealth"
MODES = (MODE_ATTRIBUTED, MODE_STEALTH)
#: The install mode: the durable ``app_settings`` key and its Redis cache key.
SETTING_KEY = "traffic_identity_mode"
REDIS_KEY = "settings:traffic_identity_mode"

#: A current desktop Chrome on Windows: the most common browser a target sees.
BROWSER_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/143.0.0.0 Safari/537.36"
)
BROWSER_ACCEPT_LANGUAGE = "en-US,en;q=0.9"

_LABEL = re.compile(r"^(scan|hunt):[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+()-]{0,63}$")
_BROWSER_AGENT = re.compile(r"^Mozilla/5\.0 \([^()\r\n]{3,200}\)[ -~]{0,300}$")
_OFF = {"0", "off", "false", "no", "disabled"}
_ON = {"1", "on", "true", "yes", "enabled"}
# A User-Agent with any of these words names something other than a person's browser.
_REVEALING = re.compile(
    r"shakerscan|scanner|security|bot\b|crawl|spider|headless|python|aiohttp|httpx|urllib|requests|"
    r"curl|wget|go-http|okhttp|java/|libwww|nuclei|sqlmap|ffuf|fuzz|katana|dalfox|projectdiscovery|"
    r"nmap|nikto|zgrab|masscan|playwright|puppeteer|selenium|phantom|compatible;",
    re.IGNORECASE,
)
_FULL_BROWSER = re.compile(r"^Mozilla/5\.0 \(.+\) .*(Chrome|Firefox|Safari|Edg)/\d", re.IGNORECASE)


@dataclass(frozen=True)
class _Binding:
    label: str | None
    stealth: bool


# None: no run bound.
_current: contextvars.ContextVar[_Binding | None] = contextvars.ContextVar("shakerscan_traffic_run", default=None)


def run_label(kind: str, run_id: object) -> str | None:
    """``scan:<uuid>`` / ``hunt:<uuid>``, or None for anything that is not a run id."""
    label = f"{str(kind or '').strip().lower()}:{str(run_id or '').strip().lower()}"
    return label if _LABEL.fullmatch(label) else None


def install_enabled(environ: Mapping[str, str] | None = None) -> bool:
    """False when the operator's environment turns attribution off for the whole install."""
    raw = str((os.environ if environ is None else environ).get(ENABLED_ENV) or "").strip().lower()
    return raw not in _OFF


def normalize_mode(value: object) -> str | None:
    raw = str(value or "").strip().lower()
    return raw if raw in MODES else None


# --- the install mode ------------------------------------------------------------------------

_MODE_TTL_SECONDS = 2.0
_mode_lock = threading.Lock()
_mode_cache: tuple[float, str] | None = None


def _read_redis_mode() -> str | None:
    url = str(os.environ.get("REDIS_URL") or "").strip()
    if not url:
        return None
    try:
        import redis  # type: ignore[import-not-found]

        client = redis.Redis.from_url(url, socket_connect_timeout=0.5, socket_timeout=0.5, decode_responses=True)
        try:
            return normalize_mode(client.get(REDIS_KEY))
        finally:
            with contextlib.suppress(Exception):
                client.close()
    except Exception:
        return None


def install_mode(environ: Mapping[str, str] | None = None) -> str:
    """The install's mode: stealth when the environment switches attribution off, else the
    operator's saved choice (Redis cache of the durable setting), else attributed."""
    global _mode_cache
    if not install_enabled(environ):
        return MODE_STEALTH
    now = time.monotonic()
    with _mode_lock:
        cached = _mode_cache
    if cached is not None and cached[0] > now:
        return cached[1]
    mode = _read_redis_mode() or MODE_ATTRIBUTED
    with _mode_lock:
        _mode_cache = (now + _MODE_TTL_SECONDS, mode)
    return mode


def remember_install_mode(mode: str) -> None:
    """Make this process use ``mode`` at once (the API process after an operator changes it)."""
    global _mode_cache
    normalized = normalize_mode(mode) or MODE_ATTRIBUTED
    with _mode_lock:
        _mode_cache = (time.monotonic() + _MODE_TTL_SECONDS, normalized)


def forget_install_mode() -> None:
    global _mode_cache
    with _mode_lock:
        _mode_cache = None


# --- the bound run ---------------------------------------------------------------------------

@contextlib.contextmanager
def bound_run(kind: str, run_id: object, *, enabled: bool | None = None) -> Iterator[str | None]:
    """Bind the run for everything this task sends.

    ``enabled`` is the run's own choice: True attributed, False stealth, None the install mode.
    The environment's switch (:data:`ENABLED_ENV` off) makes every run stealth."""
    label = run_label(kind, run_id)
    if not install_enabled():
        stealth = True
    elif enabled is None:
        stealth = install_mode() == MODE_STEALTH
    else:
        stealth = enabled is False
    install_client_hooks()
    token = _current.set(_Binding(None if stealth else label, stealth))
    try:
        yield None if stealth else label
    finally:
        _current.reset(token)


def stealth_active(environ: Mapping[str, str] | None = None) -> bool:
    """Whether what is sent now must hide that it comes from ShakerScan."""
    env = os.environ if environ is None else environ
    if not install_enabled(env):
        return True
    bound = _current.get()
    if bound is not None:
        return bound.stealth
    if str(env.get(STEALTH_ENV) or "").strip().lower() in _ON:
        return True
    if environ is not None:
        return False  # an explicit environment is the whole question (tests, child processes)
    return install_mode() == MODE_STEALTH


def run_stealth() -> bool:
    """Stealth for what a bound run sends (or a stealth run's child process). The in-process
    client hooks use this: a worker's own calls to the engine, made outside a run, are not
    target traffic and keep their identity."""
    bound = _current.get()
    if bound is not None:
        return bound.stealth or not install_enabled()
    return str(os.environ.get(STEALTH_ENV) or "").strip().lower() in _ON


def current_label(environ: Mapping[str, str] | None = None) -> str | None:
    """The bound run's label when attribution applies, else None."""
    env = os.environ if environ is None else environ
    if not install_enabled(env):
        return None
    bound = _current.get()
    if bound is not None:
        return None if bound.stealth else bound.label
    if str(env.get(STEALTH_ENV) or "").strip().lower() in _ON:
        return None
    raw = str(env.get(RUN_ENV) or "").strip().lower()
    return raw if _LABEL.fullmatch(raw) else None


def headers(label: str | None = None) -> dict[str, str]:
    """The identification headers to add (empty when attribution does not apply)."""
    if stealth_active():
        return {}
    value = label if label is not None else current_label()
    return {HEADER: value} if value and _LABEL.fullmatch(value) else {}


# --- User-Agent ------------------------------------------------------------------------------

def user_agent_token(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    if USER_AGENT_ENV not in env:
        return DEFAULT_USER_AGENT_TOKEN
    raw = str(env.get(USER_AGENT_ENV) or "").strip()
    return raw if _TOKEN.fullmatch(raw) else ""


def browser_user_agent(environ: Mapping[str, str] | None = None) -> str:
    """The stealth User-Agent: the operator's override when it is a plausible browser's."""
    raw = str((os.environ if environ is None else environ).get(STEALTH_USER_AGENT_ENV) or "").strip()
    return raw if _BROWSER_AGENT.fullmatch(raw) and not _REVEALING.search(raw) else BROWSER_USER_AGENT


def revealing_user_agent(user_agent: str | None) -> bool:
    """Whether a User-Agent names a bot, scanner, tool or library, or is no full browser's."""
    value = str(user_agent or "").strip()
    return not value or bool(_REVEALING.search(value)) or not _FULL_BROWSER.match(value)


def stealth_user_agent(user_agent: str | None) -> str:
    """``user_agent`` when it already reads as a person's browser, else the browser's."""
    return browser_user_agent() if revealing_user_agent(user_agent) else str(user_agent).strip()


def with_user_agent(user_agent: str | None, environ: Mapping[str, str] | None = None) -> str | None:
    """The User-Agent the engine sends: in stealth a browser's; attributed, the token appended
    (once) to the one the engine sets itself."""
    if stealth_active(environ):
        return stealth_user_agent(user_agent)
    token = user_agent_token(environ)
    if not token:
        return user_agent
    base = str(user_agent or "").strip()
    if token in base.split():
        return base
    return f"{base} {token}".strip()


def identify(user_agent: str) -> str:
    """For an engine sender with its own fixed User-Agent (``ShakerScan-Liveness/1``): that one,
    or a browser's in stealth."""
    return stealth_user_agent(user_agent) if stealth_active() else user_agent


def outbound_headers(values: Mapping[str, Any] | None, *, stealth: bool | None = None) -> dict[str, Any]:
    """Headers as a sender is about to send them, made to follow the mode: in stealth every
    ``X-ShakerScan-*`` header is dropped and a revealing User-Agent replaced."""
    out = dict(values or {})
    if not (stealth_active() if stealth is None else stealth):
        return out
    agent_key = None
    for key in list(out):
        lowered = str(key).lower()
        if lowered.startswith(HEADER_PREFIX):
            del out[key]
        elif lowered == "user-agent":
            agent_key = key
    if agent_key is None:
        out["User-Agent"] = browser_user_agent()
    else:
        out[agent_key] = stealth_user_agent(out[agent_key])
    if not any(str(key).lower() == "accept-language" for key in out):
        out["Accept-Language"] = BROWSER_ACCEPT_LANGUAGE
    return out


def subprocess_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The variables a child process needs to follow the bound run's mode."""
    if stealth_active(environ):
        return {STEALTH_ENV: "1"}
    label = current_label(environ)
    return {RUN_ENV: label} if label else {}


# --- external tools --------------------------------------------------------------------------

# How each external tool takes an extra request header.
TOOL_HEADER_FLAGS = {
    "nuclei": "-H", "katana": "-H", "katana_headless": "-H", "httpx": "-H",
    "ffuf": "-H", "dalfox": "--header",
}
#: The HTTP tools whose User-Agent stealth replaces when the scanner runs them itself.
STEALTH_TOOLS = frozenset({*TOOL_HEADER_FLAGS, "sqlmap"})
_HEADER_FLAGS = {"-H", "--header", "-header"}
_AGENT_FLAGS = {"-A", "--user-agent", "--random-agent"}


def _header_name(value: object) -> str:
    return str(value).partition(":")[0].strip().lower()


def stealth_arguments(tool: str, argv: list[str]) -> list[str]:
    """``argv`` for ``tool`` with nothing that names ShakerScan or the tool: every
    ``X-ShakerScan-*`` header argument dropped, every revealing User-Agent replaced, and the
    browser's added where the tool would otherwise send its own. Unchanged outside stealth."""
    if not stealth_active():
        return list(argv)
    name = os.path.basename(str(tool or "")).lower()
    out: list[str] = []
    has_agent = False
    index = 0
    while index < len(argv):
        value = str(argv[index])
        following = str(argv[index + 1]) if index + 1 < len(argv) else None
        if value in _HEADER_FLAGS and following is not None:
            header = _header_name(following)
            if header.startswith(HEADER_PREFIX):
                index += 2
                continue
            if header == "user-agent":
                agent = following.partition(":")[2].strip()
                out += [value, f"{following.partition(':')[0]}: {stealth_user_agent(agent)}"]
                has_agent = True
                index += 2
                continue
        if value == "--headers" and following is not None and name == "sqlmap":
            lines = [line for line in following.split("\n")
                     if not _header_name(line).startswith(HEADER_PREFIX)]
            out += [value, "\n".join(lines)] if any(line.strip() for line in lines) else []
            index += 2
            continue
        if value in _AGENT_FLAGS - {"--random-agent"} and following is not None:
            out += [value, stealth_user_agent(following)]
            has_agent = True
            index += 2
            continue
        if value.startswith("--user-agent="):
            out.append(f"--user-agent={stealth_user_agent(value.partition('=')[2])}")
            has_agent = True
            index += 1
            continue
        if value == "--random-agent":
            index += 1  # sqlmap's list includes crawler agents; the browser's is set below
            continue
        out.append(value)
        index += 1
    if has_agent:
        return out
    agent = browser_user_agent()
    if name == "curl":
        return [out[0], "-A", agent, *out[1:]] if out else out
    if name == "sqlmap":
        return [*out, "--user-agent", agent]
    flag = TOOL_HEADER_FLAGS.get(name)
    if flag:
        return [*out, flag, f"User-Agent: {agent}"]
    return out


def curl_arguments(cmd: list[str]) -> list[str]:
    """``cmd`` with the run header added and the User-Agent token appended (attributed), or
    with every trace of ShakerScan removed and a browser's User-Agent (stealth); curl only."""
    if not cmd or os.path.basename(str(cmd[0])) != "curl":
        return cmd
    if stealth_active():
        out = stealth_arguments("curl", cmd)
        if not any(_header_name(v) == "accept-language" for v in out if isinstance(v, str)):
            out[1:1] = ["-H", f"Accept-Language: {BROWSER_ACCEPT_LANGUAGE}"]
        return out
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


def tool_arguments(tool: str, label: str | None = None) -> list[str]:
    """Header arguments for an external tool (sqlmap merges into its ``--headers``)."""
    value = headers(label)
    flag = TOOL_HEADER_FLAGS.get(str(tool or "").lower())
    if not value or not flag:
        return []
    return [flag, f"{HEADER}: {value[HEADER]}"]


# --- in-process HTTP clients and browsers ----------------------------------------------------

_HOOKS_INSTALLED = False
_HOOKS_LOCK = threading.Lock()


def _hook_httpx() -> None:
    try:
        import httpx
    except ImportError:
        return
    for klass in (httpx.AsyncClient, httpx.Client):
        original = klass.send
        if getattr(original, "_shakerscan_stealth", False):
            continue

        if klass is httpx.AsyncClient:
            async def send(self: Any, request: Any, *args: Any, __original: Any = original, **kwargs: Any) -> Any:
                _stealth_request_headers(request.headers)
                return await __original(self, request, *args, **kwargs)
        else:
            def send(self: Any, request: Any, *args: Any, __original: Any = original, **kwargs: Any) -> Any:
                _stealth_request_headers(request.headers)
                return __original(self, request, *args, **kwargs)
        send._shakerscan_stealth = True  # type: ignore[attr-defined]
        klass.send = send  # type: ignore[method-assign]


def _stealth_request_headers(request_headers: Any) -> None:
    """Rewrite a mutable header mapping in place (httpx ``Headers``)."""
    if not run_stealth():
        return
    for key in [k for k in list(request_headers.keys()) if str(k).lower().startswith(HEADER_PREFIX)]:
        del request_headers[key]
    request_headers["User-Agent"] = stealth_user_agent(request_headers.get("User-Agent"))
    if "Accept-Language" not in request_headers and "accept-language" not in request_headers:
        request_headers["Accept-Language"] = BROWSER_ACCEPT_LANGUAGE


def _header_items(values: Any) -> list[tuple[str, Any]]:
    if not values:
        return []
    if hasattr(values, "items"):
        return [(str(k), v) for k, v in values.items()]
    return [(str(k), v) for k, v in values]


def _stealth_header_items(items: list[tuple[str, Any]]) -> list[tuple[str, Any]]:
    """Header pairs (repeats kept) with no ``X-ShakerScan-*`` and one browser-like User-Agent;
    a later pair overrides an earlier one of the same name, as the session's defaults are."""
    last_agent = None
    for key, value in items:
        if key.lower() == "user-agent":
            last_agent = value
    out: list[tuple[str, Any]] = []
    seen: set[str] = set()
    for key, value in reversed(items):
        lowered = key.lower()
        if lowered.startswith(HEADER_PREFIX) or lowered == "user-agent":
            continue
        if lowered in seen and lowered != "cookie":
            continue
        seen.add(lowered)
        out.append((key, value))
    out.reverse()
    out.append(("User-Agent", stealth_user_agent(last_agent)))
    if "accept-language" not in seen:
        out.append(("Accept-Language", BROWSER_ACCEPT_LANGUAGE))
    return out


def _hook_aiohttp() -> None:
    try:
        import aiohttp
    except ImportError:
        return
    original = aiohttp.ClientSession._request
    if getattr(original, "_shakerscan_stealth", False):
        return

    async def _request(self: Any, method: str, str_or_url: Any, **kwargs: Any) -> Any:
        if run_stealth():
            kwargs["headers"] = _stealth_header_items(
                [*dict(getattr(self, "_default_headers", None) or {}).items(), *_header_items(kwargs.get("headers"))])
            if any(str(v).lower() == "user-agent" for v in (kwargs.get("skip_auto_headers") or ())):
                kwargs["skip_auto_headers"] = [v for v in kwargs["skip_auto_headers"] if str(v).lower() != "user-agent"]
        return await original(self, method, str_or_url, **kwargs)

    _request._shakerscan_stealth = True  # type: ignore[attr-defined]
    aiohttp.ClientSession._request = _request  # type: ignore[method-assign]


def _hook_urllib() -> None:
    import urllib.request

    original = urllib.request.OpenerDirector.open
    if getattr(original, "_shakerscan_stealth", False):
        return

    def open_(self: Any, fullurl: Any, *args: Any, **kwargs: Any) -> Any:
        if run_stealth():
            if isinstance(fullurl, str):
                fullurl = urllib.request.Request(fullurl)
            current = {**fullurl.unredirected_hdrs, **fullurl.headers}
            for key in list(fullurl.headers):
                if key.lower().startswith(HEADER_PREFIX):
                    del fullurl.headers[key]
            agent = current.get("User-agent") or current.get("User-Agent")
            fullurl.add_header("User-agent", stealth_user_agent(agent))
            if not fullurl.has_header("Accept-language"):
                fullurl.add_header("Accept-language", BROWSER_ACCEPT_LANGUAGE)
        return original(self, fullurl, *args, **kwargs)

    open_._shakerscan_stealth = True  # type: ignore[attr-defined]
    urllib.request.OpenerDirector.open = open_  # type: ignore[method-assign]


def playwright_context_options(options: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """``browser.new_context`` options made to follow the mode: in stealth a browser's
    User-Agent instead of ``HeadlessChrome``, and no ``X-ShakerScan-*`` extra header."""
    out = dict(options or {})
    if not run_stealth():
        return out
    out["user_agent"] = stealth_user_agent(out.get("user_agent"))
    extra = {k: v for k, v in dict(out.get("extra_http_headers") or {}).items()
             if not str(k).lower().startswith(HEADER_PREFIX)}
    if not any(str(k).lower() == "accept-language" for k in extra):
        extra["Accept-Language"] = BROWSER_ACCEPT_LANGUAGE
    out["extra_http_headers"] = extra
    out.setdefault("locale", "en-US")
    return out


def playwright_launch_arguments(args: list[str] | None) -> list[str]:
    """Chromium launch arguments: in stealth, ``navigator.webdriver`` is not announced."""
    out = list(args or [])
    if run_stealth() and "--disable-blink-features=AutomationControlled" not in out:
        out.append("--disable-blink-features=AutomationControlled")
    return out


def _hook_playwright() -> None:
    try:
        from playwright.async_api import Browser, BrowserType
    except ImportError:
        return
    if getattr(Browser.new_context, "_shakerscan_stealth", False):
        return
    new_context, persistent, launch = Browser.new_context, BrowserType.launch_persistent_context, BrowserType.launch

    async def stealth_new_context(self: Any, *args: Any, **kwargs: Any) -> Any:
        return await new_context(self, *args, **playwright_context_options(kwargs))

    async def stealth_persistent(self: Any, *args: Any, **kwargs: Any) -> Any:
        kwargs = playwright_context_options(kwargs)
        if run_stealth():
            kwargs["args"] = playwright_launch_arguments(kwargs.get("args"))
        return await persistent(self, *args, **kwargs)

    async def stealth_launch(self: Any, *args: Any, **kwargs: Any) -> Any:
        if run_stealth():
            kwargs = {**kwargs, "args": playwright_launch_arguments(kwargs.get("args"))}
        return await launch(self, *args, **kwargs)

    for function in (stealth_new_context, stealth_persistent, stealth_launch):
        function._shakerscan_stealth = True  # type: ignore[attr-defined]
    Browser.new_context = stealth_new_context  # type: ignore[method-assign]
    BrowserType.launch_persistent_context = stealth_persistent  # type: ignore[method-assign]
    BrowserType.launch = stealth_launch  # type: ignore[method-assign]


def install_client_hooks() -> None:
    """Make httpx, aiohttp, urllib and Playwright follow the mode (idempotent). Outside stealth
    the hooks change nothing."""
    global _HOOKS_INSTALLED
    if _HOOKS_INSTALLED:
        return
    with _HOOKS_LOCK:
        if _HOOKS_INSTALLED:
            return
        for hook in (_hook_httpx, _hook_aiohttp, _hook_urllib, _hook_playwright):
            with contextlib.suppress(Exception):
                hook()
        _HOOKS_INSTALLED = True
