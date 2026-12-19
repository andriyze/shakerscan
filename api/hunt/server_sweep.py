"""The engine's own testing sweep over a web Hunt's mapped surface, after discovery.

Measured agents mapped little, requested little and finished early, whatever the coverage report
told them. So once discovery has mapped the target, the engine runs the deterministic checks
itself, as ordinary capability calls of the Hunt (same scope, destination checks, pacing, budget
reservation, approval and action record as the planner's own calls; fixed idempotency keys, so a
check never runs twice):

1. **Read every mapped endpoint** (one GET each, anonymously). An answer that carries a value the
   shared masking withholds as credential-shaped, a private key or a directory index becomes a
   ``data_exposure`` candidate citing that request, and ``candidate.verify`` proves it or not.
2. **Default credentials** on each sign-in it found (an HTML sign-in form's own fields, a JSON
   login's ``username``/``password``, or a route that answers 401 with an HTTP Basic challenge,
   once per first path segment): the built-in pairs through ``http.request`` bindings, under
   the default-credential module's server-side bounds (per-login attempt cap, pacing, stop at the
   first lockout or rate-limit sign). An accepted pair becomes a ``default_credentials`` candidate
   and ``candidate.verify`` proves it. Needs the Hunt's state-changing permission.
3. **Function-level authorization** (``authz.verify`` mode ``function``) on administrative routes,
   when the Hunt has a primary and a secondary principal.
4. **Injection verifiers**: ``xss.verify`` then ``sqli.verify`` on every endpoint parameter (query
   parameters; body fields when state-changing HTTP is allowed). They record proven findings
   themselves. They are long calls (an SQL injection verification takes minutes at its pace), so
   they run from a queue beside the rounds: a round queues them and goes on reading and verifying
   what the next round maps; the sweep ends when the rounds are done and the queue is drained.
5. **Request checks** (``request.verify``): every input of every endpoint gets the injection classes
   a deterministic differential proves (SQL, command, template, path traversal; SSRF, open redirect
   and CRLF for an input named like a URL or a redirect target), a GraphQL endpoint its GraphQL
   check, an XML endpoint XXE, a sign-in its LDAP and NoSQL checks, and the root and
   a bounded set of API answers their CORS and header checks, and each principal's bearer token
   its JWT check on the first route it reads. Each is a short action (seconds,
   tens of requests) run from a second queue beside the long verifiers; inputs whose name points
   at a class go first.
6. **API routes**: under each API root the mapped routes sit under (``/api``, ``/api/v1``, ...),
   one GET per authored route name (``route_words``), measured against a negative control under
   the same root; a distinct answer (405 included) enters the inventory for the next round.
7. **Product templates**: for every product discovery recognised (``products``), its own templates
   from the pinned bundle (``templates.scan`` with ``product``; ``runtime/product_templates.py``),
   at the root and at the path the product answered under. The read-only checks run right after
   the reads; the state-changing ones (non-GET and exploit-class templates) after the default
   credentials, when the Hunt may send writes. Each template match becomes a candidate citing the
   templates.scan action; an exposure match is handed to ``candidate.verify``.

Only checks a deterministic verifier settles run here; everything else stays on the coverage
report for the planner. A check the Hunt may not run (not in its capabilities, refused by the
server) is skipped and named. Nothing here asks a person for anything.
"""
from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Mapping, Sequence
import hashlib
import heapq
import json
import logging
import math
import os
import re
import secrets
import time
from typing import Any
import urllib.parse
import uuid

try:
    from runtime.product_templates import PRODUCT_MOUNTS, PRODUCT_TEMPLATE_TAGS, product_window_count
except ModuleNotFoundError:  # package import in host-side tests
    from ..runtime.product_templates import PRODUCT_MOUNTS, PRODUCT_TEMPLATE_TAGS, product_window_count
from .engine_logins import EngineLogins
from . import graphql_sweep
from . import engine_accounts
from .route_words import API_ROUTE_WORDS, MAX_API_PREFIXES
from .sweep_markers import mining_marker, reflection_marker
try:
    from capabilities.product_api import product_api_for
except ModuleNotFoundError:  # package import in host-side tests
    from ..capabilities.product_api import product_api_for

logger = logging.getLogger(__name__)


def _env_number(name: str, default: Any, *, cast: Callable[[str], Any] = int) -> Any:
    """An operator setting read from the environment; a value that does not parse keeps
    ``default`` (logged) instead of failing the import."""
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = cast(raw.strip())
    except ValueError:
        value = None
    if value is None or (isinstance(value, float) and not math.isfinite(value)):
        logger.warning("%s=%r is not a number; using %s", name, raw[:40], default)
        return default
    return value


KEY_PREFIX = "auto-sweep"
# Engine checks at once; admission leaves one long slot available to planner work across
# the live worker pool (agent_job_concurrency), even when this queue has more ready jobs.
LONG_CONCURRENCY = 2
# Each engine call waits about two seconds end to end (measured: 80 calls a minute at three at
# once), so short calls go several at once.
SHORT_CONCURRENCY = 8
MAX_READS = 800
MAX_INJECTION_TARGETS = 400
MAX_FIELDS_PER_BODY = 12
MAX_AUTHZ_ROUTES = 50
# request.verify calls one sweep may queue (measured: about 3-40 requests and 1-20 s each).
MAX_REQUEST_CHECKS = 1_200
# Of those, the generic probes every input gets whatever its name (``input_checks`` rank 2) take at
# most half: they are queued round by round as routes are mapped, and with no share of their own
# the first rounds' generic probes filled the whole allowance (measured: 1200 of 1200 on a 260-route
# application) and a later round's inputs got no SQL injection screen and no check named for them.
MAX_GENERIC_REQUEST_CHECKS = MAX_REQUEST_CHECKS // 2
REQUEST_CONCURRENCY = 4
# CORS is usually one policy per origin: the root and a few API answers show it.
MAX_HEADER_CHECK_ROUTES = 20
# Routes that refuse GET (405) the sweep sends one empty JSON POST to learn their inputs.
MAX_SHAPE_PROBES = 200
# Parameter discovery: routes per Hunt, and requests per route (one, plus halving when an answer
# changes with nothing reflected).
MAX_PARAMETER_ROUTES = 120
MAX_PARAMETER_REQUESTS = 16  # one, plus two per halving of 64 names (13), with room
# Common parameter names, from the most frequent names of Arjun's default list and the inputs the
# OWASP Web Security Testing Guide's examples use; one request carries all of them.
COMMON_PARAMETERS: tuple[str, ...] = (
    "q", "query", "search", "s", "keyword", "id", "uid", "user", "user_id", "username", "name",
    "email", "page", "limit", "offset", "sort", "order", "category", "cat", "type", "filter", "file",
    "filename", "path", "dir", "url", "uri", "redirect", "next", "return", "returnUrl", "callback",
    "host", "ip", "domain", "cmd", "lang", "locale", "view", "template", "msg", "message", "text",
    "comment", "title", "content", "data", "value", "input", "format", "debug", "token", "key", "code",
    "action", "mode", "item", "product", "ref", "target", "dest", "src", "from", "to",
)
# An unrendered client-side template expression in a path (``/{{href}}``, ``/${id}``, ``/<%= x %>``).
_TEMPLATE_ARTIFACT = re.compile(r"\{\{|%7B%7B|\$\{|%24%7B|<%|%3C%25", re.I)
_STATIC_ROUTE = re.compile(r"\.(?:js|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|txt|xml|json|pdf|zip|gz)$", re.I)
MAX_SCRIPTS = 80
# HTML pages whose inline scripts the sweep analyzes for routes (one request each).
MAX_HTML_PAGES = 120
# Rounds of read-record-test; each round only tests what earlier rounds did not.
MAX_ROUNDS = 8
# Once its own rounds find nothing new the sweep follows the Hunt: it re-reads the coverage report
# and runs a round on whatever the planner's requests mapped since (routes, and inputs of routes
# already tested), until the planner finishes. The wait between two looks grows while nothing is new.
MAX_FOLLOW_ROUNDS = 60
FOLLOW_POLL_SECONDS = 15.0
FOLLOW_POLL_MAX_SECONDS = 120.0
# Seconds between the sweep's default-credential sign-ins: every one is a failed login unless it
# works, and a quicker pace trips lockouts and rate limits on the target's real accounts.
# An operator may slow it (SHAKERSCAN_CREDENTIAL_PACE_SECONDS), never quicken it.
CREDENTIAL_PACE_FLOOR_SECONDS = 2.2


def credential_pace_seconds() -> float:
    return max(CREDENTIAL_PACE_FLOOR_SECONDS, _env_number(
        "SHAKERSCAN_CREDENTIAL_PACE_SECONDS", CREDENTIAL_PACE_FLOOR_SECONDS, cast=float))


DEFAULT_CREDENTIAL_PACE_SECONDS = credential_pace_seconds()
# Sign-ins the sweep tries the default pairs on; the rest of the default-credential module's bound
# per Hunt (12) is left to the planner's own attempts.
MAX_SWEEP_LOGINS = 8
# Product-template and injection-verifier calls are long actions. While the Hunt's long-action
# slots are all taken (the planner's scanners, the sweep's own verifiers), admission refuses them:
# measured Hunts had 23 and 30 template refusals (one Hunt's every state-changing check among
# them) and 17-18 verifier refusals. Such a call waits for a slot instead: admission says retry
# after 60 s (its Retry-After, which the wait never undercuts), and a verifier holds a slot for up
# to about 20 minutes. This is the wait when a refusal names none.
LONG_SLOT_RETRY_SECONDS = 30.0
LONG_SLOT_WAIT_SECONDS = 1_800.0
_DRAIN_FINISH_MIN_WALL_SECONDS = 120


def _wall_remaining_seconds(run: Mapping[str, Any]) -> float | None:
    """Seconds of the Hunt's wall left, or None when it has no wall limit (avoids coverage_map cycle)."""
    from datetime import datetime, timezone
    raw_budget = run.get("budget_json")
    if isinstance(raw_budget, str):
        try:
            raw_budget = json.loads(raw_budget)
        except Exception:
            raw_budget = {}
    budget = raw_budget if isinstance(raw_budget, Mapping) else {}
    limit = budget.get("max_duration_seconds")
    created = run.get("created_at")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0 or not isinstance(created, datetime):
        return None
    if created.tzinfo is None:
        created = created.replace(tzinfo=timezone.utc)
    return limit - (datetime.now(timezone.utc) - created).total_seconds()
_LONG_SLOTS_TAKEN = re.compile(r"long actions in flight", re.I)
# The target asked to wait (429 Retry-After, a ban) for longer than a request waits inside its own
# action (capabilities/http ``target_hold``): nothing was sent. The sweep waits the hold out here,
# holding no reservation, and sends the call again (its own key), at most this many times.
_TARGET_HOLD = re.compile(r"^target_hold: the target is held for another (\d{1,4}) s")
MAX_TARGET_HOLD_WAITS = 3
MAX_TARGET_HOLD_SECONDS = 300.0
DEFAULT_PAIR_IDS = tuple(f"dc-{index:02d}" for index in range(1, 21))
_SECRET_TEXT = re.compile(
    r"\[withheld:\d+\]|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|"
    r"<title>\s*index of /|\bindex of /|\bdirectory listing for \[?/|\blisting directory /", re.I)
# A field or setting named like a secret, with a value: "password": "...", DB_PASSWORD=..., token: ...
# Anchored on the name's own word, with nothing unbounded before it: a leading ``\b[\w.-]*`` matched
# the same texts (any name ending in the word) and made the search quadratic on a long run of name
# characters in a body the target chose (4.7 s on 16,000 characters, on the API's event loop).
_SECRET_FIELD = re.compile(
    r"""(?ix)(?:pass(?:word|wd)?|secret|api[_-]?key|access[_-]?key|private[_-]?key|
    token|credential|connection[_-]?string|password_hash)\b["']?\s*[:=]\s*["']?[^\s"',}{\]\[]{3,}""")
# JSON account records served to an anonymous caller (two or more objects with an email or username).
_RECORDS = re.compile(r'(?s)"(?:email|username|user_name|login)"\s*:\s*"[^"]+".*?"(?:email|username|user_name|login)"\s*:\s*"[^"]+"')
_LOGIN_PATH = re.compile(r"(?:^|/)(?:log-?in|sign-?in|auth(?:enticate)?|session|token)(?:/|$|\.)", re.I)
_USER_FIELDS = ("username", "user", "email", "login", "user_name", "userName")
# Input names that point at one class (request.verify checks); matched case-insensitively.
_URL_INPUT = re.compile(r"(?:^|_)(?:url|uri|link|href|src|source|feed|fetch|proxy|endpoint|webhook|callback|"
                        r"image_?url|site|host|domain|target|resource|remote)$", re.I)
_REDIRECT_INPUT = re.compile(r"^(?:redirect\w*|return\w*|next|continue|goto|go|dest|destination|forward|"
                             r"back|to|r|u|url|redir|out|exit|target|location|callback\w*)$", re.I)
_FILE_INPUT = re.compile(r"(?:^|_)(?:file\w*|path|filepath|dir|directory|folder|doc|document|download|"
                         r"attachment|include|inc|page|template|tpl|view|log\w*|img|image|load|read|"
                         r"preview|name|report|lang|locale)$", re.I)
_COMMAND_INPUT = re.compile(r"(?:^|_)(?:cmd|command|exec\w*|run|shell|host\w*|ip|addr\w*|ping|domain|"
                            r"target|server|lookup|query|arg\w*|opt\w*)$", re.I)
_TEMPLATE_INPUT = re.compile(r"(?:^|_)(?:template|tpl|tmpl|name|message|msg|text|content|body|greeting|"
                             r"subject|title|preview|expr\w*|q|search|bio|comment|note|description)$", re.I)
_XML_PATH = re.compile(r"(?:^|/|\.)(?:xml|soap|wsdl|rss|import|parse|svg)(?:/|$|\.)", re.I)
_RESET_PATH = re.compile(r"(?:reset|forgot|recover)[-_]?(?:password|pass|pw)?|password[-_/]?reset", re.I)
# A route whose name says it destroys, moves money or changes access is never sent the shape probe's
# empty POST (a route that needs no input would act on it); the planner decides those.
_DESTRUCTIVE_ROUTE = re.compile(
    r"(?:delete|remove|destroy|drop|purge|wipe|truncate|shutdown|restart|reboot|reset|restore|revoke|"
    r"cancel|withdraw|refund|transfer|pay(?:ment)?s?|purchase|checkout|approve|disable|deactivate|"
    r"unsubscribe|terminate|kill|stop|logout|signout|import|deploy|install|exec|run|build)", re.I)
_GRAPHQL_PATH = re.compile(r"(?:^|/)graph(?:i)?ql(?:/|$)", re.I)
# Routes whose anonymous answer the Scan's exposure classifier is worth running on (request.verify
# check exposure): a file name with an extension, a directory, a dot-path, or a name operators
# expose diagnostics under.
_EXPOSURE_ROUTE = re.compile(
    r"(?:/$|/\.[^/]+|\.[A-Za-z0-9~]{1,8}$|(?:^|/)(?:metrics|debug|status|server-status|server-info|info|"
    r"env|environment|trace|logs?|console|actuator(?:/[a-z]+)?|heapdump|dump|backups?|config|"
    r"configuration|settings|ftp|well-known)$)", re.I)
# An API root a route sits under: /api, /api/v1, /rest, /v2 ... (the sweep tries API_ROUTE_WORDS there).
# A path segment that names an operation which destroys, resets or ends something: a GET to it is a
# write on many applications (VAmPI's GET /createdb recreates its database; a GET /logout ends the
# session every later check runs in). The engine's own requests never go there.
_DESTRUCTIVE_SEGMENT = re.compile(
    r"^(?:create-?db|init-?db|drop-?db|reset-?db|db-?reset|reset|reset-?all|factory-?reset|init|initiali[sz]e|"
    r"setup|install|seed|populate|migrate|drop|purge|wipe|truncate|destroy|delete|remove|erase|clear|flush|"
    r"shutdown|restart|reboot|kill|log-?out|log-?off|sign-?out|deactivate|disable|unsubscribe)$", re.I)


# Words of a hyphenated segment that make it a page about an operation, not the operation
# (``/install-guide``, ``/reset-password``): a destructive word beside one of them is not a route
# to avoid.
_DESCRIPTIVE_WORDS = frozenset({
    "guide", "guides", "doc", "docs", "documentation", "help", "howto", "faq", "intro", "tutorial",
    "manual", "readme", "instructions", "info", "about", "notes", "policy", "password", "passwords",
})
# Percent-encoding is undone this many times at most (``%2564elete`` is ``delete`` twice encoded).
_MAX_PATH_DECODES = 3


def destructive_route(path: str) -> bool:
    """Whether a path has a segment naming a destructive operation (``/createdb``, ``/api/reset``,
    ``/delete-account``, ``/%64elete``).

    The path is percent-decoded first (an encoded name or an encoded ``/`` is the same route to the
    application). A segment is destructive when it, or one of its words split on ``.``, ``_``,
    ``-``, ``~`` or ``;`` (a matrix parameter), names a destructive operation, unless a hyphenated
    segment also has a word that makes it a page about one (``/install-guide``)."""
    route = path.split("?", 1)[0].split("#", 1)[0]
    for _ in range(_MAX_PATH_DECODES):
        decoded = urllib.parse.unquote(route)
        if decoded == route:
            break
        route = decoded
    route = route.lower()
    # An encoded ``?`` or ``#`` is part of the path the application reads, so it splits words too.
    for segment in re.split(r"[/\\?#]", route):
        for part in {segment, *re.split(r"[._~;]", segment)}:
            if part and _DESTRUCTIVE_SEGMENT.match(part):
                return True
            words = [word for word in part.split("-") if word]
            if len(words) > 1 and not _DESCRIPTIVE_WORDS.intersection(words) and any(
                    _DESTRUCTIVE_SEGMENT.match(word) for word in words):
                return True
    return False


_API_PREFIX = re.compile(r"^((?:/([a-z0-9_-]{1,32}))?/(api|rest|v[0-9]{1,2})(?:/v[0-9]{1,2})?)(?=/|$)", re.I)
# A segment naming an API: a version segment under one is an API root (``/services/v1``).
_API_SEGMENT = re.compile(r"(?:api|apis|rest|graphql|gql|rpc|jsonrpc|json|services?|gateway|backend|v[0-9]{1,2})", re.I)
# Static files, built assets and locales: nothing under one is an API root (``/static/v2``,
# ``/en/v1``, ``/assets/api``).
_NOT_API_SEGMENT = re.compile(
    r"(?:static|assets?|public|css|js|scripts?|styles?|img|images?|icons?|fonts?|media|dist|build|vendor|"
    r"lib|libs|themes?|docs?|uploads?|files|downloads?|"
    r"(?:en|es|fr|de|it|pt|nl|ru|uk|pl|cs|sk|sv|da|fi|no|nb|nn|tr|el|hu|ro|bg|hr|sr|sl|ca|eu|gl|he|ar|fa|"
    r"hi|bn|ta|te|th|vi|id|ms|zh|ja|ko)(?:[-_](?:[a-z]{2}|hans|hant|latn|cyrl))?)", re.I)


def api_root(route: str) -> str | None:
    """The API root a route sits under (``/api``, ``/api/v1``, ``/hub/api``, ``/v2``), or None.

    A mounted root (``/hub/api``) counts unless its first segment is a static, asset or locale
    directory; a bare version under a first segment (``/static/v2``, ``/en/v1``) counts only
    when that segment names an API (``/rest/v1``, ``/services/v2``)."""
    match = _API_PREFIX.match(route)
    if not match:
        return None
    lead, word = match.group(2), match.group(3).lower()
    if lead is not None and (_NOT_API_SEGMENT.fullmatch(lead) or (
            word not in {"api", "rest"} and not _API_SEGMENT.fullmatch(lead))):
        return None
    return match.group(1)
# A framework's validation answer that names the inputs a route requires (FastAPI/pydantic
# ``"loc": ["query", "id"]``, and the plain "missing parameter 'x'" wording of other stacks).
_LOC_FIELD = re.compile(r'"loc"\s*:\s*\[\s*"(query|body|form)"\s*,\s*"([A-Za-z_][A-Za-z0-9_.-]{0,63})"')
# (One whitespace run on each side of the optional separator, never two adjacent ones.)
_MISSING_FIELD = re.compile(r"(?:missing|required)\s+(?:required\s+)?(?:query\s+|body\s+|form\s+)?"
                            r"(?:param(?:eter)?|field|argument|value)s?\s*(?:[:=]\s*)?['\"`]?([A-Za-z_][A-Za-z0-9_.-]{0,63})", re.I)
_SECRET_FIELDS = ("password", "pass", "passwd", "pwd")

# The methods the engine's own requests use. It never sends DELETE (or any other method) on its
# own: an inventory route ``DELETE /api/users/{id}`` is the planner's to judge.
ENGINE_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH"})
ENGINE_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})

Call = Callable[[str, Mapping[str, Any], str], Awaitable[Any]]
CreateCandidate = Callable[[Mapping[str, Any]], Awaitable[Any]]


class Refused(Exception):
    """A check the server refused; it is skipped and named. ``retry_after`` is the refusal's own
    ``Retry-After`` (seconds), when it gave one."""

    def __init__(self, message: str = "", *, retry_after: float | None = None) -> None:
        super().__init__(message)
        self.retry_after = retry_after


# Requests one engine call of each kind sends to the target, as the wire pace charges them: an
# http.request is one; a request.verify check its usual run (baseline, repeat, control and the
# check's probes; measured 3-20). Long verifiers and templates run at their own tool rates.
_WIRE_COST = {"http.request": 1, "candidate.verify": 3, "authz.verify": 6}
_CHECK_COST = {"exposure": 3, "unauthenticated_api": 3, "directory_listing": 3, "security_headers": 2,
               "cors": 6, "host_header_injection": 6, "sql_injection": 12, "nosql_injection": 10,
               "ldap_injection": 6, "rate_limit": 13, "graphql": 10, "jwt": 8, "command_injection": 14,
               "path_traversal": 8, "template_injection": 6, "ssrf": 6, "xxe": 6, "open_redirect": 6,
               "crlf_injection": 6}


def slot_retry_seconds(exc: BaseException) -> float:
    """How long to wait before sending a call refused for want of a long slot: the refusal's own
    Retry-After when it names one (never shorter), else ``LONG_SLOT_RETRY_SECONDS``."""
    retry_after = getattr(exc, "retry_after", None)
    if isinstance(retry_after, (int, float)) and not isinstance(retry_after, bool) and retry_after > 0:
        return float(retry_after)
    return LONG_SLOT_RETRY_SECONDS


class PriorityGate:
    """At most ``limit`` holders at once; of the waiters, the lowest rank goes first (then first
    come). A sweep queues hundreds of generic input checks; a check that matters more (an exposure,
    an input named for its class, anything sent as a signed-in identity) is not left behind them."""

    def __init__(self, limit: int) -> None:
        self._free = max(1, int(limit))
        self._waiting: list[tuple[int, int, asyncio.Future]] = []
        self._order = 0

    async def acquire(self, rank: int) -> None:
        if self._free > 0:
            self._free -= 1
            return
        self._order += 1
        future: asyncio.Future = asyncio.get_running_loop().create_future()
        entry = (int(rank), self._order, future)
        heapq.heappush(self._waiting, entry)
        try:
            await future
        except asyncio.CancelledError:
            if future.done() and not future.cancelled():
                self.release()  # the slot was handed over as the wait was cancelled
            raise

    def release(self) -> None:
        while self._waiting:
            _rank, _order, future = heapq.heappop(self._waiting)
            if not future.done():
                future.set_result(None)
                return
        self._free += 1


class WirePace:
    """The engine's own calls of one Hunt (discovery probes and the sweep) start no faster than
    ``rate`` target requests a second, whatever their concurrency: a call waits until the
    requests it will send fit. ``rate`` is the fastest wire rate any Hunt executor is held to."""

    def __init__(self, rate: float) -> None:
        self.rate = max(1.0, float(rate))
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def take(self, requests: int) -> None:
        async with self._lock:
            now = time.monotonic()
            start = max(now, self._next)
            self._next = start + max(1, int(requests)) / self.rate
        if start > now:
            await asyncio.sleep(start - now)


def wire_cost(capability: str, values: Mapping[str, Any]) -> int:
    if capability == "request.verify":
        return _CHECK_COST.get(str(values.get("check") or ""), 10)
    return _WIRE_COST.get(capability, 0)


def sweep_key(*parts: str) -> str:
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:20]
    return f"{KEY_PREFIX}:{parts[0]}:{digest}"


def concrete(route: str) -> str:
    """A requestable path for an inventory route: template segments take the value 1."""
    return re.sub(r"\{[^/{}]*\}", "1", route)


def _response(result: Any) -> Mapping[str, Any]:
    action = result.get("action_result") if isinstance(result, Mapping) else None
    for item in (action or {}).get("observations") or ():
        if isinstance(item, Mapping) and isinstance(item.get("response"), Mapping):
            return item["response"]
    return {}


# Errors that mean the engine dropped a call before a worker ran it (budget released unspent).
_NOT_STARTED_ERRORS = frozenset({"stale_reservation_recovered", "worker_result_timeout"})
MAX_CALLS_IN_FLIGHT = max(1, _env_number("SHAKERSCAN_SWEEP_CALLS_IN_FLIGHT", 4))


def _result_parts(result: Any) -> list[Mapping[str, Any]]:
    if not isinstance(result, Mapping):
        return []
    return [part for part in (result, result.get("result"), result.get("action_result"))
            if isinstance(part, Mapping)]


def _error_of(result: Any) -> str:
    return next((str(part["error"]) for part in _result_parts(result) if part.get("error")), "")


def _lost(result: Any) -> bool:
    """The call ended without running: dropped from the queue or never answered by a worker."""
    return _error_of(result) in _NOT_STARTED_ERRORS


def _never_started(result: Any) -> bool:
    """Dropped from the queue before any request could reach the target: its reservation was
    recovered with nothing charged and no start recorded, so it is safe to send once more. A worker
    timeout is not: the call may have been running."""
    parts = _result_parts(result)
    return (_error_of(result) == "stale_reservation_recovered"
            and not any(part.get("execution_started") is True or part.get("execution_uncertain") is True
                        or any(int(v or 0) for v in dict(part.get("budget_consumed") or {}).values())
                        for part in parts))


def _action_id(result: Any) -> str | None:
    if not isinstance(result, Mapping):
        return None
    return str(result.get("action_id") or (result.get("action_result") or {}).get("action_id") or "") or None


def exposure_signal(response: Mapping[str, Any]) -> str | None:
    """Why an answer exposes something a verifier can settle, or None."""
    status = response.get("status")
    if not isinstance(status, int) or status >= 300:
        return None
    text = str(response.get("body_sample") or "")
    html = response.get("html") if isinstance(response.get("html"), Mapping) else {}
    text += " " + str(html.get("title") or "") + " " + str(html.get("text_sample") or "")
    keys = " ".join(f'"{key}":' for key in response.get("json_keys") or ())
    # An HTML page carries withheld values as a matter of course (a form's anti-forgery token, a
    # session nonce in a script): on a page only a key, a provider key id or an index is a signal.
    page = any(html.get(name) for name in ("title", "forms", "links", "text_sample"))
    for match in _SECRET_TEXT.finditer(text):
        found = match.group(0).lower()
        if "index of" in found or "listing" in found:
            return "a directory index"
        if "private key" in found:
            return "a private key"
        if not page or not found.startswith("[withheld"):
            return "credential-shaped values"
    if _SECRET_FIELD.search(text) or _SECRET_FIELD.search(keys):
        return "secret-named fields"
    if not html and _RECORDS.search(text):
        return "account records"
    return None


def login_form(response: Mapping[str, Any]) -> tuple[str, str, str] | None:
    """``(action path, user field, secret field)`` of a sign-in form in an HTML answer."""
    html = response.get("html") if isinstance(response.get("html"), Mapping) else {}
    for form in html.get("forms") or ():
        if not isinstance(form, Mapping) or str(form.get("method") or "").upper() != "POST":
            continue
        fields = [field for field in form.get("fields") or () if isinstance(field, Mapping)]
        secret = next((str(f.get("name")) for f in fields if str(f.get("type")) == "password" and f.get("name")), None)
        user = next((str(f.get("name")) for f in fields
                     if str(f.get("type") or "text") in {"text", "email"} and f.get("name")), None)
        if secret and user and str(form.get("action") or "").startswith("/"):
            return str(form["action"]).split("?", 1)[0], user, secret
    return None


def required_inputs(response: Mapping[str, Any]) -> list[tuple[str, str]]:
    """``(location, name)`` of the inputs a 400/422 answer says the route requires."""
    if response.get("status") not in {400, 422}:
        return []
    text = str(response.get("body_sample") or "")
    found = [(location, name) for location, name in _LOC_FIELD.findall(text)]
    if not found:
        found = [("query", name) for name in _MISSING_FIELD.findall(text)
                 if name.lower() not in {"param", "parameter", "field", "value", "the", "a", "an"}]
    unique: list[tuple[str, str]] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique[:12]


def input_checks(name: str, method: str) -> list[tuple[int, str]]:
    """``(rank, check)`` request.verify runs on one input: the classes its name points at
    (rank 0, open redirect's CRLF twin rank 1), then the injection classes every input gets (rank 2)."""
    read = method == "GET"
    named: list[str] = []
    if read and _REDIRECT_INPUT.match(name):
        named.append("open_redirect")
    if read and _URL_INPUT.search(name):
        named.append("ssrf")
    if read and _FILE_INPUT.search(name):
        named.append("path_traversal")
    if _COMMAND_INPUT.search(name):
        named.append("command_injection")
    if _TEMPLATE_INPUT.search(name):
        named.append("template_injection")
    checks = [(0, check) for check in named]
    if "open_redirect" in named:
        checks.append((1, "crlf_injection"))
    # The SQL injection proof takes a few requests; the long sqli.verify tool runs from its own queue.
    checks.append((1, "sql_injection"))
    generic = ("command_injection", "template_injection", *(("path_traversal",) if read else ()))
    checks += [(2, check) for check in generic if check not in named]
    return checks


def _default_credential_request(path: str, user: str, secret: str, pair: str, *, json_body: bool,
                                basic: bool = False, form_page: str | None = None) -> dict[str, Any]:
    if basic:
        return {"method": "GET", "path": path, "follow_redirects": False, "request_bindings": [
            {"default_credential": pair, "credential_field": "basic", "header": "Authorization"}]}
    body = {user: "", secret: ""}
    return {
        "method": "POST", "path": path, "follow_redirects": False,
        ("json_body" if json_body else "form_body"): body,
        # An HTML sign-in form is posted as a browser posts it: from its own page, with the
        # page's hidden fields (an anti-CSRF token) and cookies (runtime/form_prefetch).
        **({} if json_body else {"form_prefetch": True, **({"form_page": form_page} if form_page else {}),
                                 # An accepted form sign-in answers with its session cookie: kept so
                                 # the sweep can test the application signed in (adopt_login).
                                 "capture": [{"name": "session", "header": "Set-Cookie"}]}),
        "request_bindings": [
            {"default_credential": pair, "credential_field": "username", "body_pointer": f"/{user}"},
            {"default_credential": pair, "credential_field": "secret", "body_pointer": f"/{secret}"},
        ],
    }


def _shape_endpoints(shapes: Sequence[Any]) -> list[str]:
    """The calls a bundle makes, with their method and body field names (``POST /rest/cart/{e}/
    items json:{...}``): a write keeps its method and inputs in the map, so it is mapped as one."""
    found: list[str] = []
    for shape in shapes:
        if not isinstance(shape, Mapping):
            continue
        method = str(shape.get("method") or "GET").upper()
        path = str(shape.get("url") or "")
        if not path.startswith("/") or path.startswith("//") or "[withheld" in path:
            continue
        names = [str(name) for name in shape.get("body_parameter_names") or () if str(name)
                 and "[withheld" not in str(name)][:20]
        if method in {"POST", "PUT", "PATCH"} and names:
            found.append(f"{method} {path} json:" + json.dumps({name: "" for name in names}, separators=(",", ":")))
        elif method != "GET":
            found.append(f"{method} {path}")
    return found


class Sweep(EngineLogins):
    """One Hunt's sweep. ``call`` runs one capability call; ``create_candidate`` records one.

    The sweep runs in rounds until a round finds nothing new to test: each round reads the
    coverage report (``load_report``), runs every check no earlier round ran on each endpoint, and
    records what its reads revealed (same-origin links, routes in JavaScript) into the inventory
    (``record``), which the next round's report lists. Every pair it tests is remembered, so a
    round never repeats a check; its wall, rounds, endpoints and pairs are reported in
    ``sweep_stats``.

    With ``planner_finished`` (``run``) the sweep does not end when a round finds nothing new: it
    follows the Hunt (state ``following``), running a round on each route or input the planner's
    own requests reveal, and ends with a last look once the planner has finished.
    """

    def __init__(self, *, call: Call, create_candidate: CreateCandidate, state: dict[str, Any],
                 live: Callable[[], Awaitable[bool]], pace: WirePace | None = None,
                 request_permission: Callable[[str, list[str]], Awaitable[str]] | None = None,
                 load_policy: Callable[[], Awaitable[Mapping[str, Any] | None]] | None = None) -> None:
        self._request_permission = request_permission
        # The Hunt's policy as it is now (the run row's); without it the policy at the sweep's start.
        self._load_policy = load_policy
        self._pace = pace
        self._call = call
        self._create = create_candidate
        self.state = state
        self._live = live
        self.counts: dict[str, int] = {}
        self.product_checks_run: set[str] = set()
        self.tested: set[tuple[str, str]] = set()  # pairs a sweep check ran on
        self.considered: set[tuple[str, str]] = set()  # pairs a round has looked at (never repeated)
        self.params_seen: dict[str, set[str]] = {}  # the inputs each endpoint had when a round looked at it
        self.identity_seen: set[str] = set()  # endpoints a round looked at with the planner's login
        self.logins: dict[str, tuple[str, str, str, bool]] = {}
        self.logins_tried: set[str] = set()
        # The page each sign-in form was read on (its title) and the sign-ins already tried by
        # (path after the first segment, fields, title): one application mounted under several
        # paths gets the default pairs once, so the few logins a Hunt may try are distinct ones.
        # Routes that asked an anonymous read for HTTP Basic, one per first path segment.
        self.basic_logins: dict[str, str] = {}
        self.signed_in_only: set[str] = set()
        self.seen: set[str] = set()
        self.js_done: set[str] = set()
        self.html_done: set[str] = set()
        self.started = time.monotonic()
        # The long-verifier queue: jobs run LONG_CONCURRENCY at a time beside the rounds.
        self._long_gate = asyncio.Semaphore(LONG_CONCURRENCY)
        self._long_jobs: set[asyncio.Task] = set()
        self.injection_queued = 0
        self.injection_done = 0
        self._request_gate = PriorityGate(REQUEST_CONCURRENCY)
        self.request_checks_queued = 0
        self.request_checks_done = 0
        self.generic_request_checks = 0
        self.request_checks_sent: set[str] = set()
        self.shape_probed: set[str] = set()
        self.signin_checked: set[str] = set()
        self.jwt_checked: set[str] = set()
        # Calls the sweep has open at once. One agent-tool worker runs three at a time, and a call
        # queued longer than its reservation lease (90 s for http.request) is dropped unsent: with
        # slow answers (30-60 s each) an unbounded burst queued 34 calls past it. Four open calls
        # keep the wait under one call's time; SHAKERSCAN_SWEEP_CALLS_IN_FLIGHT raises it for a
        # larger worker pool.
        self._in_flight = asyncio.Semaphore(MAX_CALLS_IN_FLIGHT)
        self.login_pages: dict[str, str] = {}  # a form login's action -> the page that showed it
        self.form_routes: set[str] = set()  # POST/PUT/PATCH routes known to expect form-encoded bodies
        self.graphql_seen: list[tuple[str, str]] = []
        self.graphql_done: set[str] = set()
        self._init_engine_logins()
        # The anonymous answer each read route gave (status, sample length, title).
        # Equal summaries at different mounts do not establish identical applications.
        self.answers: dict[str, tuple[Any, int, str]] = {}
        self.prefixes_tried: set[str] = set()
        self._product_prefixes: tuple[str, ...] | None = None
        self.reflection_probed: set[str] = set()
        self.params_mined: set[str] = set()
        self.request_verify = False
        self.sqli_tool = False
        self._long_keys: set[str] = set()

    # Helpers the engine-login mixin uses.
    @staticmethod
    def _key(*parts: str) -> str:
        return sweep_key(*parts)

    @staticmethod
    def _response_of(result: Any) -> Mapping[str, Any]:
        return _response(result)

    @staticmethod
    def _action_of(result: Any) -> str | None:
        return _action_id(result)

    @staticmethod
    def _api_route(route: str) -> bool:
        # Broad on purpose: the engine-login cross-account reads cover any route with an /api,
        # /rest or /vN segment (``/my/api/orders``, ``/public/api/v1/users``, ``/admin/v1/users``).
        # The narrower ``api_root`` is only for counting API roots to probe.
        return bool(_API_PREFIX.match(route))

    def _count(self, name: str) -> None:
        self.counts[name] = self.counts.get(name, 0) + 1
        self.state["sweep_counts"] = dict(self.counts)

    def _stats(self, **extra: Any) -> None:
        stats = dict(self.state.get("sweep_stats") or {})
        stats.update(extra, seconds=int(time.monotonic() - self.started), pairs_tested=len(self.tested),
                     endpoints_seen=len(self.seen), injection_queued=self.injection_queued,
                     injection_done=self.injection_done, request_checks_queued=self.request_checks_queued,
                     request_checks_done=self.request_checks_done)
        self.state["sweep_stats"] = stats

    def _note(self, text: str) -> None:
        notes = self.state.setdefault("notes", [])
        if len(notes) < 40 and text not in notes:
            notes.append(text[:300])

    async def _guarded(self, label: str, work: Awaitable[Any], default: Any = None) -> Any:
        """One step of a batch (a route's read, a document's parse, a round's phase): its failure
        is counted and named and the batch goes on; it never ends the sweep."""
        try:
            return await work
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - one route or document never fails the batch
            self._count(f"{label}:failed")
            self._note(f"sweep {label}: {type(exc).__name__} (skipped; the sweep went on)")
            return default

    def _background(self, label: str, work: Awaitable[Any]) -> asyncio.Task:
        """Run ``work`` from the sweep's queue (``_long_jobs``); the sweep drains or cancels it."""
        task = asyncio.get_running_loop().create_task(self._guarded(label, work))
        self._long_jobs.add(task)
        task.add_done_callback(self._long_jobs.discard)
        return task

    async def _accounts_allowed(self, policy: Mapping[str, Any]) -> bool:
        """Whether the operator's allow_account_creation holds now: read again before each use
        (``load_policy``), so a permission revoked while the Hunt runs stops the next sign-up."""
        if self._load_policy is not None:
            try:
                policy = await self._load_policy() or {}
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - unknown is not allowed
                self._note(f"engine accounts: the Hunt's policy could not be read ({type(exc).__name__})")
                return False
        return bool(policy.get("allow_account_creation"))

    async def _safe(self, capability: str, values: Mapping[str, Any], key: str, *,
                    slot_wait_seconds: float = 0) -> Any:
        """One capability call; a refusal is counted and named. With ``slot_wait_seconds``, a
        refusal because the Hunt's long-action slots are all taken is retried (same key) once a
        slot may have settled, for at most that long. The engine never sends its own request to a
        route that names a destructive operation (``destructive_route``), whatever the method, and
        never with a method outside ``ENGINE_METHODS`` (no DELETE), whatever the route."""
        paths = [values.get("path"), *(values.get("routes") or ())] if isinstance(values, Mapping) else []
        if any(destructive_route(str(path or "")) for path in paths):
            self._count(f"{capability}:destructive_route_skipped")
            return None
        method = str(values.get("method") or "").upper() if isinstance(values, Mapping) else ""
        if method and method not in ENGINE_METHODS:
            self._count(f"{capability}:method_skipped")
            return None
        waited = 0.0
        requeued = False
        holds = 0
        while True:
            if not await self._live():
                raise asyncio.CancelledError()
            try:
                if self._pace is not None and wire_cost(capability, values):
                    await self._pace.take(wire_cost(capability, values))
                async with self._in_flight:
                    result = await self._call(capability, values, key)
            except asyncio.CancelledError:
                raise
            except Refused as exc:
                if waited < slot_wait_seconds and _LONG_SLOTS_TAKEN.search(str(exc)):
                    pause = slot_retry_seconds(exc)
                    await asyncio.sleep(pause)
                    waited += pause
                    continue
                self._count(f"{capability}:refused")
                self._note(f"{capability}: {exc}")
                return None
            if _never_started(result) and not requeued:
                # The engine dropped the call before it ran (its queued reservation expired while
                # the workers were busy): nothing reached the target, so it is sent once more.
                requeued = True
                self._count(f"{capability}:requeued")
                key = f"{key}:requeue"[:200]
                continue
            held = _TARGET_HOLD.match(_error_of(result))
            if held and holds < MAX_TARGET_HOLD_WAITS:
                holds += 1
                self._count(f"{capability}:target_hold_waited")
                await asyncio.sleep(min(MAX_TARGET_HOLD_SECONDS, float(held.group(1)) + 1.0))
                key = f"{key}:held{holds}"[:200]
                continue
            if _lost(result):
                self._count(f"{capability}:lost")
                self._note(f"{capability}: the engine dropped a call before it ran ({_error_of(result)})")
                return None
            self._count(capability)
            return result

    async def _candidate_and_verify(self, values: Mapping[str, Any], *, verify: bool = True) -> None:
        try:
            recorded = await self._create(values)
        except Exception as exc:  # noqa: BLE001 - a refused candidate is named, never fatal
            self._note(f"candidate {values.get('family')}: {type(exc).__name__}: {str(exc)[:120]}")
            return
        candidate = recorded.get("candidate") if isinstance(recorded, Mapping) else None
        candidate_id = str((candidate or {}).get("id") or "")
        if not candidate_id:
            return
        self._count("candidates")
        if not verify:
            return
        await self._safe("candidate.verify", {"candidate_id": candidate_id},
                         sweep_key("verify", candidate_id))

    async def run(self, run: Mapping[str, Any], report: Mapping[str, Any] | None = None, *,
                  load_report: Callable[[], Awaitable[Mapping[str, Any] | None]] | None = None,
                  record: Callable[[list[str]], Awaitable[Any]] | None = None,
                  planner_finished: Callable[[], bool] | None = None,
                  load_run: Callable[[], Awaitable[Mapping[str, Any] | None]] | None = None) -> None:
        policy = _json(run.get("policy_json"))
        allowed = {str(name) for name in policy.get("allowed_capabilities") or ()}
        writes = bool(policy.get("allow_state_changing_http"))
        slots = _signed_in_slots(run)
        self.request_verify = "request.verify" in allowed
        self.sqli_tool = "sqli.verify" in allowed
        templates = ("templates.scan" in allowed and bool(policy.get("active_testing"))
                     and bool(policy.get("approval_receipt_id")))
        self.state["sweep"] = "running"
        rounds = 0
        try:
            if templates:
                # The products discovery recognised are known before the first round.
                await self._guarded("product_templates", self._product_templates("read_only"))
            follow = planner_finished is not None and load_report is not None
            first, last_look, wait = report, False, FOLLOW_POLL_SECONDS
            while rounds < (MAX_ROUNDS + MAX_FOLLOW_ROUNDS if follow else MAX_ROUNDS):
                current = first if (rounds == 0 and first is not None) else (
                    await load_report() if load_report is not None else None)
                first = None
                if current is None:
                    break
                items = [item for item in (*(current.get("open") or ()), *(current.get("signed_in") or ()))
                         if isinstance(item, Mapping)]
                fresh = [item for item in items if self._untested(item) or self._new_params(item)]
                if not fresh:
                    if not follow or last_look:
                        break
                    if planner_finished():
                        # One more look: what the planner's last requests mapped is tested too.
                        last_look = True
                        continue
                    if not await self._live():
                        break
                    self.state["sweep"] = "following"
                    waited = 0.0
                    while waited < wait and not planner_finished():  # a finish is noticed within a second
                        await asyncio.sleep(min(1.0, wait - waited))
                        waited += 1.0
                    wait = min(FOLLOW_POLL_MAX_SECONDS, wait * 1.5)
                    continue
                last_look, wait = False, FOLLOW_POLL_SECONDS
                self.state["sweep"] = "running"
                rounds += 1
                self._stats(rounds=rounds, endpoints_known=int(current.get("endpoints") or len(items)))
                found: list[str] = []
                # Each phase is guarded: one that fails is counted and named, and the round goes on.
                step = self._guarded
                if "http.request" in allowed:
                    found += await step("reads", self._read_all(fresh, slots=slots, writes=writes), [])
                    found += await step("parameters", self._discover_parameters(fresh), [])
                if "javascript.analyze" in allowed:
                    found += await step("javascript", self._javascript(items), [])
                if "http.request" in allowed and writes:
                    await step("default_credentials",
                               self._default_credentials(request_checks="request.verify" in allowed))
                    # Accounts the engine makes itself (only with the operator's explicit
                    # allow_account_creation, read again each round), then the application used as
                    # each of its logins (engine_accounts): what that maps is tested as the login
                    # next round.
                    if await self._accounts_allowed(policy) or await self._ask_for_accounts(items):
                        await step("engine_accounts", self._make_accounts(items))
                    found += await step("engine_logins", self._use_as_logins(items, writes=writes, allowed=allowed), [])
                if "request.verify" in allowed:
                    await step("request_checks", self._queue_round_checks(
                        fresh, writes=writes, slots=slots, first=rounds == 1))
                if templates and writes and "state_changing" not in self.product_checks_run:
                    await step("product_templates", self._product_templates("state_changing"))
                if "authz.verify" in allowed and {"primary", "secondary"} <= set(slots):
                    await step("function_authz", self._function_authz(fresh))
                await step("injection", self._injection(fresh, allowed=allowed, writes=writes, slots=slots))
                if {"http.request", "candidate.verify"} <= allowed:
                    await step("graphql_arguments", self._graphql_arguments(writes=writes))
                if "http.request" in allowed:
                    # Last in the round: the checks queued above run while route names are tried
                    # (one engine call each, about a second apiece at the Hunt's call rate).
                    found += await step("api_routes", self._api_routes(items), [])
                handled = {"review", "exposure", "unauthenticated_api", "default_credentials"}
                if {"primary", "secondary"} <= set(slots):
                    handled.add("function_authz")
                handled |= {klass for capability, klass in (("sqli.verify", "sqli"), ("xss.verify", "xss"))
                            if capability in allowed}
                if "request.verify" in allowed:
                    handled |= {"injection", "graphql"}
                for item in fresh:
                    self.params_seen.setdefault(str(item.get("endpoint")), set()).update(
                        str(name) for name in item.get("params") or ())
                    if item.get("identity"):
                        self.identity_seen.add(str(item.get("endpoint")))
                    for klass in item.get("untested") or ():
                        pair = (str(item.get("endpoint")), str(klass))
                        self.considered.add(pair)
                        if klass in handled and (klass not in {"sqli", "xss", "injection"} or item.get("params")):
                            self.tested.add(pair)
                found = [entry for entry in dict.fromkeys(found) if entry not in self.seen]
                self.seen.update(found)
                if found and record is not None:
                    try:
                        await record(found)
                    except Exception as exc:  # noqa: BLE001 - the inventory is a worklist
                        self._note(f"sweep: discovered routes not recorded: {type(exc).__name__}")
                self._stats()
                if load_report is None:
                    break
            if templates and writes and "state_changing" not in self.product_checks_run:
                await self._guarded("product_templates", self._product_templates("state_changing"))
            # The rounds found nothing new; the queued long verifiers finish before the sweep does,
            # unless the planner already finished and the Hunt is inside its final finish window.
            self.state["sweep"] = "draining" if self._long_jobs else "running"
            while self._long_jobs:
                if planner_finished and planner_finished():
                    current_run = run
                    if load_run is not None:
                        try:
                            refreshed = await load_run()
                            if isinstance(refreshed, Mapping):
                                current_run = refreshed
                        except Exception:  # noqa: BLE001
                            pass
                    remaining = _wall_remaining_seconds(current_run)
                    if remaining is not None and remaining < _DRAIN_FINISH_MIN_WALL_SECONDS:
                        self._note("sweep drain stopped near wall deadline so deferred finish can settle cleanly")
                        await self._cancel_queued()
                        break
                done, _ = await asyncio.wait(list(self._long_jobs), timeout=15.0)
                for task in done:
                    if not task.cancelled():
                        try:
                            task.exception()
                        except Exception:
                            pass
            self.state["sweep"] = "done"
        except asyncio.CancelledError:
            self.state["sweep"] = "stopped"
            await self._cancel_queued()
            raise
        except Exception as exc:  # noqa: BLE001 - the sweep never breaks its Hunt; its state says so
            # Whatever the guarded phases did not contain (the coverage read, the bookkeeping
            # between phases): the sweep ends here, says so, and leaves nothing queued behind it.
            self.state["sweep"] = "failed"
            self._count("sweep:failed")
            self._note(f"sweep ended early: {type(exc).__name__}; what it had not tested stays on the coverage report")
            await self._cancel_queued()
        finally:
            self._stats(rounds=rounds)

    async def _cancel_queued(self) -> None:
        """Cancel every queued check and let the cancellations land (bounded)."""
        jobs = list(self._long_jobs)
        for job in jobs:
            job.cancel()
        if jobs:
            try:
                await asyncio.wait(jobs, timeout=5)
            except asyncio.CancelledError:
                pass  # already stopping: the jobs were told

    async def _queue_round_checks(self, items: Sequence[Mapping[str, Any]], **options: Any) -> None:
        self._request_checks(items, **options)

    def _untested(self, item: Mapping[str, Any]) -> list[str]:
        endpoint = str(item.get("endpoint") or "")
        return [str(klass) for klass in item.get("untested") or () if (endpoint, str(klass)) not in self.considered]

    def _identity(self, item: Mapping[str, Any], route: str, slots: Sequence[str]) -> dict[str, Any]:
        """Who a check on ``route`` is sent as: the Hunt's first principal where anonymous is
        refused, else the login the planner's own request reached the route with (values its
        login captured, by reference), else nobody."""
        if route in self.signed_in_only and slots:
            return {"as_principal": slots[0]}
        bindings = item.get("identity")
        if isinstance(bindings, list) and bindings and all(isinstance(entry, Mapping) for entry in bindings):
            return {"request_bindings": [dict(entry) for entry in bindings[:4]]}
        if route in self.signed_in_only:
            return self._login_identity()  # no principal: an account the engine made, if any
        return {}

    def _new_params(self, item: Mapping[str, Any]) -> bool:
        """Whether an endpoint a round already looked at has since gained inputs (a later request
        of the planner's used them): its inputs are then tested like a new endpoint's."""
        endpoint = str(item.get("endpoint") or "")
        # A login the planner has reached it with counts the same: its inputs are tested (again)
        # as that login, whether or not a round looked at the endpoint before.
        if item.get("identity") and endpoint not in self.identity_seen:
            return True
        seen = self.params_seen.get(endpoint)
        if seen is None:
            return False
        return any(str(name) not in seen for name in item.get("params") or ())

    async def _read_all(self, items: Sequence[Mapping[str, Any]], *, slots: Sequence[str],
                        writes: bool = False) -> list[str]:
        """GET every new endpoint (anonymously, then as each principal where anonymous is refused);
        record exposures; remember sign-ins; return same-origin links the answers carry."""
        gate = asyncio.Semaphore(SHORT_CONCURRENCY)
        links: list[str] = []
        targets = []
        # A POST sign-in outside an /api-style prefix (``/users/v1/login``): a JSON login unless a
        # page read below shows it as an HTML form.
        json_logins: list[tuple[str, str]] = []

        def _login_user_field(params: Any) -> str:
            names = [str(p).strip() for p in (params or ()) if isinstance(p, str)]
            for preferred in ("email", "mail", "username", "user", "login", "account"):
                for name in names:
                    if name.lower() == preferred:
                        return name
            return "username"

        for item in items[:MAX_READS]:
            method, _, route = str(item.get("endpoint") or "").partition(" ")
            if not route.startswith("/"):
                continue
            if method != "GET" and "form" in str(item.get("content_type") or "").lower():
                self.form_routes.add(route)
            if method == "GET":
                if route not in self.answers:  # an endpoint back for its new inputs was read already
                    targets.append(route)
            elif method == "POST" and "default_credentials" in (item.get("untested") or ()) and (
                    "/api" in route or api_root(route)):
                self.logins.setdefault(route, (route, _login_user_field(item.get("params")), "password", True))
            elif method == "POST" and _LOGIN_PATH.search(route) and "{" not in route:
                json_logins.append((route, _login_user_field(item.get("params"))))

        async def look(path: str, principal: str | None) -> Mapping[str, Any]:
            values = {"method": "GET", "path": path, "follow_redirects": False,
                      **({"as_principal": principal} if principal else {})}
            async with gate:
                result = await self._safe("http.request", values, sweep_key("read", path, principal or ""))
            response = _response(result)
            for link in (response.get("html") or {}).get("links") or () if isinstance(response.get("html"), Mapping) else ():
                text = str(link)
                if text.startswith("/") and not text.startswith("//") and len(text) < 500:
                    links.append(f"GET {text.split('#', 1)[0]}")
            form = login_form(response)
            if form:
                self.logins.setdefault(form[0], (form[0], form[1], form[2], False))
                self.login_pages.setdefault(form[0], path.split("?", 1)[0])
            discovered_forms = form_entries(response, path)
            for entry in discovered_forms:
                if entry.startswith("POST ") and " form:" in entry:
                    self.form_routes.add(entry.split(" ", 2)[1])
            links.extend(discovered_forms)
            links.extend(hint_entries(response, path))
            signal = exposure_signal(response)
            action = _action_id(result)
            status = response.get("status")
            if (self.request_verify and principal and principal not in self.jwt_checked
                    and isinstance(status, int) and 200 <= status < 300):
                # The first route a principal reads: its bearer token is tested once (an altered
                # signature, alg none, a well-known secret). A principal without a bearer JWT
                # costs one request.
                self.jwt_checked.add(principal)
                self._queue_request_check({"check": "jwt", "method": "GET", "path": path, "as_principal": principal})
            if (self.request_verify and principal is None and isinstance(status, int) and 200 <= status < 300
                    and product_api_for(path) is not None):
                # A self-hosted product's management route answered an anonymous caller.
                self._queue_request_check({"check": "unauthenticated_api", "method": "GET", "path": path})
            if self.request_verify and principal is None and signal == "a directory index":
                # The listing proof: served twice, and not for a sibling directory that does not exist.
                self._queue_request_check({"check": "directory_listing", "method": "GET", "path": path})
            if (self.request_verify and principal is None and status == 200 and "?" not in path
                    and _EXPOSURE_ROUTE.search(path)):
                # The Scan's exposure classes (metrics, autoindex, debug pages, secret files ...).
                self._queue_request_check({"check": "exposure", "method": "GET", "path": path})
            if signal and action and not (principal and signal == "account records"):
                who = f"the {principal} principal" if principal else "an anonymous caller"
                # workflow_experiment verifies anonymous data_exposure reads only; signed-in reads
                # still record a candidate for the planner without firing doomed candidate.verify calls.
                await self._candidate_and_verify({
                    "family": "data_exposure",
                    "title": f"{path} serves {signal} to {who}",
                    "claim": (f"GET {path} as {who} answered {response.get('status')} with {signal} "
                              "(found by the engine's sweep of the mapped surface)."),
                    "severity": "high" if signal != "a directory index" else "medium",
                    "locus": {"method": "GET", "path": path, **({"principal": principal} if principal else {})},
                    "evidence_refs": [f"action:{action}"],
                }, verify=principal is None)
            return response

        async def read(route: str) -> None:
            path = concrete(route)
            response = await look(path, None)
            html = response.get("html") if isinstance(response.get("html"), Mapping) else {}
            self.answers[route] = (response.get("status"), len(str(response.get("body_sample") or "")),
                                   str(html.get("title") or "")[:200])
            # A sign-in route that refuses GET: 405, 400 (no body), or 500 (a handler that reads the
            # body it was not sent; Express apps answer so).
            if _LOGIN_PATH.search(route) and response.get("status") in {405, 400, 500} and (
                    "/api" in route or api_root(route)):
                self.logins.setdefault(route, (route, "username", "password", True))
            if response.get("status") == 401 and "basic" in (response.get("challenge_schemes") or ()):
                self.basic_logins.setdefault(path.split("/")[1] if path.count("/") else "", path)
            if response.get("status") in {401, 403}:
                # Signed-in only: read as each principal now, and as the engine's own logins once
                # it holds any (engine_logins), whose checks then go as one of them.
                self.signed_in_only.add(route)
                for slot in slots:
                    response = await look(path, slot)
            links.extend(self._shape_from(route, response, "GET"))
            if response.get("status") == 405 and writes and not _LOGIN_PATH.search(route):
                links.extend(await self._probe_shape(route, slots if route in self.signed_in_only else ()))

        await asyncio.gather(*(self._guarded("read", read(route)) for route in targets))
        for route, user_field in json_logins:
            self.logins.setdefault(route, (route, user_field, "password", True))
        return links

    async def _api_routes(self, items: Sequence[Mapping[str, Any]]) -> list[str]:
        """Route names tried under each API root the mapped routes sit under (once per root)."""
        counts: dict[str, int] = {}
        for item in items:
            _method, _, route = str(item.get("endpoint") or "").partition(" ")
            root = api_root(route)
            if root:
                counts[root] = counts.get(root, 0) + 1
        # The roots most mapped routes sit under first.
        roots = sorted(counts, key=lambda root: (-counts[root], root))
        found: list[str] = []
        gate = asyncio.Semaphore(SHORT_CONCURRENCY)
        for root in roots:
            if root in self.prefixes_tried or len(self.prefixes_tried) >= MAX_API_PREFIXES:
                continue
            self.prefixes_tried.add(root)
            try:
                from scanner_tools import traffic_attribution as _ta
            except ModuleNotFoundError:
                from scanner.scanner_tools import traffic_attribution as _ta
            stealth = (
                not bool(self.policy.get("traffic_attribution", True))
                if isinstance(getattr(self, "policy", None), Mapping) and "traffic_attribution" in self.policy
                else _ta.is_stealth()
            )
            absent_prefix = "not-found-" if stealth else _ta.control_path_prefix().lstrip(".")
            absent = f"{root}/{absent_prefix}{uuid.uuid5(uuid.NAMESPACE_URL, 'route-control:' + root).hex[:10]}"
            control = _response(await self._safe("http.request", {"method": "GET", "path": absent,
                                                                  "follow_redirects": False},
                                                 sweep_key("route-control", root)))
            if not isinstance(control.get("status"), int):
                continue

            async def word(name: str, root: str = root, control: Mapping[str, Any] = control) -> None:
                path = f"{root}/{name}"
                async with gate:
                    answer = _response(await self._safe("http.request", {"method": "GET", "path": path,
                                                                         "follow_redirects": False},
                                                        sweep_key("route", path)))
                if _distinct(answer, control):
                    found.append(f"GET {path}")

            await asyncio.gather(*(self._guarded("api_route", word(name)) for name in API_ROUTE_WORDS))
        self._stats(api_roots=sorted(self.prefixes_tried),
                    api_route_hits=int((self.state.get("sweep_stats") or {}).get("api_route_hits") or 0) + len(found))
        return found

    async def _javascript(self, items: Sequence[Mapping[str, Any]]) -> list[str]:
        """Routes the application's own JavaScript names (``javascript.analyze``)."""
        routes: list[str] = []
        # Scripts, and the HTML pages the reads found (their inline scripts call the same APIs).
        pages = [route for route, answer in self.answers.items()
                 if answer[0] == 200 and answer[2] and route not in self.html_done][:MAX_HTML_PAGES - len(self.html_done)]
        candidates = [str(item.get("endpoint") or "") for item in items] + [f"GET {route}" for route in pages]
        for endpoint in candidates:
            method, _, route = endpoint.partition(" ")
            script = route.endswith(".js")
            if method != "GET" or route in self.js_done or route in self.html_done:
                continue
            if script and len(self.js_done) >= MAX_SCRIPTS:
                continue
            if not script and route not in pages:
                continue
            (self.js_done if script else self.html_done).add(route)
            result = await self._safe("javascript.analyze", {"path": route}, sweep_key("javascript", route))
            action = (result or {}).get("action_result") if isinstance(result, Mapping) else None
            for observation in (action or {}).get("observations") or ():
                if isinstance(observation, Mapping) and observation.get("kind") == "javascript_analysis":
                    for found in observation.get("routes") or ():
                        text = str(found)
                        if text.startswith("/") and not text.startswith("//") and "[withheld" not in text:
                            routes.append(f"GET {text}")
                    routes.extend(_shape_endpoints(observation.get("request_shapes") or ()))
        return routes

    async def _default_credentials(self, *, request_checks: bool = False) -> None:
        # Sign-in forms and Basic-protected routes in turn: the few logins a Hunt may try cover both.
        forms = [(path, shape) for path, shape in self.logins.items()]
        basics = [(path, (path, "", "", False)) for path in self.basic_logins.values()]
        order: list[tuple[str, tuple[str, str, str, bool], bool]] = []
        for index in range(max(len(forms), len(basics))):
            if index < len(forms):
                order.append((*forms[index], False))
            if index < len(basics):
                order.append((*basics[index], True))
        for path, (_path, user, secret, json_body), basic in order:
            if path in self.logins_tried:
                continue
            if len(self.logins_tried) >= MAX_SWEEP_LOGINS:
                break
            if basic:
                self.logins_tried.add(path)
                await self._try_default_pairs(path, user, secret, json_body, basic=True)
                continue
            self.logins_tried.add(path)
            await self._try_default_pairs(path, user, secret, json_body)
            if request_checks:
                # After the default pairs, so a sign-in check's probes never count against them.
                await self._signin_checks(path, user, secret, json_body)

    async def _try_default_pairs(self, path: str, user: str, secret: str, json_body: bool, *,
                                 basic: bool = False) -> None:
        for index, pair in enumerate(DEFAULT_PAIR_IDS):
            if index:
                # The default-credential module paces attempts on one login; keep to its pace.
                await asyncio.sleep(DEFAULT_CREDENTIAL_PACE_SECONDS)
            result = await self._safe(
                "http.request",
                _default_credential_request(path, user, secret, pair, json_body=json_body, basic=basic,
                                            form_page=self.login_pages.get(path)),
                sweep_key("default-credentials", path, pair, *(("basic",) if basic else ())))
            response = _response(result)
            verdict = str((response.get("login_attempt") or {}).get("verdict")
                          or ((result or {}).get("login_attempt") or {}).get("verdict") or "")
            if result is None or verdict in {"rate_limited", "locked", "not_sent"}:
                break
            action = _action_id(result)
            if verdict == "accepted" and action and not basic:
                # Chaining: the accepted pair's session (a bearer token, else the form's session
                # cookie) is a login the sweep uses like its own accounts.
                token = engine_accounts.token_ref(response)
                bindings = engine_accounts.bindings_for(
                    token=token, cookie_action=None if token or json_body else action)
                if bindings:
                    self.adopt_login(f"default {pair} ({path})", bindings, refs=engine_accounts.own_refs(response))
            if verdict == "accepted" and action:
                # Respect the per-login pace before invoking the deterministic proof verifier so
                # default_credential_proof._admit never rejects the sweep's own hit as paced.
                await asyncio.sleep(DEFAULT_CREDENTIAL_PACE_SECONDS)
                await self._candidate_and_verify({
                    "family": "default_credentials",
                    "title": f"{path} accepts a built-in default credential pair",
                    "claim": (f"The {'HTTP Basic sign-in' if basic else 'sign-in'} at {path} accepted the "
                              f"built-in pair {pair} (engine sweep)."),
                    "severity": "critical",
                    "locus": {"method": "GET" if basic else "POST", "path": path},
                    "evidence_refs": [f"action:{action}"],
                })
                break

    async def _product_templates(self, checks: str) -> None:
        """Run each recognised product's own templates; every match becomes a candidate."""
        self.product_checks_run.add(checks)
        paths = self.state.get("product_paths") if isinstance(self.state.get("product_paths"), Mapping) else {}
        seen: set[tuple[str, str]] = set()
        for product in [str(key) for key in self.state.get("products") or () if key in PRODUCT_TEMPLATE_TAGS]:
            hits = [str(path) for path in paths.get(product) or ()]
            bases = ["/", *(mount for mount in PRODUCT_MOUNTS.get(product, ())
                            if any(hit.startswith(mount) for hit in hits))]
            for base in bases:
                for window in range(product_window_count(product, checks)):
                    values: dict[str, Any] = {"product": product, "product_checks": checks,
                                              "product_window": window}
                    if base != "/":
                        values["path"] = base
                    result = await self._safe("templates.scan", values,
                                              sweep_key("product", product, checks, base, str(window)),
                                              slot_wait_seconds=LONG_SLOT_WAIT_SECONDS)
                    action = _action_id(result)
                    for match in template_matches(result):
                        candidate = product_candidate(product, checks, match, action)
                        if candidate is None:
                            continue
                        matched_path = candidate["locus"]["path"]
                        identity = (str(match.get("template_id")), matched_path)
                        if identity in seen:
                            continue
                        seen.add(identity)
                        self._count("product_template_matches")
                        # Route recognised product management/exposure endpoints directly to
                        # deterministic request.verify proofs in addition to recording the candidate.
                        if self.request_verify and checks == "read_only":
                            if product_api_for(matched_path) is not None:
                                self._queue_request_check({
                                    "check": "unauthenticated_api", "method": "GET", "path": matched_path,
                                })
                            elif "?" not in matched_path and _EXPOSURE_ROUTE.search(matched_path):
                                self._queue_request_check({
                                    "check": "exposure", "method": "GET", "path": matched_path,
                                })
                        # Only an exposure has a verifier that settles it from an anonymous read.
                        await self._candidate_and_verify(candidate, verify=candidate["family"] == "data_exposure")

    async def _function_authz(self, items: Sequence[Mapping[str, Any]]) -> None:
        routes = []
        for item in items:
            method, _, route = str(item.get("endpoint") or "").partition(" ")
            if method == "GET" and "function_authz" in self._untested(item):
                routes.append(concrete(route))
        for start in range(0, len(routes), MAX_AUTHZ_ROUTES):
            chunk = routes[start:start + MAX_AUTHZ_ROUTES]
            await self._safe("authz.verify", {"mode": "function", "primary_principal": "primary",
                                              "secondary_principal": "secondary", "routes": chunk},
                             sweep_key("authz-function", *chunk))

    async def _injection(self, items: Sequence[Mapping[str, Any]], *, allowed: set[str], writes: bool,
                         slots: Sequence[str] = ()) -> None:
        jobs: list[tuple[str, dict[str, Any], str]] = []
        for item in items[:MAX_INJECTION_TARGETS]:
            method, _, route = str(item.get("endpoint") or "").partition(" ")
            params = [str(name) for name in item.get("params") or () if str(name)]
            # New inputs on an endpoint already looked at: the verifiers still open on it run again
            # (their keys carry the inputs, so no call repeats).
            untested = (set(str(klass) for klass in item.get("untested") or ()) if self._new_params(item)
                        else set(self._untested(item)))
            if not params or not route.startswith("/"):
                continue
            # A route that refuses anonymous callers is tested signed in, as the first principal.
            identity = {"as_principal": slots[0]} if route in self.signed_in_only and slots else {}
            # With request.verify the SQL injection proof screens each input first and the full tool
            # follows only where the screen saw the query break (``_queue_request_check``); a sign-in,
            # which the screen never probes, goes straight to the tool.
            screened = self.request_verify and not _LOGIN_PATH.search(route)
            # A recognised product's own routes (its forms and pages) get the quick checks; the long
            # tools follow there only when a quick check flags the input (the SQL proof's break, a
            # reflected marker), so the application's own inputs are first in the tools' queue.
            product = self._product_route(route)
            for capability, klass in (("sqli.verify", "sqli"), ("xss.verify", "xss")):
                if capability not in allowed or klass not in untested or (capability == "sqli.verify" and screened):
                    continue
                # The XSS tool (seconds to minutes and tens of requests an input) runs where one
                # request with a marker in every input saw the marker come back unencoded, on every
                # route: measured Hunts spent the whole tool-time budget on inputs that reflect
                # nothing. A request with no answer falls back to the tool.
                if capability == "xss.verify" and "http.request" in allowed and (
                        method == "GET" or (writes and method in ENGINE_WRITE_METHODS)):
                    self._count("xss.verify:reflection_screened")
                    self._queue_reflection(method, route, params, identity)
                    continue
                if product:
                    self._count(f"{capability}:product_flag_needed")
                    continue
                if method == "GET":
                    jobs.append(_tool_job(capability, klass, method, route, params, None, identity))
                elif writes and method in ENGINE_WRITE_METHODS:
                    for field in params[:MAX_FIELDS_PER_BODY]:
                        jobs.append(_tool_job(capability, klass, method, route, params, field, identity))
        # XSS first on every target (about 20 s a call), then SQL injection (minutes a call): the
        # slower verifier never holds back the faster one.
        jobs.sort(key=lambda job: 0 if job[0] == "xss.verify" else 1)
        for job in jobs:
            self._queue_long(job)

    def _product_route(self, route: str) -> bool:
        """Whether ``route`` belongs to a product discovery recognised: under one of its mounts, one
        of its own identity or route paths, or a management route of a known product API."""
        if self._product_prefixes is None:
            from .products import PRODUCTS
            recognised = {str(key) for key in self.state.get("products") or ()}
            prefixes: set[str] = set()
            for product in PRODUCTS:
                if product.key not in recognised:
                    continue
                prefixes.update(mount.rstrip("/") for mount in PRODUCT_MOUNTS.get(product.key, ()))
                for path in (*product.identity, *product.routes):
                    clean = path.split("?", 1)[0].rstrip("/")
                    if clean:
                        prefixes.add(clean)
            self._product_prefixes = tuple(sorted(prefixes))
        clean = route.split("?", 1)[0].rstrip("/") or "/"
        if product_api_for(clean) is not None:
            return True
        return any(clean == prefix or clean.startswith(prefix + "/") for prefix in self._product_prefixes)

    def _queue_reflection(self, method: str, route: str, params: Sequence[str],
                          identity: Mapping[str, Any]) -> None:
        """One request with a marker in every input of a route; xss.verify follows for each input
        that comes back with the marker's angle bracket unencoded."""
        if method != "GET" and method not in ENGINE_WRITE_METHODS:
            return  # the marker goes in a query or a form body; never with DELETE or another method
        # Keyed by the inputs too: a route that gains an input (a later request named it) is screened again.
        key = f"{method} {route} " + ",".join(sorted(params)) + " " + json.dumps(dict(identity), sort_keys=True)
        if key in self.reflection_probed:
            return
        self.reflection_probed.add(key)
        names = list(params[:10]) if method == "GET" else list(params[:MAX_FIELDS_PER_BODY])
        tag = secrets.token_hex(3)
        prefixes = {name: reflection_marker(index, tag) for index, name in enumerate(names)}
        marks = {name: f"{prefix}\"'<" for name, prefix in prefixes.items()}

        async def probe() -> None:
            values: dict[str, Any] = {"method": method, "path": concrete(route), "follow_redirects": False,
                                      **identity}
            if method == "GET":
                values["path"] = f"{concrete(route)}?" + urllib.parse.urlencode(marks)
            else:
                values["form_body"] = dict(marks)
            result = await self._safe("http.request", values, sweep_key("reflect", key))
            answer = _response(result)
            if not isinstance(answer.get("status"), int):
                # The screen got no answer (refused, a transport error): the tool decides instead.
                self._queue_long(_tool_job("xss.verify", "xss", method, route, params,
                                           None if method == "GET" else (names[0] if names else None), identity))
                return
            text = str(answer.get("body_sample") or "")
            for name, prefix in prefixes.items():
                if any(f"{prefix}{ch}" in text for ch in ("<", '"', "'")):
                    self._count("reflection_flagged")
                    self._queue_long(_tool_job("xss.verify", "xss", method, route, params,
                                               None if method == "GET" else name, identity))
                    if method == "GET":
                        break

        self._background("reflection", probe())

    async def _discover_parameters(self, items: Sequence[Mapping[str, Any]]) -> list[str]:
        """Inputs of mapped GET routes that answered with none known: one request carries every
        common parameter name with its own marker; a reflected marker names an input, and an answer
        unlike the route's own with nothing reflected is halved until the input is found."""
        found: list[str] = []
        gate = asyncio.Semaphore(SHORT_CONCURRENCY)

        async def mine(route: str) -> None:
            baseline = self.answers.get(route)
            if baseline is None:
                return
            names = list(COMMON_PARAMETERS)
            tag = secrets.token_hex(3)
            marks = {name: mining_marker(index, tag) for index, name in enumerate(names)}
            sent = 0

            async def ask(subset: Sequence[str]) -> Mapping[str, Any]:
                nonlocal sent
                sent += 1
                query = urllib.parse.urlencode({name: marks[name] for name in subset})
                async with gate:
                    result = await self._safe("http.request", {"method": "GET", "path": f"{concrete(route)}?{query}",
                                                               "follow_redirects": False},
                                              sweep_key("params", route, ",".join(subset)))
                return _response(result)

            def differs(answer: Mapping[str, Any]) -> bool:
                status = answer.get("status")
                if not isinstance(status, int) or status in {429} or status >= 500 and baseline[0] < 500:
                    return False
                length = len(str(answer.get("body_sample") or ""))
                return status != baseline[0] or abs(length - baseline[1]) > max(16, 0.05 * max(length, baseline[1]))

            answer = await ask(names)
            text = str(answer.get("body_sample") or "")
            inputs = [name for name in names if marks[name] in text]
            if not inputs and differs(answer):
                pending = [names]
                while pending and sent < MAX_PARAMETER_REQUESTS:
                    group = pending.pop()
                    if len(group) == 1:
                        inputs.append(group[0])
                        continue
                    half = len(group) // 2
                    changed = []
                    for part in (group[:half], group[half:]):
                        if sent >= MAX_PARAMETER_REQUESTS:
                            break
                        if differs(await ask(part)):
                            changed.append(part)
                    if len(changed) == 2:
                        # Both halves change the answer: the route answers any query differently
                        # (a strict validator, a cache key); no one name is an input. Stop.
                        pending.clear()
                        break
                    pending.extend(changed)
            if inputs:
                self._count("parameters_found")
                found.append(f"GET {route}?" + "&".join(f"{urllib.parse.quote(name)}=1" for name in inputs[:10]))

        routes = []
        for item in items:
            method, _, route = str(item.get("endpoint") or "").partition(" ")
            answer = self.answers.get(route)
            if (method != "GET" or item.get("params") or route in self.params_mined or "{" in route
                    or not isinstance(answer, tuple) or not isinstance(answer[0], int) or not 200 <= answer[0] < 300
                    or _STATIC_ROUTE.search(route) or self._product_route(route)):
                continue
            routes.append(route)
        for route in routes[:max(0, MAX_PARAMETER_ROUTES - len(self.params_mined))]:
            self.params_mined.add(route)
        await asyncio.gather(*(self._guarded("parameters", mine(route))
                               for route in routes if route in self.params_mined))
        return found

    def _shape_from(self, route: str, response: Mapping[str, Any], method: str) -> list[str]:
        """Inventory entries for the inputs a validation answer says ``route`` requires."""
        inputs = required_inputs(response)
        if not inputs and method != "GET":
            # Framework validation formats the generic parser does not read (Spring's "on field
            # 'x'", Django REST's {"x": ["This field is required."]}): body fields.
            inputs = [("body", name) for name in engine_accounts.named_fields(response)]
        if not inputs:
            return []
        query = [name for location, name in inputs if location == "query"]
        body = [name for location, name in inputs if location in {"body", "form"}]
        entries: list[str] = []
        if query:
            entries.append(f"{method} {route}?" + "&".join(f"{name}=1" for name in query))
        if body and method != "GET":
            fields = {name.split(".")[-1]: "1" for name in body}
            entries.append(f"{method} {route} json:{json.dumps(fields, separators=(',', ':'))}")
        return entries

    async def _probe_shape(self, route: str, slots: Sequence[str]) -> list[str]:
        """A route that refuses GET (405): one POST with an empty JSON object, whose validation
        answer names the fields the route requires."""
        if (route in self.shape_probed or len(self.shape_probed) >= MAX_SHAPE_PROBES
                or _DESTRUCTIVE_ROUTE.search("/".join(route.split("/")[-2:]))):
            return []
        self.shape_probed.add(route)
        values = {"method": "POST", "path": concrete(route), "json_body": {}, "follow_redirects": False,
                  **({"as_principal": slots[0]} if slots else {})}
        result = await self._safe("http.request", values, sweep_key("shape", route))
        response = _response(result)
        if response.get("status") in {401, 403} and not slots:
            self.shape_refused.add(route)  # probed again as an engine login (engine_logins)
        entries = self._shape_from(route, response, "POST")
        if not entries and isinstance(response.get("status"), int) and response["status"] < 400:
            entries.append(f"POST {route}")
        return entries

    def _request_checks(self, items: Sequence[Mapping[str, Any]], *, writes: bool, slots: Sequence[str],
                        first: bool = False) -> None:
        """Queue request.verify on every input and endpoint the checks fit (short actions)."""
        jobs: list[tuple[int, dict[str, Any], tuple[str, dict[str, Any], str] | None]] = []
        if first:
            jobs += [(1, {"check": "cors", "method": "GET", "path": "/"}, None),
                     (1, {"check": "security_headers", "method": "GET", "path": "/"}, None),
                     (2, {"check": "host_header_injection", "method": "GET", "path": "/"}, None)]
        for item in items:
            method, _, route = str(item.get("endpoint") or "").partition(" ")
            if not route.startswith("/") or method not in {"GET", "POST", "PUT", "PATCH"}:
                continue
            if method != "GET" and not writes:
                continue
            if _TEMPLATE_ARTIFACT.search(route):
                continue  # a client-side template's placeholder a crawl read as a link, not a route
            untested = set(item.get("untested") or ())
            params = [str(name) for name in item.get("params") or () if str(name)]
            path = concrete(route)
            identity = self._identity(item, route, slots)
            if method != "GET" and identity.get("request_bindings"):
                login_path = self._engine_write_path(identity, route)
                if login_path is None:
                    continue  # never another user's object, never a destructive route
                path = login_path or path
            if identity.get("request_bindings") and method == "GET":
                # The first route reached with a login the planner made: its bearer token gets the
                # JWT check once (one request when the login is not a bearer JWT).
                who = json.dumps(identity["request_bindings"], sort_keys=True)
                if who not in self.jwt_checked:
                    self.jwt_checked.add(who)
                    jobs.append((0, {"check": "jwt", "method": "GET", "path": path, **identity}, None))
            if _GRAPHQL_PATH.search(route):
                jobs.append((0, {"check": "graphql", "method": "POST" if writes else "GET", "path": path, **identity}, None))
                self.graphql_seen.append((path, json.dumps(identity, sort_keys=True)))
                continue
            if method == "GET" and "unauthenticated_api" in untested and \
                    sum(1 for _rank, job, _f in jobs if job["check"] == "cors") < MAX_HEADER_CHECK_ROUTES:
                jobs.append((2, {"check": "cors", "method": "GET", "path": path, **identity}, None))
            if method != "GET" and _XML_PATH.search(route):
                jobs.append((0, {"check": "xxe", "method": method, "path": path, **identity,
                                 "xml_body": '<?xml version="1.0"?><data><value>1</value></data>'}, None))
            if not params or _LOGIN_PATH.search(route):
                # A sign-in gets its own checks (_signin_checks); injection probes are never sent to one.
                continue
            if method == "GET":
                base: dict[str, Any] = {"method": "GET", "path": path, "query": {name: "1" for name in params[:10]}}
                names = params[:10]
            else:
                login = self.logins.get(route)
                body_key = "form_body" if (route in self.form_routes or (login is not None and not login[3])) else "json_body"
                base = {"method": method, "path": path, body_key: {name: "1" for name in params[:20]}}
                names = params[:MAX_FIELDS_PER_BODY]
                if _RESET_PATH.search(route):
                    jobs.append((1, {**base, **identity, "check": "host_header_injection"}, None))
            for name in names:
                for rank, check in input_checks(name, method):
                    follow = None
                    if check == "sql_injection" and self.sqli_tool and "request_bindings" not in identity:
                        # The long tools take a managed principal, not a captured login.
                        follow = _tool_job("sqli.verify", "sqli", method, route, params,
                                           None if method == "GET" else name, identity)
                    jobs.append((rank, {**base, **identity, "check": check, "parameter": name}, follow))
        jobs.sort(key=lambda job: job[0])
        for rank, values, follow in jobs:
            self._queue_request_check(values, follow_up=follow, rank=rank)

    async def _graphql_arguments(self, *, writes: bool) -> None:
        """Each GraphQL endpoint's query arguments, tested as inputs (hunt/graphql_sweep)."""
        for path, identity in graphql_sweep.routes(self.graphql_seen):
            if path in self.graphql_done:
                continue
            self.graphql_done.add(path)
            result = await self._safe("http.request", graphql_sweep.introspection_request(path, identity, writes=writes),
                                      sweep_key("graphql-schema", path))
            action = _action_id(result)
            body = _response(result).get("body_sample")
            if not action or not body:
                continue
            try:
                loci = graphql_sweep.argument_loci(body, path.split("?", 1)[0])
            except Exception as exc:  # noqa: BLE001 - the target's document: one schema never ends the round
                self._count("graphql_schema:failed")
                self._note(f"sweep graphql schema at {path}: {type(exc).__name__} (skipped)")
                continue
            for locus in loci:
                self._count("graphql_arguments")
                await self._candidate_and_verify(graphql_sweep.candidate_values(locus, action))

    async def _signin_checks(self, path: str, user: str, secret: str, json_body: bool) -> None:
        """A sign-in's own request checks: LDAP and NoSQL wildcards (request.verify)."""
        if path in self.signin_checked:
            return
        self.signin_checked.add(path)
        body = {user: "shakerscan-probe", secret: "shakerscan-probe-1"}
        base = {"method": "POST", "path": path, ("json_body" if json_body else "form_body"): body}
        # No rate-limit check from here: the sweep has no account of the application's to name,
        # and wrong passwords for a user that does not exist can never trip a per-account lockout,
        # so their answers say nothing about one. The planner runs it with a real account.
        self._count("rate_limit:skipped_no_account")
        self._queue_request_check({**base, "check": "ldap_injection", "parameter": user})
        if json_body:
            self._queue_request_check({**base, "check": "nosql_injection", "parameter": user})

    def _queue_request_check(self, values: Mapping[str, Any], *,
                             follow_up: tuple[str, dict[str, Any], str] | None = None,
                             rank: int = 0) -> None:
        """Run one request.verify call from the short queue (REQUEST_CONCURRENCY at a time, lowest
        ``rank`` first; a check sent as a signed-in identity goes before every anonymous one); a
        ``follow_up`` long verifier is queued when the check's answer says the tool should look."""
        generic = rank >= 2 and bool(values.get("parameter"))
        if values.get("request_bindings") or values.get("as_principal"):
            rank = -1
        identity = json.dumps(
            [values.get("check"), values.get("method"), values.get("path"), values.get("parameter"),
             values.get("as_principal"), values.get("request_bindings") or None],
            sort_keys=True)
        if identity in self.request_checks_sent or len(self.request_checks_sent) >= MAX_REQUEST_CHECKS:
            return
        if generic:
            if self.generic_request_checks >= MAX_GENERIC_REQUEST_CHECKS:
                self._count("request.verify:generic_share_spent")
                return
            self.generic_request_checks += 1
        self.request_checks_sent.add(identity)

        async def one() -> None:
            await self._request_gate.acquire(rank)
            try:
                result = await self._safe("request.verify", values, sweep_key("request", identity))
            finally:
                self._request_gate.release()
                self.request_checks_done += 1
                self._stats()
            if follow_up is not None and sql_screen_escalates(result):
                self._queue_long(follow_up)

        self._background("request_check", one())
        self.request_checks_queued += 1

    def _queue_long(self, job: tuple[str, dict[str, Any], str]) -> None:
        """Run one long verifier call from the queue (LONG_CONCURRENCY at a time); never awaited
        by the round that queued it; a job already queued is not queued again."""
        if job[2] in self._long_keys:
            return
        self._long_keys.add(job[2])
        async def one() -> None:
            async with self._long_gate:
                try:
                    await self._safe(*job, slot_wait_seconds=LONG_SLOT_WAIT_SECONDS)
                finally:
                    self.injection_done += 1
                    self._stats()

        self._background("verifier", one())
        self.injection_queued += 1


# Template tags that make a match an exposure ``candidate.verify`` can settle (a sensitive value
# an anonymous read returns), a code-execution or file-read claim, or a bare detection.
_EXPOSURE_TAGS = frozenset({"exposure", "disclosure", "config", "token", "secret", "secrets", "logs",
                            "debug", "backup", "files", "listing"})
_EXECUTION_TAGS = frozenset({"rce", "cmdi", "code-injection", "injection", "deserialization", "ssti"})
_FILE_READ_TAGS = frozenset({"lfi", "pathtraversal", "path-traversal", "traversal"})
_DETECTION_TAGS = frozenset({"detect", "tech", "panel"})
_FINDING_TAGS = frozenset({"exposure", "misconfig", "unauth", "vuln", "cve", "auth-bypass", "disclosure"})
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_DISCLOSURE_NAME = re.compile(r"disclos|leak|exposed|exposure", re.I)


def template_matches(result: Any) -> list[Mapping[str, Any]]:
    """The template matches a ``templates.scan`` call answered with."""
    if not isinstance(result, Mapping):
        return []
    sources = [result.get("observations"), (result.get("action_result") or {}).get("observations")
               if isinstance(result.get("action_result"), Mapping) else None]
    return [item for source in sources for item in source or ()
            if isinstance(item, Mapping) and item.get("kind") == "template_match" and item.get("matched_at")]


def product_candidate(product: str, checks: str, match: Mapping[str, Any],
                      action: str | None) -> dict[str, Any] | None:
    """The candidate a product template match records, or None (a bare detection, no action)."""
    template_id = str(match.get("template_id") or "")
    try:
        parsed = urllib.parse.urlsplit(str(match.get("matched_at") or ""))
    except ValueError:
        return None
    # A template that joins "{{BaseURL}}/" to a base ending in "/" requests "//x"; the route is "/x".
    # Scanner output is untrusted, so its query values arrive masked ("<...>"); a masked query is
    # dropped rather than replayed as the mask.
    query = "" if "<" in urllib.parse.unquote(parsed.query or "") else parsed.query
    path = "/" + (parsed.path or "/").lstrip("/") + (f"?{query}" if query else "")
    tags = frozenset(str(tag).lower() for tag in match.get("tags") or ())
    severity = str(match.get("severity") or "info").lower()
    if not template_id or not action or not path.startswith("/"):
        return None
    if severity == "info" and tags & _DETECTION_TAGS and not tags & _FINDING_TAGS:
        return None
    name = str(match.get("name") or template_id)[:200]
    if tags & _EXECUTION_TAGS:
        family = "command_injection"
    elif tags & _FILE_READ_TAGS:
        family = "path_traversal"
    elif checks == "read_only" and (tags & _EXPOSURE_TAGS or (
            "misconfig" not in tags and _DISCLOSURE_NAME.search(name))):
        # A CVE template is often tagged only by product and year; its name says what it reads.
        family = "data_exposure"
    else:
        family = "security_misconfiguration"
    locus: dict[str, Any] = {"path": path}
    if checks == "read_only":
        locus["method"] = "GET"
    return {
        "family": family,
        "title": f"{name} ({template_id})"[:300],
        "claim": (f"The {product} template {template_id} matched {path} (engine template sweep of a "
                  "recognised product; the match is the template's own matcher, not yet re-executed proof)."),
        "severity": severity if severity in _SEVERITIES else "info",
        "locus": locus,
        "evidence_refs": [f"action:{action}"],
    }


# Blanks within the line only: ``^\s*`` also ran over every following line break, once per line.
_ROBOTS_LINE = re.compile(r"(?im)^[ \t]*(?:dis)?allow[ \t]*:[ \t]*(/[^\s*$#?]*)")
_SITEMAP_LOC = re.compile(r"(?i)<loc>\s*([^<\s]+)\s*</loc>")


def form_entries(response: Mapping[str, Any], page: str) -> list[str]:
    """Inventory entries for the forms an HTML answer carries: the form's own action and method
    with its named fields as inputs (a search box, a comment form, a settings page ...)."""
    html = response.get("html") if isinstance(response.get("html"), Mapping) else {}
    entries: list[str] = []
    for form in html.get("forms") or ():
        if not isinstance(form, Mapping):
            continue
        action = str(form.get("action") or "").split("#", 1)[0] or page.split("?", 1)[0]
        if not action.startswith("/") or action.startswith("//"):
            continue
        names = [str(field.get("name")) for field in form.get("fields") or ()
                 if isinstance(field, Mapping) and field.get("name")
                 and str(field.get("type") or "text").lower() not in {"submit", "button", "image", "reset", "file"}]
        names = list(dict.fromkeys(name for name in names if re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,64}", name)))[:20]
        if not names:
            continue
        path = action.split("?", 1)[0]
        method = str(form.get("method") or "GET").upper()
        query = "&".join(f"{urllib.parse.quote(name)}=1" for name in names)
        entries.append(f"POST {path} form:{query}" if method == "POST" else f"GET {path}?{query}")
    return entries


def hint_entries(response: Mapping[str, Any], page: str) -> list[str]:
    """Routes a robots.txt (Allow/Disallow lines) or a sitemap (<loc>) names, same origin only."""
    status = response.get("status")
    if not isinstance(status, int) or status >= 300:
        return []
    text = str(response.get("body_sample") or "")
    name = page.split("?", 1)[0].rsplit("/", 1)[-1].lower()
    found: list[str] = []
    if name == "robots.txt":
        found = [path for path in _ROBOTS_LINE.findall(text) if path != "/"]
    elif name.startswith("sitemap") and name.endswith(".xml"):
        for loc in _SITEMAP_LOC.findall(text):
            try:
                parts = urllib.parse.urlsplit(loc)
            except ValueError:  # the target's text (``http://[``): that entry names nothing
                continue
            path = parts.path if parts.scheme else loc
            if path.startswith("/") and not path.startswith("//"):
                found.append(path + (f"?{parts.query}" if parts.scheme and parts.query else ""))
    return [f"GET {path}" for path in dict.fromkeys(found)][:200]


def _tool_job(capability: str, klass: str, method: str, route: str, params: Sequence[str], field: str | None,
              identity: Mapping[str, Any]) -> tuple[str, dict[str, Any], str]:
    """One sqli.verify or xss.verify call on a route's query (GET) or one body field (POST, PUT or
    PATCH; a job for any other method names it, and ``Sweep._safe`` never sends it)."""
    if method == "GET":
        path = f"{concrete(route)}?" + "&".join(f"{name}=1" for name in params[:10])
        return capability, {"path": path, **identity}, sweep_key(klass, path)
    values = {"path": concrete(route), "method": method, "body_field_names": list(params[:20]),
              "injection_field": field, **identity}
    return capability, values, sweep_key(klass, method, route, str(field))


def sql_screen_escalates(result: Any) -> bool:
    """Whether the SQL injection proof's answer calls for the full tool: it could not run, or a quote
    changed the answer (status) or raised a database error without a repeatable proof.

    Body-only SHA-256 differentials with identical HTTP status are intentionally NOT escalated here:
    any endpoint that echoes the input or renders dynamic tokens (CSRF, timestamps, search terms)
    changes its body digest on every probe, which floods the shared long-job worker queue with
    10-20 minute sqlmap runs and starves templates.scan coverage."""
    if not isinstance(result, Mapping):
        return True
    action = result.get("action_result") if isinstance(result.get("action_result"), Mapping) else {}
    proofs = [item for item in action.get("observations") or ()
              if isinstance(item, Mapping) and item.get("kind") == "sqli_proof"]
    if not proofs:
        return str(action.get("status") or "") not in {"success", "completed"}
    proof = proofs[0]
    if proof.get("proof_state") == "verified" or proof.get("finding_verdict") == "inconclusive":
        return False
    if proof.get("database_error_signatures"):
        return True
    return any(isinstance(pair, Mapping) and pair.get("control_status") != pair.get("payload_status")
               for pair in proof.get("response_pairs") or ())


def _distinct(answer: Mapping[str, Any], control: Mapping[str, Any]) -> bool:
    """Whether a route probe answered unlike the root's answer for a route that cannot exist."""
    status = answer.get("status")
    if not isinstance(status, int) or status in {404, 410} or status >= 500 or status == 429:
        return False
    if status != control.get("status"):
        return True
    length = len(str(answer.get("body_sample") or ""))
    control_length = len(str(control.get("body_sample") or ""))
    return abs(length - control_length) > max(16, 0.05 * max(length, control_length))


def _json(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return dict(value) if isinstance(value, Mapping) else {}


def _signed_in_slots(run: Mapping[str, Any]) -> list[str]:
    """The principal slots the Hunt selected, when it may use them (credential access + approval)."""
    policy = _json(run.get("policy_json"))
    if not policy.get("credential_access") or not policy.get("approval_receipt_id"):
        return []
    context = _json(run.get("context_pack"))
    slots: list[str] = []
    for item in context.get("credential_refs") or ():
        if isinstance(item, Mapping) and item.get("source") == "credential_profiles":
            slot = str(item.get("principal_slot") or "")
            if slot in {"primary", "secondary"} and slot not in slots:
                slots.append(slot)
    return slots


def _two_principals(run: Mapping[str, Any]) -> bool:
    policy = _json(run.get("policy_json"))
    if not policy.get("credential_access") or not policy.get("approval_receipt_id"):
        return False
    context = _json(run.get("context_pack"))
    slots = {str(item.get("principal_slot")) for item in context.get("credential_refs") or ()
             if isinstance(item, Mapping) and item.get("source") == "credential_profiles"}
    return {"primary", "secondary"} <= slots


__all__ = ["KEY_PREFIX", "Refused", "Sweep", "WirePace", "wire_cost", "concrete", "exposure_signal", "login_form", "product_candidate",
           "sweep_key", "template_matches"]
