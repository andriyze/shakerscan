# Traffic attribution and adaptive pacing

**Status:** current operator guide for how ShakerScan identifies its own traffic and slows down
for a degrading target.

## Recognising ShakerScan traffic

Every request a Scan, a retest or a Hunt sends to a target carries a declared identification, so a
target's security team can tell authorized ShakerScan testing from an attacker's traffic:

| What | Value |
|---|---|
| Header | `X-ShakerScan-Run: scan:<id>` for a Scan or a retest, `hunt:<id>` for a Hunt |
| User-Agent | the engine's own HTTP clients append the token `ShakerScan`; external tools (Nuclei, katana, ffuf, Dalfox, sqlmap, httpx) keep their own User-Agent and carry the header |

The id is the engine's record id for the run. It names the run to whoever operates the engine and
carries nothing else: never a token, a credential or a target value.

**For a security team:** filter the web server or WAF logs on the `X-ShakerScan-Run` header, then
ask the engine's operator for that run. The operator looks it up with `GET /scans/<id>` or
`GET /hunts/<id>`, and lists every run that touched an asset with
`GET /targets/<target id>/traffic` (each run's first and last request, request count, answers that
were 5xx, 429 or errors, and the target addresses connected to; `?since=` limits the period).

## Stealth mode

Attribution is on by default. **Stealth mode** turns it off for an authorized engagement that must
not announce itself (a red-team exercise, a WAF or bot-defence evaluation): no `X-ShakerScan-*`
header at all, and every User-Agent that names a bot, a scanner, a tool or an HTTP library
(`ShakerScan`, `SecurityScanner`, `nuclei`, `sqlmap`, `python-httpx`, `curl`, `HeadlessChrome`...)
is replaced with a current desktop Chrome's. In stealth:

| Sender | What it sends |
|---|---|
| curl (the Scan's in-process checks) | a browser User-Agent and `Accept-Language`, no run header |
| Nuclei, katana (crawl and headless), httpx, ffuf, Dalfox | `User-Agent:` header of a browser instead of the tool's own |
| sqlmap | `--user-agent` of a browser (never `--random-agent`, whose list includes crawlers); trusted `--headers` kept, the run header dropped |
| Python clients inside a run (httpx, aiohttp, urllib) | a browser User-Agent when theirs is revealing; a real browser User-Agent a request sets itself is kept |
| Playwright (browser sign-in, DOM XSS proof, Hunt browser) | the browser User-Agent instead of `HeadlessChrome`, `navigator.webdriver` not announced |
| Engine probes with fixed agents (liveness, service, device, ASM reachability, AI Gate connectivity) | a browser User-Agent |

It is best effort, not invisibility: request rate and ordering, TLS fingerprints, out-of-band
callback domains and attack payloads still differ from a person's browsing. Stealth changes how
ShakerScan identifies itself, never what a run is authorized to test.

**Switching it.** The mode is one install-wide setting, attributed by default:

| Where | How |
|---|---|
| UI | Settings → Automation → Traffic attribution → **Stealth mode** |
| API | `GET /settings/traffic-identity`; `PUT /settings/traffic-identity {"mode": "stealth"}` (or `"attributed"`) |
| CLI | `shakerscan traffic` (status), `shakerscan traffic stealth`, `shakerscan traffic attributed` (`off`/`on` are aliases) |
| MCP | `shakerscan_system` with `action=traffic` (status), or `action=traffic mode=stealth` / `mode=attributed` |

The choice is durable (Postgres `app_settings`) and cached in Redis for the workers. A Scan records
the mode when it is submitted (`options.traffic_attribution`: `true` attributed, `false` stealth;
set it on one Scan to differ from the install), so a Scan already queued keeps its mode and a Fleet
worker without Redis sends what was chosen. A Hunt reads the install's mode when each action
starts. Agents may switch it: it is an operator setting, not a person-only decision.

`SHAKERSCAN_TRAFFIC_ATTRIBUTION=off` on the API and workers makes the whole install stealth
whatever the setting says (the UI shows the switch locked). `SHAKERSCAN_TRAFFIC_USER_AGENT_TOKEN`
replaces the attributed User-Agent token; set it empty for none. `SHAKERSCAN_STEALTH_USER_AGENT`
replaces the stealth browser User-Agent (only a value that reads as a browser's is used).

Known limits: browser-driven checks (Playwright: browser sign-in, DOM XSS proof) do not add the
run header yet (in stealth they do hide their automation); the headless crawl does (katana passes
it to its browser). Port and TLS posture tools
(nmap, naabu, tlsx) send no HTTP and carry nothing.

## Adaptive pacing

A Scan slows down, and pauses, when its target degrades, instead of keeping its full rate while
the target answers 503, times out or slows to a crawl. On a fragile production system that rate
would be part of the outage, and degraded answers test nothing anyway.

Before each external tool attempt the worker reads the target origin's recent answers from the
Scan's own request archive and sets the attempt's rate:

| State | When (last 5 minutes, at least 8 answers) | Rate |
|---|---|---|
| normal | under 20 % degraded, latency under 4x the Scan's baseline | as planned |
| slowed | 20 % or more degraded, or median latency 4x the baseline | 1/2 |
| slowed | 50 % or more degraded, or 30 % answered 429 | 1/4 |
| paused | 80 % or more degraded | nothing sent |

A degraded answer is a 5xx (except 501), a 429 or a transport error. A paused attempt sends
nothing and waits (at most half its time, at most 5 minutes) for the degraded answers to age out
of the window. When the target does not recover, the attempt ends as `target_degraded` and its
family is reported partial; the Scan itself goes on and never fails because of pacing.

The engine's own in-process checks keep their existing adaptive throttle for active testing.

Each change is recorded in the Scan's `execution_context.target_pacing` (`GET /scans/<id>`), per
origin: the current state, the reason, the rate factor, and how many attempts it slowed, paused
or stopped.
