"""Open-redirect probe: does a redirect parameter send the browser to any URL it is given?

Candidates are discovered routes whose query declares a conventionally named redirect parameter
(``next``, ``returnUrl``, ``redirect_uri`` ...; ``scan.posture_findings.REDIRECT_PARAMETER_NAMES``).
Each is requested once with GET, that one parameter set to an out-of-scope, non-resolving canary
URL (``https://shakerscan-redirect-probe.invalid/``), and redirects are NOT followed: the canary
is never contacted. A redirect whose ``Location`` names the canary host is the proof; any other
answer (the application ignored the value, kept the user on-site, refused it) is not a finding.
A probe that got no answer at all (timed out, connection failed) tested nothing: it is
``unproven`` and inconclusive, and the caller leaves it unsettled.

Pure functions plus one bounded loop over an injected ``send``; scope, pinning and the archive
are the caller's transport's.
"""

from __future__ import annotations

import hashlib
import urllib.parse
from typing import Any, Awaitable, Callable, Iterable, Mapping

try:
    from runtime.auth_refusal import refusal
    from scan.posture_findings import (
        REDIRECT_CANARY_HOST, REDIRECT_CANARY_URL, is_redirect_parameter,
        redirect_canary_host, redirect_canary_url, redirects_to_canary,
    )
    from scan.work_manifests import ScanWorkManifestError, execution_url_for_endpoint
except ModuleNotFoundError:  # package import in host-side tests
    from ..runtime.auth_refusal import refusal
    from ..scan.posture_findings import (
        REDIRECT_CANARY_HOST, REDIRECT_CANARY_URL, is_redirect_parameter,
        redirect_canary_host, redirect_canary_url, redirects_to_canary,
    )
    from ..scan.work_manifests import ScanWorkManifestError, execution_url_for_endpoint

OPEN_REDIRECT_PARSER_VERSION = "open-redirect-probe/v1"
MAX_PARAMETERS_PER_ROUTE = 3
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def probe_url(url: str, parameter: str) -> str:
    """``url`` with its query replaced by the one redirect parameter set to the canary."""
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.urlencode([(parameter, redirect_canary_url())])
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))


def bypass_candidates(candidate: Mapping[str, str]) -> list[dict[str, str]]:
    """The same parameter with destinations that pass a careless allow-list.

    An application that refused the plain canary may only be checking that the value mentions
    its own address, begins with it, or begins with a slash. Each destination still resolves to
    the canary host in a browser, so the proof is unchanged: a Location that names the canary.

    * ``own_origin_in_query``: the canary URL with the application's origin in its query (a
      "contains our address" check);
    * ``own_host_as_userinfo``: the application's host as the user part of the canary URL (a
      "starts with our address" check);
    * ``scheme_relative``: ``//canary/`` (a "starts with a slash" check).
    """
    parts = urllib.parse.urlsplit(candidate["url"])
    own = f"{parts.scheme}://{parts.netloc}"
    canary_host = redirect_canary_host()
    canary_url = redirect_canary_url()
    destinations = (
        ("own_origin_in_query", f"{canary_url}?next={own}/"),
        ("own_host_as_userinfo", f"{parts.scheme}://{parts.netloc}@{canary_host}/"),
        ("scheme_relative", f"//{canary_host}/"),
    )
    out = []
    for name, destination in destinations:
        query = urllib.parse.urlencode([(candidate["parameter"], destination)])
        url = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", query, ""))
        out.append({
            **dict(candidate), "url": url, "bypass": name,
            "attempt_key": hashlib.sha256(url.encode()).hexdigest(),
        })
    return out


def redirect_candidates(entries: Iterable[Mapping[str, Any]]) -> list[dict[str, str]]:
    """(route, parameter) pairs worth one probe, from value-free endpoint manifest entries."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in entries:
        names = [
            str(name) for name in entry.get("query_parameter_names") or ()
            if is_redirect_parameter(name)
        ][:MAX_PARAMETERS_PER_ROUTE]
        for name in names:
            try:
                base = execution_url_for_endpoint(entry, parameter_name=name)
            except (ScanWorkManifestError, KeyError, TypeError, ValueError):
                continue
            url = probe_url(base, name)
            if url in seen:
                continue
            seen.add(url)
            out.append({
                "url": url, "parameter": name, "route_id": str(entry.get("route_id") or ""),
                "attempt_key": hashlib.sha256(url.encode()).hexdigest(),
            })
    return out


def _location(headers: Mapping[str, Any] | None) -> str:
    for name, value in (headers or {}).items():
        if str(name).lower() == "location":
            return str(value)[:2_000]
    return ""


# ``(status, headers)``, optionally followed by the transport's error code (``timeout``,
# ``transport_error``) for a request that got no HTTP answer (status ``None``).
SendResult = tuple[int | None, Mapping[str, Any] | None] | tuple[int | None, Mapping[str, Any] | None, str | None]


async def probe_candidate(candidate: Mapping[str, str], send: Callable[[str], Awaitable[SendResult]]) -> dict[str, Any]:
    """One request; a ``open_redirect_proof`` observation when Location names the canary."""
    status, headers, *transport_error = await send(candidate["url"])
    if not isinstance(status, int):
        # No HTTP answer (the request timed out or the connection failed): the parameter was
        # never tested, so the probe is unproven and inconclusive, not "not an open redirect".
        return {
            "kind": "open_redirect_proof",
            "url": candidate["url"],
            "parameter": candidate["parameter"],
            "route_id": candidate.get("route_id"),
            "status": None,
            "location": "",
            "proof_state": "unproven",
            "finding_verdict": "inconclusive",
            "inconclusive_reason": (
                "timed_out" if transport_error and transport_error[0] == "timeout" else "transport_error"
            ),
        }
    location = _location(headers)
    proven = isinstance(status, int) and status in _REDIRECT_STATUSES and redirects_to_canary(location)
    # A refused probe (401/403, a redirect to sign-in) never reached the redirect logic: the
    # parameter is untested, not "not an open redirect".
    refused = None if proven else refusal(status, headers)
    return {
        "kind": "open_redirect_proof",
        "url": candidate["url"],
        "parameter": candidate["parameter"],
        "route_id": candidate.get("route_id"),
        **({"bypass": candidate["bypass"]} if candidate.get("bypass") else {}),
        "status": status,
        # Only a Location that names the canary is kept: any other value is the application's
        # own redirect target and may carry its state.
        "location": location if proven else "",
        "proof_state": "verified" if proven else "not_proven",
        **({"finding_verdict": "inconclusive", "inconclusive_reason": refused[1],
            "refusal_status": refused[0]} if refused else {}),
    }


__all__ = [
    "MAX_PARAMETERS_PER_ROUTE", "OPEN_REDIRECT_PARSER_VERSION", "bypass_candidates",
    "probe_candidate", "probe_url", "redirect_candidates",
]
