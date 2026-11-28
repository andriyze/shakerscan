"""The input the Scan's browser XSS proof sends, derived from its candidate, and its oracle.

The proof places one inert script in the tested parameter: it sets an attribute and logs a marker
named after the candidate, and the browser proof looks for that marker. The finding keeps the
candidate and the payload's digest, so a retest of a verified finding can send exactly the same
input and check that it is still the one the proof sent.

The oracle is the same for the Scan's proof and for a retest of its finding: after the page's
DOMContentLoaded and a short settle, and then for as long as the page still has same-origin requests
open (until it is quiet, within the proof's page timeout), the payload ran when the page's root
element carries the attribute with the marker as its value, or a console or dialog message is
exactly the marker. Anything else a page logs (its own messages, the input echoed back) is not a
proof. The wait follows the page because a paced Hunt browser (one request rate per target origin)
loads a client-rendered application more slowly than a fixed settle allows.
"""

from __future__ import annotations

import hashlib
from typing import Any

# The attribute the payload sets on the root element.
XSS_PROOF_ATTRIBUTE = "data-shakerscan-proof"
# How long the proof waits after DOMContentLoaded for the payload to run, at least, and its
# navigation limit (the page timeout, which also bounds the wait for open requests below).
XSS_PROOF_SETTLE_SECONDS = 1.5
XSS_PROOF_TIMEOUT_MS = 20_000
# After the settle, the proof keeps waiting while the page has a same-origin request open, until
# nothing has been open for XSS_PROOF_QUIET_SECONDS. A data request (fetch, XHR, event stream)
# open longer than XSS_PROOF_LONG_REQUEST_SECONDS is a long poll or a stream and no longer holds it.
XSS_PROOF_QUIET_SECONDS = 0.25
XSS_PROOF_POLL_SECONDS = 0.1
XSS_PROOF_LONG_REQUEST_SECONDS = 5.0


def xss_proof_marker(candidate_id: str) -> str:
    return f"shakerscan_xss_{str(candidate_id)[:12]}"


def xss_proof_payload(candidate_id: str) -> str:
    marker = xss_proof_marker(candidate_id)
    return (
        '<img src=x onerror="document.documentElement.setAttribute('
        f"'{XSS_PROOF_ATTRIBUTE}','{marker}');console.log('{marker}')\">"
    )


def xss_proof_signal(value: Any, marker: str) -> bool:
    """Whether a console or dialog message, or the attribute's value, is exactly the marker."""
    return bool(marker) and str(value or "") == marker


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()
