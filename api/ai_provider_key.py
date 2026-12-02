"""Which AI provider key may be sent where.

The installation's ``AI_API_KEY`` belongs to the provider ``AI_URL`` names. When the provider
address is changed at runtime (Settings, a request option, a CLI flag) to another origin, the
environment key must not follow it there: the new provider has to be given its own key.
Dependency-free so the API, the worker and the scanner image (flat ``/app``) can all import it.
"""

from __future__ import annotations

import os
import urllib.parse


def _origin(url: str | None) -> tuple[str, str, int] | None:
    raw = (url or "").strip()
    if not raw:
        return None
    try:
        parts = urllib.parse.urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None
    return scheme, parts.hostname.lower(), port or (443 if scheme == "https" else 80)


def shared_key_for(url: str | None) -> str:
    """``AI_API_KEY`` when *url* is the environment's provider (same origin as ``AI_URL``).

    An empty *url* means the environment's own provider is used. Anything else, including a URL
    that does not parse, gets no key.
    """
    key = os.environ.get("AI_API_KEY", "").strip()
    if not key:
        return ""
    env_origin = _origin(os.environ.get("AI_URL", ""))
    if env_origin is None:
        return ""
    target = (url or "").strip()
    if not target:
        return key
    return key if _origin(target) == env_origin else ""
