"""Route paths as Hunt coverage and seed findings name them: no host, query or fragment, and
id-shaped segments templated as ``{id}``. Shared by ``coverage_map`` and ``seed_findings``."""

from __future__ import annotations

import re
from typing import Any
import urllib.parse

_ID_SEGMENT = re.compile(
    r"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{24,})$"
)
_TEMPLATE_SEGMENT = re.compile(r"^(?:\{[^/{}]{1,64}\}|:[A-Za-z_][A-Za-z0-9_]{0,63}|<[^/<>]{1,64}>)$")


def normalize_path(path: Any) -> str | None:
    """A route path: no scheme/host, query or fragment; id-shaped segments templated as ``{id}``."""
    text = str(path or "").strip()
    if not text:
        return None
    if text.startswith(("http://", "https://")):
        text = urllib.parse.urlsplit(text).path or "/"
    text = text.split("?", 1)[0].split("#", 1)[0]
    if not text.startswith("/") or len(text) > 2048 or any(ch.isspace() for ch in text):
        return None
    segments = []
    for segment in text.split("/"):
        if segment and (_ID_SEGMENT.match(segment) or _TEMPLATE_SEGMENT.match(segment)):
            segments.append("{id}")
        else:
            segments.append(segment)
    return "/".join(segments) or "/"
