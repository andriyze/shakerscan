"""The values the engine's sweep puts in inputs it is guessing, and how to recognise them.

Parameter discovery sends every common parameter name in one request, and the reflection screen
sends a marker in every input of a route. Those names are guesses, not the route's inputs: a route
that answers 200 to any query (most single-page applications and REST frameworks do) would
otherwise have every guessed name recorded as an input, and each later round would run injection
checks on all of them. The coverage fold skips an input whose value is one of these markers; the
inputs parameter discovery does establish reach the inventory through the sweep's own record.
"""
from __future__ import annotations

import re
from typing import Any

_MARKER = re.compile(r"zs[pk][0-9]{1,3}[mr][0-9a-f]{6}")


def mining_marker(index: int, tag: str) -> str:
    """The value parameter discovery sends in its ``index``-th guessed name."""
    return f"zsp{index}m{tag}"


def reflection_marker(index: int, tag: str) -> str:
    """The prefix the reflection screen sends in its ``index``-th input."""
    return f"zsk{index}r{tag}"


def is_engine_marker(value: Any) -> bool:
    """Whether ``value`` starts with a marker the sweep sent (its own guess, not an input)."""
    return isinstance(value, str) and _MARKER.match(value) is not None
