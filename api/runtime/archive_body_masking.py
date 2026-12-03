"""Withhold secret values from archived bodies in every masked archive view.

The masked HTTP archive and the masked HAR are the views offered for sharing, so they must
withhold what the exposure evidence withholds. Key-name redaction alone is not that: a
specification declares its secrets as the ``default`` or ``example`` of a parameter whose
*name* is secret (``{"name": "api_key", "default": "..."}``), or nests them one level below a
secret-named key (``"redis_password": {"example": "..."}``), and the stored body is text, so
a dictionary walk never sees it. Soak scan b723d50d exported a Stripe-format key, an admin
token and a redis password from ``/swagger.json`` this way while its exposure finding
withheld all three (N39).

The vocabulary is the exposure evidence's own (``capabilities.secret_material``) together with
the shared redactor's key set, so the two cannot disagree about what a secret-named key is.
Over every body, masked views withhold:

* every value under a secret-named key, at any depth below it, in JSON (complete or
  truncated) and YAML;
* every value beside a secret name in a ``name``/``key``/``header`` descriptor (an OpenAPI
  parameter, a Postman variable, a HAR header), except the descriptor's structural fields;
* secret-named ``key = value`` / ``key: value`` assignments, including a prose label of up
  to three words (``Master key: ...``, ``API Key: ...``), in any text *and inside every JSON
  string value*: a specification documents secrets in its ``description`` and ``summary``
  prose, which no key walk reaches (N39 residue: honey's ``/internal/admin`` operation
  description ``"... Master key: <value>"``);
* every credential-shaped (long, mixed-class) value in an OpenAPI security or parameter
  context (``securityDefinitions``, ``securitySchemes``, ``parameters``, ``headers`` and any
  ``x-`` extension), descriptive fields included;
* secret-named HTML form fields and meta tags in any text;
* every provider-format secret (``sk_live_`` and ``sk_test_``, ``AKIA``, ``ghp_``, a PEM private
  key block, a credentialed database URI ...), whatever its key and without the placeholder
  screen that proof applies: hiding a sample key costs nothing, showing a real one cannot be
  undone.

Every pass is a single linear scan, so a hostile body cannot stall an export. The raw view
is untouched; it is a separate, deployment-gated choice.
"""

from __future__ import annotations

import base64
import bisect
import codecs
import copy
import html
import html.entities
import itertools
import json
import math
import re
import urllib.parse
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator

try:
    from capabilities.secret_material import (
        SELF_EVIDENT_SECRET_PATTERNS,
        is_non_secret_value_shape,
        is_redactable_key_name,
        is_secret_key_name,
        normalized_key_name,
    )
except ModuleNotFoundError:  # package import layout
    from api.capabilities.secret_material import (
        SELF_EVIDENT_SECRET_PATTERNS,
        is_non_secret_value_shape,
        is_redactable_key_name,
        is_secret_key_name,
        normalized_key_name,
    )

try:
    from redaction import MASK, PROVIDER_KEY_RE, is_sensitive_key
except ModuleNotFoundError:  # package import layout
    from scanner.redaction import MASK, PROVIDER_KEY_RE, is_sensitive_key

from .string_escapes import (
    unescape_copy_text, unescape_dotenv, unescape_js, unescape_php, unescape_yaml_double,
)

_MASKED_JSON_VALUE = json.dumps(MASK)


# --- Withheld-value references (Hunt) ----------------------------------------------------------
# A masked archive view replaces every withheld value with ``***``. A Hunt planner reads the same
# masking through its capability outputs, but must still be able to *use* a leaked credential (the
# "leaked secret -> access" test). While a collector is active, each withheld value is replaced by
# a short marker (``[withheld:3]``) and the raw value stays in the collector, which the worker
# seals into the action's encrypted private result. The planner binds the value back into a later
# request by its reference (``withheld://hunt/<action id>/3``); the raw value never leaves the
# worker. Without a collector (the archive export and every other caller) nothing changes.

WITHHELD_MARKER_RE = re.compile(r"\[withheld:([1-9][0-9]{0,3})\]")
WITHHELD_REF_RE = re.compile(
    r"^withheld://hunt/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/([1-9][0-9]{0,3})$"
)
MAX_WITHHELD_VALUES = 256
MAX_WITHHELD_VALUE_CHARS = 8_192
# The resolver's limit (hunt_http_exchange.MAX_VALUE_BYTES), as serialized JSON bytes.
MAX_WITHHELD_VALUE_BYTES = 8_192
# Fingerprints are scrypt (memory-hard by design), so only the first few are computed.
_MAX_FINGERPRINTED_REFERENCES = 20
# A short value's fingerprint is a guessing oracle: a planner that can make the target reflect a
# guess sees the guess fingerprinted beside the secret. References already deduplicate within an
# output, so short values carry no fingerprint at all.
_MIN_FINGERPRINTED_CHARS = 12
# A bound value shorter than this is not searched for in echoes (it would match ordinary text).
_MIN_KNOWN_VALUE_CHARS = 3
_MIN_EDGE_FRAGMENT_CHARS = 4
# A value found (in context, or sealed earlier) rather than sent: shorter ones match ordinary text.
_MIN_FOUND_VALUE_CHARS = 6
# A short found value must stand alone to match (``admin`` is also a word and a path); a longer
# one matches anywhere, inside longer strings too (``aHunter2pass``, ``Hunter2pass9``).
_WHOLE_TOKEN_BELOW_CHARS = 10
_MAX_EDGE_VALUE_CHARS = 512


def _encodable(value: str) -> bool:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def withheld_preview(value: str) -> str:
    """A masked preview: at most the first three characters of a long value, never more."""
    return (value[:3] + "…") if len(value) >= 16 else "…"


class WithheldValues:
    """Raw values withheld from one capability output, numbered in first-seen order.

    Worker-private: ``repr`` never shows a value. ``entries`` gives the public view (reference,
    marker, masked preview, length, keyed fingerprint), never a value.
    """

    def __init__(self, action_id: str, *, limit: int = MAX_WITHHELD_VALUES) -> None:
        self.action_id = str(action_id)
        self.limit = limit
        self.values: list[str] = []
        self._numbers: dict[str, int] = {}
        self._fingerprints: dict[int, str | None] = {}
        # Values this action sends (bound by reference): withheld wherever the target echoes them.
        self.known: list[str] = []
        # Values found elsewhere (a window's preceding context, sealed earlier in the Hunt).
        self.found: list[str] = []
        # Values withheld without a reference (a saved login's secret): masked wherever the
        # target echoes them, never numbered, so no ``withheld://`` reference can send them on.
        self.unreferenced: list[str] = []
        # Values a body withholds under its own key names, read before the found values are masked
        # (``shadowed_values``): matched anywhere in that body, like values this action sends.
        self.shadowed: list[str] = []
        self._known_scrubbers: list[KnownValueScrubber] | None = None
        self._unreferenced_scrubber: KnownValueScrubber | None = None
        # SQL dump column knowledge, by resource path: carried between windows of one dump, so a
        # window far past its CREATE TABLE still knows which column holds the password.
        self.sql_tables: dict[str, dict[str, list[str]]] = {}
        self.sql_path: str | None = None
        # The resource is named like a database dump (``.sql``, ``*backup*``): tab-separated rows
        # in it are COPY rows even when no header is in view.
        self.sql_dump_like = False
        # Context bytes read for masking: this action's, and the Hunt's so far (a budget).
        self.context_bytes = 0
        self.context_bytes_used = 0
        # The COPY block the next text masked starts inside, established by byte positions
        # (``copy_block_at``); consumed by one ``mask_sql_values`` call. ``None``: not known.
        self.copy_block: str | None = None
        # The column knowledge this collector was seeded with (earlier actions'), so the
        # knowledge this action learned can be told apart from it when sealing.
        self.sql_seeded: dict[str, dict[str, list[str]]] = {}

    def bind_known(self, values: Any, *, found: bool = False) -> None:
        """Values every echo of which is withheld, in any encoding. Values this action *sends*
        match anywhere; values *found* (a window's context, or sealed earlier in the Hunt) match
        only as whole tokens of at least six characters. A value is numbered only when an echo is
        actually withheld from this output."""
        target = self.found if found else self.known
        minimum = _MIN_FOUND_VALUE_CHARS if found else _MIN_KNOWN_VALUE_CHARS
        for value in values or ():
            text = str(value)
            # A target echoes a value with surrounding whitespace trimmed as often as not
            # (``Welcome back, <value>!``): both forms are searched for, and an echo is withheld
            # (and referenced) as the form that was echoed.
            for form in dict.fromkeys((text, text.strip())):
                if (len(form) >= minimum and form not in target and form not in self.unreferenced
                        and _encodable(form)):
                    target.append(form)
        self._known_scrubbers = None

    def bind_unreferenced(self, values: Any) -> None:
        """Values masked wherever they are echoed and never given a reference (a saved login's
        secret: it is sent only by its own login). Found semantics: at least six characters, as
        whole tokens below ten."""
        for value in values or ():
            text = str(value)
            for form in dict.fromkeys((text, text.strip())):
                if len(form) >= _MIN_FOUND_VALUE_CHARS and form not in self.unreferenced and _encodable(form):
                    self.unreferenced.append(form)
                    for held in (self.known, self.found):
                        if form in held:
                            held.remove(form)
        self._known_scrubbers = None
        self._unreferenced_scrubber = (
            KnownValueScrubber(self.unreferenced, whole_tokens=True) if self.unreferenced else None)

    def known_scrubbers(self) -> list[KnownValueScrubber]:
        if self._known_scrubbers is None:
            self._known_scrubbers = [
                KnownValueScrubber(values, whole_tokens=found)
                for values, found in ((self.known, False), (self.found, True), (self.shadowed, False))
                if values
            ]
        return self._known_scrubbers

    def found_secret_names(self) -> bool:
        """Whether a found value reads like a secret's *name* (``api_key``, ``secretpassword``):
        masked wherever it stands, it can hide a key name the key-name rules need to read."""
        return any(names_a_secret(value) for value in self.found)

    def bind_shadowed(self, values: Any) -> None:
        for value in values or ():
            text = str(value)
            if (len(text) >= _MIN_KNOWN_VALUE_CHARS and text not in self.shadowed
                    and text not in self.unreferenced and _encodable(text)):
                self.shadowed.append(text)
        self._known_scrubbers = None

    def __repr__(self) -> str:
        return f"WithheldValues(action_id={self.action_id!r}, count={len(self.values)}, values_visible=False)"

    def marker(self, raw: str) -> str:
        # The exact decoded value is both what is sealed and the identity references dedupe on:
        # ``"  ValidPassword42!  "`` is a different secret from ``"ValidPassword42!"``. Each format
        # parser removes only what its grammar says is not part of the value.
        value = str(raw)
        if WITHHELD_MARKER_RE.fullmatch(value.strip()):
            return value.strip()  # already withheld by an earlier pass: keep its reference
        if (
            not value or value == MASK or len(value) > MAX_WITHHELD_VALUE_CHARS
            or not _encodable(value)
            or len(json.dumps(value, ensure_ascii=False).encode()) > MAX_WITHHELD_VALUE_BYTES
            or WITHHELD_MARKER_RE.search(value)
        ):
            # Withheld, but no reference: the resolver could not send it (too long, or a lone
            # surrogate such as a decoded ``\ud800``, which no request can carry).
            return MASK
        number = self._numbers.get(value)
        if number is None:
            if len(self.values) >= self.limit:
                return MASK
            self.values.append(value)
            number = len(self.values)
            self._numbers[value] = number
        return f"[withheld:{number}]"

    def forget_after(self, count: int) -> None:
        """Forget every value numbered after ``count`` (a provisional masking's: none was shown)."""
        for value in self.values[count:]:
            self._numbers.pop(value, None)
        for number in [number for number in self._fingerprints if number > count]:
            del self._fingerprints[number]
        del self.values[count:]

    def shown_numbers(self, *texts: str | None) -> list[int]:
        numbers: set[int] = set()
        for text in texts:
            if text:
                numbers.update(int(match.group(1)) for match in WITHHELD_MARKER_RE.finditer(text))
        return sorted(item for item in numbers if 1 <= item <= len(self.values))

    def shown_values(self, *texts: str | None) -> dict[int, str]:
        """The values whose markers reached a public output: only these are worth sealing."""
        return {number: self.values[number - 1] for number in self.shown_numbers(*texts)}

    def reference(self, number: int) -> str:
        return f"withheld://hunt/{self.action_id}/{number}"

    def entries(self, *texts: str | None) -> list[dict[str, Any]]:
        """Public entries for the markers that appear in ``texts`` (all when none are given)."""
        shown = self.shown_numbers(*texts) if texts else range(1, len(self.values) + 1)
        result = []
        for number in shown:
            value = self.values[number - 1]
            result.append({
                "ref": self.reference(number),
                "marker": f"[withheld:{number}]",
                "preview": withheld_preview(value),
                "length": len(value),
                "fingerprint": self._fingerprint(number, value),
            })
        return result

    def _fingerprint(self, number: int, value: str) -> str | None:
        if len(value) < _MIN_FINGERPRINTED_CHARS:
            return None
        if number not in self._fingerprints:
            if len(self._fingerprints) >= _MAX_FINGERPRINTED_REFERENCES:
                return None
            try:
                from capabilities.secret_material import value_fingerprint
            except ModuleNotFoundError:  # package import layout
                from api.capabilities.secret_material import value_fingerprint
            self._fingerprints[number] = value_fingerprint(value)
        return self._fingerprints[number]


_BASE64_RUN_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-=")
_MIN_BASE64_CORE_CHARS = 6


def _encodings(value: str) -> set[str]:
    """The forms a target echoes a value in: verbatim, HTML-, JSON- and URL-encoded, base64."""
    raw = value.encode("utf-8")
    forms = {
        value,
        html.escape(value, quote=True), html.escape(value, quote=False),
        html.escape(value, quote=True).replace("&#x27;", "&#39;"),
        json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1],
        json.dumps(value)[1:-1].replace("/", "\\/"),
        json.dumps(value, ensure_ascii=False)[1:-1].replace("/", "\\/"),
        urllib.parse.quote(value, safe=""), urllib.parse.quote(value),
        urllib.parse.quote_plus(value), urllib.parse.quote_plus(value, safe="/"),
    }
    for encoded in (base64.b64encode(raw), base64.urlsafe_b64encode(raw)):
        text = encoded.decode("ascii")
        forms.update({text, text.rstrip("=")})
    # Encoders that escape only the special characters: Gson's HTML-safe ``\u003d`` for = & < > ',
    # ESAPI/PHP numeric entities (``&#33;``, ``&#x21;``, ``&#039;``), JSON ``\uXXXX`` for any special.
    specials = [char for char in dict.fromkeys(value) if not char.isalnum()]
    if specials:
        gson = {char: f"\\u{ord(char):04x}" for char in "=&<>'" if char in specials}
        forms.add("".join(gson.get(char, char) for char in value))
        for render in (
            lambda char: f"\\u{ord(char):04x}", lambda char: f"&#{ord(char)};",
            lambda char: f"&#{ord(char):03d};", lambda char: f"&#x{ord(char):x};",
            lambda char: f"&#x{ord(char):02x};",
        ):
            escaped = {char: render(char) for char in specials}
            forms.add("".join(escaped.get(char, char) for char in value))
            # Mixed: an encoder that escapes only what HTML needs and keeps the rest verbatim.
            html_needs = {char: render(char) for char in specials if char in "&<>\"'/!=`"}
            forms.add("".join(html_needs.get(char, char) for char in value))
    return {form for form in forms if len(form) >= _MIN_KNOWN_VALUE_CHARS}


def _base64_cores(value: str) -> set[str]:
    """Alignment-independent base64 fragments of ``value`` embedded in a longer encoding (a
    Basic credential, a JWT claim): the characters that depend only on the value's own bytes."""
    raw = value.encode("utf-8")
    cores: set[str] = set()
    for shift in range(3):
        total = shift + len(raw)
        for encoder in (base64.b64encode, base64.urlsafe_b64encode):
            encoded = encoder(b"\0" * shift + raw).decode("ascii")
            # Leading characters mix in the shift bytes; trailing ones mix in what follows.
            core = encoded[-(-shift * 4 // 3):(total // 3) * 4]
            if len(core) >= _MIN_BASE64_CORE_CHARS:
                cores.add(core)
    return cores


_INDEX_HEAD_CHARS = _MIN_KNOWN_VALUE_CHARS


def _head_index(owners: dict[str, str]) -> dict[str, list[tuple[str, str]]]:
    """``{first characters: [(form, value), ...] longest first}``; forms are matched as given."""
    index: dict[str, list[tuple[str, str]]] = {}
    for form, value in owners.items():
        index.setdefault(form[:_INDEX_HEAD_CHARS], []).append((form, value))
    for entries in index.values():
        entries.sort(key=lambda entry: len(entry[0]), reverse=True)
    return index


def _scan(text: str, index: dict[str, list[tuple[str, str]]]) -> Iterator[tuple[int, int, str]]:
    """Non-overlapping ``(start, end, value)`` matches of indexed forms, left to right."""
    position, limit = 0, len(text) - _INDEX_HEAD_CHARS
    while position <= limit:
        entries = index.get(text[position:position + _INDEX_HEAD_CHARS])
        if entries:
            for form, value in entries:
                if text.startswith(form, position):
                    yield position, position + len(form), value
                    position += len(form)
                    break
            else:
                position += 1
            continue
        position += 1


class KnownValueScrubber:
    """Withhold every echo of known values: any case, HTML/JSON/URL-encoded (including encoders
    that escape only the specials), base64 (whole or inside a longer encoding), and a fragment cut
    by the text's start or end.

    ``whole_tokens`` is for values *found* (in a window's context, or sealed earlier in the Hunt)
    rather than sent: an echo must stand alone (no letter or digit beside it), so a found
    ``admin`` password never masks the word or the ``/admin`` path. Edge fragments still count.
    """

    def __init__(self, values: list[str], *, whole_tokens: bool = False) -> None:
        minimum = _MIN_FOUND_VALUE_CHARS if whole_tokens else _MIN_KNOWN_VALUE_CHARS
        self.values = [value for value in dict.fromkeys(values) if len(value) >= minimum]
        self.whole_tokens = whole_tokens
        owners: dict[str, str] = {}
        for value in sorted(self.values, key=len):
            for form in _encodings(value):
                owners.setdefault(form.lower(), value)
        # Indexed by each form's first characters: one dictionary lookup per text position, however
        # many values are known (a regex alternation of thousands of forms is not linear in them).
        self._forms = _head_index(owners)
        cores: dict[str, str] = {}
        for value in self.values:
            # A JWT claim or a JSON document carries the value JSON-escaped before encoding.
            for form in {value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}:
                for core in _base64_cores(form):
                    cores.setdefault(core, value)
        self._cores = _head_index(cores)
        # Edge fragments, indexed by a value's first and last few characters.
        self._heads: dict[str, list[str]] = {}
        self._tails: dict[str, list[str]] = {}
        for value in self.values:
            if len(value) <= _MAX_EDGE_VALUE_CHARS:
                folded = value.lower()
                self._heads.setdefault(folded[:_MIN_EDGE_FRAGMENT_CHARS], []).append(value)
                self._tails.setdefault(folded[-_MIN_EDGE_FRAGMENT_CHARS:], []).append(value)
        self._longest = max((len(value) for value in self.values), default=0)

    def __repr__(self) -> str:
        return f"KnownValueScrubber(count={len(self.values)}, values_visible=False)"

    def scrub(self, text: str, replace: Any, *, edges: bool = True) -> str:
        """``replace(value)`` gives the replacement text for an echo of ``value``. ``edges``: a
        fragment at the text's start or end counts (a window or a cut body); not for a string
        derived from a text already scrubbed whole (a page outline's field name or caption),
        where every short string is "at an edge" and a field named ``password`` matched the
        head of a found ``password...`` secret."""
        if not text or not self.values:
            return text
        if self._forms:
            text = self._scrub_forms(text, replace)
        if self._cores:
            text = self._scrub_cores(text, replace)
        return self._scrub_edges(text, replace) if edges else text

    def _scrub_forms(self, text: str, replace: Any) -> str:
        lowered = text.lower()
        if len(lowered) != len(text):  # a character whose lower case is longer: fold per character
            lowered = "".join(char.lower()[:1] for char in text)
        pieces: list[str] = []
        cursor = 0
        for start, end, value in _scan(lowered, self._forms):
            if start < cursor:
                continue
            if self.whole_tokens and len(value) < _WHOLE_TOKEN_BELOW_CHARS and (
                (start and lowered[start - 1].isalnum()) or (end < len(text) and lowered[end].isalnum())
            ):
                continue
            pieces.append(text[cursor:start])
            pieces.append(replace(value))
            cursor = end
        if not pieces:
            return text
        pieces.append(text[cursor:])
        return "".join(pieces)

    def _scrub_cores(self, text: str, replace: Any) -> str:
        pieces: list[str] = []
        cursor = 0
        for start, end, value in _scan(text, self._cores):
            if start < cursor:
                continue
            while start > cursor and text[start - 1] in _BASE64_RUN_CHARS:
                start -= 1
            while end < len(text) and text[end] in _BASE64_RUN_CHARS:
                end += 1
            pieces.append(text[cursor:start])
            pieces.append(replace(value))
            cursor = end
        if not pieces:
            return text
        pieces.append(text[cursor:])
        return "".join(pieces)

    def _scrub_edges(self, text: str, replace: Any) -> str:
        """A window or a truncated body can cut a value: its head ends the text, its tail starts it.
        Indexed: only positions whose next few characters begin (or end) a known value are tried."""
        size = _MIN_EDGE_FRAGMENT_CHARS
        span = min(len(text), self._longest)
        lowered_tail = text[-span:].lower() if span else ""
        for index in range(len(lowered_tail) - size + 1):
            candidates = self._heads.get(lowered_tail[index:index + size])
            if not candidates:
                continue
            fragment = lowered_tail[index:]
            match = next((value for value in candidates if
                          len(fragment) < len(value) and value.lower().startswith(fragment)), None)
            if match is not None:
                text = text[:len(text) - len(fragment)] + replace(match)
                break
        lowered_head = text[:span].lower()
        for end in range(min(len(lowered_head), self._longest - 1), size - 1, -1):
            candidates = self._tails.get(lowered_head[end - size:end])
            if not candidates:
                continue
            fragment = lowered_head[:end]
            match = next((value for value in candidates if
                          len(fragment) < len(value) and value.lower().endswith(fragment)), None)
            if match is not None:
                text = replace(match) + text[end:]
                break
        return text


def scrub_known_values(text: str, values: list[str], replacement: str) -> str:
    """Replace every echo of ``values`` in ``text`` (see ``KnownValueScrubber``)."""
    return KnownValueScrubber(values).scrub(text, lambda _value: replacement)


def _mask_known_values(text: str, *, edges: bool = True) -> str:
    collector = _COLLECTOR.get()
    if collector is None:
        return text
    if collector._unreferenced_scrubber is not None:
        # First: an echo of such a value never becomes a numbered (referenceable) marker.
        text = collector._unreferenced_scrubber.scrub(text, lambda _value: MASK, edges=edges)
    for scrubber in collector.known_scrubbers():
        text = scrubber.scrub(text, collector.marker, edges=edges)
    return text


def mask_known_values(text: str, *, edges: bool = True) -> str:
    """Every echo of a value the active collector knows (sent or found), as a reference.
    ``edges=False``: ``text`` is derived from a text already masked whole (``KnownValueScrubber``)."""
    return _mask_known_values(text, edges=edges)


_COLLECTOR: ContextVar[WithheldValues | None] = ContextVar("withheld_values", default=None)


@contextmanager
def collecting_withheld_values(collector: WithheldValues) -> Iterator[WithheldValues]:
    """Within this context, masking keeps withheld values in ``collector`` behind markers."""
    token = _COLLECTOR.set(collector)
    try:
        yield collector
    finally:
        _COLLECTOR.reset(token)


def active_withheld_values() -> WithheldValues | None:
    return _COLLECTOR.get()


def holds_withheld_material(text: str) -> bool:
    """Whether masking would withhold anything from ``text`` (no collector side effects)."""
    token = _COLLECTOR.set(None)
    try:
        return mask_body_text(text) != text
    finally:
        _COLLECTOR.reset(token)


def _withhold(raw: str) -> str:
    """The replacement for one withheld value: ``***``, or a marker while collecting."""
    collector = _COLLECTOR.get()
    return MASK if collector is None else collector.marker(raw)


def _withhold_json(raw: str) -> str:
    collector = _COLLECTOR.get()
    return _MASKED_JSON_VALUE if collector is None else json.dumps(collector.marker(raw))
# Keys that name a value but are not secret-named themselves: a Postman variable's ``key``,
# an i18n table's ``keys``. Their *value* is a name, judged by the descriptor rule below.
_NEUTRAL_KEYS = frozenset({"key", "keys"})
# A descriptor whose one of these fields carries a secret name describes a secret value.
_DESCRIPTOR_NAME_KEYS = frozenset({
    "name", "key", "header", "param", "parameter", "field", "variable", "env", "property",
})
# The fields of such a descriptor that describe it rather than carry its value.
_STRUCTURAL_KEYS = frozenset({
    "name", "key", "header", "param", "parameter", "field", "variable", "env", "property",
    "in", "type", "format", "required", "description", "summary", "title", "style", "explode",
    "deprecated", "allowemptyvalue", "allowreserved", "$ref", "pattern", "nullable",
    "readonly", "writeonly", "minlength", "maxlength", "minimum", "maximum", "disabled",
    "display_name", "displayname",
})
_KEY_MAX_CHARS = 200
# OpenAPI containers whose every value describes a credential or a request input: a
# credential-shaped value anywhere inside them (a description, an example, an extension) is
# withheld even when no secret name is near it.
_CREDENTIAL_CONTEXT_KEYS = frozenset({
    "securitydefinitions", "securityschemes", "parameters", "headers",
})
# Fields that name or type a context entry; their values are identifiers, not credentials.
_CONTEXT_NAME_KEYS = frozenset({
    "name", "in", "type", "format", "$ref", "style", "scheme", "bearerformat",
})
# The fields of an entry *under* a secret-named key that describe the secret rather than hold it:
# an OpenAPI security scheme's ``type``/``in``/``name`` (``securityDefinitions.ApiKeyAuth``), a
# schema's ``type``, a form component's ``display_name``. Withheld as secrets, their words
# (``apiKey``, ``header``, ``string``, ``api_key``) were sealed for the rest of the Hunt and then
# withheld wherever they stood, a JSON key included, which hid the key name the key-name rule
# reads and showed the value under it in clear. A word value only: anything with a digit, or
# credential-shaped, is withheld as before.
_DESCRIBING_FIELD_KEYS = _CONTEXT_NAME_KEYS | {"display_name", "displayname"}
_DESCRIBING_VALUE_RE = re.compile(r"[A-Za-z][A-Za-z_.\- ]{0,79}")


def _describing_value(key: Any, value: Any) -> bool:
    """Whether ``value`` under ``key`` describes a secret (its name or type), not holds it."""
    return (
        key is not None and str(key).strip().lower() in _DESCRIBING_FIELD_KEYS
        and isinstance(value, str) and bool(_DESCRIBING_VALUE_RE.fullmatch(value))
        and not _is_credential_shaped(value)
    )


def is_withheld_key(key: Any) -> bool:
    """Whether every value under ``key`` is withheld from a masked archive view."""
    text = str(key or "").strip()
    if not text or len(text) > _KEY_MAX_CHARS or text.startswith("/"):
        # A route (``/auth/token``) in a specification's ``paths`` is not a secret name.
        return False
    normalized = normalized_key_name(text)
    if (
        text.lower() in _NEUTRAL_KEYS or normalized in _NON_SECRET_KEY_NAMES
        or normalized.rsplit("_", 1)[-1] in _DESCRIPTIVE_LAST_SEGMENTS
    ):
        return False
    return is_redactable_key_name(text) or is_sensitive_key(text)


# A secret *name* written as a value: words with no digit (``api_key``, ``X-API-Key``, ``API
# Key``, ``client_secret``). A password such as ``Hunter2pass`` has a digit or is no secret name.
_SECRET_NAME_VALUE_RE = re.compile(r"[A-Za-z_][A-Za-z_.\- ]{0,79}")


def names_a_secret(value: Any) -> bool:
    """Whether ``value`` reads as the name of a secret (a key, a header, a field), not as one."""
    text = str(value or "")
    return bool(_SECRET_NAME_VALUE_RE.fullmatch(text)) and is_withheld_key(text)


_CSRF_NAMES = frozenset({
    "_token", "authenticity_token", "__requestverificationtoken", "csrfmiddlewaretoken",
    "request_verification_token",
})


def is_csrf_name(name: Any) -> bool:
    """A CSRF/XSRF token form field: bound to the session and the page, and needed to submit
    it. A name that also says ``secret`` (``csrf_secret``) is a server key, not a form token."""
    raw = str(name or "").strip().lower()
    if "secret" in raw:
        return False
    if raw in _CSRF_NAMES:
        return True
    return any(
        segment.startswith(("csrf", "xsrf")) for segment in normalized_key_name(raw).split("_")
    ) or normalized_key_name(raw) in _CSRF_NAMES


# Database and structure terms that end in ``key`` but name no secret: a ``Primary key`` label in
# a schema page, a DynamoDB ``sort_key``, a published ``public_key`` (PR #361 review).
_NON_SECRET_KEY_NAMES = frozenset({
    "primary_key", "primary_keys", "foreign_key", "foreign_keys", "unique_key", "sort_key",
    "partition_key", "hash_key", "range_key", "composite_key", "surrogate_key", "natural_key",
    "candidate_key", "index_key", "public_key", "publishable_key",
})
# A last word that makes the name describe a secret rather than hold it: ``tokens_used: 42``,
# ``password_length``, ``token_type: bearer``, ``session_expires``.
_DESCRIPTIVE_LAST_SEGMENTS = frozenset({
    "used", "count", "counts", "remaining", "limit", "limits", "total", "length", "size",
    "ttl", "type", "expires", "expiry", "expiration", "enabled", "required", "policy",
})
# A name whose last word says its value is a location (``Token URL``, ``tokenUrl``,
# ``auth_endpoint``): a plain URL under it is where a secret is exchanged, not the secret.
_LOCATION_SEGMENTS = frozenset({"url", "uri", "endpoint", "href", "link"})
_URL_VALUE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]{0,30}://")


def is_location_value(key: Any, value: Any) -> bool:
    """Whether ``value`` is a credential-free URL under a name that says it is a location."""
    if not isinstance(value, str) or key is None:
        return False
    text = value.strip().strip("\"'")
    segments = normalized_key_name(str(key)).split("_")
    return (
        segments[-1] in _LOCATION_SEGMENTS and bool(_URL_VALUE_RE.match(text))
        and is_non_secret_value_shape(text)
    )


def _opens_credential_context(key: Any) -> bool:
    text = str(key or "").strip().lower()
    return text in _CREDENTIAL_CONTEXT_KEYS or text.startswith("x-")


# --- Credential-shaped values ------------------------------------------------------------------

_CREDENTIAL_TOKEN_RE = re.compile(r"[A-Za-z0-9_+/=~.\-]{16,512}")


def _is_credential_shaped(token: str) -> bool:
    """A long token mixing character classes: a key, a token, a signature, not a word."""
    if is_non_secret_value_shape(token):
        return False
    classes = (
        any(char.islower() for char in token) + any(char.isupper() for char in token)
        + any(char.isdigit() for char in token)
    )
    if classes == 3:
        return True
    if classes < 2 or len(token) < 24:
        return False
    counts: dict[str, int] = {}
    for char in token:
        counts[char] = counts.get(char, 0) + 1
    entropy = -sum(n / len(token) * math.log2(n / len(token)) for n in counts.values())
    return entropy >= 3.5


def is_credential_shaped(token: str) -> bool:
    """Whether one whole value looks like a key, a token or a signature (not a word or a path)."""
    return bool(_CREDENTIAL_TOKEN_RE.fullmatch(str(token or ""))) and _is_credential_shaped(str(token))


def _mask_shaped_tokens(text: str) -> str:
    return _CREDENTIAL_TOKEN_RE.sub(
        lambda match: (
            _withhold(match.group(0)) if _is_credential_shaped(match.group(0)) else match.group(0)
        ),
        text,
    )


# ``NAME=value``: a dotenv line, a shell assignment, a query parameter. The name is kept and only
# the value is judged; the token pattern alone read ``SECRET_KEY=django-insecure-`` as one token,
# hid the name and left the value's tail (after its first ``%`` or ``)``) in clear.
_ASSIGNMENT_NAME_RE = re.compile(r"(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]{0,127})=(?=[^\s=])")
_QUERY_VALUE_END_RE = re.compile(r"[&#\s]")
_VALUE_END_RE = re.compile(r"[\s\"'<>]")


def _secret_named_value(name: str, value: str) -> bool:
    """A non-empty value under a secret name that is not already a withheld marker or a plain
    location URL (``TOKEN_URL=https://idp/token``)."""
    if not value or WITHHELD_MARKER_RE.fullmatch(value) or not is_withheld_key(name):
        return False
    return not is_location_value(name, value)


def mask_credential_shaped(text: str) -> str:
    """Withhold every credential-shaped token in ``text`` (one linear scan). In a ``NAME=value``
    assignment the name stays readable and a credential-shaped value is withheld whole, up to the
    end of the value (the next whitespace, or ``&`` in a query string), not only its first run of
    token characters."""
    pieces: list[str] = []
    position = 0
    for match in _ASSIGNMENT_NAME_RE.finditer(text):
        start = match.start()
        if start < position:
            continue
        value_start = match.end()
        query = start > 0 and text[start - 1] in "?&"
        end_match = (_QUERY_VALUE_END_RE if query else _VALUE_END_RE).search(text, value_start)
        value_end = end_match.start() if end_match else len(text)
        value = text[value_start:value_end]
        pieces.append(_mask_shaped_tokens(text[position:start]))
        pieces.append(match.group(1) + "=")
        # A value that is one credential as a whole is withheld whole; otherwise (a URL, a list)
        # each credential-shaped run in it is, as anywhere else. A secret-named assignment
        # (``PASSWORD=hunter2``, ``API_KEY=...``) is withheld whole whatever its shape, so this
        # function is safe on its own and not only after the labelled-value rules.
        whole = ("://" not in value and _is_credential_shaped(value)) or _secret_named_value(
            match.group(1), value)
        pieces.append(_withhold(value) if whole else _mask_shaped_tokens(value))
        position = value_end
    pieces.append(_mask_shaped_tokens(text[position:]))
    return "".join(pieces)


_BARE_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}(?![A-Za-z0-9_-])")
_BARE_BEARER_RE = re.compile(r"(?i)\b((?:bearer|basic|token)\s+)(?!\[withheld:)([A-Za-z0-9._~+/=-]{8,})")


def _bearer_credential(match: re.Match[str]) -> str:
    """A credential after ``Bearer``/``Basic``/``Token``: letters and digits mixed (``Basic
    authentication required`` is prose), or credential-shaped."""
    value = match.group(2)
    if _is_credential_shaped(value) or (
        len(value) >= 12 and any(char.isdigit() for char in value) and any(char.isalpha() for char in value)
    ):
        return match.group(1) + _withhold(value)
    return match.group(0)


def mask_selected_string(text: str) -> str:
    """One value a request selected from a response (a JSON path, a header), masked by its shape
    as well as by what names it: the body masking (labelled values, provider formats, URL
    secrets), then a bare JWT, a ``Bearer``/``Basic``/``Token`` credential, and any
    credential-shaped token. A selected value has no key name of its own to judge it by."""
    text = mask_body_text(text)
    text = _BARE_JWT_RE.sub(lambda match: _withhold(match.group(0)), text)
    text = _BARE_BEARER_RE.sub(_bearer_credential, text)
    return mask_credential_shaped(text)


def mask_selected_value(value: Any) -> Any:
    """``mask_selected_string`` over every string in a selected value; an object's members under
    secret-named keys are withheld whole, as the body masking withholds them."""
    if isinstance(value, str):
        return mask_selected_string(value)
    if isinstance(value, (dict, list, tuple)):
        # The body masking's JSON rules first (secret-named members, ``{"name": "password",
        # "value": ...}`` descriptors), then each string's shape.
        try:
            value = json.loads(mask_json_text(json.dumps(value, ensure_ascii=False)))
        except (TypeError, ValueError):
            return _withhold(json.dumps(value, ensure_ascii=False, default=str))
        return _shape_strings(value)
    return value


def _shape_strings(value: Any) -> Any:
    if isinstance(value, str):
        return mask_selected_string(value)
    if isinstance(value, dict):
        return {key: _shape_strings(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_shape_strings(item) for item in value]
    return value


def mask_string_content(text: str, *, credential_context: bool, depth: int = 0) -> str:
    """Withhold the secrets a string *documents*: labelled values (``Master key: ...``), the
    formats it nests (a config file, markup, a SQL dump, JSON) and, in a credential context,
    every credential-shaped token."""
    text = _mask_nested_text(text, depth)
    text = mask_text_assignments(text)
    if credential_context:
        text = mask_credential_shaped(text)
    return text


# --- JSON, complete or truncated ---------------------------------------------------------------

_JSON_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"?|[{}\[\]:,]|[^\s{}\[\]:,"]+|\s+')
_JSON_LITERALS = frozenset({"true", "false", "null"})


def _string_value(token: str) -> str:
    try:
        decoded = json.loads(token)
    except ValueError:
        decoded = token.strip('"')
    return decoded if isinstance(decoded, str) else str(decoded)


def mask_json_text(text: str, *, _depth: int = 0) -> str:
    """Mask a JSON document's secret values in place, tolerating a truncated document.

    A tolerant tokenizer keeps the original formatting (and works on a body the archive cut
    short, which ``json.loads`` refuses). Values are replaced by ``"***"``; booleans and
    nulls carry nothing and are kept.
    """
    # Frame: [parent index, key in parent, descriptor names a secret, credential context]
    frames: list[list[Any]] = []
    stack: list[int] = []
    keys: dict[int, str | None] = {}
    expecting_key: dict[int, bool] = {}
    values: list[tuple[int, int, int, str | None]] = []
    for match in _JSON_TOKEN_RE.finditer(text):
        token = match.group(0)
        top = stack[-1] if stack else None
        is_object = top is not None and expecting_key.get(top) is not None
        if token in ("{", "["):
            key_in_parent = keys.get(top) if top is not None else None
            context = top is not None and (
                frames[top][3] or _opens_credential_context(key_in_parent)
            )
            frames.append([top, key_in_parent, False, context, token == "["])
            index = len(frames) - 1
            stack.append(index)
            keys[index] = None
            if token == "{":
                expecting_key[index] = True
        elif token in ("}", "]"):
            if stack:
                stack.pop()
        elif token == ":":
            if is_object:
                expecting_key[top] = False
        elif token == ",":
            if is_object:
                expecting_key[top] = True
                keys[top] = None
        elif token[0].isspace():
            continue
        elif is_object and expecting_key.get(top):
            keys[top] = _string_value(token) if token.startswith('"') else token
        elif top is not None:
            key = keys.get(top)
            if token.startswith('"'):
                if (
                    is_object and key is not None and key.lower() in _DESCRIPTOR_NAME_KEYS
                    and is_withheld_key(_string_value(token))
                ):
                    frames[top][2] = True
            elif token in _JSON_LITERALS:
                continue
            values.append((match.start(), match.end(), top, key))
    if not values:
        return text

    inherited: dict[int, bool] = {}

    def withheld_in(frame: int, key: str | None) -> bool:
        return key is not None and (
            is_withheld_key(key)
            or (frames[frame][2] and key.lower() not in _STRUCTURAL_KEYS)
        )

    def frame_withheld(frame: int) -> bool:
        chain: list[int] = []
        current: int | None = frame
        result = False
        while current is not None and current not in inherited:
            chain.append(current)
            parent, key_in_parent = frames[current][0], frames[current][1]
            if parent is not None and withheld_in(parent, key_in_parent):
                result = True
                break
            current = parent
        else:
            result = inherited.get(current, False) if current is not None else False
        for item in chain:
            inherited[item] = result
        return result

    pieces: list[str] = []
    cursor = 0
    # ``["smtp_password", "..."]``: a row of a settings table, a secret name then its value.
    named_next: set[int] = set()
    for start, end, frame, key in values:
        parent = frames[frame][0]
        if frames[frame][4] and parent is not None and frames[parent][4] and text[start] == '"':
            if frame in named_next:
                named_next.discard(frame)
                pieces.append(text[cursor:start])
                pieces.append(_withhold_json(_string_value(text[start:end])))
                cursor = end
                continue
            if _names_row_secret(_string_value(text[start:end])):
                named_next.add(frame)
        if withheld_in(frame, key) or (frame_withheld(frame) and not (
                text[start] == '"' and _describing_value(key, _string_value(text[start:end])))):
            if text[start] == '"' and is_location_value(key, _string_value(text[start:end])):
                continue
            replacement = _withhold_json(_string_value(text[start:end]))
        elif text[start] == '"':
            # Prose and examples inside a string: a key walk never reads them.
            decoded = _string_value(text[start:end])
            lowered = (key or "").lower()
            masked = mask_string_content(decoded, depth=_depth, credential_context=(
                lowered not in _CONTEXT_NAME_KEYS
                and (frames[frame][3] or frames[frame][2] or _opens_credential_context(key))
            ))
            if masked == decoded:
                continue
            replacement = json.dumps(masked, ensure_ascii=False)
        else:
            continue
        pieces.append(text[cursor:start])
        pieces.append(replacement)
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


# --- YAML and other line-oriented text ---------------------------------------------------------

_YAML_KEY_RE = re.compile(r"""^(["']?)([^\s"':#{}\[\],][^"':#{}\[\]]{0,199}?)\1[ \t]*:(?:[ \t]+(.*))?$""")


# An unquoted "key" holding these is a statement or an expression (``const k = a ? b``), not a
# YAML key.
_CODE_KEY_RE = re.compile(r"[=;()`?]|&&|\|\||^(?:const|let|var|return|case|default|//)\b")


def _yaml_line(line: str) -> tuple[int, bool, str | None, str | None, int]:
    """``(content indent, list item, key, value, value offset)`` of one line."""
    stripped = line.lstrip(" ")
    indent = len(line) - len(stripped)
    dash = re.match(r"-[ \t]+", stripped)
    if dash:
        indent += dash.end()
        stripped = stripped[dash.end():]
    offset = len(line) - len(stripped)
    match = _YAML_KEY_RE.match(stripped.rstrip())
    if match is None or (not match.group(1) and _CODE_KEY_RE.search(match.group(2))):
        return indent, bool(dash), None, stripped.rstrip() or None, offset
    value = match.group(3)
    value_offset = offset + match.start(3) if value is not None else len(line)
    return indent, bool(dash), match.group(2).strip(), (value or "").strip() or None, value_offset


def _scalar(text: str) -> tuple[int, int, str, str]:
    """``(start, end, raw value, quote)`` of a YAML scalar: a quoted string decoded by YAML's rules
    (double-quoted escapes, ``''`` in single quotes), or an unquoted value without its trailing
    comment."""
    leading = len(text) - len(text.lstrip())
    body = text[leading:]
    if body[:1] in {'"', "'"}:
        quote = body[0]
        index = 1
        pieces: list[str] = []
        while index < len(body):
            char = body[index]
            if quote == '"' and char == "\\" and index + 1 < len(body):
                pieces.append(body[index:index + 2])  # decoded below, with the whole content
                index += 2
                continue
            if char == quote:
                if quote == "'" and body[index + 1:index + 2] == "'":
                    pieces.append("'")
                    index += 2
                    continue
                return leading + 1, leading + index, _quoted_content(pieces, quote), quote
            pieces.append(char)
            index += 1
        return leading + 1, len(text), _quoted_content(pieces, quote), quote
    comment = re.search(r"[ \t]+[#;]", body)
    value = (body[:comment.start()] if comment else body).rstrip()
    return leading, leading + len(value), value, ""


def _quoted_content(pieces: list[str], quote: str) -> str:
    content = "".join(pieces)
    return unescape_yaml_double(content) if quote == '"' else content


# A JSON literal, or a container that only opens (or is empty) on this line: its members are
# masked on their own lines, and replacing the bracket would only break the structure.
_JSON_LITERAL_VALUE_RE = re.compile(r"(?:true|false|null|[\[{]|\[[ \t]*\]|\{[ \t]*\})[ \t]*,?[ \t]*")


def _json_member_value(line: str, offset: int, raw: str) -> tuple[str, bool]:
    """``(value, quoted key)``: an unquoted value of a ``"key": value,`` line (a JSON member read
    as YAML) loses its trailing comma, and must be written back as a JSON string."""
    quoted_key = line[:offset].rstrip().rstrip(":").rstrip().endswith('"')
    if quoted_key:
        raw = raw.rstrip().rstrip(",").rstrip()
    return raw, quoted_key


def _masked_line(line: str, offset: int, key: str | None = None) -> str:
    start, end, raw, quote = _scalar(line[offset:])
    if key is not None and normalized_key_name(key) in _COOKIE_LABELS and ";" in raw:
        raw = raw.split(";", 1)[0].rstrip()  # Set-Cookie: the cookie, not its attributes
        end = start + len(raw)
    if not quote and _JSON_LITERAL_VALUE_RE.fullmatch(raw):
        return line  # ``true``/``false``/``null`` or a bare ``[``/``{`` hold nothing
    quoted_key = False
    if not quote:
        raw, quoted_key = _json_member_value(line, offset, raw)
        end = start + len(raw)
    if not raw:
        return line
    replacement = json.dumps(_withhold(raw), ensure_ascii=False) if quoted_key else _withhold(raw)
    return line[:offset + start] + replacement + line[offset + end:]


# A descriptor names its value (``api_key``, ``X-API-Key``); an expression (``key: props &&
# normalizeKey(props),`` in a script) names nothing, and once withheld its whole object.
_EXPRESSION_RE = re.compile(r"[();`{}]|&&|\|\||[ \t][=!]==?[ \t]")


def _is_secret_descriptor(key: str | None, value: str | None) -> bool:
    return (
        key is not None and key.lower() in _DESCRIPTOR_NAME_KEYS and value is not None
        and not _EXPRESSION_RE.search(value) and is_withheld_key(value.strip("\"'"))
    )


def _descriptor_items(
    lines: list[str], parsed: list[tuple[int, bool, str | None, str | None, int]],
) -> list[tuple[int, int]]:
    """The merged line ranges ``[start, end)`` of every item that holds a secret descriptor.

    A descriptor at indent ``I`` owns its item: from its list dash (or the line after the last
    line shallower than it) to the next line shallower than it or the next list dash at its own
    level, blank lines ignored. Walking that item once per descriptor is quadratic when an item
    repeats its descriptor (``name: api_key`` four thousand times took three seconds; external
    release audit, 2026-10-09), so each boundary comes from one sweep over the lines instead.

    A line ``j`` bounds an item at indent ``I`` exactly when ``limit(j) <= I``, where
    ``limit(j)`` is the line's indent for a list item and one more than it otherwise. Each sweep
    keeps only the passed lines that no nearer line dominates (their limits rise toward the
    nearest), so the nearest bounding line is a binary search away; the ranges are merged with
    a difference array. The result is the same set of lines the per-descriptor walk visited.
    """
    count = len(lines)
    owners = [
        index for index, (_indent, _item, key, value, _offset) in enumerate(parsed)
        if _is_secret_descriptor(key, value)
    ]
    if not owners:
        return []
    blank = [not line.strip() for line in lines]
    limits = [indent + (0 if item else 1) for indent, item, _key, _value, _offset in parsed]
    wanted = set(owners)

    def nearest_bounds(order: range) -> dict[int, int | None]:
        stack_limits: list[int] = []  # strictly increasing from farthest to nearest
        stack_lines: list[int] = []
        found: dict[int, int | None] = {}
        for index in order:
            if index in wanted:
                # Entries with limit <= I form the bottom of the stack; the nearest is its top.
                position = bisect.bisect_right(stack_limits, parsed[index][0])
                found[index] = stack_lines[position - 1] if position else None
            if blank[index]:
                continue
            while stack_limits and stack_limits[-1] >= limits[index]:
                stack_limits.pop()
                stack_lines.pop()
            stack_limits.append(limits[index])
            stack_lines.append(index)
        return found

    after = nearest_bounds(range(count - 1, -1, -1))
    before = nearest_bounds(range(count))
    depth = [0] * (count + 1)
    for index in owners:
        indent, item = parsed[index][0], parsed[index][1]
        start = index
        if not item:
            previous = before[index]
            if previous is None:
                start = 0
            elif parsed[previous][1] and parsed[previous][0] == indent:
                start = previous  # the item's own list dash belongs to it
            else:
                start = previous + 1
        end = after[index]
        depth[start] += 1
        depth[count if end is None else end] -= 1
    ranges: list[tuple[int, int]] = []
    running = 0
    opened: int | None = None
    for index in range(count + 1):
        running += depth[index]
        if running and opened is None:
            opened = index
        elif not running and opened is not None:
            ranges.append((opened, index))
            opened = None
    return ranges


def mask_yaml_text(text: str) -> str:
    """Withhold YAML values under a secret-named key and beside a secret-named descriptor."""
    lines = text.split("\n")
    parsed = [_yaml_line(line) for line in lines]
    masked = [False] * len(lines)
    script = script_spans(text)
    starts = list(itertools.accumulate((len(line) + 1 for line in lines), initial=0)) if script else []

    # Every line below a secret-named key with no inline value (a mapping, a list or a block
    # scalar) is withheld until the indentation returns to that key's level.
    scope: int | None = None
    for index, (indent, item, key, value, _offset) in enumerate(parsed):
        if not lines[index].strip():
            continue
        if scope is not None:
            # A list item's content indent includes its dash, so ``key:\n- value`` is deeper.
            if indent > scope:
                masked[index] = value is not None and not _describing_value(key, _scalar(value)[2])
                continue
            scope = None
        if key is not None and is_withheld_key(key):
            if value is None or value in {"|", ">", "|-", ">-", "|+", ">+"}:
                scope = indent
            elif not (script and in_script(script, starts[index]) and code_reference(
                    value, "\n".join(lines[index + 1:index + 3]))):
                # ``token: options.token,`` in a script
                masked[index] = True

    # A descriptor (``- name: api_key``) whose name is secret: every non-structural value in
    # the same item, at any depth, is withheld.
    for start, end in _descriptor_items(lines, parsed):
        for position in range(start, end):
            other_key, other_value = parsed[position][2], parsed[position][3]
            if other_value is None or not lines[position].strip():
                continue
            if other_key is None or other_key.lower() not in _STRUCTURAL_KEYS:
                masked[position] = True

    # Inside an OpenAPI credential context, a credential-shaped token in any value is withheld.
    shaped: dict[int, str] = {}
    context: int | None = None
    for index, (indent, item, key, value, offset) in enumerate(parsed):
        if not lines[index].strip() or masked[index]:
            continue
        if context is not None and indent <= context:
            context = None
        opens = key is not None and _opens_credential_context(key)
        if value is not None and (context is not None or opens) and (
            key is None or key.lower() not in _CONTEXT_NAME_KEYS
        ):
            rewritten = mask_credential_shaped(lines[index][offset:])
            if rewritten != lines[index][offset:]:
                shaped[index] = lines[index][:offset] + rewritten
        if context is None and opens and value is None:
            context = indent

    if not any(masked) and not shaped:
        return text
    return "\n".join(
        _masked_line(line, parsed[index][4], parsed[index][2])
        if masked[index] and not is_location_value(parsed[index][2], parsed[index][3])
        else shaped.get(index, line)
        for index, line in enumerate(lines)
    )


# --- HTML form fields and meta tags ------------------------------------------------------------

_HTML_TAG_RE = re.compile(r"(?i)<(?:input|meta|param|option|textarea)\b([^<>]{0,4096})>")
_HTML_ATTRIBUTE_RE = re.compile(
    r"""([A-Za-z_:][\w:.\-]{0,63})[ \t\r\n]*=[ \t\r\n]*("[^"]{0,4096}"|'[^']{0,4096}'|[^\s"'=<>`]{1,4096})"""
)
_HTML_NAME_ATTRIBUTES = frozenset({"name", "id", "property", "itemprop", "data-name"})
_HTML_VALUE_ATTRIBUTES = frozenset({"value", "content"})


_INPUT_OPEN_RE = re.compile(r"(?i)<input(?=[\s/>])")
_INPUT_ATTRIBUTE_RE = re.compile(
    r"""[\s/]*([^\s"'<>/=]+)(?:[ \t\r\n]*=[ \t\r\n]*("[^"]*"|'[^']*'|[^\s"'=<>`]+))?""")
_CLOSED_QUOTE_RES = {quote: re.compile(quote + "[^" + quote + "]*" + quote) for quote in "\"'"}
# How far one input tag is read before it is judged cut (and a password one withheld to there).
_MAX_INPUT_TAG_CHARS = 65_536


# An ``<input type="password" value="...">`` written inside a string: its brackets and quotes
# escaped for JavaScript (``\"``, ``\u0022``, ``\x22``) or HTML (``&quot;``, ``&lt;``).
_ESCAPED_OPEN_RE = re.compile(r"(?i)(?:<|&lt;|\\u003c|\\x3c)input\b")
_ESCAPED_CLOSE_RE = re.compile(r"(?i)&gt;|\\u003e|\\x3e|>")
_ESCAPED_QUOTE = r"(?:\\\\?[\"']|&quot;|&#0*3[49];|&#x0*2[27];|&apos;|\\u0022|\\u0027|\\x22|\\x27)"
_ESCAPED_TYPE_RE = re.compile(r"(?i)\btype\s*=\s*" + _ESCAPED_QUOTE + r"?\s*password\s*" + _ESCAPED_QUOTE + r"?")
_ESCAPED_VALUE_RE = re.compile(
    r"(?i)(\bvalue\s*=\s*)(" + _ESCAPED_QUOTE + r")(.*?)(\2)", re.S)
_MAX_ESCAPED_TAG_CHARS = 4_096


def _mask_escaped_password_inputs(text: str) -> str:
    """Withhold the value of a password input written escaped inside a string (above). Each
    escaped tag is read once, up to its escaped ``>`` within ``_MAX_ESCAPED_TAG_CHARS``."""
    lowered = text.lower()
    if "password" not in lowered or not any(mark in lowered for mark in ("&lt;", "\\u003c", "\\x3c", '\\"', "&quot;")):
        return text
    pieces: list[str] = []
    cursor = 0
    for opening in _ESCAPED_OPEN_RE.finditer(text):
        if opening.start() < cursor:
            continue
        closing = _ESCAPED_CLOSE_RE.search(text, opening.end(), opening.end() + _MAX_ESCAPED_TAG_CHARS)
        end = closing.start() if closing else min(len(text), opening.end() + _MAX_ESCAPED_TAG_CHARS)
        if not _ESCAPED_TYPE_RE.search(text, opening.end(), end):
            continue
        for value in _ESCAPED_VALUE_RE.finditer(text, opening.end(), end):
            inner = value.group(3)
            if not inner or inner == MASK or WITHHELD_MARKER_RE.fullmatch(inner):
                continue
            pieces.extend((text[cursor:value.start(3)], _withhold(html.unescape(inner))))
            cursor = value.end(3)
        cursor = max(cursor, opening.start())
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def _mask_password_inputs(text: str) -> str:
    """Withhold the value of every ``<input type="password">``: quote-aware, so a quoted value
    holding ``>`` or a tag longer than the attribute reader's bound is read whole. A password
    input whose tag does not close within ``_MAX_INPUT_TAG_CHARS`` is withheld from its value to
    there. Linear: each tag is read once, from its ``<input`` to its own ``>``."""
    if "<" not in text or "input" not in text.lower():
        return text
    pieces: list[str] = []
    cursor = scanned = 0
    for opening in _INPUT_OPEN_RE.finditer(text):
        if opening.start() < max(cursor, scanned):
            continue  # inside a tag already read
        position, limit = opening.end(), min(len(text), opening.end() + _MAX_INPUT_TAG_CHARS)
        attributes: list[re.Match[str]] = []
        closed = None
        while position < limit:
            if text[position] == ">":
                closed = position
                break
            if text[position] in "\"'" and not _CLOSED_QUOTE_RES[text[position]].match(text, position, limit):
                break  # an unterminated quote runs past the tag: read as cut
            item = _INPUT_ATTRIBUTE_RE.match(text, position, limit)
            if item is None or item.end() == position:
                position += 1
                continue
            attributes.append(item)
            position = item.end()
        scanned = closed if closed is not None else limit
        password = any(
            item.group(1).lower() == "type" and item.group(2) is not None
            and html.unescape(item.group(2).strip("\"'")).strip().lower() == "password"
            for item in attributes
        )
        if not password:
            continue
        end = closed if closed is not None else limit
        if closed is None:
            # Cut, or a tag that never closes (an unterminated quote): nothing after its first
            # ``value`` (or, with none read, after ``<input``) is shown.
            first_value = next((item.start(1) for item in attributes if item.group(1).lower() == "value"),
                               opening.end())
            pieces.append(text[cursor:first_value] + MASK)
            cursor = end
            continue
        for item in attributes:
            if item.group(1).lower() != "value" or item.group(2) is None:
                continue
            raw = item.group(2)
            quote = raw[0] if raw[0] in "\"'" else ""
            inner = raw[1:-1] if quote and len(raw) > 1 and raw.endswith(quote) else raw.lstrip("\"'")
            if not inner or inner == MASK or WITHHELD_MARKER_RE.fullmatch(inner):
                continue
            pieces.append(text[cursor:item.start(2)])
            pieces.append(f"{quote or chr(34)}{_withhold(html.unescape(inner))}{quote or chr(34)}")
            cursor = item.end(2)
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def mask_html_fields(text: str) -> str:
    """Withhold the value of an HTML field or meta tag whose name is secret (a CSRF token,
    an API key in a hidden input), and of every password input."""
    def tag(match: re.Match[str]) -> str:
        body = match.group(1)
        attributes = list(_HTML_ATTRIBUTE_RE.finditer(body))
        names = [
            item.group(2).strip("\"'") for item in attributes
            if item.group(1).lower() in _HTML_NAME_ATTRIBUTES
        ]
        # A password input's value is a password whatever the field is named (``name="p"``, no
        # name, ``value`` before ``type``).
        password_input = match.group(0)[1:6].lower() == "input" and any(
            item.group(1).lower() == "type"
            and html.unescape(item.group(2).strip("\"'")).strip().lower() == "password"
            for item in attributes
        )
        if not password_input and not any(is_withheld_key(name) for name in names):
            return match.group(0)
        if not password_input and _planner_form_token(match.group(0)[1:].split(None, 1)[0].rstrip(">/"), names):
            return match.group(0)
        pieces: list[str] = []
        cursor = 0
        for item in attributes:
            if item.group(1).lower() not in _HTML_VALUE_ATTRIBUTES:
                continue
            quote = item.group(2)[0] if item.group(2)[0] in "\"'" else '"'
            pieces.append(body[cursor:item.start(2)])
            pieces.append(f"{quote}{_withhold(html.unescape(item.group(2).strip(chr(34) + chr(39))))}{quote}")
            cursor = item.end(2)
        pieces.append(body[cursor:])
        start = match.start(1) - match.start(0)
        return match.group(0)[:start] + "".join(pieces) + match.group(0)[start + len(body):]

    return _HTML_TAG_RE.sub(tag, _mask_escaped_password_inputs(_mask_password_inputs(text)))


# --- JSON fragments embedded in text (inline scripts, logs) ------------------------------------

_EMBEDDED_OBJECT_RE = re.compile(r"""["']([A-Za-z_$][\w$.\-]{0,199})["'][ \t]*:[ \t]*([{\[])""")
_EMBEDDED_LITERAL_RE = re.compile(r'"(?:[^"\\\n]|\\.){0,4096}"|\'(?:[^\'\\\n]|\\.){0,4096}\'|[{}\[\]]|-?\d[\w.+\-]{0,64}')
_EMBEDDED_SCAN_CHARS = 65_536
_KEY_SUFFIX_RE = re.compile(r"[ \t]*:")


def mask_embedded_objects(text: str) -> str:
    """Withhold every literal inside an object or array that a secret-named key opens."""
    pieces: list[str] = []
    cursor = 0
    for opener in _EMBEDDED_OBJECT_RE.finditer(text):
        if opener.start() < cursor or not is_withheld_key(opener.group(1)):
            continue
        depth = 0
        stop = min(len(text), opener.end(2) - 1 + _EMBEDDED_SCAN_CHARS)
        end = stop
        position = opener.end(2) - 1
        pieces.append(text[cursor:position])
        cursor = position
        for literal in _EMBEDDED_LITERAL_RE.finditer(text, position, stop):
            token = literal.group(0)
            if token in "{[" and len(token) == 1:
                depth += 1
                continue
            if token in "}]" and len(token) == 1:
                depth -= 1
                if depth <= 0:
                    end = literal.end()
                    break
                continue
            if token[0] in "\"'" and _KEY_SUFFIX_RE.match(text, literal.end()):
                continue  # a key names a field; only values are withheld
            pieces.append(text[cursor:literal.start()])
            pieces.append(f'"{_withhold(unescape_js(token[1:-1]) if token[0] in chr(34) + chr(39) else token)}"')
            cursor = literal.end()
        pieces.append(text[cursor:end])
        cursor = end
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


# --- ``key = value`` / ``key: value`` / ``"key": "value"`` in any text --------------------------

# The look-behind starts a key only at a word boundary and every repetition is bounded, so the
# scan is linear. A key may be a prose label of up to three words (``Master key: ...``); the
# words are separated by spaces or tabs only, so a label never spans lines. A value that opens
# an object or array is left to the embedded-object pass.
_TEXT_ASSIGNMENT_RE = re.compile(
    # ``<`` too: in ``<add key="ApiKey" ...>`` the tag name is not the first word of a label.
    # ``=`` too: in ``<input type=password name=...>`` the first word is the value of the pair
    # before (``type=password``), and ``password name`` read as a secret label withheld the
    # field's name.
    r"(?<![A-Za-z0-9_.\-<=])((?:[A-Za-z][A-Za-z0-9_\-]{0,40}[ \t]){0,2}[A-Za-z_][A-Za-z0-9_.\-]{0,80})"
    # ``=>``: PHP arrays and ``php -i`` output (``DB_PASSWORD => ...``).
    r"([\"']?[ \t]*(?:=>|[:=])[ \t]*[\"']?)"
    # The value is only looked at, not consumed, so a value that itself starts a label
    # (``description: 'Signing key: ...'``) is scanned again as one. Inline, a value ends at
    # ``&``, a quote or markup; the second form (a value that starts with ``&`` or a quote) is
    # taken only at the start of a line or after ``;``, where the value runs on past them.
    r"(?=([^\s,;\"'<>&{`][^\r\n\"'<>&`]{0,511}|[\"'&`][^\r\n]{0,511}))"
)
# The characters that end an inline value; a value starting with one is a line value only.
_INLINE_VALUE_STOPS = frozenset("\"'<>&`")
# The longest line value withheld as one (a value on a longer line is cut here).
_LINE_VALUE_CHARS = 4096
# The look-ahead's span (1 + 511); an inline value that fills it is read on, to the same end.
_INLINE_LOOK_CHARS = 512
_INLINE_VALUE_RE = re.compile(r"[^\s\"'<>&`]*")
# A ``;``-separated pair's value: to the next ``;``, the line end, a quote or markup.
_LISTED_VALUE_RE = re.compile(r"(?:[^;\r\n\"'<>`]|[\"'](?![ \t,}\]>/]|$))*", re.MULTILINE)
# What may follow the closing quote of a quoted ``;``-separated value: the next pair, the end of
# the line or of an enclosing string. Anything else (``Password="a"b;``) means the quote was part
# of an unquoted value, which then runs to the next ``;``.
_LISTED_CLOSE_RE = re.compile(r"[ \t]*(?:;|\r?\n|$|[\"',}\]>])")


def _after_list_separator(text: str, position: int) -> bool:
    """Whether ``position`` starts a pair of a ``;``-separated list (``Server=s; Password=...``):
    only blanks, at most a few, stand between it and a ``;``."""
    cursor = position - 1
    while cursor >= 0 and position - cursor <= 8 and text[cursor] in " \t":
        cursor -= 1
    return cursor >= 0 and text[cursor] == ";"


# A quoted ``;``-separated value (``Password='a;b''c'``): a doubled quote is one quote.
_LISTED_QUOTED = {
    '"': re.compile(r'(?:[^"\r\n]|""){0,4096}(?=")'),
    "'": re.compile(r"(?:[^'\r\n]|''){0,4096}(?=')"),
}
# Blanks, a YAML list marker (``- DB_PASSWORD=...`` in a compose ``environment:`` list) and
# ``export``/``set`` may precede a line's assignment.
_LINE_HEAD_RE = re.compile(r"[ \t]*(?:-[ \t]+)?(?:(?:export|set)[ \t]+)?")
_LINE_HEAD_LOOKBACK = 256


def _at_line_start(text: str, position: int) -> bool:
    """Whether only blanks (a list marker, ``export``) precede ``position`` on its line; a bounded
    look-back."""
    window_start = max(0, position - _LINE_HEAD_LOOKBACK)
    prefix = text[window_start:position]
    newline = prefix.rfind("\n")
    if newline < 0 and window_start > 0:
        return False
    return bool(_LINE_HEAD_RE.fullmatch(prefix[newline + 1:]))
_COOKIE_LABELS = frozenset({"cookie", "set_cookie"})
# ``Bearer <token>``: an authorization scheme and its credential are one value.
_AUTH_SCHEME_RE = re.compile(r"(?i)(?:bearer|basic|digest|token|negotiate|apikey)[ \t]+[^\s,;]+")
# The tail an unquoted value ends with that is not part of it: an inline comment, a list or
# statement separator, trailing blanks.


def _trimmed_value(value: str, *, brackets: bool = True) -> str:
    """An unquoted value runs to the end of its line (a password may hold ``;`` or spaces), less
    a trailing comment or separator."""
    if WITHHELD_MARKER_RE.match(value):
        return ""
    comment = re.search(r"(?:[ \t]+[#;]|[ \t]+//)", value)
    trimmed = value[:comment.start()] if comment else value
    # Trailing separators, and a closing bracket only when the value did not open it.
    while trimmed:
        last = trimmed[-1]
        if last in ";, \t\r\n":
            trimmed = trimmed[:-1]
        elif brackets and last in ")]}" and trimmed.count({")": "(", "]": "[", "}": "{"}[last]) < trimmed.count(last):
            trimmed = trimmed[:-1]
        else:
            break
    return trimmed


# A quoted line value: up to its closing quote, escapes honoured (``\"`` does not end it), on a
# later line when it runs on past its own (a dotenv ``KEY="first\nsecond"``), bounded.
_MULTILINE_QUOTED = {
    '"': re.compile(r'(?:\\.|[^\\"]){0,%d}(?=")' % _LINE_VALUE_CHARS, re.DOTALL),
    "'": re.compile(r"(?:\\.|[^\\']){0,%d}(?=')" % _LINE_VALUE_CHARS, re.DOTALL),
}
_LINE_QUOTED = {
    '"': re.compile(r'(?:\\.|[^\\"\r\n])*(?=")'),
    "'": re.compile(r"(?:\\.|[^\\'\r\n])*(?=')"),
}
# What may follow the closing quote of a value that spans lines: the end of its line.
_QUOTE_CLOSES_LINE_RE = re.compile(r"[ \t]*(?:#[^\r\n]*)?(?:\r?\n|$)")


def _line_value(text: str, start: int, separator: str) -> tuple[str, str | None]:
    """The value of an assignment at the start of a line (``.env``, ``.ini``, shell): the rest
    of the line, so a ``&``, ``=``, quote or ``<`` inside a password never leaves a tail behind.
    After an opening quote the value ends at its closing quote (an escaped one does not end it),
    on a later line when that quote ends its line; then the second item is the quote (the value
    is exact, not trimmed). A line value is not cut at any length."""
    end = text.find("\n", start)
    value = text[start:end if end >= 0 else len(text)].rstrip("\r")
    quote = separator.rstrip()[-1:]
    if quote in {'"', "'"}:
        quoted = _LINE_QUOTED[quote].match(text, start)
        if quoted is not None and start + len(quoted.group(0)) < len(text) \
                and text[start + len(quoted.group(0))] == quote:
            return quoted.group(0), quote
        # Unclosed on its line: a dotenv value spanning lines, only when its closing quote ends a
        # line (so a stray quote never swallows the markup that follows it).
        spanning = _MULTILINE_QUOTED[quote].match(text, start)
        if spanning is not None:
            close = start + len(spanning.group(0))
            if close < len(text) and _QUOTE_CLOSES_LINE_RE.match(text, close + 1):
                return spanning.group(0), quote
    return value, None


# ``php -i`` names: an environment variable (``DB_PASSWORD``) or a dotted directive
# (``mysqli.default_pw``); a JS arrow parameter is neither.
_PHP_INFO_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{0,80}|[A-Za-z_][\w]*(?:\.[\w]+)+")
# A value that reads as code (a variable, a call, a member access, a closure), not as a setting.
_CODE_VALUE_RE = re.compile(r"\$|\(|function\b|fn\b|[A-Za-z_$][\w$]*[ \t]*[(.\[]")


def _php_info_pair(name: str, separator: str, value: str, line_start: bool) -> bool:
    """``DB_PASSWORD => value`` as ``php -i`` prints it: at a line start, an unquoted env-style or
    dotted directive name, and a value that does not read as code."""
    return (
        line_start and not separator.lstrip().startswith(("'", '"'))
        and bool(_PHP_INFO_NAME_RE.fullmatch(name.strip())) and not _CODE_VALUE_RE.match(value)
    )


# ``php -i`` prints each variable again under its superglobal: ``$_SERVER['DB_PASSWORD'] => value``.
_PHP_INFO_SUPERGLOBAL_RE = re.compile(
    r"(?m)^([ \t]*\$_(?:SERVER|ENV|GET|POST|COOKIE|REQUEST)\[['\"]([^'\"\]\r\n]{1,120})['\"]\][ \t]*=>[ \t]*)"
    r"([^\r\n]*)")


def mask_php_info_superglobals(text: str) -> str:
    """Withhold the value of a secret-named ``$_SERVER['NAME'] => value`` line."""
    def replace(match: re.Match[str]) -> str:
        value = match.group(3).rstrip()
        if (not value or not is_withheld_key(match.group(2)) or WITHHELD_MARKER_RE.fullmatch(value)
                or value == MASK or is_location_value(match.group(2), value)):
            return match.group(0)
        return match.group(1) + _withhold(value) + match.group(3)[len(value):]

    return _PHP_INFO_SUPERGLOBAL_RE.sub(replace, text)


# A script (a JavaScript window, a page's inline script) shows several of these. In one, an
# unquoted value is an expression: ``nonce: options && options.nonce``, ``tokenCache =
# createCache()``. A literal secret in a script is a quoted string, which the quoted passes
# withhold; reading the expression as the value withheld words such as ``options`` and, once
# sealed, every later echo of them in the Hunt.
# (One optional name between ``function`` and ``(``: two adjacent blank runs around an optional
# name rescanned every split of a long run of blanks, quadratic in a body the target writes.)
_SCRIPT_HINT_RE = re.compile(
    r"\bfunction\b[ \t]*(?:[\w$]+[ \t]*)?\(|=>|\b(?:const|let|var)[ \t]+[\w${\[]|\breturn\b|!==|===")
_SCRIPT_HINTS = 3
# A variable, a member chain or the head of a call or an index: ``options``, ``a.b.c(``, ``x[``.
_CODE_REFERENCE_RE = re.compile(r"[A-Za-z_$][\w$]{0,63}(?:\??\.[A-Za-z_$][\w$]{0,63}){0,8}")
# What may follow a reference in an expression: a call, an index, an operator, the expression's
# end (a window's end may cut a chain at its dot). ``options && ...``, ``createCache(),``,
# ``tokens[ i ]``, ``key;``.
_CODE_CONTINUES_RE = re.compile(r"[ \t]*(?:[(\[,;)}\].]|&&|\|\||\?|[=!]==?|[-+*/%<]|$)")


def reads_as_script(text: str) -> bool:
    """Whether ``text`` is (or holds) a script: a few keywords and operators only code uses."""
    count = 0
    for _match in _SCRIPT_HINT_RE.finditer(text):
        count += 1
        if count >= _SCRIPT_HINTS:
            return True
    return False


_SCRIPT_TAG_RE = re.compile(r"<(/?)script\b[^>]{0,2048}>", re.I)
# ``DB_PASSWORD=Winter2024`` at a line's start: a settings line, in a script or out of one.
_ENV_LABEL_RE = re.compile(r"[A-Z][A-Z0-9_]*")


def script_spans(text: str) -> list[tuple[int, int]]:
    """Where in ``text`` an unquoted value is an expression: the spans that are script.

    A body with no ``script`` tag is one script when it reads as one (a JavaScript file, a
    window into one). A body with tags is script only inside them: a page's ``<pre>`` of settings
    beside an inline script is not code, and reading it as code showed ``DB_PASSWORD=...``
    whenever the page also carried a script. A window may open inside a script (a closing tag
    with no opening one) or end inside one.
    """
    if not reads_as_script(text):
        return []
    spans: list[tuple[int, int]] = []
    opened: int | None = None
    seen = False
    for tag in _SCRIPT_TAG_RE.finditer(text):
        closing = bool(tag.group(1))
        if closing and opened is None and not seen:
            spans.append((0, tag.start()))
        elif closing and opened is not None:
            spans.append((opened, tag.start()))
            opened = None
        elif not closing and opened is None:
            opened = tag.end()
        seen = True
    if not seen:
        return [(0, len(text))]
    if opened is not None:
        spans.append((opened, len(text)))
    return spans


def in_script(spans: list[tuple[int, int]], position: int) -> bool:
    return any(start <= position < end for start, end in spans)


# An expression that opens with no name: a comparison read as an assignment (``key === x``
# matched ``key =``), an arrow function, ``function``, ``new``, a negation.
# (The value a label scan looks at stops before ``>``: ``(key) =>`` is seen as ``(key) =``.)
_CODE_OPENS_RE = re.compile(
    r"=|(?:async[ \t]+)?\([\w$, \t{}\[\]]*\)[ \t]*=(?:>|$)|(?:async[ \t]+)?function\b|new[ \t]|typeof\b|!")


# What may come after a lone name that ends its value, in code: the end of the object or call it
# is the last member of, the next member, the statement's end, or an operator (``password: pass
# }``, ``token: t,``, ``secret: s && ...`` whose ``&`` ended the value).
_CODE_FOLLOWS_RE = re.compile(r"\s*[})\],;&|?=!+\-*/%<>.(\[]")


def code_reference(value: str, following: str = "") -> bool:
    """Whether an unquoted value in a script is an expression (a variable, a member, a call, an
    index, a comparison or a function), not a literal. A credential-shaped or JWT-shaped token
    never counts as one.

    A lone name that ends its value (``Password: hunter2``) is a reference only when what
    ``following`` the value holds continues code (``}``, ``,``, ``;``, an operator): a name on a
    line of its own followed by another label or a word, or by nothing but the body's last line
    end, is a value written as text. A value the window cuts (nothing at all follows) is read as
    before, a reference: the cut hides what came next."""
    if _CODE_OPENS_RE.match(value):
        return True
    match = _CODE_REFERENCE_RE.match(value)
    if match is None or not _CODE_CONTINUES_RE.match(value, match.end()):
        return False
    head = match.group(0)
    if "." not in head and not value[match.end():].strip() and following \
            and not _CODE_FOLLOWS_RE.match(following):
        return False
    return not (_BARE_JWT_RE.match(head) or any(
        _is_credential_shaped(part) for part in re.split(r"\??\.", head) if len(part) >= 16))


def mask_text_assignments(text: str) -> str:
    """Withhold the value of every secret-named assignment or labelled value in free text."""
    pieces: list[str] = []
    cursor = 0
    script = script_spans(text)
    for match in _TEXT_ASSIGNMENT_RE.finditer(text):
        # ``Master key`` reads as ``master_key``; a lone neutral ``key`` stays a name.
        label = re.sub(r"[ \t]+", "_", match.group(1))
        if match.start(3) < cursor or not is_withheld_key(label):
            continue
        value = match.group(3)
        if value.startswith("[") and value[1:2] in {"", '"', "'", "{", "[", "]"}:
            continue  # an embedded array: the embedded-object pass owns it
        separator = match.group(2)
        line_start = _at_line_start(text, match.start(1))
        if "=>" in separator and not _php_info_pair(match.group(1), separator, value, line_start):
            continue  # a JS arrow function or a PHP array entry, not ``php -i`` output
        if (script and not separator.strip(" \t:=>") and in_script(script, match.start(1))
                and not (line_start and separator == "=" and _ENV_LABEL_RE.fullmatch(match.group(1)))
                and code_reference(value, text[match.start(3) + len(value):match.start(3) + len(value) + 64])):
            continue  # an expression in a script (``tokenCache = createCache()``)
        # ``Server=s;Password=Ab1&Cd2;``: a pair after ``;`` (a connection string, a cookie list)
        # runs to the next ``;``, blanks and ``&`` included.
        listed = _after_list_separator(text, match.start(1))
        if value[:1] in _INLINE_VALUE_STOPS and not (line_start or listed):
            continue  # inline, ``token=&next=`` holds no value
        if normalized_key_name(label) in _COOKIE_LABELS:
            value = value.split(";", 1)[0]
        elif listed:
            quote = separator.rstrip()[-1:]
            if quote in _LISTED_QUOTED:
                quoted = _LISTED_QUOTED[quote].match(text, match.start(3))
                closes = quoted is not None and (
                    _LISTED_CLOSE_RE.match(text, match.start(3) + len(quoted.group(0)) + 1) is not None)
                if closes and quoted.group(0) and not WITHHELD_MARKER_RE.match(quoted.group(0)):
                    pieces.append(text[cursor:match.start(3)])
                    pieces.append(_withhold(quoted.group(0).replace(quote * 2, quote)))
                    cursor = match.start(3) + len(quoted.group(0))
                    continue
            value = _LISTED_VALUE_RE.match(text, match.start(3)).group(0)
        elif not line_start:
            if len(value) >= _INLINE_LOOK_CHARS:  # longer than the look-ahead sees: read it all
                value = _INLINE_VALUE_RE.match(text, match.start(3)).group(0)
            # Inline (prose, a query, a header list): the value ends at the first blank.
            scheme = _AUTH_SCHEME_RE.match(value)
            value = (scheme.group(0) if scheme else re.split(r"[ \t]", value, maxsplit=1)[0])
        else:
            value, spanning_quote = _line_value(text, match.start(3), separator)
            if spanning_quote:
                if (not value or WITHHELD_MARKER_RE.fullmatch(value) or value == MASK
                        or is_location_value(label, value)):
                    continue  # withheld already (the quoted pass), empty, or a URL named as one
                pieces.append(text[cursor:match.start(3)])
                pieces.append(_withhold(unescape_dotenv(value, spanning_quote)))
                cursor = match.start(3) + len(value)
                continue
        value = _trimmed_value(value, brackets=not line_start)
        if not value or is_location_value(label, value) or _JSON_LITERAL_VALUE_RE.fullmatch(value):
            continue
        pieces.append(text[cursor:match.start(3)])
        if separator.startswith('"') and not separator.rstrip().endswith(('"', "'")):
            # ``"key": 12`` (a JSON member): the replacement stays a JSON string.
            pieces.append(json.dumps(_withhold(value), ensure_ascii=False))
        else:
            pieces.append(_withhold(value))
        cursor = match.start(3) + len(value)
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


# --- Secret URL parameters (``Location: /cb?code=...``) -----------------------------------------
# An OAuth code, a reset token or a signed URL's signature in a redirect is a credential. In
# model-facing output it becomes a reference the Hunt can still follow.

_URL_SECRET_PARAMS = frozenset({
    "code", "token", "access_token", "id_token", "refresh_token", "reset", "reset_token", "key",
    "api_key", "apikey", "sig", "signature", "password", "passwd", "secret", "client_secret",
    "otp", "session", "sessionid", "x_amz_signature", "x_amz_credential", "x_amz_security_token",
})
_URL_PARAM_RE = re.compile(r"([?&#;])([^=&#\s]{1,100})=([^&#\s]{0,2048})")


# Values of those names that are plainly not credentials: ``?key=blue``, ``?reset=1``,
# ``?code=SKU123`` (a product code), ``?key=user_settings`` (an enum).
# Lowercase words of at most 12 letters (``blue``, ``user_settings``): a longer unbroken run of
# letters (``qwxzkjhgfdsplmnbvcxz``) can be a token and is withheld.
_URL_LOWER_ENUM_RE = re.compile(r"^[a-z]{1,12}(?:[_\-][a-z]{1,12}){0,3}$")


def _plain_url_value(value: str) -> bool:
    """For a code/token/reset/key-like parameter only a lowercase word enum, a boolean word or a
    short number (``?reset=1``) is plainly not a credential. ``?code=482193``, ``?token=ABCD-1234``
    and an upper-case code (``SKU123``, ``EXPIRED``) are withheld as references."""
    return bool(
        value.lower() in _PLAIN_WORDS or (value.isdigit() and len(value) <= 3)
        or _URL_LOWER_ENUM_RE.match(value)
    )


# --- URL userinfo, anywhere in a text -----------------------------------------------------------
# The password of a URL's userinfo: ``postgres://user:<password>@host``, and with an empty user
# name, ``redis://:<password>@host`` (N1: a Redis URL in a ``.env`` reached the planner whole,
# because the body passes withheld only the provider pattern's ``user:password@`` form). The user
# name and the host stay visible. One function serves a response body's text (every planner view
# and masked export of it) and a URL field (``Location``, ``final_url``, a redirect hop), so the
# two can never disagree about what a userinfo password is.

# ``scheme://``, the same with JSON-escaped slashes (``redis:\/\/``, as PHP's ``json_encode`` writes
# it), or a whole URL percent-encoded into a query (``?next=redis%3A%2F%2F%3Apw%40h``).
_USERINFO_SEPARATOR_RE = re.compile(r"://|:\\/\\/|%3[Aa]%2[Ff]%2[Ff]")
# A user name is userinfo characters only (RFC 3986: unreserved, sub-delimiters, escapes), an
# ``@`` (an address as the user name, ``smtp://ops@corp.example:pw@mail``, as clients accept it)
# or a reference an earlier pass left. So a bare host in one string (``"https://api.example.com"``)
# never starts a userinfo that ends at the ``@`` of an address in a later one.
_USERINFO_NAME_RE = re.compile(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=@]|%[0-9A-Fa-f]{2}|\[withheld:[1-9][0-9]{0,3}\])*")
# A URL opened by a quote (``"redis://..."``, ``'...'``) ends at that quote.
_URL_OPENING_QUOTES = frozenset("\"'`")
# A backslash escape of a quote, a backslash or a slash inside a quoted URL (JS, dotenv, JSON).
_QUOTED_ESCAPE_RE = re.compile(r"\\([\"'`\\/])")
# Markup: a tag, a comment or a declaration.
_MARKUP_RE = re.compile(r"<[A-Za-z!/]")
# A markup character reference in a password (``S3cr3t&amp;Pass``): bound as the character.
_CHARACTER_REFERENCE_RE = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")
_SCHEME_CHAR_RE = re.compile(r"[A-Za-z0-9+.\-]")
# A scheme-relative URL field (``//user:pw@host``), after at most a few blanks.
_SCHEME_RELATIVE_RE = re.compile(r"[ \t\r\n]{0,64}//")
# Where an authority ends, by the form ``text`` is in:
# - ``url``: one URL (a header, a redirect hop), where RFC 3986 says;
# - ``text``: a body's text or a decoded string, also at markup or a backtick, but not at the ``#``
#   of a character reference (``&#x27;``, a markup-escaped quote). A quote does not end it: a
#   password holding one (``redis://:pa"ss@h`` in a ``.env``) is withheld whole, and the userinfo
#   still ends at the authority's last ``@``;
# - ``escaped``: text whose strings are still escaped (a JSON body as written), also at a double
#   quote or a backslash, so a withheld password never spans a string's end. A single quote is a
#   userinfo sub-delimiter, so it never ends one.
_AUTHORITY_STOP_RES = {
    "url": re.compile(r"[\s/?#]"),
    "text": re.compile(r"[\s/?<>`]|(?<!&)#"),
    "escaped": re.compile(r"[\s/?<>\"`\\]|(?<!&)#"),
}
# A percent-encoded URL's authority also ends at its query's own separators and at an encoded
# ``/``, ``?`` or ``#``.
_ENCODED_AUTHORITY_STOP_RE = re.compile(r"[\s/?#<>\"'`\\&]|%(?:2[Ff]|3[Ff]|23)")
_AT_RE = re.compile(r"@")
_ENCODED_AT_RE = re.compile(r"@|%40")
_COLON_RE = re.compile(r":")
_ENCODED_COLON_RE = re.compile(r":|%3[Aa]")
# The longest userinfo read: an ``@`` further than this from its ``://`` does not end one.
_MAX_USERINFO_CHARS = 2048


def _url_decoded(raw: str) -> str:
    """A percent-encoded userinfo password as the value a client sends; one whose escapes are not
    UTF-8 is kept as written."""
    try:
        return urllib.parse.unquote(raw, errors="strict")
    except UnicodeDecodeError:
        return raw


class _AuthorityRuns:
    """The run of characters an authority may span, from a position to the next stop, with the
    ``@`` signs in it. A run is read once: every ``://`` inside it shares its end and its ``@``
    signs, so text of repeated ``a://`` is read in linear time, not once per separator."""

    def __init__(self, text: str, stop: re.Pattern[str], at: re.Pattern[str]) -> None:
        self.text, self.stop, self.at = text, stop, at
        self.end = -1
        self.at_starts: list[int] = []
        self.at_ends: list[int] = []

    def last_at(self, start: int) -> tuple[int, int] | None:
        """The last ``@`` of the run ``start`` is in, at most ``_MAX_USERINFO_CHARS`` after it."""
        if start >= self.end:
            found = self.stop.search(self.text, start)
            self.end = found.start() if found else len(self.text)
            spans = [match.span() for match in self.at.finditer(self.text, start, self.end)]
            self.at_starts = [first for first, _last in spans]
            self.at_ends = [last for _first, last in spans]
        index = bisect.bisect_right(self.at_starts, start + _MAX_USERINFO_CHARS) - 1
        if index < 0 or self.at_starts[index] < start:
            return None
        return self.at_starts[index], self.at_ends[index]


def mask_url_userinfo(text: Any, *, form: str = "text") -> Any:
    """Withhold the password of every URL userinfo in ``text``: ``scheme://user:<password>@host``,
    ``scheme://:<password>@host``, and the same percent-encoded into a query. The userinfo ends at
    the authority's last ``@`` (a password may hold one); the password starts after the userinfo's
    first ``:``. The reference binds the decoded password, the value a client sends. An empty
    password, or one already withheld, is kept. ``form`` says where an authority ends (above); a
    ``url`` may also be scheme-relative (``//user:pw@host``)."""
    if not isinstance(text, str) or ("@" not in text and "%40" not in text):
        return text
    runs = {
        False: _AuthorityRuns(text, _AUTHORITY_STOP_RES[form], _AT_RE),
        True: _AuthorityRuns(text, _ENCODED_AUTHORITY_STOP_RE, _ENCODED_AT_RE),
    }
    starts: list[tuple[int, bool, str | None]] = []
    relative = _SCHEME_RELATIVE_RE.match(text) if form == "url" else None
    if relative is not None:
        starts.append((relative.end(), False, None))
    starts.extend(
        (separator.end(), separator.group(0).startswith("%"),
         None if form == "url" else _scheme_quote(text, separator.start()))
        for separator in _USERINFO_SEPARATOR_RE.finditer(text)
        if separator.start() > 0 and _SCHEME_CHAR_RE.match(text, separator.start() - 1)
    )
    # Character references are read only in markup; in a ``.env`` ``&amp;`` is four characters.
    markup = form != "url" and _MARKUP_RE.search(text) is not None
    pieces: list[str] = []
    cursor = 0
    for start, encoded, quote in starts:
        if start < cursor:
            continue  # inside a password already withheld
        at = runs[encoded].last_at(start)
        if at is not None and quote is not None:
            closing = _closing_quote(text, quote, start, at[0])
            if closing >= 0:  # the URL's own quote closes it before that ``@``
                at = _last_at_before(text, start, closing, encoded)
        if at is None:
            continue
        userinfo_end = at[0]
        colon = _userinfo_colon(text, start, userinfo_end, encoded)
        if colon is None or colon[1] == userinfo_end:
            continue  # no password, or an empty one (``user:@``, ``:@``)
        if not _USERINFO_NAME_RE.fullmatch(text, start, colon[0]):
            continue  # not a user name: a host, or text that is no URL's
        raw = text[colon[1]:userinfo_end]
        if raw == MASK or WITHHELD_MARKER_RE.fullmatch(raw):
            continue
        pieces.append(text[cursor:colon[1]])
        # A reference an earlier pass put inside the password keeps its place; every piece around
        # it is withheld on its own.
        position = 0
        for marker in WITHHELD_MARKER_RE.finditer(raw):
            if marker.start() > position:
                pieces.append(_withhold(_userinfo_value(raw[position:marker.start()], encoded, quote, markup)))
            pieces.append(marker.group(0))
            position = marker.end()
        if position < len(raw):
            pieces.append(_withhold(_userinfo_value(raw[position:], encoded, quote, markup)))
        cursor = userinfo_end
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def _scheme_quote(text: str, separator: int) -> str | None:
    """The quote that opens the URL whose scheme ends at ``separator``, if one does."""
    position = separator
    while position > 0 and separator - position < 32 and _SCHEME_CHAR_RE.match(text, position - 1):
        position -= 1
    if position > 0 and text[position - 1] in _URL_OPENING_QUOTES:
        return text[position - 1]
    return None


def _closing_quote(text: str, quote: str, start: int, end: int) -> int:
    """The first ``quote`` in ``[start, end)`` that no backslash escapes (``"pa\\"ss"`` is one
    string), or -1."""
    position = text.find(quote, start, end)
    while position >= 0:
        backslashes = 0
        while position - backslashes - 1 >= start and text[position - backslashes - 1] == "\\":
            backslashes += 1
        if backslashes % 2 == 0:
            return position
        position = text.find(quote, position + 1, end)
    return -1


def _last_at_before(text: str, start: int, end: int, encoded: bool) -> tuple[int, int] | None:
    at = None
    for at in (_ENCODED_AT_RE if encoded else _AT_RE).finditer(text, start, end):
        pass
    return at.span() if at is not None else None


def _userinfo_colon(text: str, start: int, end: int, encoded: bool) -> tuple[int, int] | None:
    """The userinfo's first ``:`` outside any reference an earlier pass put in it."""
    colons = _ENCODED_COLON_RE if encoded else _COLON_RE
    position = start
    while position < end:
        colon = colons.search(text, position, end)
        if colon is None:
            return None
        marker = WITHHELD_MARKER_RE.search(text, position, end)
        if marker is None or colon.start() < marker.start():
            return colon.span()
        position = marker.end()
    return None


def _character_reference(match: re.Match[str]) -> str:
    reference = match.group(0)
    if reference[1] != "#" and reference[1:] not in html.entities.html5:
        return reference  # no such named reference: the characters as written
    return html.unescape(reference)


def _userinfo_value(raw: str, encoded: bool, quote: str | None, markup: bool) -> str:
    """A written password as the value a client sends: in a quoted string, its backslash escapes
    read (``pa\\"ss``); in markup, each character reference read as its character; then
    percent-decoded (twice for a URL percent-encoded into a query)."""
    if quote is not None and "\\" in raw:
        raw = _QUOTED_ESCAPE_RE.sub(r"\1", raw)
    if markup and "&" in raw:
        raw = _CHARACTER_REFERENCE_RE.sub(_character_reference, raw)
    return _url_decoded(_url_decoded(raw) if encoded else raw)


# The loose reading of a URL userinfo, after the exact one: an authority runs from ``://`` to the
# first blank or ``/``, its user name to the first ``:``, its password to the run's last ``@``.
# It errs to withholding: a password written with an unencoded ``#``, ``?`` or quote
# (``postgres://app:Pa#ss?w0rd@db``, ``'ftp://u:o'neil@h/'``) is not a URL the exact reader can
# parse, but it is still a password. A user name holding a quote, or the URL's own opening quote
# followed by JSON or JS punctuation (``"http://a","p":"x:y@z"``, ``["http://h:8080",1,"a@b"]``),
# crosses out of the quoted URL: two strings, not one authority, left alone.
_LOOSE_AUTHORITY_STOP_RE = re.compile(r"[\s/]")
_QUOTE_RE = re.compile(r"[\"'`]")
_QUOTE_CLOSED_RES = {quote: re.compile(re.escape(quote) + r"\s*[,:\]})]") for quote in "\"'`"}
_LOOSE_SCHEME_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+.-")


def mask_url_userinfo_loose(text: Any) -> Any:
    """Withhold the password of every URL userinfo the loose reading finds (above). Linear: each
    authority run is read once (a ``://`` inside one would end it at its ``/``)."""
    if not isinstance(text, str) or "://" not in text or "@" not in text:
        return text
    pieces: list[str] = []
    cursor = 0
    separator = text.find("://")
    while separator >= 0:
        start = separator + 3
        stop = _LOOSE_AUTHORITY_STOP_RE.search(text, start)
        end = stop.start() if stop else len(text)
        at = text.rfind("@", start, end)
        found = _userinfo_colon(text, start, at, False) if at > start else None
        colon = found[0] if found is not None else -1
        if (
            separator > 0 and text[separator - 1] in _LOOSE_SCHEME_CHARS
            and colon >= 0 and "@" not in text[start:colon] and start >= cursor
        ):
            raw = text[colon + 1:at]
            # A quote in the user name ends a string (``"http://a","p":"x``, ``api:"https://h",
            # ver:"1"``): two strings, not one authority.
            # So does the URL's own opening quote followed by JSON or JS punctuation before the
            # ``@`` (``"http://h:8080",1,"a@b"``, ``'http://h:8080',{from:'me@x'}``): the quoted
            # URL ended there.
            opening = _scheme_quote(text, separator)
            joined = _QUOTE_RE.search(text, start, colon) or (
                opening is not None and _QUOTE_CLOSED_RES[opening].search(text, start, at) is not None)
            if raw and raw != MASK and not WITHHELD_MARKER_RE.fullmatch(raw) and not joined:
                pieces.append(text[cursor:colon + 1])
                position = 0
                # A reference an earlier pass put in it keeps its place, as in mask_url_userinfo.
                for marker in WITHHELD_MARKER_RE.finditer(raw):
                    if marker.start() > position:
                        pieces.append(_withhold(raw[position:marker.start()]))
                    pieces.append(marker.group(0))
                    position = marker.end()
                if position < len(raw):
                    pieces.append(_withhold(raw[position:]))
                cursor = at
        separator = text.find("://", max(end, start))
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def mask_url_userinfo_redacted(text: Any) -> Any:
    """``mask_url_userinfo`` with every password ``***``, never a reference, whether or not a Hunt
    is collecting: the scanner's free-text redactor (``redaction.redact_text``) runs it, and its
    output carries no withheld-value entries. Read as written (a quoted URL ends at its own
    unescaped quote, so it never spans two JSON strings), then in decoded strings."""
    if not isinstance(text, str) or ("@" not in text and "%40" not in text):
        return text
    token = _COLLECTOR.set(None)
    try:
        return mask_url_userinfo_loose(mask_url_userinfo(mask_url_userinfo(text, form="escaped")))
    finally:
        _COLLECTOR.reset(token)


def withhold_url_userinfo(value: Any) -> Any:
    """``mask_url_userinfo`` over every string in ``value`` (a mapping, a list, a string): a
    masked export's URL, headers and metadata, before the shared redactor, whose own userinfo rule
    stops at a password's first ``@`` and cannot read a URL percent-encoded into a query."""
    if isinstance(value, str):
        # A string that holds JSON (stored metadata) is read as written, never across its strings.
        json_text = value.lstrip()[:1] in ("{", "[")
        return mask_url_userinfo(value, form="escaped" if json_text else "text")
    if isinstance(value, dict):
        return {key: withhold_url_userinfo(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return type(value)(withhold_url_userinfo(item) for item in value)
    return value


def mask_url_secrets(url: Any) -> Any:
    """Withhold the values of secret query/fragment parameters in one URL, and the password of
    its userinfo."""
    if not isinstance(url, str):
        return url
    url = mask_url_userinfo(url, form="url")
    if "=" not in url:
        return url

    def replace(match: re.Match[str]) -> str:
        name = urllib.parse.unquote_plus(match.group(2))
        if normalized_key_name(name) not in _URL_SECRET_PARAMS and not is_withheld_key(name):
            return match.group(0)
        raw = urllib.parse.unquote_plus(match.group(3))
        if not raw or WITHHELD_MARKER_RE.fullmatch(raw) or raw == MASK or _plain_url_value(raw):
            return match.group(0)
        return f"{match.group(1)}{match.group(2)}={_withhold(raw)}"

    return _URL_PARAM_RE.sub(replace, url)


# Response headers whose values carry URLs: a redirect, a link, a CSP ``report-uri``.
URL_BEARING_HEADERS = frozenset({
    "location", "content-location", "refresh", "link", "content-security-policy",
    "content-security-policy-report-only",
})


def bounded_public_url(value: Any, limit: int) -> Any:
    """A URL-bearing value cut to ``limit`` characters for a public result.

    Inside a Hunt the whole value's secret parameters are withheld *before* the cut, so a
    reference always stands for the whole secret (never a prefix of it), and a cut that would
    split a reference ends in ``***`` with no reference. Elsewhere it is only cut."""
    if not isinstance(value, str):
        return value
    if _COLLECTOR.get() is None:
        return value[:limit]
    masked = mask_url_secrets(value)
    if len(masked) <= limit:
        return masked
    prefix, straddled = _cut_outside_withheld(masked, limit)
    if not straddled:
        return prefix
    if len(prefix) + len(MASK) > limit:
        prefix, _straddled = _cut_outside_withheld(masked, limit - len(MASK))
    return prefix + MASK


def masked_header_value(name: Any, value: Any, limit: int) -> str:
    """One response header's value for a public result, masked whole before it is cut: a
    URL-bearing header's secret parameters and userinfo password (a CSP ``report-uri`` token),
    any other header's userinfo password and provider-format secrets. A cut that would split what
    was withheld ends in ``***``. Inside a Hunt a withheld value is a reference."""
    text = str(value if value is not None else "")
    if str(name).strip().lower() in URL_BEARING_HEADERS:
        text = mask_url_secrets(text)
    return bounded_masked_text(mask_provider_secrets(mask_url_userinfo_loose(mask_url_userinfo(text))), limit)


def bounded_masked_text(text: str, limit: int) -> str:
    """Masked ``text`` cut to ``limit`` characters outside anything withheld: a cut that would
    split a reference (``[withheld:1`` of ``[withheld:12]``) or ``***`` ends in ``***``."""
    if len(text) <= limit:
        return text
    prefix, straddled = _cut_outside_withheld(text, limit)
    if not straddled:
        return prefix
    if len(prefix) + len(MASK) > limit:
        prefix, _straddled = _cut_outside_withheld(text, limit - len(MASK))
    return prefix + MASK


_WITHHELD_SPAN_RE = re.compile(r"\[withheld:[1-9][0-9]{0,3}\]|\*\*\*")


def _cut_outside_withheld(text: str, end: int) -> tuple[str, bool]:
    """``text`` cut at ``end``, or just before the marker (or ``***``) the cut would split."""
    for span in _WITHHELD_SPAN_RE.finditer(text, max(0, end - 20), min(len(text), end + 20)):
        if span.start() < end < span.end():
            return text[:span.start()], True
    return text[:end], False


# A cut can split a value, and masked alone the text before it may show the piece the cut left:
# an attribute whose closing quote is past the cut, a provider token missing its tail. Up to this
# much of what follows a cut is read with the text to mask it, and never shown.
CUT_LOOKAHEAD_CHARS = 16_384


def mask_before_cut(text: str, after: str, mask: Any, *, after_complete: bool = True) -> str:
    """``text``, which a cut ended before ``after``, masked as ``text + after`` is masked.

    ``mask`` is the caller's whole masking of one text. The result is the longest prefix of the
    masking of ``text + after`` that the masking of ``text`` alone also shows: a value the cut
    splits is withheld whole (the result ends in ``***`` there), and nothing of ``after`` is
    shown. Both passes are linear; with no ``after`` this is ``mask(text)``. Inside a Hunt a
    reference binds the whole value: the masking of the whole text numbers it first, and what the
    masking of the cut text alone withheld beyond it (a piece of a value) is forgotten.

    ``after_complete``: ``after`` runs to the end of the resource. When it does not, a value may
    run past it, and the masking of both texts can show it alike: a value opened by a quote that
    nothing in view closes is withheld from that quote on. When ``after`` is also short of
    ``CUT_LOOKAHEAD_CHARS`` (the stream paused, or a deadline cut the body), the masking had too
    little to read, and the cut text's last line is withheld whole."""
    if not after:
        shown = mask(text)
        return shown if after_complete else _withhold_open_tail(shown, "", short=True)
    collector = _COLLECTOR.get()
    before = len(collector.values) if collector is not None else 0
    whole = mask(text + after)
    numbered = len(collector.values) if collector is not None else 0
    # What the whole text taught (SQL dump columns, where COPY blocks are) stands: the cut text
    # alone, a CREATE TABLE cut mid-list, must not replace it for this or a later window.
    learned = _sql_state(collector)
    try:
        alone = mask(text)
    finally:
        if collector is not None:
            collector.forget_after(numbered)
            _restore_sql_state(collector, learned)
    common = 0
    limit = min(len(whole), len(alone))
    while common < limit and whole[common] == alone[common]:
        common += 1
    if common == len(alone):
        shown = alone
    else:
        prefix, _straddled = _cut_outside_withheld(whole, common)
        shown = prefix + MASK
    if collector is not None:
        # Values only what follows the cut held are forgotten: they were never shown, and must
        # not use up the collector's references or say how many secrets lie past the window.
        new = [number for number in collector.shown_numbers(shown) if number > before]
        collector.forget_after(max([before, *new]))
    if not after_complete:
        shown = _withhold_open_tail(shown, after, short=len(after) < CUT_LOOKAHEAD_CHARS)
    return shown


# A quote that opens a value: after ``=``, ``:``, ``(``, ``[``, ``,`` or ``=>`` (blanks allowed).
_VALUE_QUOTE_RE = re.compile(r"""(?:[=:(\[,]|=>)[ \t]*(["'`])""")


def _withhold_open_tail(shown: str, after: str, *, short: bool) -> str:
    """``shown`` with what a value cut by the end of everything read may hold withheld.

    ``short``: the masking read too little past the cut to judge; the last line is withheld
    (``***`` in its place). Otherwise the last line is withheld from the first value-opening
    quote that neither the rest of the line nor ``after`` (up to its first line break) closes.
    Linear: each quote closes or opens once."""
    line_start = shown.rfind("\n") + 1
    if short:
        return shown if shown[line_start:] in ("", MASK) else shown[:line_start] + MASK
    rest = after.split("\n", 1)[0]
    line = shown[line_start:]
    position = 0
    while True:
        opening = _VALUE_QUOTE_RE.search(line, position)
        if opening is None:
            return shown
        quote = opening.group(1)
        closing = _closing_quote(line, quote, opening.end(), len(line))
        if closing >= 0:
            position = closing + 1
            continue
        if _closing_quote(rest, quote, 0, len(rest)) >= 0 or len(line) - opening.end() == 0:
            return shown  # closed after the cut (the whole text's masking read it), or nothing
        tail = line[opening.end():]
        if tail == MASK or WITHHELD_MARKER_RE.fullmatch(tail):
            return shown
        return shown[:line_start + opening.end()] + MASK


def _sql_state(collector: "WithheldValues | None") -> Any:
    if collector is None:
        return None
    return (copy.deepcopy(collector.sql_tables), collector.sql_path, collector.sql_dump_like,
            collector.copy_block)


def _restore_sql_state(collector: "WithheldValues", state: Any) -> None:
    tables, collector.sql_path, collector.sql_dump_like, collector.copy_block = state
    # In place: a learner elsewhere may share this mapping.
    collector.sql_tables.clear()
    collector.sql_tables.update(tables)


def decode_cut(text: bytes, after: bytes, encoding: str = "utf-8") -> tuple[str, str]:
    """``text`` and the ``after`` that follows its cut, decoded as one: a character the cut split
    begins ``after``, so ``text`` holds no replacement character the whole text does not."""
    try:
        name = encoding if codecs.lookup(encoding or "utf-8")._is_text_encoding else "utf-8"
    except LookupError:
        name = "utf-8"
    try:
        decoder = codecs.getincrementaldecoder(name)(errors="replace")
        head = decoder.decode(bytes(text))
        return head, decoder.decode(bytes(after), final=True)
    except (UnicodeError, ValueError, TypeError, AssertionError):
        # A codec the target named that cannot decode this incrementally (UTF-16 without a byte
        # order mark): each part on its own. A character split by the cut then reads as two
        # replacement characters, and the cut text's ends where the whole text's does not.
        try:
            return bytes(text).decode(name, errors="replace"), bytes(after).decode(name, errors="replace")
        except (UnicodeError, ValueError, TypeError, AssertionError):
            return bytes(text).decode("utf-8", errors="replace"), bytes(after).decode("utf-8", errors="replace")


def mask_cut_bytes(text: bytes, after: bytes, mask: Any, encoding: str = "utf-8", *,
                   after_complete: bool = True) -> str:
    """``mask_before_cut`` of a body cut at a byte offset, ``after`` bounded by
    ``CUT_LOOKAHEAD_CHARS``."""
    head, tail = decode_cut(text, bytes(after[:CUT_LOOKAHEAD_CHARS * 4]), encoding)
    return mask_before_cut(head, tail[:CUT_LOOKAHEAD_CHARS], mask,
                           after_complete=after_complete and len(tail) <= CUT_LOOKAHEAD_CHARS)


def withhold_in_document(content: bytes, values: Any) -> bytes:
    """A rendered JSON document (an archive export) with every echo of ``values`` replaced by the
    mask, in any encoding ``KnownValueScrubber`` knows (a JSON-escaped echo included), as whole
    tokens. The mask holds no JSON special character, so the document stays valid."""
    scrubber = KnownValueScrubber([str(value) for value in values or () if value], whole_tokens=True)
    if not scrubber.values:
        return content
    return scrubber.scrub(content.decode("utf-8"), lambda _value: MASK).encode("utf-8")


def mask_cookie_names(metadata: Any, values: Any) -> Any:
    """``set_cookie_metadata`` with every cookie name that echoes one of ``values`` (in any
    encoding ``KnownValueScrubber`` knows) withheld: a target chooses its cookie names, so a name
    can carry a value the request sent (a login's password). In place; returns it."""
    scrubber = KnownValueScrubber([str(value) for value in values or () if value])
    if not scrubber.values or not isinstance(metadata, list):
        return metadata
    for item in metadata:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            item["name"] = scrubber.scrub(item["name"], lambda _value: MASK)
    return metadata


def _mask_known_in_public_fields(result: dict[str, Any]) -> None:
    """Known-value masking (the active collector's: unreferenced secrets such as a saved login's
    password first, then the values this action sent or the Hunt sealed) over the answer fields a
    target fills outside the body: every selected and security header value, ``location``,
    ``final_url``, each redirect hop's ``location`` and each Set-Cookie name. The body sample and
    the page outline are masked where they are built; these fields were masked for URL secrets
    only, so a target could echo a withheld value back in ``X-Powered-By`` or a cookie name."""
    summary = result.get("response")
    if isinstance(summary, dict):
        for key in ("location", "final_url"):
            if isinstance(summary.get(key), str):
                summary[key] = _mask_known_values(summary[key])
        for headers in (summary.get("selected_headers"), summary.get("security_headers")):
            if isinstance(headers, dict):
                for name in list(headers):
                    if isinstance(headers[name], str):
                        headers[name] = _mask_known_values(headers[name])
        for item in summary.get("set_cookie_metadata") or ():
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                item["name"] = _mask_known_values(item["name"])
    if isinstance(result.get("final_url"), str):
        result["final_url"] = _mask_known_values(result["final_url"])
    for hop in result.get("redirect_chain") or ():
        if isinstance(hop, dict) and isinstance(hop.get("location"), str):
            hop["location"] = _mask_known_values(hop["location"])


def mask_public_http_urls(result: dict[str, Any]) -> dict[str, Any]:
    """The one schema-aware pass over an HTTP capability result's public URL fields:
    ``response.location``, ``response.final_url``, the URL-bearing ``selected_headers`` and
    ``security_headers`` (a CSP ``report-uri``), a top-level ``final_url`` and every
    ``redirect_chain[].location``. Inside a Hunt, the response's ``withheld_values`` is then
    rebuilt from the whole result, so every marker shown in any field has its entry. In place;
    returns it."""
    summary = result.get("response")
    if isinstance(summary, dict):
        for key in ("location", "final_url"):
            if isinstance(summary.get(key), str):
                summary[key] = mask_url_secrets(summary[key])
        for headers in (summary.get("selected_headers"), summary.get("security_headers")):
            if isinstance(headers, dict):
                for name in list(headers):
                    if str(name).lower() in URL_BEARING_HEADERS and isinstance(headers[name], str):
                        headers[name] = mask_url_secrets(headers[name])
    if isinstance(result.get("final_url"), str):
        result["final_url"] = mask_url_secrets(result["final_url"])
    for hop in result.get("redirect_chain") or ():
        if isinstance(hop, dict) and isinstance(hop.get("location"), str):
            hop["location"] = mask_url_secrets(hop["location"])
    collector = _COLLECTOR.get()
    if collector is not None:
        _mask_known_in_public_fields(result)
        holder = summary if isinstance(summary, dict) else result
        holder.pop("withheld_values", None)
        entries = collector.entries(json.dumps(result, ensure_ascii=False, default=str))
        if entries:
            holder["withheld_values"] = entries
    return result


# --- Percent-encoded assignments (``next=%2Fcb%3Faccess_token%3D...``) -------------------------

_ENCODED_ASSIGNMENT_RE = re.compile(
    r"(?:(?<=%3[Ff])|(?<=%26)|(?<![A-Za-z0-9_.\-%]))([A-Za-z_][A-Za-z0-9_.\-]{0,80})%3[Dd]((?:[^&\s%\"'<>]|%(?!26)[0-9A-Fa-f]{2}){1,1024})"
)


def mask_encoded_assignments(text: str) -> str:
    """Withhold a secret-named assignment nested, percent-encoded, inside a URL parameter."""
    def replace(match: re.Match[str]) -> str:
        if not is_withheld_key(match.group(1)):
            return match.group(0)
        raw = urllib.parse.unquote(match.group(2))
        if is_location_value(match.group(1), raw):
            return match.group(0)
        return f"{match.group(1)}%3D{urllib.parse.quote(_withhold(raw), safe='[]:')}"

    return _ENCODED_ASSIGNMENT_RE.sub(replace, text)


# --- Quoted assignments and PHP defines -----------------------------------------------------------
# ``'password' => '...'`` (PHP arrays), ``password: "..."`` (JS objects, quoted YAML/dotenv),
# ``define('DB_PASSWORD', '...')`` (wp-config.php). The whole quoted value is withheld, escapes
# honoured, so a ``;``, a space or an escaped quote inside it never leaves a tail behind (N56).

_QUOTED_VALUE = r"""(["'`])((?:\\.|(?!\{q})[^\\\r\n]){{0,4096}})\{q}"""
_QUOTED_ASSIGNMENT_RE = re.compile(
    # Not after ``=``: an unquoted attribute value (``type=password name="..."``) is no label word.
    r"(?<![A-Za-z0-9_.\-<=])([\"']?)((?:[A-Za-z][A-Za-z0-9_\-]{0,40}[ \t]){0,2}[A-Za-z_][A-Za-z0-9_.\-]{0,80})\1"
    # A PHP array entry may put its value on the next line (``'password' =>\n    '...'``).
    r"[ \t]*(?:=>[ \t]*(?:\r?\n[ \t]{0,64})?|:=|[:=])[ \t]*" + _QUOTED_VALUE.format(q=3)
)
_PHP_DEFINE_RE = re.compile(
    r"(?i)\bdefine[ \t]*\([ \t]*([\"'])([A-Za-z_][A-Za-z0-9_]{0,80})\1[ \t]*,[ \t]*"
    + _QUOTED_VALUE.format(q=3)
)


def _replace_quoted(
    text: str, pattern: re.Pattern[str], name_group: int, value_group: int, *, php: bool = False,
) -> str:
    """Each value is decoded by its language's string grammar: PHP for ``define`` and for
    ``'key' => '...'`` array entries, dotenv for ``KEY="..."`` (one word, no blanks around the
    ``=``, optionally after ``export``) at a line start, as an ``.env`` file writes it;
    JavaScript/JSON for every other assignment (``SECRET_KEY = '...'`` in Python or Ruby too)."""
    pieces: list[str] = []
    cursor = 0
    for match in pattern.finditer(text):
        name = re.sub(r"[ \t]+", "_", match.group(name_group))
        quote = match.group(value_group - 1)
        operator = text[match.end(name_group):match.start(value_group - 1)].strip(" \t\r\n\"'")
        if php or operator == "=>":
            raw = unescape_php(match.group(value_group), quote)
        elif (
            text[match.end(name_group):match.start(value_group - 1)] == "="
            and _at_line_start(text, match.start())
            and len(re.sub(r"^export[ \t]+", "", match.group(name_group)).split()) == 1
        ):
            raw = unescape_dotenv(match.group(value_group), quote)
        else:
            raw = unescape_js(match.group(value_group))
        if (
            match.start() < cursor or not raw or not is_withheld_key(name)
            or is_location_value(name, raw) or WITHHELD_MARKER_RE.fullmatch(raw)
            # ``;Password='a''b'`` (a doubled quote) or ``;Password="a"b;`` (a quote inside an
            # unquoted value): a connection-string value, read by its own grammar in
            # ``mask_text_assignments``. Any other quoted value (``var a=1;apiKey="a\"b";``) keeps
            # this pass's escape-aware reading.
            or (not php and _after_list_separator(text, match.start())
                and (text[match.end(value_group) + 1:match.end(value_group) + 2] == quote
                     or _LISTED_CLOSE_RE.match(text, match.end(value_group) + 1) is None))
        ):
            continue
        pieces.append(text[cursor:match.start(value_group)])
        pieces.append(_withhold(raw))
        cursor = match.end(value_group)
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


def mask_quoted_assignments(text: str) -> str:
    """Withhold the whole quoted value of a secret-named assignment or array/object entry."""
    return _replace_quoted(text, _QUOTED_ASSIGNMENT_RE, 2, 4)


def mask_php_defines(text: str) -> str:
    """Withhold ``define('DB_PASSWORD', '...')`` values (wp-config.php and the like)."""
    return _replace_quoted(text, _PHP_DEFINE_RE, 2, 4, php=True)


# --- XML element values (Hibernate, Maven, Spring, Tomcat) ---------------------------------------
# ``<password>...</password>``, ``<property name="hibernate.connection.password">...</property>``.

# An element's text, or a CDATA section (``<![CDATA[...]]>``) whose content is the value as is.
_CDATA_CONTENT = r"[ \t\r\n]{0,64}<!\[CDATA\[(?P<cdata>(?:[^\]]|\](?!\]>)){0,4096})\]\]>[ \t\r\n]{0,64}"
_MARKUP_ELEMENT_RE = re.compile(
    r"<([A-Za-z][\w:.\-]{0,63})\b([^<>]{0,1024})(?<!/)>(?:(?P<text>[^<]{1,4096})|" + _CDATA_CONTENT
    + r")</\1[ \t]*>"
)


def _element_content(match: re.Match[str]) -> tuple[str, int, str]:
    """``(content, start, value)``: the matched text or CDATA content, where it starts, and the
    value it carries (entities decoded in text, not in CDATA; surrounding blanks dropped)."""
    if match.group("cdata") is not None:
        content = match.group("cdata")
        return content, match.start("cdata"), content.strip()
    content = match.group("text")
    return content, match.start("text"), html.unescape(content).strip()


# HTML elements that caption a control rather than show a stored value, and the caption shape
# (words of letters, a space, sentence punctuation) they keep.
_UI_TEXT_TAGS = frozenset({"a", "button", "label", "legend", "h1", "h2", "h3", "h4", "h5", "h6"})
_UI_PROSE_RE = re.compile(r"[A-Za-z][A-Za-z'\-]*(?:[ \t]+[A-Za-z][A-Za-z'\-]*)+[ \t]*[?!.:]?")


def mask_markup_elements(text: str) -> str:
    """Withhold the text of an element whose tag or name attribute names a secret."""
    def element(match: re.Match[str]) -> str:
        tag = match.group(1).rsplit(":", 1)[-1]
        names = [
            item.group(2).strip("\"'") for item in _HTML_ATTRIBUTE_RE.finditer(match.group(2))
            if item.group(1).lower() in _MARKUP_NAME_ATTRIBUTES
        ]
        if not (_names_secret(tag) or any(_names_secret(name) for name in names)):
            return match.group(0)
        content, content_start, value = _element_content(match)
        if tag.lower() in _UI_TEXT_TAGS and not _names_secret(tag) and _UI_PROSE_RE.fullmatch(value):
            return match.group(0)  # ``<a id="forgot-password">Forgot password?</a>``: a caption
        if not value or WITHHELD_MARKER_RE.fullmatch(value) or value == MASK:
            return match.group(0)
        if _URL_VALUE_RE.match(value) and is_non_secret_value_shape(value):
            return match.group(0)
        leading = len(content) - len(content.lstrip())
        trailing = len(content.rstrip())
        start = content_start - match.start(0)
        whole = match.group(0)
        return whole[:start + leading] + _withhold(value) + whole[start + trailing:]

    return _MARKUP_ELEMENT_RE.sub(element, text)


# --- Markup key/value pairs (web.config, XML settings) -----------------------------------------
# ``<add key="ApiKey" value="..."/>``: the secret name is the value of one attribute and the secret
# the value of another, so neither a key walk nor an assignment scan sees the pair (N56).

_MARKUP_TAG_RE = re.compile(r"<[A-Za-z][\w:.\-]{0,63}([^<>]{0,4096})>")
_MARKUP_NAME_ATTRIBUTES = frozenset({
    "key", "name", "id", "property", "param", "setting", "variable", "env",
})
_MARKUP_VALUE_ATTRIBUTES = frozenset({"value", "content", "default", "val", "data"})


_SHORT_SECRET_NAMES = frozenset({"pw", "db_pw", "user_pw", "passwd_hash", "pw_hash", "pwd_hash", "pass_hash"})


def _names_secret(name: str) -> bool:
    """A name that holds a secret, by the narrow configuration contract (not ``Primary key``)."""
    if not name:
        return False
    return is_secret_key_name(name, server_side=True) or normalized_key_name(name) in _SHORT_SECRET_NAMES


# A settings or session table row names its value: ``("session_id", "...")``.
_SESSION_ROW_NAMES = frozenset({
    "session", "session_id", "sessionid", "session_key", "session_token", "sid", "phpsessid",
    "jsessionid", "aspsessionid", "connect_sid",
})


def _names_row_secret(name: str) -> bool:
    """The name cell of a name->value row whose value is a secret."""
    return _names_secret(name) or normalized_key_name(name) in _SESSION_ROW_NAMES


_SETTING_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{1,80}$")


def _row_name_cell(raw: str, column: str | None, columns: list[str] | None) -> bool:
    """A settings row's name cell (``'mailserver_pass'``) in a known, non-secret column. With the
    columns unknown nothing is exempt: a password can look like a setting name."""
    return (
        columns is not None and column is not None and not _names_secret(column)
        and bool(_SETTING_NAME_RE.match(raw)) and _names_row_secret(raw)
    )


def _planner_form_token(tag: str, names: list[str]) -> bool:
    """A CSRF token in an HTML form input or ``<meta name=csrf-token>``, shown to a Hunt planner
    (it needs the token to submit the form). Shared archive views still withhold it."""
    return (
        _COLLECTOR.get() is not None and tag.lower() in {"input", "meta"}
        and any(is_csrf_name(name) for name in names)
    )


def mask_markup_pairs(text: str) -> str:
    """Withhold the value attribute of a markup element whose name attribute is secret."""
    def tag(match: re.Match[str]) -> str:
        body = match.group(1)
        attributes = list(_HTML_ATTRIBUTE_RE.finditer(body))
        names = [
            item.group(2).strip("\"'") for item in attributes
            if item.group(1).lower() in _MARKUP_NAME_ATTRIBUTES
        ]
        secret_name = next((name for name in names if _names_secret(name)), None)
        if secret_name is None or _planner_form_token(match.group(0)[1:].split(None, 1)[0].rstrip(">/"), names):
            return match.group(0)
        pieces: list[str] = []
        cursor = 0
        for item in attributes:
            if item.group(1).lower() not in _MARKUP_VALUE_ATTRIBUTES:
                continue
            raw = item.group(2).strip("\"'")
            if not raw or is_location_value(secret_name, raw):
                continue
            quote = item.group(2)[0] if item.group(2)[0] in "\"'" else '"'
            pieces.append(body[cursor:item.start(2)])
            pieces.append(f"{quote}{_withhold(html.unescape(raw))}{quote}")
            cursor = item.end(2)
        if not pieces:
            return match.group(0)
        pieces.append(body[cursor:])
        start = match.start(1) - match.start(0)
        return match.group(0)[:start] + "".join(pieces) + match.group(0)[start + len(body):]

    return _MARKUP_TAG_RE.sub(tag, text)


# --- Connection strings in markup attributes (``web.config``) ----------------------------------
# ``<add name="Db" connectionString="Server=s;Password=Ab1&amp;Cd2;" />``: the attribute is
# decoded first, so an entity (``&amp;``, ``&quot;``) inside a password is part of it rather than
# the end of it, and each ``key=value`` pair is read the way a connection string is: an unquoted
# value runs to the next ``;``, a quoted one to its closing quote (doubled inside).

_CONNECTION_PAIR_RE = re.compile(
    r"(?:^|(?<=;))[ \t]{0,64}([A-Za-z][A-Za-z0-9 _.\-]{0,40}?)[ \t]{0,64}=[ \t]{0,64}"
    r"('(?:[^']|''){0,4096}'|\"(?:[^\"]|\"\"){0,4096}\"|[^;]{0,4096})"
)


def _masked_connection_string(decoded: str) -> str | None:
    """``decoded`` with every secret-named pair's value withheld, or None when none is."""
    pieces: list[str] = []
    cursor = 0
    for match in _CONNECTION_PAIR_RE.finditer(decoded):
        if not is_withheld_key(match.group(1).strip()):
            continue
        raw = match.group(2)
        if len(raw) >= 2 and raw[0] in "'\"" and raw[-1] == raw[0]:
            quote = raw[0]
            secret = raw[1:-1].replace(quote * 2, quote)
            lead, trail = quote, quote
        else:
            secret = raw.strip()
            lead = raw[:len(raw) - len(raw.lstrip())]
            trail = raw[len(raw.rstrip()):]
        if not secret or WITHHELD_MARKER_RE.fullmatch(secret) or secret == MASK:
            continue
        pieces.append(decoded[cursor:match.start(2)])
        pieces.append(f"{lead}{_withhold(secret)}{trail}")
        cursor = match.end(2)
    if not pieces:
        return None
    pieces.append(decoded[cursor:])
    return "".join(pieces)


def mask_markup_connection_strings(text: str) -> str:
    """Withhold the secret-named values of a connection string held in a markup attribute."""
    def tag(match: re.Match[str]) -> str:
        body = match.group(1)
        if "=" not in body:
            return match.group(0)
        pieces: list[str] = []
        cursor = 0
        for item in _HTML_ATTRIBUTE_RE.finditer(body):
            raw = item.group(2)
            quote = raw[0] if raw[0] in "\"'" else ""
            inner = raw[1:-1] if quote else raw
            if "=" not in inner:
                continue
            masked = _masked_connection_string(html.unescape(inner))
            if masked is None:
                continue
            encoded = html.escape(masked, quote=False)
            if quote:
                encoded = encoded.replace(quote, "&quot;" if quote == '"' else "&#39;")
            pieces.append(body[cursor:item.start(2)])
            pieces.append(f"{quote}{encoded}{quote}")
            cursor = item.end(2)
        if not pieces:
            return match.group(0)
        pieces.append(body[cursor:])
        start = match.start(1) - match.start(0)
        return match.group(0)[:start] + "".join(pieces) + match.group(0)[start + len(body):]

    return _MARKUP_TAG_RE.sub(tag, text)


# --- HTML table cells (phpinfo, admin and status pages) ----------------------------------------
# ``<tr><td class="e">DB_PASSWORD</td><td class="v">...</td></tr>``: the label is one cell and the
# secret the next ones in the same row; or a header row names the column (N56).

# Inline formatting a cell may wrap its value in: ``<td class="v"><i>...</i></td>``.
_TABLE_CELL_RE = re.compile(
    r"(?i)<(t[dh])\b[^<>]{0,512}>(?:<(?:i|b|em|strong|code|span|font|tt|kbd|samp)\b[^<>]{0,256}>){0,4}"
    r"(?:<!\[CDATA\[(?P<cdata>(?:[^\]]|\](?!\]>)){0,4096})\]\]>|(?P<text>[^<]{0,4096}))"
)
_ROW_BREAK_RE = re.compile(r"(?i)<(/?)(tr|table)\b")


def _cell_label(text: str) -> str:
    # phpinfo labels environment entries ``$_SERVER['DB_PASSWORD']``.
    return html.unescape(text).strip().strip("$_[]'\" ")


def mask_table_cells(text: str) -> str:
    """Withhold table cells labelled as secrets by their row's first cell or column header."""
    pieces: list[str] = []
    cursor = 0
    previous_end = 0
    columns: list[bool] = []
    row_tags: list[str] = []
    row_labels: list[bool] = []
    row_secret = False
    for cell in _TABLE_CELL_RE.finditer(text):
        breaks = list(_ROW_BREAK_RE.finditer(text, previous_end, cell.start())) if row_tags else []
        if breaks or not row_tags:
            if row_tags and all(tag == "th" for tag in row_tags):
                columns = row_labels  # a header row names the columns of the rows below it
            if any(item.group(2).lower() == "table" for item in breaks):
                columns = []
            row_tags, row_labels, row_secret = [], [], False
        previous_end = cell.end()
        tag = cell.group(1).lower()
        cdata = cell.group("cdata") is not None
        group = "cdata" if cdata else "text"
        content = cell.group(group)
        index = len(row_tags)
        row_tags.append(tag)
        row_labels.append(_names_secret(content.strip() if cdata else _cell_label(content)))
        if tag == "th":
            continue
        column_secret = index < len(columns) and columns[index]
        if index == 0 and not column_secret:
            row_secret = row_labels[0]
            continue
        if not (row_secret or column_secret):
            continue
        value = content.strip() if cdata else html.unescape(content).strip()
        if not value or value == MASK or WITHHELD_MARKER_RE.fullmatch(value):
            continue
        if _URL_VALUE_RE.match(value) and is_non_secret_value_shape(value):
            continue
        leading = len(content) - len(content.lstrip())
        trailing = len(content.rstrip())
        pieces.append(text[cursor:cell.start(group) + leading])
        pieces.append(_withhold(value))
        cursor = cell.start(group) + trailing
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


# --- SQL dumps -----------------------------------------------------------------------------------
# A leaked ``backup.sql`` carries credentials as quoted literals in ``INSERT`` rows (and pg_dump
# ``COPY`` rows). A literal is withheld when its column is secret-named (from the statement's
# column list or the dump's ``CREATE TABLE``) or when it looks like a key by itself: a key-like
# prefix (``ak_``, ``st_``, ``sk_live_``) or a long mixed-class token. UUIDs and hex digests (a git
# SHA, a SHA-256) are identifiers, not keys, and stay visible (N56).

# One part of a table name: a quoted identifier (``"api-keys"``, ``"My ""Keys"""``, `` `t` ``,
# ``[t]``) or a bare one; a name is up to three dotted parts (``db.schema.table``).
_SQL_NAME_PART = r'(?:"(?:[^"\n]|""){1,128}"|`(?:[^`\n]|``){1,128}`|\[(?:[^\]\n]|\]\]){1,128}\]|[\w$]{1,64})'
_SQL_NAME = rf"(?:{_SQL_NAME_PART}\.){{0,2}}{_SQL_NAME_PART}"
_SQL_NAME_PART_RE = re.compile(
    r'"((?:[^"\n]|""){1,128})"|`((?:[^`\n]|``){1,128})`|\[((?:[^\]\n]|\]\]){1,128})\]|([\w$]{1,64})'
)
_SQL_STATEMENT_RE = re.compile(
    r"(?i)\b(?:(CREATE[ \t\r\n]{1,16}TABLE)(?:[ \t\r\n]{1,16}IF[ \t\r\n]{1,16}NOT[ \t\r\n]{1,16}EXISTS)?"
    r"|(INSERT)(?:[ \t\r\n]{1,16}IGNORE)?[ \t\r\n]{1,16}INTO|(COPY))[ \t\r\n]{1,16}"
    r"(" + _SQL_NAME + r")[ \t\r\n]{0,16}"
)
_SQL_TOKEN_RE = re.compile(
    r"'(?:[^'\\]|\\.|'')*'?|\"(?:[^\"\\]|\\.)*\"?|`[^`]*`?|[(),;]|[^\s'\"`(),;]+|\s+"
)
_SQL_CONSTRAINT_WORDS = frozenset({
    "primary", "unique", "key", "constraint", "index", "foreign", "check", "fulltext", "spatial",
    "exclude", "like", "period",
})
_SQL_VALUES_RE = re.compile(r"(?i)[ \t\r\n]{0,16}VALUES?\b")
_SQL_COPY_FROM_STDIN_RE = re.compile(r"(?i)[ \t\r\n]{0,16}FROM[ \t]{1,16}stdin")
# MySQL's string escapes; ``\\%`` and ``\\_`` keep their backslash, any other is the character.
_SQL_ESCAPES = {
    "n": "\n", "t": "\t", "r": "\r", "0": "\0", "b": "\b", "Z": "\x1a", "%": "\\%", "_": "\\_",
}
# Prefixes that issue API keys and secret tokens (``ak_``, ``sk_live_``, ``whsec_``). Identifier
# prefixes (``pi_``, ``ch_``, ``cus_``, ``u_``) are deliberately absent: an ID is not a secret.
_KEYLIKE_PREFIX_RE = re.compile(
    r"^(?:ak|sk|rk|st|pat|whsec|apikey|api|key|secret|token)_(?:(?:live|test|prod)_)?[A-Za-z0-9]{16,256}$"
)
# Columns that hold identifiers, never secrets, whatever their values look like.
_ID_COLUMN_RE = re.compile(r"^(?:id|ref|uuid|guid|.*_(?:id|ref|uuid|guid))$")
_UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEX_DIGEST_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
# A dump's column lists are remembered for at most this many tables.
_MAX_SQL_TABLES = 256


def _sql_name_parts(token: str) -> list[tuple[str, bool]]:
    """``(name, quoted)`` per dotted part, a doubled delimiter inside a quoted part unescaped."""
    parts = []
    for match in _SQL_NAME_PART_RE.finditer(token.strip()):
        quoted, backticked, bracketed, bare = match.groups()
        if quoted is not None:
            parts.append((quoted.replace('""', '"'), True))
        elif backticked is not None:
            parts.append((backticked.replace("``", "`"), True))
        elif bracketed is not None:
            parts.append((bracketed.replace("]]", "]"), True))
        else:
            parts.append((bare, False))
    return parts


def _sql_identifier(token: str) -> str:
    """A column's name: the last part of the token, unquoted."""
    parts = _sql_name_parts(token)
    return parts[-1][0] if parts else token.strip().strip("`\"[]")


def _sql_table_name(token: str) -> str:
    """A table's key in carried knowledge: every part (schema included), unquoted; a bare part is
    case-folded as the database folds it, a quoted one keeps its case (``public."Users"`` is not
    ``public.users``). ``auth.users`` and ``public.users`` never share columns."""
    parts = _sql_name_parts(token)
    if not parts:
        return token.strip().lower()
    return ".".join(name if quoted else name.lower() for name, quoted in parts)


def looks_like_key_literal(value: str) -> bool:
    """A literal that is a key by its own issued shape (an API-key prefix); provider formats
    (``AKIA``, ``ghp_``, ``sk_live_`` ...) are withheld everywhere by the provider pass."""
    if _UUID_RE.match(value) or _HEX_DIGEST_RE.match(value):
        return False
    return bool(_KEYLIKE_PREFIX_RE.match(value))


def _is_id_column(column: str | None) -> bool:
    return column is not None and bool(_ID_COLUMN_RE.match(normalized_key_name(column)))


# When a row's columns are unknown (a window far past its CREATE TABLE, an INSERT without a
# column list), every literal is withheld except shapes that are plainly not secrets.
_NUMBER_LITERAL_RE = re.compile(r"^[+-]?\d{1,30}(?:\.\d{1,30})?$")
_DATE_LITERAL_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)?(?:Z|[+-]\d{2}:?\d{2})?$"
)
_EMAIL_LITERAL_RE = re.compile(r"^[^@\s'\"]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,24}$")
_PLAIN_WORDS = frozenset({"true", "false", "yes", "no", "on", "off", "null", "none"})


def plainly_not_secret(value: str) -> bool:
    """Values a fail-closed row keeps: short, numeric, a date, an email or a UUID. A 4-8 digit
    string may be a PIN, an OTP or a recovery code, and 40/64 hex characters may be a key: with
    the column unknown, those are withheld (as references) too."""
    if value.isdigit() and 4 <= len(value) <= 8:
        return False
    return bool(
        len(value) <= 3 or value.lower() in _PLAIN_WORDS or _NUMBER_LITERAL_RE.match(value)
        or _DATE_LITERAL_RE.match(value) or _EMAIL_LITERAL_RE.match(value)
        or _UUID_RE.match(value)
    )


def _sql_secret_literal(value: str, column: str | None, *, unknown: bool = False) -> bool:
    if not value or value.upper() in {"NULL", "\\N"}:
        return False
    if unknown:
        return not plainly_not_secret(value)
    if _is_id_column(column):
        return False
    if column is not None and _names_secret(column):
        return not is_location_value(column, value)
    return looks_like_key_literal(value)


def _sql_unquote(token: str) -> str:
    quote = token[0]
    inner = token[1:-1] if len(token) > 1 and token.endswith(quote) else token[1:]
    if quote == "'":
        inner = inner.replace("''", "'")
        inner = re.sub(r"\\(.)", lambda match: _SQL_ESCAPES.get(match.group(1), match.group(1)), inner)
    return inner


def _sql_columns(text: str, position: int) -> tuple[list[str], int]:
    """The column names of the parenthesised definition or list at ``position``, and its end."""
    columns: list[str] = []
    depth = 0
    expect_name = False
    for token in _SQL_TOKEN_RE.finditer(text, position):
        value = token.group(0)
        if value == "(":
            depth += 1
            expect_name = depth == 1
            continue
        if value.isspace():
            continue
        if depth <= 0 or value == ";":
            return columns, token.start()
        if value == ")":
            depth -= 1
            if depth == 0:
                return columns, token.end()
        elif value == ",":
            expect_name = depth == 1
        elif expect_name:
            expect_name = False
            name = _sql_identifier(value)
            if name.lower() not in _SQL_CONSTRAINT_WORDS:
                columns.append(name)
    return columns, len(text)


def _first_tuple_width(text: str, position: int) -> int | None:
    """How many values the first row of a VALUES list holds (``None`` if it is cut off)."""
    depth, width, seen = 0, 0, 0
    for token in _SQL_TOKEN_RE.finditer(text, position):
        value = token.group(0)
        seen += 1
        if seen > 4_096:
            return None
        if value == "(":
            depth += 1
            if depth == 1:
                width = 1
        elif value == ")":
            depth -= 1
            if depth == 0:
                return width
        elif value == "," and depth == 1:
            width += 1
        elif value == ";" and depth == 0:
            return None
    return None


def _sql_rows(
    text: str, position: int, columns: list[str] | None, pieces: list[str], cursor: int,
) -> tuple[int, int]:
    """Withhold the secret literals of ``VALUES (...), (...);``; returns (end, cursor)."""
    depth = 0
    index = 0
    named = False  # the previous literal of this row named a secret (``'mailserver_pass', '...'``)
    for token in _SQL_TOKEN_RE.finditer(text, position):
        value = token.group(0)
        if value == "(":
            depth += 1
            if depth == 1:
                index, named = 0, False
        elif value == ")":
            depth -= 1
        elif value == ",":
            if depth == 1:
                index += 1
        elif value == ";" and depth <= 0:
            return token.end(), cursor
        elif depth == 1 and value[0] in "'\"":
            raw = _sql_unquote(value)
            column = columns[index] if columns is not None and index < len(columns) else None
            if not named and _row_name_cell(raw, column, columns):
                secret, named = False, True  # a settings row's name cell: its value follows
            else:
                secret = (named and not _is_id_column(column) and bool(raw)) or _sql_secret_literal(
                    raw, column, unknown=column is None)
                named = False
            if secret:
                pieces.append(text[cursor:token.start()])
                pieces.append(f"{value[0]}{_withhold(raw)}{value[0]}")
                cursor = token.end()
    return len(text), cursor


# Where COPY blocks are known to be open, by byte position in the resource, per resource:
# ``[table, opened, until, ...]`` with schema-qualified table names (see ``track_copy_blocks``),
# and the resource version those positions were read from.
OPEN_COPY_KEY = "\0copy_blocks"
COPY_RESOURCE_KEY = "\0copy_resource"


def copy_field_value(field: str) -> str | None:
    """A COPY text-format field as the value it carries; ``\\N`` is NULL (``None``)."""
    if field == "\\N":
        return None
    return unescape_copy_text(field)


def _copy_line(
    text: str, line_start: int, line: str, columns: list[str] | None, pieces: list[str], cursor: int,
    *, partial_head: bool = False,
) -> int:
    """Withhold the secret fields of one COPY row. ``partial_head``: the line was cut at its
    start (a window), so its fields align to the columns' end and its first field is a tail."""
    fields = line.split("\t")
    if columns is not None and len(fields) != len(columns):
        if partial_head and len(fields) < len(columns):
            columns = columns[len(columns) - len(fields):]
        elif len(fields) < len(columns):
            columns = columns[:len(fields)]  # cut at the window's end
        else:
            columns = None  # contradicts the carried columns: fail closed
    field_start = line_start
    named = False
    for index, field in enumerate(fields):
        column = columns[index] if columns is not None and index < len(columns) else None
        escaped = field.rstrip("\r")
        raw = copy_field_value(escaped)
        if raw is None or raw == "":
            secret = named = False
        elif partial_head and index == 0 and column is None:
            secret, named = not _plain_fragment(raw) and _sql_secret_literal(raw, None, unknown=True), False
        elif not named and _row_name_cell(raw, column, columns):
            secret, named = False, True
        else:
            secret = (named and not _is_id_column(column)) or _sql_secret_literal(
                raw, column, unknown=column is None)
            named = False
        if secret:
            pieces.append(text[cursor:field_start])
            pieces.append(_withhold(raw))
            cursor = field_start + len(escaped)
        field_start += len(field) + 1
    return cursor


def _copy_rows(
    text: str, position: int, columns: list[str] | None, pieces: list[str], cursor: int,
) -> tuple[int, int, bool]:
    """Withhold the secret fields of pg_dump ``COPY ... FROM stdin;`` rows up to ``\\.``;
    returns (end, cursor, whether the block ended in this text)."""
    line_start = text.find("\n", position)
    if line_start < 0:
        return len(text), cursor, False
    line_start += 1
    while line_start < len(text):
        line_end = text.find("\n", line_start)
        line_end = len(text) if line_end < 0 else line_end
        line = text[line_start:line_end]
        if line.rstrip("\r") == "\\.":
            return line_end, cursor, True
        cursor = _copy_line(text, line_start, line, columns, pieces, cursor)
        line_start = line_end + 1
    return len(text), cursor, False


_COPY_RUN_LINES = 3


_COPY_HEADER_RE = re.compile(
    r"(?i)\bCOPY[ \t]{1,16}" + _SQL_NAME + r"[ \t]{0,16}(?:\([^)]{0,4096}\))?[ \t]{0,16}FROM[ \t]{1,16}stdin"
)
_COPY_END_RE = re.compile(r"(?m)^\\\.\r?$")


# Carried per resource: whether its head (first bytes) shows a database dump: ["dump"], or
# ["text", <resource version>] (a plain-text verdict holds only for the version it was read from).
HEAD_VERDICT_KEY = "\0head"
_DUMP_HEAD_RE = re.compile(
    r"(?im)^(?:--[ \t]*(?:PostgreSQL|MySQL|MariaDB)[ \t]+(?:database[ \t]+)?dump|INSERT[ \t]+INTO\b"
    r"|SET[ \t]+(?:client_encoding|standard_conforming_strings|NAMES)\b)"
)
# Not line-anchored: an archive-format dump's table of contents holds its statements as
# length-prefixed strings, so no newline precedes them.
_DUMP_STATEMENT_RE = re.compile(
    r"\bCOPY[ \t]{1,16}" + _SQL_NAME + r"[ \t]{0,16}\([^()]{0,4096}\)[ \t]{0,16}FROM[ \t]{1,16}stdin\b"
    r"|\bCREATE[ \t]{1,16}(?:UNLOGGED[ \t]{1,16})?TABLE\b"
)
# pg_dump's archive formats: custom (``-Fc``) starts with ``PGDMP``; tar (``-Ft``) is a tar of
# ``toc.dat`` (itself starting ``PGDMP``) and one ``<dump id>.dat`` member per table.
_PG_ARCHIVE_MEMBER_RE = re.compile(r"(?:\A|\0)(?:\./)?(?:toc|[0-9]{1,10})\.dat\0{8}")
_TAR_BLOCK = 512


def looks_like_dump_head(text: str) -> bool:
    """Whether the first bytes of a resource read as a SQL dump: a plain pg_dump or mysqldump
    script, or a pg_dump custom- or tar-format archive."""
    return bool(
        text.startswith("PGDMP") or text[_TAR_BLOCK:_TAR_BLOCK + 5] == "PGDMP"
        or _PG_ARCHIVE_MEMBER_RE.search(text) or _DUMP_HEAD_RE.search(text)
        or _DUMP_STATEMENT_RE.search(text)
    )


def tab_row_run(text: str) -> int | None:
    """The tab count of a run of at least three lines with the same number of tabs (table-like
    data), or ``None``. The first line may be cut by a window and does not count."""
    counts: dict[int, int] = {}
    for line in text.split("\n")[1:]:
        tabs = line.count("\t")
        if tabs:
            counts[tabs] = counts.get(tabs, 0) + 1
    if not counts:
        return None
    tabs, run = max(counts.items(), key=lambda item: item[1])
    return tabs if run >= _COPY_RUN_LINES else None


def copy_evidence(text: str, tables: dict[str, list[str]], tabs: int) -> bool:
    return _copy_evidence(text, len(text), tables, tabs)


def _copy_evidence(text: str, end: int, tables: dict[str, list[str]], tabs: int) -> bool:
    """Whether tab-separated lines are a PostgreSQL dump's COPY rows, not any tab-separated text:
    a COPY block open in this resource's carried knowledge, a dump-like resource, a ``\\.`` or a
    ``COPY ... FROM stdin`` header in view, or a learned COPY table as wide as the lines."""
    collector = _COLLECTOR.get()
    if tables.get(OPEN_COPY_KEY) or tables.get(HEAD_VERDICT_KEY) == ["dump"]:
        return True
    if collector is not None and collector.sql_dump_like:
        return True
    if _COPY_END_RE.search(text) or _COPY_HEADER_RE.search(text):
        return True
    return any(
        key.startswith("copy:") and len(columns) == tabs + 1 for key, columns in tables.items()
    )


_MAX_COPY_BLOCKS = 8
# A pg_dump COPY header at a line start, in text decoded one character per byte.
_COPY_BLOCK_HEADER_RE = re.compile(
    r"(?im)^COPY[ \t]{1,16}(" + _SQL_NAME + r")"
    r"[ \t]{0,16}(?:\([^()\n]{0,4096}\))?[ \t]{0,16}FROM[ \t]{1,16}stdin[^\n]{0,64}\n"
)


def _copy_blocks(tables: dict[str, list[str]]) -> dict[int, tuple[str, int]]:
    """``{opened: (table, until)}``, oldest first."""
    raw = tables.get(OPEN_COPY_KEY) or []
    blocks: dict[int, tuple[str, int]] = {}
    for index in range(0, len(raw) - 2, 3):
        try:
            blocks[int(raw[index + 1])] = (str(raw[index]), int(raw[index + 2]))
        except (TypeError, ValueError):
            continue
    return blocks


def _same_resource(tables: dict[str, list[str]], resource: str | None) -> bool:
    """Positions recorded for ``resource`` (a version naming a validator): an unknown version on
    either side is never the same version."""
    return resource is not None and tables.get(COPY_RESOURCE_KEY) == [resource]


def track_copy_blocks(
    tables: dict[str, list[str]], start: int, data: bytes, *, resource: str | None = None,
) -> None:
    """Record which COPY block each byte range of a resource is known to lie inside.

    ``data`` is the resource's bytes from ``start``. A block is ``(table, opened, until)``: its
    rows start at byte ``opened`` (just past its header) and no ``\\.`` precedes ``until``. A
    read that starts inside a known range continues it; a header in view opens a new one (or
    confirms one, keeping the larger known extent). A read that ends inside a line that may
    still become a block's end (between its ``\\`` and its ``.``) is known only up to that
    line's start. A row
    whose block is not known this way never takes a table's columns (``copy_block_at``).

    ``resource`` identifies the resource's version (its size with an ETag or Last-Modified) when
    the response says. Positions recorded for another version, or by a read whose version was
    not known, are dropped before this read is recorded: without a validator a resource may have
    changed between reads, even at the same size. One pass, at most ``_MAX_COPY_BLOCKS`` blocks
    kept (the most recently seen)."""
    if not _same_resource(tables, resource):
        tables.pop(OPEN_COPY_KEY, None)
    if resource is not None:
        tables[COPY_RESOURCE_KEY] = [resource]
    else:
        tables.pop(COPY_RESOURCE_KEY, None)
    text = data.decode("latin-1")  # one character per byte: positions are byte offsets
    last_line = text.rfind("\n") + 1
    # A last line cut short that may still become ``\.`` is not known to be a row.
    known_end = start + (last_line if "\\.\r".startswith(text[last_line:]) and last_line < len(text)
                         else len(text))
    ends = [match.start() for match in _COPY_END_RE.finditer(text)]
    first_end = start + ends[0] if ends else known_end
    blocks: dict[int, tuple[str, int]] = {}
    for opened, (table, until) in _copy_blocks(tables).items():
        blocks[opened] = (table, max(until, first_end) if opened <= start <= until else until)
    for header in _COPY_BLOCK_HEADER_RE.finditer(text):
        table = _sql_table_name(header.group(1))
        opened = start + header.end()
        close = bisect.bisect_left(ends, header.end())
        if close < len(ends):
            until = start + ends[close]
        else:
            previous = blocks.get(opened)
            until = max(known_end, previous[1]) if previous and previous[0] == table else known_end
        blocks.pop(opened, None)
        blocks[opened] = (table, until)
        if len(blocks) > _MAX_COPY_BLOCKS:
            del blocks[next(iter(blocks))]
    while len(blocks) > _MAX_COPY_BLOCKS:
        del blocks[next(iter(blocks))]
    if blocks:
        tables[OPEN_COPY_KEY] = [
            str(item) for opened, (table, until) in blocks.items() for item in (table, opened, until)]


def copy_block_at(
    tables: dict[str, list[str]], position: int, *, resource: str | None = None,
) -> str | None:
    """The table whose COPY rows are known to continue at byte ``position``, or ``None``. With
    ``resource``, only positions recorded for that version count."""
    if resource is not None and not _same_resource(tables, resource):
        return None
    names = {table for opened, (table, until) in _copy_blocks(tables).items() if opened <= position <= until}
    return names.pop() if len(names) == 1 else None


def _mask_orphan_copy(
    text: str, end: int, tables: dict[str, list[str]], pieces: list[str], cursor: int,
    block: str | None = None,
) -> int:
    """COPY rows before the first statement of a window: a run of lines with one tab count.

    A table's columns apply only when byte positions show the text starts inside that table's
    block (``block``) and the column count matches; otherwise every field fails closed by its
    shape (ids, dates and emails stay, other values are withheld). A block that was open when
    an earlier read ended says nothing about rows at a later offset: another block may have
    ended and begun in between."""
    lines: list[tuple[int, str]] = []
    position = 0
    while position < end:
        line_end = text.find("\n", position, end)
        line_end = end if line_end < 0 else line_end
        lines.append((position, text[position:line_end]))
        position = line_end + 1
    counts: dict[int, int] = {}
    for _start, line in lines[1:]:
        tabs = line.count("\t")
        if tabs:
            counts[tabs] = counts.get(tabs, 0) + 1
    if not counts:
        return cursor
    tabs, run = max(counts.items(), key=lambda item: item[1])
    if run < _COPY_RUN_LINES and not any(line.rstrip("\r") == "\\." for _start, line in lines):
        return cursor
    if not _copy_evidence(text, end, tables, tabs):
        return cursor  # a TSV export, a log or a Makefile: tab-separated, but not a dump
    carried = tables.get("copy:" + block) if block else None
    columns = carried if carried is not None and len(carried) == tabs + 1 else None
    for index, (line_start, line) in enumerate(lines):
        if line.rstrip("\r") == "\\.":
            columns = None  # the block ended: rows after it (no header in view) are not its rows
            continue
        if "\t" not in line:
            continue
        cursor = _copy_line(text, line_start, line, columns, pieces, cursor, partial_head=index == 0)
    return cursor


# A window that starts inside a VALUES list: ``...'),(12,'bob','...');`` before any statement.
_SQL_ORPHAN_ROWS_RE = re.compile(r"\)[ \t\r\n]{0,8},[ \t\r\n]{0,8}\(|'[ \t]{0,8}\)[ \t]{0,8}[;,]")
_SQL_LITERAL_RE = re.compile(r"'(?:[^'\\\r\n]|\\.|''){0,4096}'")


# A string literal closing a row, then the next row or statement: ``'),(`` / ``');``.
_SQL_ROW_END_RE = re.compile(r"'[ \t]{0,8}\)[ \t\r\n]{0,8}(?:,[ \t\r\n]{0,8}\(|;)")


def _orphan_row_signals(text: str, end: int) -> int:
    """How many row endings a window shows before its first statement (two are enough)."""
    count = 0
    for _match in _SQL_ROW_END_RE.finditer(text, 0, end):
        count += 1
        if count >= 2:
            break
    return count


# The cut-off tail of a plainly non-secret literal: a date or time, a number, a host or email end.
_PLAIN_FRAGMENT_RE = re.compile(
    r"^(?:[\d\s:.\-+TZ]{1,40}|[A-Za-z0-9.\-]{0,64}@?[A-Za-z0-9\-]{0,63}(?:\.[A-Za-z0-9\-]{1,63})*\.[A-Za-z]{2,24})$"
)


def _plain_fragment(value: str) -> bool:
    """A cut tail that is plainly part of a date, time, number, host or email; a run of 4+
    digits alone may be a PIN's tail and is not."""
    return bool(_PLAIN_FRAGMENT_RE.match(value)) and not (value.isdigit() and len(value) >= 4)


# What lies between two literals of one VALUES list: punctuation, numbers, NULL, hex blobs.
_SQL_GAP_RE = re.compile(r"(?i)(?:[\s,();.+\-0-9]|null|true|false|_binary|0x[0-9a-f]+)*")


def _reads_as_rows(text: str, end: int) -> bool:
    """Whether the literals before ``end`` sit in a VALUES list: at least two thirds of the gaps
    between them are punctuation, numbers or NULL. A dump window's rows read so throughout; code
    and markup only quote a literal here and there (``url('x');``, ``f('a'), g('b');`` with words
    between), which once made every quoted string of a script or a style sheet a withheld value."""
    _start, literals = _orphan_literals(text, end)
    gaps = _literal_gaps(text, _start, literals)
    rows = sum(1 for gap in gaps if _SQL_GAP_RE.fullmatch(gap))
    return rows > 0 and 3 * rows >= 2 * len(gaps)


def _literal_gaps(text: str, start: int, literals: list[re.Match[str]]) -> list[str]:
    edges = [start, *(item for literal in literals for item in (literal.start(), literal.end()))]
    return [text[edges[index]:edges[index + 1]] for index in range(0, len(edges) - 1, 2)]


def _orphan_literals(text: str, end: int) -> tuple[int, list[re.Match[str]]]:
    """``(start, literals)`` of a window that may begin inside a literal: of the two quote
    parities, the one whose gaps read as a VALUES list (punctuation and numbers, not words)."""
    first_quote = text.find("'", 0, end)
    best: tuple[int, int, list[re.Match[str]]] | None = None
    for start in (0, first_quote + 1) if first_quote >= 0 else (0,):
        literals = list(_SQL_LITERAL_RE.finditer(text, start, end))
        gaps = _literal_gaps(text, start, literals)
        score = sum(1 if _SQL_GAP_RE.fullmatch(gap) else -2 for gap in gaps)
        if best is None or score > best[0]:
            best = (score, start, literals)
    return (best[1], best[2]) if best else (0, [])


def _mask_orphan_rows(text: str, end: int, pieces: list[str], cursor: int) -> int:
    """Rows before the first statement of a window: their columns are unknown, so fail closed.
    A window that opens inside a literal withholds that literal's tail too."""
    start, literals = _orphan_literals(text, end)
    if start:
        tail = text[:start - 1]
        if tail and not _plain_fragment(tail) and _sql_secret_literal(tail, None, unknown=True):
            pieces.append(_withhold(tail))
            cursor = start - 1
    for literal in literals:
        raw = _sql_unquote(literal.group(0))
        if _sql_secret_literal(raw, None, unknown=True):
            pieces.append(text[cursor:literal.start()])
            pieces.append(f"'{_withhold(raw)}'")
            cursor = literal.end()
    return cursor


def mask_sql_values(text: str) -> str:
    """Withhold credential literals in SQL dump ``INSERT`` and ``COPY`` rows (one linear scan).

    Column names come from the rows' own column list, the dump's ``CREATE TABLE``, or (inside a
    Hunt, for windows of one resource) what earlier windows of the same dump showed. Rows whose
    columns stay unknown fail closed.
    """
    collector = _COLLECTOR.get()
    carried = (
        collector.sql_tables.setdefault(collector.sql_path, {})
        if collector is not None and collector.sql_path else None
    )
    tables: dict[str, list[str]] = carried if carried is not None else {}
    block = collector.copy_block if collector is not None else None
    if collector is not None:
        collector.copy_block = None  # it positions one text: this one
    pieces: list[str] = []
    cursor = 0
    position = 0
    first = _SQL_STATEMENT_RE.search(text)
    prefix_end = first.start() if first else len(text)
    if prefix_end and "\t" in text[:prefix_end]:
        cursor = _mask_orphan_copy(text, prefix_end, tables, pieces, cursor, block)
    # Rows before any statement: in a resource known to be a dump, or when they read as rows.
    # ``first`` alone is no evidence: prose says "copy the file" and a script "insert into".
    dump_like = carried or (collector is not None and collector.sql_dump_like)
    if prefix_end and _SQL_ORPHAN_ROWS_RE.search(text, 0, prefix_end) and (
        dump_like or ((first or _orphan_row_signals(text, prefix_end) >= 2)
                      and _reads_as_rows(text, prefix_end))
    ):
        cursor = _mask_orphan_rows(text, prefix_end, pieces, cursor)
    while True:
        statement = _SQL_STATEMENT_RE.search(text, position)
        if statement is None:
            break
        table = _sql_table_name(statement.group(4))
        after = statement.end()
        if statement.group(1):
            columns, end = _sql_columns(text, after)
            if columns and (table in tables or len(tables) < _MAX_SQL_TABLES):
                tables[table] = columns
            position = max(end, after)
            continue
        columns = tables.get(table)
        if text.startswith("(", after):
            columns, after = _sql_columns(text, after)
            if columns and (table in tables or len(tables) < _MAX_SQL_TABLES):
                tables[table] = columns
        if statement.group(3):
            if not _SQL_COPY_FROM_STDIN_RE.match(text, after):
                position = after
                continue
            if columns:
                tables["copy:" + table] = columns
            position, cursor, _ended = _copy_rows(text, after, columns, pieces, cursor)
            continue
        values = _SQL_VALUES_RE.match(text, after)
        if values is None:
            position = after
            continue
        width = _first_tuple_width(text, values.end())
        if columns is not None and width is not None and width != len(columns):
            # The rows contradict the remembered columns (another dump at this path, a changed
            # table): forget them and fail closed.
            tables.pop(table, None)
            columns = None
        position, cursor = _sql_rows(text, values.end(), columns, pieces, cursor)
    if not pieces:
        return text
    pieces.append(text[cursor:])
    return "".join(pieces)


# --- Provider-format secrets anywhere ----------------------------------------------------------

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
    r"(?:[^-]|-(?!----END ))*(?:-----END [A-Z ]{0,24}PRIVATE KEY-----)?"
)


# crypt(3) password hashes (htpasswd, /etc/shadow): md5-crypt, apr1, sha256/512-crypt, yescrypt.
_CRYPT_HASH_RE = re.compile(r"\$(?:1|apr1|5|6|y|gy)\$[./A-Za-z0-9$=]{8,200}")


def mask_provider_secrets(text: str) -> str:
    """Mask every provider-format secret, screened or not, and every private key block."""
    text = _PRIVATE_KEY_BLOCK_RE.sub(lambda match: _withhold(match.group(0)), text)
    text = _CRYPT_HASH_RE.sub(lambda match: _withhold(match.group(0)), text)
    for label, pattern in SELF_EVIDENT_SECRET_PATTERNS:
        if label == "private_key" or not pattern.groups:
            continue

        def replace(match: re.Match[str]) -> str:
            whole = match.group(0)
            start, end = match.start(1) - match.start(0), match.end(1) - match.start(0)
            if WITHHELD_MARKER_RE.search(whole, 0, end):
                # Withheld by an earlier pass (a URL userinfo): its references are kept.
                return whole
            return whole[:start] + _withhold(match.group(1)) + whole[end:]

        text = pattern.sub(replace, text)
    # The shared redactor's provider formats in every mode (``sk_test_``, ``rk_live_``, ``glpat-``,
    # ``sk-ant-``, ``AIza``...): the patterns above name what proves an exposure (a live key), but
    # a masked view withholds any provider key. A Stripe test-mode key under a key name the
    # key-name rules no longer read was shown in clear.
    return PROVIDER_KEY_RE.sub(lambda match: _withhold(match.group(0)), text)


# An INI/TOML section header (``[client]`` in my.cnf, ``[database]`` in php.ini) starts with ``[``
# but is not JSON: such a body takes the text passes.
_INI_SECTION_RE = re.compile(r"\A\s*\[[^\[\]\"{}:,\r\n]{1,200}\][ \t]*(?:\r?\n|\Z)")
# JSON string values nest other formats (a config file inside an LFI response, a dump in a field):
# the text passes run over each decoded string, at most this deep.
_MAX_NESTED_DEPTH = 2
_NESTED_FORMAT_HINT_RE = re.compile(r"[=:<(\n]")


# A JSON object opens with a member's quoted name or closes at once; a script's ``{ nonce:
# options && options.nonce }`` (a window cut at an object literal) does neither, and its words
# were withheld as the values of a JSON member.
_JSON_OBJECT_OPEN_RE = re.compile(r"\s*\{\s*(?:[\"}]|$)")


def _is_json_text(text: str) -> bool:
    head = text.lstrip()[:1]
    if head == "{":
        return bool(_JSON_OBJECT_OPEN_RE.match(text))
    return head == "[" and not _INI_SECTION_RE.match(text)


_INI_SECTION_AT_RE = re.compile(r"[ \t\r\n]{0,4096}\[[^\[\]\"{}:,\r\n]{1,200}\][ \t]*(?:\r?\n|\Z)")
_BLANKS_RE = re.compile(r"\s*")


def _json_value_end(text: str, position: int) -> int:
    """Where the JSON value opening at ``position`` closes (the text's end if it never does)."""
    depth = 0
    for match in _JSON_TOKEN_RE.finditer(text, position):
        token = match.group(0)
        if token in ("{", "["):
            depth += 1
        elif token in ("}", "]"):
            depth -= 1
            if depth <= 0:
                return match.end()
    return len(text)


def _mask_json_led(text: str, depth: int, *, window: bool = False) -> str:
    """A text that opens with a JSON value.

    The whole text is masked as JSON first, exactly as a JSON body is, so nothing the JSON pass
    withholds anywhere in it (a later ``{"name": "db_password", "value": ...}`` line included)
    is ever shown. What follows the first top-level value once it closes (a log line after
    ``[timestamp]``, a config file after ``{}``, a phpinfo table after a CSS rule) then also
    gets the text passes. ``window``: the text was cut from a resource at an arbitrary offset, so
    a ``{`` or ``[`` at its start proves nothing about its format; the text passes run over all
    of it, as they do when the first value does not parse as JSON."""
    masked = mask_json_text(text, _depth=depth)
    if window or not _parses_as_json(text):
        return _mask_text_passes(masked)
    end = _json_value_end(masked, _BLANKS_RE.match(masked).end())
    if not masked[end:].strip():
        return masked
    return masked[:end] + _mask_text_passes(masked[end:])


def _parses_as_json(text: str) -> bool:
    """Whether the text's first top-level value is JSON (a ``{`` block of PHP, nginx or an env
    file, or a value cut short, is not: the text passes run over all of it)."""
    lead = _BLANKS_RE.match(text).end()
    try:
        json.loads(text[lead:_json_value_end(text, lead)])
    except (ValueError, RecursionError):
        return False
    return True


# Every pass is linear, but masking is still CPU work for whoever asks for the masked view, and
# a masked view never shows what it did not mask. A body longer than this is withheld whole. The
# ceiling is above the archive's default 10 MB capture limit, so it only meets a body that a
# deployment chose to capture beyond it.
MAX_MASKED_BODY_CHARS = 16 * 1024 * 1024


def withheld_body_notice(length: int) -> str:
    """What a masked view shows in place of a body too long to mask."""
    return (
        f"[body withheld: {length} characters is over the {MAX_MASKED_BODY_CHARS} character "
        "limit for masking; a masked view does not show it]"
    )


def archived_body_text(value: Any) -> Any:
    """One archived body as the text the masking passes read (``None`` and non-text kept)."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, (dict, list)):
        # A body the storage layer decoded as JSON: serialize it once and mask the text, so the
        # same rules apply to a stored object and to stored text.
        return json.dumps(value, ensure_ascii=False)
    return value


def _mask_text_passes(text: str) -> str:
    text = mask_yaml_text(text)
    text = mask_html_fields(text)
    text = mask_markup_pairs(text)
    text = mask_markup_connection_strings(text)
    text = mask_markup_elements(text)
    text = mask_table_cells(text)
    text = mask_sql_values(text)
    text = mask_php_defines(text)
    text = mask_quoted_assignments(text)
    text = mask_embedded_objects(text)
    text = mask_encoded_assignments(text)
    text = mask_php_info_superglobals(text)
    text = mask_text_assignments(text)
    return mask_url_userinfo(text)


def mask_body_text(text: str, *, _depth: int = 0, window: bool = False, edges: bool = True) -> str:
    """Every masking pass that applies to one body's text. ``window``: the text is a window cut
    from a resource at an arbitrary offset (``_mask_json_led``). ``edges=False``: the text is
    derived from a body already masked whole (a page outline's field name, caption or text), so
    a known value's fragment at its start or end is not a cut value (``KnownValueScrubber``)."""
    if len(text) > MAX_MASKED_BODY_CHARS:
        return withheld_body_notice(len(text))
    collector = _COLLECTOR.get()
    if collector is not None and collector.found_secret_names():
        # A found value may also be a key name (a weak password ``secretpassword``, or a word
        # sealed from a descriptor): it stays withheld wherever it stands, the key name included,
        # so the key-name rules below would no longer see that key. Read the body's own key-named
        # values first, as written, and withhold them wherever they stand too.
        collector.bind_shadowed(shadowed_values(text, window=window))
    text = _mask_known_values(text, edges=edges)
    text = _mask_format_passes(text, _depth, window=window)
    # Over the whole text as written, JSON-led or not: a URL in a string the nested passes did not
    # decode (a string in a string in a string), never spanning a string's end.
    text = mask_url_userinfo_loose(mask_url_userinfo(text, form="escaped"))
    return mask_provider_secrets(text)


def _mask_format_passes(text: str, depth: int, *, window: bool = False) -> str:
    return _mask_json_led(text, depth, window=window) if _is_json_text(text) else _mask_text_passes(text)


def shadowed_values(text: str, *, window: bool = False) -> list[str]:
    """The values the format passes withhold from ``text`` as written, with no known value masked
    first. Read with a scratch collector: the active one's numbering, dump knowledge and COPY
    position are untouched."""
    probe = WithheldValues("shadow")
    probe.limit = MAX_WITHHELD_VALUES
    with collecting_withheld_values(probe):
        _mask_format_passes(text, 0, window=window)
    return list(probe.values)


def _mask_nested_text(text: str, depth: int) -> str:
    """The formats a JSON string value can carry: JSON, a config file, markup, a SQL dump."""
    if depth >= _MAX_NESTED_DEPTH or len(text) < 6 or not _NESTED_FORMAT_HINT_RE.search(text):
        return text
    if _is_json_text(text):
        return _mask_json_led(text, depth + 1)
    return _mask_text_passes(text)


def withhold_body_secrets(value: Any) -> Any:
    """A masked view of one archived body: text, with every secret value withheld."""
    value = archived_body_text(value)
    if not isinstance(value, str):
        return value
    return mask_body_text(value)


__all__ = [
    "HEAD_VERDICT_KEY",
    "KnownValueScrubber",
    "is_credential_shaped",
    "mask_known_values",
    "mask_cookie_names",
    "withhold_in_document",
    "MAX_MASKED_BODY_CHARS",
    "copy_evidence",
    "looks_like_dump_head",
    "tab_row_run",
    "MAX_WITHHELD_VALUES",
    "archived_body_text",
    "holds_withheld_material",
    "mask_public_http_urls",
    "URL_BEARING_HEADERS",
    "bounded_public_url",
    "copy_block_at",
    "COPY_RESOURCE_KEY",
    "track_copy_blocks",
    "mask_url_secrets",
    "mask_url_userinfo",
    "mask_url_userinfo_redacted",
    "mask_url_userinfo_loose",
    "withhold_url_userinfo",
    "scrub_known_values",
    "withheld_body_notice",
    "WITHHELD_MARKER_RE",
    "WITHHELD_REF_RE",
    "WithheldValues",
    "active_withheld_values",
    "collecting_withheld_values",
    "is_location_value",
    "looks_like_key_literal",
    "mask_markup_pairs",
    "mask_sql_values",
    "mask_table_cells",
    "withheld_preview",
    "is_withheld_key",
    "mask_body_text",
    "mask_before_cut",
    "bounded_masked_text",
    "masked_header_value",
    "mask_cut_bytes",
    "decode_cut",
    "CUT_LOOKAHEAD_CHARS",
    "mask_credential_shaped",
    "mask_selected_string",
    "mask_selected_value",
    "mask_embedded_objects",
    "mask_html_fields",
    "mask_json_text",
    "mask_provider_secrets",
    "mask_string_content",
    "mask_text_assignments",
    "mask_yaml_text",
    "withhold_body_secrets",
]
