"""A form POST that first reads its own page: the form's hidden fields and the page's cookies.

Many sign-in forms carry a per-session anti-CSRF token in a hidden input (DVWA's ``user_token``,
Django's ``csrfmiddlewaretoken``, Rails' ``authenticity_token``, Laravel's ``_token``) and refuse
a POST without it, or with a token from another session. A default-credential attempt that sent
only the user name and password was refused by every such login however right the pair was: a
driven DVWA Hunt sent ``admin``/``password`` and got the sign-in page back.

``http.request`` with ``form_prefetch: true`` (a POST with ``form_body``) GETs ``form_page`` (or
the POST's own path) first, then sends the form that posts to the request's path with its hidden
fields and its submit button added and the page's cookies set. A field the request already names is never replaced,
and nothing the page holds is shown: the values only travel in that one POST.
"""
from __future__ import annotations

from html.parser import HTMLParser
import re
from typing import Any
import urllib.parse

MAX_HIDDEN_FIELDS = 16
MAX_FIELD_VALUE_CHARS = 4_000
_FIELD_NAME = re.compile(r"^[A-Za-z0-9_.$:\-\[\]]{1,128}$")


def needs_multipart_form(enctype: str, fields: dict[str, str] | Any) -> bool:
    """True for explicit multipart/form-data forms or Next.js App Router Server Action forms."""
    if str(enctype or "").strip().lower().split(";", 1)[0].strip() == "multipart/form-data":
        return True
    if isinstance(fields, dict):
        return any(str(name).startswith("$ACTION_") for name in fields)
    return False


def encode_multipart_form(fields: dict[str, str], *, boundary: str | None = None) -> tuple[str, str]:
    """Encode string form fields as RFC 7578 ``multipart/form-data`` and return ``(content_type, body)``."""
    import uuid
    if not boundary:
        try:
            from scanner_tools import traffic_attribution as _ta
        except ModuleNotFoundError:
            from scanner.scanner_tools import traffic_attribution as _ta
        boundary = _ta.multipart_boundary(uuid.uuid4().hex[:16])
    parts: list[str] = []
    for name, value in fields.items():
        escaped = str(name).replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{escaped}"\r\n\r\n'
            f"{value}\r\n"
        )
    parts.append(f"--{boundary}--\r\n")
    return f"multipart/form-data; boundary={boundary}", "".join(parts)


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {str(name).lower(): str(value or "") for name, value in attrs}
        if tag.lower() == "form" and self._current is None:
            self._current = {
                "action": values.get("action", ""),
                "method": values.get("method", "GET").upper(),
                "enctype": values.get("enctype", "").strip().lower(),
                "inputs": [],
            }
        elif tag.lower() == "input" and self._current is not None:
            self._current["inputs"].append({"name": values.get("name", ""),
                                            "type": values.get("type", "text").lower(),
                                            "value": values.get("value", "")})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def _path_of(url: str) -> str:
    return urllib.parse.urlsplit(url).path or "/"


def form_details(html: str, *, page_url: str, post_url: str) -> tuple[dict[str, str], str]:
    """The hidden inputs (and the first named submit button) plus ``enctype`` of the POST form on
    ``page_url`` that submits to ``post_url``'s path; when no form names that action, the page's one
    POST form with a password input. Empty dict and ``""`` otherwise."""
    parser = _FormParser()
    try:
        parser.feed(str(html or ""))
        parser.close()
    except Exception:  # noqa: BLE001 - a page that does not parse adds nothing
        return {}, ""
    posting = [form for form in parser.forms if form["method"] == "POST"]
    target = _path_of(post_url)

    def posts_to_target(form: dict[str, Any]) -> bool:
        # The action is the page's text: one that is no URL (``http://[``) is a form that posts
        # elsewhere, never an error of the request.
        try:
            return _path_of(urllib.parse.urljoin(page_url, form["action"] or page_url)) == target
        except ValueError:
            return False

    chosen = [form for form in posting if posts_to_target(form)]
    if len(chosen) != 1:
        chosen = [form for form in posting if any(item["type"] == "password" for item in form["inputs"])]
    if len(chosen) != 1:
        return {}, ""
    fields: dict[str, str] = {}
    # A browser sends the submit button it clicked; some applications act only when that field
    # arrives (DVWA processes its sign-in only when ``Login`` is posted).
    submit = next((item for item in chosen[0]["inputs"]
                   if item["type"] == "submit" and _FIELD_NAME.match(item["name"])), None)
    for item in [*chosen[0]["inputs"], *([submit] if submit else [])]:
        name = item["name"]
        if item is not submit and (item["type"] != "hidden") or not _FIELD_NAME.match(name) or name in fields:
            continue
        value = item["value"]
        if len(value) > MAX_FIELD_VALUE_CHARS or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            continue
        fields[name] = value
        if len(fields) >= MAX_HIDDEN_FIELDS:
            break
    return fields, str(chosen[0].get("enctype") or "").strip().lower()


def hidden_fields(html: str, *, page_url: str, post_url: str) -> dict[str, str]:
    """The hidden inputs (and the first named submit button) of the POST form on ``page_url`` that submits to ``post_url``'s path; when
    no form names that action, the page's one POST form with a password input. Empty otherwise."""
    fields, _enctype = form_details(html, page_url=page_url, post_url=post_url)
    return fields
