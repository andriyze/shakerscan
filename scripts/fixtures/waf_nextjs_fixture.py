#!/usr/bin/env python3
"""Realistic Cloudflare-style strict WAF + Next.js App Router Server Action test fixture.

Used by scripts/real_user_acceptance.py against both Enterprise instances
and standalone local OSS installations.

Zero external dependencies (Python 3.10+ stdlib only).
"""
from __future__ import annotations

import argparse
import collections
import email.parser
import email.policy
import json
import os
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

VALID_EMAIL = os.environ.get("FIXTURE_ADMIN_EMAIL", "admin@lab.test")
VALID_PASSWORD = os.environ.get("FIXTURE_ADMIN_PASSWORD", "LabAdmin!2026#Secure")
SESSION_COOKIE_NAME = "next_lab_session"
SESSION_COOKIE_VALUE = "sess_admin_ok_99182"
ACTION_ID = "7f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a"

BLOCKED_UA_SUBSTRINGS = (
    "python-httpx",
    "python-requests",
    "shakerscan",
    "sqlmap",
    "nuclei",
    "dalfox",
    "ffuf",
    "katana",
)

AUDIT_LOCK = threading.Lock()
AUDIT_LOG: collections.deque[dict] = collections.deque(maxlen=500)


def _record_audit(entry: dict) -> None:
    with AUDIT_LOCK:
        AUDIT_LOG.append(entry)


def _check_waf(path: str, headers) -> tuple[bool, str | None]:
    """Return (blocked, rule_name) mimicking strict Cloudflare WAF + Bot rules."""
    for name in headers:
        if "shakerscan" in name.lower():
            return True, f"header-name-shakerscan:{name}"

    ua = (headers.get("User-Agent") or "").strip()
    if not ua:
        return True, "missing-user-agent"
    ua_l = ua.lower()
    for bad in BLOCKED_UA_SUBSTRINGS:
        if bad in ua_l:
            return True, f"scanner-user-agent:{bad}"

    origin = (headers.get("Origin") or "").strip().lower()
    if "shakerscan" in origin:
        return True, f"scanner-cors-origin:{origin}"

    path_only = urlsplit(path).path
    if "shakerscan" in path_only.lower():
        return True, f"scanner-path:{path_only}"
    if "/.absent" in path_only.lower() or "/.canary" in path_only.lower():
        return True, f"dotfile-canary:{path_only}"

    return False, None


def _parse_multipart(content_type: str, body: bytes) -> dict[str, str] | None:
    if not content_type.lower().startswith("multipart/form-data"):
        return None
    raw = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1") + body
    msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
    if not msg.is_multipart():
        return None
    fields: dict[str, str] = {}
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        if name:
            payload = part.get_payload(decode=True) or b""
            fields[name] = payload.decode("utf-8", errors="replace")
    return fields


def _has_valid_session(headers) -> bool:
    cookie_header = headers.get("Cookie") or ""
    for chunk in cookie_header.split(";"):
        k, _, v = chunk.strip().partition("=")
        if k.strip() == SESSION_COOKIE_NAME and v.strip() == SESSION_COOKIE_VALUE:
            return True
    return False


def _login_html(error_msg: str = "", next_path: str = "/admin") -> str:
    err_block = f'<p class="error" role="alert">{error_msg}</p>' if error_msg else ""
    action_meta = json.dumps({"id": ACTION_ID, "bound": "$@1"})
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Lab Portal — Sign In</title>
</head>
<body>
  <main>
    <h1>Lab Portal Sign In</h1>
    {err_block}
    <form method="POST" action="/login" enctype="multipart/form-data">
      <input type="hidden" name="$ACTION_REF_1" value="" />
      <input type="hidden" name="$ACTION_1:0" value='{action_meta}' />
      <input type="hidden" name="$ACTION_1:1" value="[]" />
      <input type="hidden" name="next" value="{next_path}" />
      <label>Email <input type="email" name="email" autocomplete="username" required /></label>
      <label>Password <input type="password" name="password" autocomplete="current-password" required /></label>
      <button type="submit">Sign in</button>
    </form>
  </main>
</body>
</html>
"""


class WafNextJsHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return

    def _send(
        self,
        status: int,
        body: bytes | str,
        content_type: str = "text/html; charset=utf-8",
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Powered-By", "Next.js")
        self.send_header("CF-Ray", f"lab{int(time.time() * 1000) % 1000000:06d}-LAB")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        route = parsed.path

        if route == "/__waf_audit" and self.headers.get("X-Fixture-Audit") == "1":
            with AUDIT_LOCK:
                rows = list(AUDIT_LOG)
            self._send(200, json.dumps({"count": len(rows), "requests": rows}), "application/json")
            return
        if route == "/__waf_audit/reset" and self.command == "POST" and self.headers.get("X-Fixture-Audit") == "1":
            with AUDIT_LOCK:
                AUDIT_LOG.clear()
            self._send(200, json.dumps({"reset": True}), "application/json")
            return
        if route == "/healthz":
            self._send(200, json.dumps({"status": "ok"}), "application/json")
            return

        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(min(length, 2 * 1024 * 1024)) if length > 0 else b""

        blocked, rule = _check_waf(self.path, self.headers)
        entry = {
            "ts": round(time.time(), 3),
            "method": self.command,
            "path": self.path,
            "header_names": list(self.headers.keys()),
            "x_shakerscan_run": self.headers.get("X-ShakerScan-Run") or "",
            "user_agent": self.headers.get("User-Agent") or "",
            "content_type": self.headers.get("Content-Type") or "",
            "waf_blocked": blocked,
            "waf_rule": rule,
            "status": 403 if blocked else None,
            "auth_result": None,
        }

        if blocked:
            _record_audit(entry)
            self._send(
                HTTPStatus.FORBIDDEN,
                f"<html><head><title>403 Forbidden</title></head><body><h1>Access denied</h1><p>Blocked by WAF rule: {rule}</p></body></html>",
                extra_headers={"X-WAF-Rule": rule or "blocked"},
            )
            return

        if route == "/" and self.command in ("GET", "HEAD"):
            entry["status"] = 200
            _record_audit(entry)
            self._send(
                200,
                """<!DOCTYPE html><html><head><title>Lab Portal</title></head><body>
                <h1>Lab Portal</h1>
                <nav><a href="/login">Sign in</a> | <a href="/admin">Admin</a> | <a href="/about">About</a></nav>
                <p>Protected Next.js App Router test fixture behind strict WAF edge.</p>
                </body></html>""",
            )
            return

        if route == "/about" and self.command in ("GET", "HEAD"):
            entry["status"] = 200
            _record_audit(entry)
            self._send(200, "<!DOCTYPE html><html><body><h1>About Lab Portal</h1></body></html>")
            return

        if route == "/login" and self.command in ("GET", "HEAD"):
            qs = parse_qs(parsed.query)
            next_path = (qs.get("next") or ["/admin"])[0]
            entry["status"] = 200
            _record_audit(entry)
            self._send(200, _login_html(next_path=next_path))
            return

        if route == "/login" and self.command == "POST":
            ctype = self.headers.get("Content-Type") or ""
            fields = _parse_multipart(ctype, body)
            if fields is None:
                entry["status"] = 400
                entry["auth_result"] = "rejected_non_multipart"
                _record_audit(entry)
                self._send(
                    400,
                    json.dumps({"error": "Next.js Server Action login requires multipart/form-data"}),
                    "application/json",
                )
                return

            if "$ACTION_REF_1" not in fields or "$ACTION_1:0" not in fields:
                entry["status"] = 400
                entry["auth_result"] = "rejected_missing_action_fields"
                _record_audit(entry)
                self._send(
                    400,
                    json.dumps({"error": "Missing Next.js $ACTION_REF_1 / $ACTION_1:0 fields"}),
                    "application/json",
                )
                return

            origin = (self.headers.get("Origin") or "").strip()
            host = (self.headers.get("Host") or "").strip()
            if origin and host and urlsplit(origin).netloc != host:
                entry["status"] = 403
                entry["auth_result"] = "rejected_origin_mismatch"
                _record_audit(entry)
                self._send(403, json.dumps({"error": "Invalid Server Action Origin"}), "application/json")
                return

            email_val = (fields.get("email") or "").strip()
            pass_val = fields.get("password") or ""
            if email_val == VALID_EMAIL and pass_val == VALID_PASSWORD:
                entry["status"] = 303
                entry["auth_result"] = "authenticated"
                _record_audit(entry)
                next_dest = fields.get("next") or "/admin"
                self._send(
                    303,
                    "",
                    extra_headers={
                        "Location": next_dest,
                        "Set-Cookie": f"{SESSION_COOKIE_NAME}={SESSION_COOKIE_VALUE}; Path=/; HttpOnly; SameSite=Lax",
                    },
                )
                return

            entry["status"] = 200
            entry["auth_result"] = "invalid_credentials"
            _record_audit(entry)
            self._send(200, _login_html(error_msg="Invalid email or password."))
            return

        if route == "/admin" and self.command in ("GET", "HEAD"):
            if not _has_valid_session(self.headers):
                entry["status"] = 307
                entry["auth_result"] = "unauthenticated_redirect"
                _record_audit(entry)
                self._send(307, "", extra_headers={"Location": "/login?next=%2Fadmin"})
                return
            entry["status"] = 200
            entry["auth_result"] = "authorized_admin"
            _record_audit(entry)
            self._send(
                200,
                f"""<!DOCTYPE html><html><head><title>Lab Admin</title></head><body>
                <h1>Lab Admin Console</h1>
                <p>Welcome, Lab Administrator ({VALID_EMAIL})</p>
                <form method="POST" action="/api/admin/settings">
                  <input type="hidden" name="flag" value="1" />
                  <button type="submit">Update setting</button>
                </form>
                </body></html>""",
            )
            return

        if route == "/api/admin/settings" and self.command == "POST":
            if not _has_valid_session(self.headers):
                entry["status"] = 401
                entry["auth_result"] = "unauthorized_api"
                _record_audit(entry)
                self._send(401, json.dumps({"error": "Authentication required"}), "application/json")
                return
            entry["status"] = 200
            entry["auth_result"] = "admin_mutation_ok"
            _record_audit(entry)
            self._send(
                200,
                json.dumps({"updated": True, "actor": VALID_EMAIL}),
                "application/json",
            )
            return

        if route == "/api/public/ping" and self.command in ("GET", "POST"):
            entry["status"] = 200
            _record_audit(entry)
            self._send(200, json.dumps({"pong": True, "method": self.command}), "application/json")
            return

        entry["status"] = 404
        _record_audit(entry)
        self._send(404, "<!DOCTYPE html><html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self) -> None:
        self._handle()

    def do_HEAD(self) -> None:
        self._handle()

    def do_POST(self) -> None:
        self._handle()

    def do_PUT(self) -> None:
        self._handle()

    def do_DELETE(self) -> None:
        self._handle()

    def do_OPTIONS(self) -> None:
        self._handle()


def main() -> None:
    parser = argparse.ArgumentParser(description="Cloudflare-style WAF + Next.js Server Action fixture")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8899)
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), WafNextJsHandler)
    print(f"waf_nextjs_fixture listening on http://{args.host}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
