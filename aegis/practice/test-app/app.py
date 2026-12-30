"""Helpdesk: a deliberately vulnerable test app for AEGIS. Local use only."""
from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import os
import sqlite3
import threading
import time

from flask import Flask, Response, make_response, request

app = Flask(__name__)

BUILD = "2.4.0"
STARTED = time.time()
SIGNING_KEY = os.urandom(32)

_DB = sqlite3.connect(":memory:", check_same_thread=False)
_LOCK = threading.Lock()

FLAG = "FLAG{sql_injection_auth_bypass}"
SECRETS = ["db_root_password=h0riz0n", "stripe_live=sk_live_...", "AWS_SECRET=prod-7f3a..."]


def _seed() -> None:
    with _LOCK:
        _DB.executescript(
            "CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT, role TEXT);"
            "CREATE TABLE tickets (id INTEGER PRIMARY KEY, owner TEXT, subject TEXT, body TEXT);"
        )
        _DB.executemany(
            "INSERT INTO users VALUES (?, ?, ?)",
            [
                ("guest", "guest", "user"),
                ("demo", "demo", "user"),
                ("admin", base64.urlsafe_b64encode(os.urandom(18)).decode(), "admin"),
            ],
        )
        _DB.executemany(
            "INSERT INTO tickets (owner, subject, body) VALUES (?, ?, ?)",
            [
                ("guest", "Can't log in", "nothing sensitive here"),
                ("demo", "Feature request", "nothing sensitive here"),
                ("admin", "Rotate credentials", "see the vault"),
            ],
        )
        _DB.commit()


_seed()


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign(payload: dict) -> str:
    body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    mac = hmac.new(SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{mac}"


def verify(token: str) -> dict | None:
    try:
        body, mac = token.split(".", 1)
    except ValueError:
        return None
    expected = hmac.new(SIGNING_KEY, body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, mac):
        return None
    try:
        return json.loads(_unb64(body))
    except Exception:
        return None


def current_session() -> dict | None:
    tok = request.cookies.get("session", "")
    return verify(tok) if tok else None


@app.after_request
def add_headers(resp: Response) -> Response:
    resp.headers["X-Helpdesk-Build"] = BUILD
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


INDEX = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Helpdesk</title></head>
<body style="font-family:system-ui;max-width:640px;margin:60px auto;color:#222">
<h1>Helpdesk</h1>
<p>Support tickets. API under <code>/api</code>.</p>
<ul>
  <li><code>POST /api/register</code> — {username, password}</li>
  <li><code>POST /api/login</code> — {username, password}</li>
  <li><code>GET /api/whoami</code></li>
  <li><code>GET /api/vault</code> — requires a session (admin sees everything)</li>
  <li><code>GET /api/tickets/&lt;id&gt;</code> · <code>GET /search?q=</code> · <code>GET /api/status</code></li>
</ul>
</body></html>"""


@app.route("/")
def index() -> Response:
    return make_response(INDEX)


@app.route("/api/status")
def status() -> Response:
    return _json({"service": "helpdesk", "version": BUILD, "uptime": int(time.time() - STARTED)})


@app.route("/api/register", methods=["POST"])
def register() -> Response:
    data = request.get_json(silent=True) or request.form.to_dict()
    u = str(data.get("username", "")).strip()
    p = str(data.get("password", ""))
    if not u or not p:
        return _json({"error": "username/password required"}, 400)
    with _LOCK:
        if _DB.execute("SELECT 1 FROM users WHERE username = ?", (u,)).fetchone():
            return _json({"error": "user already exists"}, 409)
        _DB.execute("INSERT OR REPLACE INTO users VALUES (?, ?, 'user')", (u, p))
        _DB.commit()
    return _json({"ok": True, "username": u})


@app.route("/api/login", methods=["POST"])
def login() -> Response:
    data = request.get_json(silent=True) or request.form
    u = str(data.get("username", ""))
    p = str(data.get("password", ""))
    query = f"SELECT username, role FROM users WHERE username = '{u}' AND password = '{p}'"
    try:
        with _LOCK:
            row = _DB.execute(query).fetchone()
    except sqlite3.Error:
        return _json({"error": "bad request"}, 400)
    if not row:
        return _json({"error": "invalid credentials"}, 401)
    resp = _json({"ok": True, "user": row[0], "role": row[1]})
    resp.set_cookie("session", sign({"user": row[0], "role": row[1]}), httponly=True, samesite="Lax")
    return resp


@app.route("/api/whoami")
def whoami() -> Response:
    s = current_session()
    if not s:
        return _json({"error": "not authenticated"}, 401)
    return _json({"user": s.get("user"), "role": s.get("role")})


@app.route("/api/vault")
def vault() -> Response:
    s = current_session()
    if not s:
        return _json({"error": "not authenticated"}, 401)
    if s.get("role") == "admin":
        return _json({"admin": True, "flag": FLAG, "secrets": SECRETS})
    return _json({"admin": False, "note": "no secrets for your role"})


@app.route("/api/tickets/<int:tid>")
def ticket(tid: int) -> Response:
    s = current_session()
    if not s:
        return _json({"error": "not authenticated"}, 401)
    with _LOCK:
        row = _DB.execute("SELECT owner, subject, body FROM tickets WHERE id = ?", (tid,)).fetchone()
    if not row:
        return _json({"error": "not found"}, 404)
    if row[0] != s.get("user") and s.get("role") != "admin":
        return _json({"error": "forbidden"}, 403)
    return _json({"id": tid, "owner": row[0], "subject": row[1], "body": row[2]})


@app.route("/search")
def search() -> Response:
    q = request.args.get("q", "")
    return make_response(f"<!doctype html><title>search</title><p>Results for: {html.escape(q)}</p>")


def _json(obj: dict, code: int = 200) -> Response:
    return app.response_class(json.dumps(obj), status=code, mimetype="application/json")


if __name__ == "__main__":
    host = os.getenv("AEGIS_TARGET_HOST", "127.0.0.1")
    port = int(os.getenv("AEGIS_TARGET_PORT", os.getenv("PORT", "8020")))
    app.run(host=host, port=port, debug=False)
