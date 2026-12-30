"""Replay scripts: a finding's recipe as a script anyone can run, with no AEGIS and no AI.

`replay.py` carries the steps as data and replays them against a patched build: exit 0 if the
attack still works, 1 if it no longer does, 2 if it could not even run. `replay.sh` is the same
steps as plain curl. The verdict is the one AEGIS uses: the proof text (or status, or a missing
header) must appear again in the last response. Findings that only AEGIS can judge (a blind SSRF
through its trap, an XSS confirmed in a browser, a one-shot attack that needs the app reset) ship
the steps for the record but say so instead of printing a verdict.
"""
from __future__ import annotations

SENTINEL = "aegisreplayuniq"
_SUPPORTED = {"text", "status", "missing_header", "missing_cookie_flag"}

_HEADER = '#!/usr/bin/env python3\n'

# The replayer below is standalone: it imports only the standard library so it runs anywhere
# Python 3 does, and it embeds the recipe as base64 so an untrusted payload can never be code.
_REPLAYER = r'''"""Reproduce one AEGIS finding against your app, on your own, without AEGIS or any AI.

    python3 {name} --base-url http://127.0.0.1:8000

Exit code: 0 the attack still works (open), 1 it no longer does (fixed), 2 it could not run.
Fill any ‹NAME› placeholder with the real value first; each run uses a fresh random id.
"""
import argparse
import base64
import json
import re
import secrets
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

RECIPE = "__RECIPE__"
SENTINEL = "__SENTINEL__"
SAFE = {"GET", "HEAD", "OPTIONS"}


def squeeze(s):
    return re.sub(r"\s+", "", s)


class Jar:
    def __init__(self):
        self.items = {}

    def learn(self, headers):
        for value in headers:
            first = value.split(";")
            name, _, val = first[0].strip().partition("=")
            meta = {a.partition("=")[0].strip().lower(): a.partition("=")[2].strip() for a in first[1:]}
            gone = meta.get("max-age", "1").startswith("-") or meta.get("max-age") == "0" or "1970" in meta.get("expires", "")
            if gone:
                self.items.pop(name, None)
            elif name:
                self.items[name] = (val, meta.get("path") or "/")

    def header(self, path):
        return "; ".join(f"{n}={v}" for n, (v, where) in self.items.items() if path.startswith(where))


def origin(url):
    m = re.match(r"(https?)://([^/:]+)(?::(\d+))?", url, re.I)
    if not m:
        return None
    scheme, host, port = m.group(1).lower(), m.group(2).lower(), m.group(3)
    return scheme, host, int(port) if port else (443 if scheme == "https" else 80)


def send(base, step, jars, uniq, timeout, insecure):
    sub = lambda s: s.replace(SENTINEL, uniq)
    session = step.get("session", "main")
    jar = Jar() if session == "anon" else jars.setdefault(session, Jar())
    method = step["method"]
    target = sub(step["target"])
    body = sub(step["body"]).encode() if step.get("body") is not None else None
    headers = {k: sub(v) for k, v in step.get("headers", {}).items() if k.lower() not in ("host", "content-length")}
    own = next((v for k, v in headers.items() if k.lower() == "cookie"), None)
    headers = {k: v for k, v in headers.items() if k.lower() != "cookie"}
    handlers = [_NoRedirect()]
    if insecure:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    status, got, text = 0, [], ""
    for _ in range(7):
        path = target.split("?", 1)[0]
        cookie = own if own is not None else jar.header(path)
        req = urllib.request.Request(base + target, data=body, method=method,
                                     headers={**headers, **({"Cookie": cookie} if cookie else {})})
        try:
            r = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            r = e
        except (urllib.error.URLError, ValueError, OSError) as e:
            return None, f"the request failed ({type(e).__name__}: {e})"
        status, got = r.status, [(k.lower(), v) for k, v in r.headers.items()]
        text = r.read(400_000).decode("utf-8", "replace")
        r.close()
        jar.learn([v for k, v in got if k.lower() == "set-cookie"])
        where = next((v for k, v in got if k.lower() == "location"), "")
        if not (step.get("follow", True) and status in (301, 302, 303, 307, 308) and where):
            break
        nxt = urllib.parse.urljoin(base + target, where)
        if origin(nxt) != origin(base):
            break
        target = nxt[len(base):] if nxt.startswith(base) else re.sub(r"^https?://[^/]+", "", nxt) or "/"
        if status == 303 or (status in (301, 302) and method not in SAFE):
            method, body = "GET", None
            headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
    raw = f"HTTP {status}\n" + "\n".join(f"{k}: {v}" for k, v in got) + f"\n\n{text}"
    return {"status": status, "headers": got, "raw": raw}, ""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def holds(proof, last):
    kind, value = proof["kind"], proof["value"]
    if kind == "status":
        return str(last["status"]) == value.strip()
    if kind == "missing_header":
        ok = 200 <= last["status"] < 400
        return ok and not any(k.lower() == value.strip().lower() for k, _ in last["headers"])
    if kind == "missing_cookie_flag":
        flag = value.strip().lower()
        jars = [v.split(";") for k, v in last["headers"] if k.lower() == "set-cookie"]
        return bool(flag) and any(flag not in (a.partition("=")[0].strip().lower() for a in attrs) for _, *attrs in jars)
    return bool(value.strip()) and squeeze(value) in squeeze(last["raw"])


def main():
    data = json.loads(base64.b64decode(RECIPE))
    ap = argparse.ArgumentParser(description="Reproduce an AEGIS finding against your app.")
    ap.add_argument("--base-url", default=data.get("base") or "http://127.0.0.1:8000", help="your application's address")
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    ap.add_argument("--json", action="store_true", dest="as_json")
    args = ap.parse_args()
    base = args.base_url.rstrip("/")
    uniq = secrets.token_hex(3)
    jars, last = {}, None
    for step in data["steps"]:
        last, why = send(base, step, jars, uniq, args.timeout, args.insecure)
        if last is None:
            out = {"verdict": "error", "why": why}
            print(json.dumps(out) if args.as_json else f"COULD NOT RUN: {why}")
            return 2
    open_ = holds(data["proof"], last)
    why = "the proof still appears" if open_ else "the proof no longer appears"
    if args.as_json:
        print(json.dumps({"verdict": "open" if open_ else "fixed", "why": why, "status": last["status"]}))
    else:
        print(("STILL OPEN — " if open_ else "FIXED — ") + why + f" (HTTP {last['status']})")
    return 0 if open_ else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
'''


def supported(kind: str) -> bool:
    return kind in _SUPPORTED


def render_py(recipe: dict, name: str = "replay.py") -> str:
    """The standalone replayer with this recipe baked in."""
    import base64
    import json

    blob = base64.b64encode(json.dumps(recipe, ensure_ascii=False).encode()).decode()
    body = _REPLAYER.replace("{name}", name, 1).replace("__RECIPE__", blob).replace("__SENTINEL__", SENTINEL)
    return _HEADER + body
