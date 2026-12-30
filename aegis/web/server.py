"""AEGIS's local web: the same combat as in the terminal, in the browser.

It serves only this machine and its own page: another site open in the browser can't launch
combats or touch your project through it.
"""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .. import config, results, settings
from ..config import CONFIG, MODES, PRACTICE, resolve_target
from ..events import Event, EventBus
from ..target.manager import TargetError
from ..theme import MEANING, STATUS, describe_tool, outcome, posture, severity

STATIC = Path(__file__).parent / "static"
REPORT_POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

Message = dict[str, Any]


def _report_url(report: dict[str, Any]) -> str:
    return "/reports/" + Path(report["html_report"]).name


def _finding(f: dict[str, Any]) -> Message:
    label, level = severity(f)
    keys = ("fid", "title", "endpoint", "evidence", "impact", "recommendation", "status", "retest", "curl", "owasp")
    return {**{k: f.get(k, "") for k in keys}, "severity": label, "level": level, "cwe": f"CWE-{f['cwe']}" if f.get("cwe") else ""}


def _verdict(r: dict[str, Any]) -> Message:
    fs, own = r["final_score"], PRACTICE in Path(r["target"]["source"] or "/").parents
    return {
        "score": fs["score"], "grade": fs["grade"], "says": posture(fs), "inconclusive": r["inconclusive"], "notes": r["notes"],
        "unverified": r["unverified"], "findings": [_finding(f) for f in r["findings"]],
        "patches": [{"path": p["path"], "new": p["new"], "diff": p["diff"].rstrip().splitlines()[3:], "why": why} for p, why in results.pending(r)],
        "report": _report_url(r), "check": bool(r["findings"]) and not own,
    }


def dress(ev: Event) -> Message | None:
    """A combat event as the page understands it, or nothing if it doesn't care."""
    t, d, team = ev.type, ev.data, ev.actor
    if t in ("agent_text", "agent_think"):
        return {"type": "say", "team": team, "kind": t[6:], "text": d["text"]}
    if t == "tool_call":
        verb, what = describe_tool(d["name"], d.get("input"))
        return {"type": "do", "team": team, "verb": verb, "what": what, "http": d["name"] == "http_request"}
    if t == "tool_result":
        label, tone = outcome(d["name"], d["result"], d["is_error"])
        return {"type": "done", "team": team, "label": label, "tone": tone}
    if t == "finding":
        return {"type": t, **_finding(d)}
    if t == "score":
        return {"type": t, "phase": d["phase"], "score": d["score"], "grade": d["grade"],
                "open": d.get("open", 0), "total": d.get("total", 0)}
    if t == "engagement_end":
        return {"type": "end", **_verdict(d)}
    if t == "patch":
        return {"type": t}
    return {"type": t, **d} if t in ("engagement_start", "phase", "verdict", "log", "aborted") else None


class Arena:
    """The combat and everything in it: whoever opens or reloads the page sees it all."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.past: list[Message] = []
        self.listeners: set[Callable[[Message], None]] = set()
        self.busy = False
        self.bus = EventBus()
        self.worker: threading.Thread | None = None
        self.report: dict[str, Any] | None = None

    def follow(self, listener: Callable[[Message], None]) -> list[Message]:
        with self.lock:
            self.listeners.add(listener)
            return [dict(m) for m in self.past]

    def leave(self, listener: Callable[[Message], None]) -> None:
        with self.lock:
            self.listeners.discard(listener)

    def tell(self, m: Message, ts: float = 0) -> None:
        with self.lock:
            if ts:
                m["ts"] = ts
            last = self.past[-1] if self.past else {}
            if m["type"] == "say" and all(last.get(k) == m[k] for k in ("type", "team", "kind")):
                last["text"] += m["text"]
            else:
                self.past.append(dict(m))
            for listener in self.listeners:
                listener(m)

    def _heard(self, ev: Event) -> None:
        if ev.type == "engagement_end":
            self.report = ev.data
        if m := dress(ev):
            self.tell(m, ev.ts)

    def _work(self, job: Callable[[], None]) -> None:
        """Fills the arena with a job on another thread. One at a time."""
        def run() -> None:
            try:
                job()
            except TargetError as e:
                self.tell({"type": "problem", "text": f"{e} {e.hint}".strip()})
            except Exception as e:
                self.tell({"type": "problem", "text": f"Internal AEGIS error: {e}"})
            finally:
                self.busy = False
                self.tell({"type": "idle"})

        self.busy = True
        self.worker = threading.Thread(target=run, daemon=True)
        self.worker.start()

    def start(self, target: str, mode: str, allow: bool) -> None:
        from ..orchestrator import Orchestrator

        with self.lock:
            if self.busy:
                raise ValueError("A combat is already running.")
            spec = resolve_target(target or None)
            CONFIG.mode = mode if mode in MODES else CONFIG.mode
            settings.save_target(spec)
            self.past, self.report, self.bus = [], None, EventBus()
            self.bus.subscribe(self._heard)
            self.tell({"type": "reset"})
            self._work(lambda: Orchestrator(self.bus, spec).run() and None)

    def stop(self) -> None:
        if self.busy and self.worker:
            self.bus.cancel(self.worker.ident or 0)

    def apply(self) -> None:
        with self.lock:
            if self.busy or not self.report:
                raise ValueError("There are no changes to copy right now.")
            done, backup = results.apply(self.report)
            self.tell({"type": "applied", "files": done, "backup": str(backup), "patches": _verdict(self.report)["patches"]})

    def check(self) -> None:
        with self.lock:
            report = self.report
            if self.busy or not report:
                raise ValueError("There are no attacks to replay right now.")

            def job() -> None:
                left = 0
                for f, status, why in results.recheck(EventBus(), report):
                    left += status == "open"
                    self.tell({"type": "checked", "fid": f["fid"], "status": status, "why": why})
                self.tell({"type": "check_end", "open": left})

            self.tell({"type": "checking"})
            self._work(job)


def _facts() -> Message:
    """What the splash page needs to know before starting."""
    last = results.latest()
    target = settings.last_target() or ""
    return {
        "model": CONFIG.model, "ready": CONFIG.has_credentials(),
        "target": "" if target and PRACTICE in Path(target).parents else target, "mode": CONFIG.mode,
        "modes": [{"key": m.key, "label": m.label, "note": m.note} for m in MODES.values()],
        "words": {k: {"label": label, "means": MEANING[k]} for k, (label, _) in STATUS.items()},
        "last": last and {"name": last["target"]["name"], "score": last["final_score"]["score"], "report": _report_url(last)},
    }


def create_app() -> FastAPI:
    app, arena = FastAPI(title="AEGIS", docs_url=None, redoc_url=None, openapi_url=None), Arena()
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])

    @app.middleware("http")
    async def protect(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers.setdefault("Content-Security-Policy", (
            f"default-src 'self'; connect-src 'self' ws://{request.headers.get('host', '')}; img-src 'self' data:; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"))
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-cache"
        return response

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/api/config")
    def facts() -> Message:
        return _facts()

    @app.get("/reports/{name}")
    async def report(name: str) -> FileResponse:
        for path in config.RUNS_DIR.glob("report-*.html"):
            if path.name == name:
                return FileResponse(path, media_type="text/html", headers={"Content-Security-Policy": REPORT_POLICY})
        raise HTTPException(status_code=404, detail="Report not found")

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        if urlparse(socket.headers.get("origin", "")).netloc != socket.headers.get("host"):
            return await socket.close(1008)
        await socket.accept()
        loop, queue = asyncio.get_running_loop(), asyncio.Queue()

        def listen(m: Message) -> None:
            loop.call_soon_threadsafe(queue.put_nowait, m)

        async def send() -> None:
            while True:
                await socket.send_json(await queue.get())

        await socket.send_json({"type": "hello", "past": arena.follow(listen), "busy": arena.busy})
        sender = asyncio.create_task(send())
        try:
            while True:
                m = await socket.receive_json()
                try:
                    if m.get("action") == "start":
                        await asyncio.to_thread(arena.start, str(m.get("target") or ""), str(m.get("mode") or ""), m.get("allow") is True)
                    elif m.get("action") in ("stop", "apply", "check"):
                        await asyncio.to_thread(getattr(arena, m["action"]))
                except (ValueError, OSError) as e:
                    queue.put_nowait({"type": "problem", "text": str(e)})
        except (WebSocketDisconnect, ValueError, AttributeError):
            pass
        finally:
            arena.leave(listen)
            sender.cancel()

    app.mount("/static", StaticFiles(directory=STATIC), name="static")
    return app
