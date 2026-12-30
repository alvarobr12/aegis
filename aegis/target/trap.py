"""An out-of-band trap: a local listener that proves blind SSRF.

Some bugs never show in the response. If the attacker makes the app fetch a URL, the only
proof is that the app really called out. AEGIS runs this listener on localhost, hands the
Red Team a unique callback URL, and a finding counts only if the app actually hits it.
"""
from __future__ import annotations

import http.server
import threading
import time


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a: object) -> None:
        pass

    def _record(self) -> None:
        self.server.seen.add(self.path)  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    do_GET = do_POST = do_PUT = do_HEAD = _record


class Trap:
    """A listener on 127.0.0.1 that remembers every path it was asked for."""

    def __init__(self) -> None:
        self._server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._server.seen = set()  # type: ignore[attr-defined]
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def netloc(self) -> str:
        return f"127.0.0.1:{self.port}"

    @property
    def seen(self) -> set[str]:
        return self._server.seen  # type: ignore[attr-defined]

    def hit(self, token: str, wait: float = 1.5) -> bool:
        """Was a path carrying this token called? Waits a moment: the call may lag the response."""
        mark = f"aegis-{token}"
        deadline = time.monotonic() + wait
        while True:
            if any(mark in path for path in list(self.seen)):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
