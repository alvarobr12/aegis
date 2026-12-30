"""Local networking for the locked copy: a proxy to install packages and, on Linux, a bridge.

On Linux the copy runs in a network of its own, without a way out. The bridge joins both ends through
unix sockets: AEGIS reaches the app, and the app the user's local services, always on localhost.
This file also runs by itself inside that network, so it only uses the standard library.
"""
from __future__ import annotations

import contextlib
import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from pathlib import Path
from typing import Callable, Iterable

HOST = "127.0.0.1"


def _pipe(a: socket.socket, b: socket.socket) -> None:
    """Join two connections until both ends finish."""
    def copy(src: socket.socket, dst: socket.socket) -> None:
        with contextlib.suppress(OSError):
            while data := src.recv(65536):
                dst.sendall(data)
        with contextlib.suppress(OSError):
            dst.shutdown(socket.SHUT_WR)

    back = threading.Thread(target=copy, args=(b, a), daemon=True)
    back.start()
    copy(a, b)
    back.join()


def _serve(server: socket.socket, handle: Callable[[socket.socket], None]) -> None:
    def one(conn: socket.socket) -> None:
        with conn, contextlib.suppress(OSError, ValueError):
            handle(conn)

    def loop() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=one, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def _close(server: socket.socket) -> None:
    # Closing alone doesn't wake up the thread waiting in accept().
    with contextlib.suppress(OSError):
        server.shutdown(socket.SHUT_RDWR)
    server.close()


def _until(conn: socket.socket, end: bytes, limit: int = 65536) -> bytes:
    data = b""
    while end not in data and len(data) < limit and (more := conn.recv(4096)):
        data += more
    return data


class Proxy:
    """A web proxy on localhost: only ports 80 and 443, and never the project's real services."""

    def __init__(self, blocked: Iterable[str] = ()) -> None:
        self.blocked = {h.lower() for h in blocked}
        self._server = socket.create_server((HOST, 0))
        self.port = self._server.getsockname()[1]
        _serve(self._server, self._handle)

    def allows(self, host: str, port: int) -> bool:
        host = host.lower().rstrip(".")
        return port in (80, 443) and not any(host == b or host.endswith("." + b) for b in self.blocked)

    def env(self) -> dict[str, str]:
        url = f"http://{HOST}:{self.port}"
        java = " ".join(f"-D{s}.proxyHost={HOST} -D{s}.proxyPort={self.port}" for s in ("http", "https"))
        names = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "YARN_HTTP_PROXY", "YARN_HTTPS_PROXY")
        return {**dict.fromkeys(names, url), "NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
                "NODE_USE_ENV_PROXY": "1", "JAVA_TOOL_OPTIONS": java}

    def _handle(self, conn: socket.socket) -> None:
        head, _, rest = _until(conn, b"\r\n\r\n").partition(b"\r\n\r\n")
        first, *headers = head.decode("latin-1").split("\r\n")
        method, target, version = first.split(" ")
        tunnel = method == "CONNECT"
        url = urllib.parse.urlsplit(f"//{target}" if tunnel else target)
        host, port = url.hostname or "", url.port or (443 if tunnel else 80)
        if not self.allows(host, port):
            conn.sendall(b"HTTP/1.1 403 Blocked by AEGIS\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        try:
            out = socket.create_connection((host, port), timeout=30)
        except OSError:
            conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return
        with out:
            out.settimeout(None)
            if tunnel:
                conn.sendall(f"{version} 200 OK\r\n\r\n".encode())
            else:
                path = urllib.parse.urlunsplit(("", "", url.path or "/", url.query, ""))
                kept = [h for h in headers if not re.match(r"(proxy-)?connection:", h, re.IGNORECASE)]
                out.sendall("\r\n".join([f"{method} {path} {version}", *kept, "Connection: close", "", ""]).encode("latin-1"))
            out.sendall(rest)
            _pipe(conn, out)

    def close(self) -> None:
        _close(self._server)


def listening() -> set[int]:
    """Ports open on this network's localhost (Linux)."""
    ports = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        with contextlib.suppress(OSError):
            for line in Path(table).read_text().splitlines()[1:]:
                _, local, _, state, *_ = line.split()
                ip, port = local.split(":")
                if state == "0A" and (not ip.strip("0") or re.fullmatch(r"[0-9A-F]{6}7F|0{24}01000000", ip)):
                    ports.add(int(port, 16))
    return ports


class Side:
    """One end of the bridge: offers its open ports and opens here the ones of the other end."""

    def __init__(self, own: Path, peer: Path, *, mirror: bool = True, ports: Callable[[], set[int]] = listening) -> None:
        self.peer, self._ports = peer, ports
        self.mirrors: dict[int, socket.socket] = {}
        self.ready, self._closed = threading.Event(), threading.Event()
        self._server = socket.socket(socket.AF_UNIX)
        self._server.bind(str(own))
        self._server.listen(128)
        _serve(self._server, self._answer)
        if mirror:
            threading.Thread(target=self._follow, daemon=True).start()

    def _answer(self, conn: socket.socket) -> None:
        # Byte by byte: what comes after the line belongs to the connection.
        ask = b""
        while not ask.endswith(b"\n"):
            if not (c := conn.recv(1)):
                return
            ask += c
        if ask == b"?\n":
            conn.sendall(json.dumps(sorted(self._ports() - set(self.mirrors))).encode())
            return
        for host in (HOST, "::1"):
            with contextlib.suppress(OSError):
                with socket.create_connection((host, int(ask))) as app:
                    return _pipe(conn, app)

    def _dial(self, ask: str) -> socket.socket:
        s = socket.socket(socket.AF_UNIX)
        try:
            s.connect(str(self.peer))
            s.sendall(f"{ask}\n".encode())
        except OSError:
            s.close()
            raise
        return s

    def _follow(self) -> None:
        while not self._closed.is_set():
            with contextlib.suppress(OSError, ValueError):
                with self._dial("?") as s:
                    s.settimeout(5)
                    data = b""
                    while more := s.recv(65536):
                        data += more
                there = set(json.loads(data))
                for port in set(self.mirrors) - there:
                    _close(self.mirrors.pop(port))
                for port in there - set(self.mirrors):
                    self._mirror(port)
                self.ready.set()
            self._closed.wait(.2)

    def _mirror(self, port: int) -> None:
        def forward(conn: socket.socket) -> None:
            with self._dial(str(port)) as there:
                _pipe(conn, there)

        with contextlib.suppress(OSError):  # in use here, or reserved to the system
            self.mirrors[port] = socket.create_server((HOST, port), backlog=128)
            _serve(self.mirrors[port], forward)

    def close(self) -> None:
        self._closed.set()
        for server in (self._server, *list(self.mirrors.values())):
            _close(server)


class Bridge:
    """The AEGIS end, and the command that starts the other one. `mirror`: open here the app's ports."""

    def __init__(self, *, mirror: bool) -> None:
        # In /tmp: the path of a unix socket can't be long.
        self.folder = Path(tempfile.mkdtemp(prefix="aegis-", dir="/tmp"))
        self._side = Side(self.folder / "out", self.folder / "in", mirror=mirror)

    @property
    def ports(self) -> list[int]:
        return sorted(self._side.mirrors)

    def wrap(self, command: list[str]) -> list[str]:
        return [sys.executable, "-I", str(Path(__file__).resolve()), str(self.folder), *command]

    def close(self) -> None:
        self._side.close()
        shutil.rmtree(self.folder, ignore_errors=True)


def _inside(folder: Path, command: list[str]) -> int:
    side = Side(folder / "in", folder / "out")
    side.ready.wait(5)
    return subprocess.call(command)


if __name__ == "__main__":
    sys.exit(_inside(Path(sys.argv[1]), sys.argv[2:]))
