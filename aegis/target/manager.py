"""Start and supervise the app under analysis.

The original project is never touched: a copy is run. How to start it is not predefined — a
launch agent reads the code, installs what it needs and declares the command (see
agents/launcher.py); a command the user set or AEGIS learned skips that. AEGIS then supervises
the process, finds its port, and if it can't start says so with the real error up front.
"""
from __future__ import annotations

import atexit
import ctypes
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import httpx
import psutil

from .. import settings
from ..config import CHECKOUT, CONFIG, HOME, ROOT, TargetSpec
from ..events import Event, EventBus
from ..llm import never_send
from . import privacy, process, wordpress
from .net import Bridge

WORK_BASE = (ROOT / ".aegis_work") if CHECKOUT else (HOME / "work")
KEEP_COPIES = 3
LOG_NAME = ".aegis-target.log"

LAUNCH_TRIES = 3      # times the AI may correct its start command after seeing why it failed
START_LIMIT = 300.0   # seconds a start may take while it shows signs of life (compiling, logging)
START_QUIET = 45.0    # seconds without any sign of life before giving it up
HELPER_GRACE = 5.0    # seconds the requested port gets before settling for another one

_DEPS = ("node_modules", ".venv", "venv")
_SKIP = shutil.ignore_patterns(
    ".git", ".hg", ".svn", "__pycache__", "*.pyc", ".venv", "venv", "node_modules", ".next", ".nuxt", ".tox",
    ".open-next", ".wrangler", ".vercel", ".netlify", ".output", ".svelte-kit",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".turbo", "coverage", ".DS_Store", ".aegis_work", ".aegis_runs",
)

_DATA = re.compile(r"\.(db3?|sqlite3?|json|jsonl|ndjson|csv)(-(wal|shm|journal))?$", re.IGNORECASE)
_NOT_DATA = {*_DEPS, ".git", ".next", ".nuxt", ".output", ".svelte-kit", ".turbo", "__pycache__", "vendor", "wp-includes", "wp-admin"}


@dataclass(frozen=True)
class Launch:
    """A command that starts the app. `cmd` is a shell line; AEGIS supervises the process."""

    label: str
    cmd: str
    cwd: str = "."
    env: dict[str, str] = field(default_factory=dict)


class TargetError(RuntimeError):
    """The app couldn't start. Carries the detail to show the user."""

    def __init__(self, message: str, *, log: str = "", hint: str = "") -> None:
        super().__init__(message)
        self.log = log
        self.hint = hint


def _clone(src: Path, dst: Path) -> bool:
    """Copy-on-write copy of a folder: instant and almost free, or False if the disk can't do it."""
    if sys.platform == "darwin":
        # Not `cp -c`: when it can't clone, it silently makes a full copy.
        clonefile = ctypes.CDLL(None).clonefile
        clonefile.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32)
        return clonefile(os.fsencode(src), os.fsencode(dst), 0) == 0
    if sys.platform == "linux":
        try:
            done = subprocess.run(["cp", "-a", "--reflink=always", str(src), str(dst)], capture_output=True).returncode == 0
        except OSError:
            return False
        if not done:
            shutil.rmtree(dst, ignore_errors=True)
        return done
    return False


def _reuse_deps(source: Path, dst: Path) -> None:
    """Reuse the original's installed dependencies at every level, so the copy boots without
    reinstalling. node_modules is cloned (or copied, if the disk can't): installing in the copy can't touch the
    original, and Turbopack rejects links that leave the project. Venvs hold absolute paths, so
    they are always linked. Dependency dirs are not descended into."""
    for root, dirs, _ in os.walk(source):
        for dep in [d for d in dirs if d in _DEPS]:
            rel = (Path(root) / dep).relative_to(source)
            real, own = (source / rel).resolve(), dst / rel
            if not own.exists():
                own.parent.mkdir(parents=True, exist_ok=True)
                if dep == "node_modules":
                    if not _clone(real, own):
                        shutil.copytree(real, own, symlinks=True, ignore_dangling_symlinks=True)
                    continue
                try:
                    process.link(own, real)
                except OSError:
                    pass
        dirs[:] = [d for d in dirs if d not in _DEPS and d not in (".git", ".aegis_work", ".aegis_runs")]


class Data:
    """The application's data at one moment: its database files and the like."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.dir = tempfile.TemporaryDirectory(prefix="aegis-data-")
        self.files = self.found()
        for rel in self.files:
            self._copy(root / rel, Path(self.dir.name) / rel)

    def found(self) -> set[str]:
        out = set()
        for base, dirs, files in os.walk(self.root):
            dirs[:] = [d for d in dirs if d not in _NOT_DATA]
            for p in (Path(base) / f for f in files if _DATA.search(f)):
                if p.is_file() and not p.is_symlink():
                    out.add(p.relative_to(self.root).as_posix())
        return out

    @staticmethod
    def _copy(src: Path, dst: Path) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)

    def restore(self, keep: Collection[str] = ()) -> None:
        """Leave the data as it was. `keep` are the files the defense changed."""
        for rel in self.found() - self.files - set(keep):
            (self.root / rel).unlink(missing_ok=True)
        for rel in self.files - set(keep):
            self._copy(Path(self.dir.name) / rel, self.root / rel)


class TargetManager:
    def __init__(self, bus: EventBus, spec: TargetSpec) -> None:
        self.bus = bus
        self.spec = spec
        self.port = 0
        self.proc: subprocess.Popen | None = None
        self.workdir: Path | None = None
        self.secrets: dict[str, str] = {}
        self.replaced: dict[str, str] = {}
        self.isolated = False
        self._bridge: Bridge | None = None
        self.brief = ""
        self._launch: Launch | None = None
        self._data: Data | None = None

    def prepare_workdir(self) -> Path | None:
        source = self.spec.source_dir
        if source is None:
            return None
        WORK_BASE.mkdir(parents=True, exist_ok=True)
        name = re.sub(r"[^\w.-]+", "-", self.spec.name) or "project"
        old = sorted(WORK_BASE.glob(f"{name}-[0-9]*"), key=lambda p: p.name, reverse=True)
        for p in old[KEEP_COPIES - 1:]:
            shutil.rmtree(p, ignore_errors=True)
        dst = WORK_BASE / f"{name}-{datetime.now():%Y%m%d-%H%M%S-%f}"
        try:
            shutil.copytree(source, dst, ignore=_SKIP, ignore_dangling_symlinks=True)
        except shutil.Error as e:
            self.bus.log(f"{len(e.args[0])} files could not be copied and are left out", "target", "warn")
        _reuse_deps(source, dst)
        self.workdir = dst
        self._protect(source)
        return dst

    def _protect(self, source: Path) -> None:
        """Leave the copy without the user's real keys and services, unless they allowed them."""
        assert self.workdir is not None
        self.secrets = privacy.secrets(source)
        never_send(self.secrets)
        if not privacy.can_lock():
            how = "use AEGIS inside WSL2" if process.WINDOWS else "install bubblewrap"
            self.bus.log(f"The app and the AI's commands are not isolated from your files here: {how} to shut them in the copy", "target", "warn")
        if settings.project(source).get("real_services") == "yes":
            self.bus.log("Using the project's real keys and services, as you set", "target", "warn")
            return
        self.isolated = True
        self.replaced = privacy.disarm(self.workdir)
        self.secrets |= {f"{name} (copy)": v for name, v in self.replaced.items() if len(v) >= 6 and privacy.is_secret(name, v)}
        if self.replaced:
            self.bus.log(f"Your real services stay out: the copy gets fake values for {', '.join(self.replaced)}", "target")
        if inside := privacy.real_services(source):
            if not privacy.can_cut_net():
                raise TargetError(f"The code connects to a real service ({', '.join(inside)}) and the attack would write to it.",
                                  hint="Use a test one. If it already is: /set real_services yes")
            self.bus.log(f"The code points to {', '.join(inside)}: the copy runs without internet and can't reach it. "
                         "If it's a test service, let it through with /set real_services yes", "target")

    def _env(self) -> dict[str, str]:
        """The user environment without their keys: the analyzed app has no need to see them."""
        env = {k: v for k, v in os.environ.items()
               if k in CONFIG.target_env or not (k.startswith(("AEGIS_", "ANTHROPIC", "OPENAI", "CLAUDE")) or privacy.is_secret(k, v))}
        env.pop("VIRTUAL_ENV", None)
        env.update({
            "PORT": str(self.port), "HOST": CONFIG.host, "PYTHONUNBUFFERED": "1", "PWD": str(self.workdir),
            "AEGIS_TARGET_HOST": CONFIG.host, "AEGIS_TARGET_PORT": str(self.port),
        })
        return env

    def _remembered(self) -> str:
        """A start command the user set (/set command) or one AEGIS learned last time."""
        assert self.spec.source_dir is not None
        return CONFIG.target_cmd or settings.project(self.spec.source_dir).get("command", "")

    def _builtin(self) -> str:
        """AEGIS's own test app is known, so booting the demo costs no AI."""
        from ..config import PRACTICE
        src = self.spec.source_dir
        return f'"{sys.executable}" app.py' if src and (src == PRACTICE or PRACTICE in src.parents) else ""

    def _trusted(self) -> bool:
        """Run the remembered command without asking the AI only when its mode is settled: the user
        set it, it's the built-in test app, or the launch agent already judged it (production or not).
        A learned command with no such verdict is re-planned, so the agent can move it to production."""
        if CONFIG.target_cmd or self._builtin():
            return True
        proj = settings.project(self.spec.source_dir) if self.spec.source_dir else {}
        return bool(proj.get("command")) and "production" in proj

    def start(self) -> None:
        """Leaves the app responding or raises TargetError with the reason."""
        with socket.socket() as s:
            s.bind((CONFIG.host, 0))
            self.port = s.getsockname()[1]
        logs: list[str] = []
        own = self._remembered() or self._builtin()
        if own and self._trusted() and self._launch_one(Launch(own, own), logs) and not self._sick(logs):
            return
        if self._wordpress(logs):
            return
        note = ""
        for left in reversed(range(LAUNCH_TRIES)):
            launch, note, blocked, production = self._plan_with_agent(logs[-1] if logs else "", own)
            if launch is None:
                break
            if blocked and self.spec.source_dir is not None and settings.project(self.spec.source_dir).get("real_services") != "yes":
                self.stop()
                raise TargetError(
                    f"{self.spec.name} needs an external service to run ({blocked}), which isn't available here.",
                    log="\n\n".join([*logs, *([note] if note else [])]),
                    hint="Point it at a test one, or allow the real service with /set real_services yes "
                         "(only if it's a test service, never production).")
            if self._launch_one(launch, logs) and not (left and self._sick(logs)):
                # With stand-ins for real services, the command only works in this copy.
                if self.spec.source_dir is not None and not self.replaced:
                    settings.save_project(self.spec.source_dir, command=launch.cmd, production=production)
                if not production:
                    self.bus.log("Couldn't run it in production; using the development server. "
                                 "Some findings may apply only to dev mode.", "target", "warn")
                return
            self.bus.log("It didn't start: the AI looks at the error and tries again", "target", "warn")
        self.stop()
        log = "\n\n".join([*logs, *([note] if note else [])])
        if self.replaced:
            raise TargetError(
                f"The app needs a real service to start ({', '.join(self.replaced)}), which AEGIS left out to protect you.",
                log=log,
                hint="Point it at a test one, or allow the real service with /set real_services yes "
                     "(only if it's a test service, never production).")
        hint = 'If it starts another way, tell me once: /set command "…"  (the port is in the PORT variable)'
        raise TargetError("The application failed to start.", log=log, hint=hint)

    def _wordpress(self, logs: list[str]) -> bool:
        """A WordPress always starts the same way: no need to ask the AI."""
        kind = wordpress.detect(self.spec.source_dir) if self.spec.source_dir and self.workdir else None
        if kind is None or self.workdir is None or not self.isolated:
            return False
        self.bus.log("It's a WordPress: setting up a disposable site with sample users and content", "target")
        try:
            cmd, self.brief = wordpress.build(self.workdir, kind)
        except (RuntimeError, OSError, ValueError) as e:
            logs.append(str(e))
            return False
        return self._launch_one(Launch("WordPress", cmd, env={"PHP_CLI_SERVER_WORKERS": "4"}), logs)

    def _launch_one(self, launch: Launch, logs: list[str]) -> bool:
        assert self.workdir is not None
        self.bus.log(f"Starting {launch.label}", "target")
        self._data = Data(self.workdir)
        if self._spawn(launch):
            self._launch = launch
            self.bus.emit(Event("target_up", "target", {"url": self.spec.upstream_url}))
            return True
        logs.append(f"$ {launch.cmd}\n{self.log_tail()}".strip())
        return False

    def _plan_with_agent(self, failure: str = "", known: str = "") -> tuple[Launch | None, str, str, bool]:
        """Let an AI agent read the project, install what it needs and declare how it starts.
        `failure` is the last failed attempt, for it to correct; `known` a start command on record
        for the project, to reuse only if it already runs in production. Also returns the agent's
        note, the external service it reported as blocking, and whether the command is production."""
        assert self.workdir is not None
        if not CONFIG.has_credentials():
            raise TargetError("I need an AI connected to work out how to start this project.",
                              hint="Type /connect and pick one — there are free and local options.")
        from ..agents.launcher import build_launch_agent
        from ..agents.tools import ToolContext
        plan: dict[str, str] = {}
        ctx = ToolContext(bus=self.bus, workdir=self.workdir, secrets=self.secrets, isolated=self.isolated,
                          blocked=privacy.remote_hosts(self.spec.source_dir) if self.spec.source_dir else set())
        if not failure:
            self.bus.log("Working out how to start the app", "target")
        task = (f"Get the project '{self.spec.name}' running as a local web server on $HOST:$PORT. Inspect it, "
                "install and build whatever it needs, then declare the start command with launch.")
        if process.WINDOWS:
            task += (" This is Windows: commands run in " + ("Git Bash." if process.git_bash() else "cmd.exe.")
                     + " Virtual environments have Scripts instead of bin.")
        if self.isolated and privacy.can_cut_net():
            task += " The app you launch has NO internet access, only localhost."
        if env := privacy.variables(self.workdir):
            task += (" You can't open the .env files, but the copy already has them, ready to use: "
                     + "; ".join(f"{name} ({', '.join(keys)})" for name, keys in env.items())
                     + ". Try the app with them first. Never overwrite one: if a value must change, replace just that line.")
        if self.replaced:
            task += (f" AEGIS replaced these variables with fake values so nothing real is touched: {', '.join(self.replaced)}. "
                     "Start the app with them as they are. Don't build a stand-in or fake for a missing external service: "
                     "if the app can't run without it, name it in `blocked` and AEGIS will ask the user for a test one.")
        if known:
            task += (f"\n\nThis project was started before with `{known}`. Reuse it only if it already runs the app "
                     "the way production does; if it's a development server, work out the production way instead and "
                     "launch that.")
        if failure:
            task += ("\n\nThis start command was already tried in this same copy and FAILED. Find the cause, fix it and "
                     f"declare a command that works:\n{ctx.hide(failure)}")
        agent = build_launch_agent(ctx, self._env(), plan)
        agent.run(self.bus, task, CONFIG.max_agent_steps)
        cmd = plan.get("command")
        if not cmd and agent.outcome in ("error", "refusal"):
            raise TargetError(f"The AI failed while working out how to start the app: {agent.detail or 'it refused to continue'}.",
                              hint="Try again, or pick another model with /connect.")
        return (Launch(cmd, cmd, plan.get("cwd") or ".") if cmd else None,
                plan.get("note", ""), plan.get("blocked", ""), plan.get("production", True) is not False)

    def _spawn(self, launch: Launch) -> bool:
        assert self.workdir is not None
        self.stop()
        with (self.workdir / LOG_NAME).open("wb") as out:
            try:
                cwd = self.workdir / launch.cwd
                if privacy.can_lock():
                    self._bridge = Bridge(mirror=True) if self.isolated and sys.platform == "linux" else None
                    cmd = privacy.locked(launch.cmd, self.workdir, cwd=cwd, online=not self.isolated, bridge=self._bridge)
                else:
                    cmd = process.shell(launch.cmd)
                self.proc = subprocess.Popen(cmd, cwd=cwd, env={**self._env(), **launch.env}, stdin=subprocess.DEVNULL, stdout=out,
                                             stderr=subprocess.STDOUT, start_new_session=not process.WINDOWS)
            except OSError as e:
                out.write(str(e).encode())
                return False
        atexit.register(self.stop)
        began = alive = time.monotonic()
        life, seen = (0, 0.0), {}
        while self.proc.poll() is None:
            now = time.monotonic()
            if url := self._app_url(seen, now):
                self.spec.upstream_url = url
                return True
            if (sign := self._life()) != life:
                life, alive = sign, now
            if now - began > START_LIMIT or now - alive > START_QUIET:
                break
            time.sleep(.15)
        return False

    def _sick(self, logs: list[str]) -> bool:
        """Is the front page broken for lack of the services AEGIS replaced?"""
        if not self.replaced:
            return False
        r = self._get(self.spec.upstream_url, 60.0)
        if r is not None and r.status_code < 500:
            return False
        logs.append(f"It starts, but / returns {f'HTTP {r.status_code}' if r is not None else 'nothing'}: a replaced service "
                    f"is probably missing.\n{self.log_tail()}")
        return True

    def _tree(self) -> list[psutil.Process]:
        assert self.proc is not None
        try:
            root = psutil.Process(self.proc.pid)
            return [root, *root.children(recursive=True)]
        except psutil.Error:
            return []

    def _life(self) -> tuple[int, float]:
        """What changes while a start makes progress: its log and the whole seconds of CPU it has used."""
        assert self.workdir is not None
        cpu = 0.0
        for p in self._tree():
            try:
                cpu += sum(p.cpu_times()[:2])
            except psutil.Error:
                pass
        return (self.workdir / LOG_NAME).stat().st_size, cpu // 1

    def _listening(self) -> list[str]:
        """Addresses the app or its children listen on. Some servers only open IPv6 (::1)."""
        if self._bridge is not None:
            return [f"http://{CONFIG.host}:{port}" for port in self._bridge.ports]
        found: set[str] = set()
        for p in self._tree():
            try:
                for c in p.net_connections(kind="tcp"):
                    if c.status == psutil.CONN_LISTEN:
                        found.add(f"http://{'[::1]' if c.laddr.ip == '::1' else CONFIG.host}:{c.laddr.port}")
            except psutil.Error:
                pass
        return sorted(found)

    def _app_url(self, seen: dict[str, float], now: float) -> str:
        """Where the app answers; empty if not yet. The requested port rules: another one may be
        a helper (an API, a mock, a hot-reload socket), so it is only accepted if that one stays closed."""
        asked = f"http://{CONFIG.host}:{self.port}"
        urls = self._listening()
        own = [u for u in urls if u.endswith(f":{self.port}")]
        for url in own or [asked]:
            if self._get(url) is not None:
                return url
        if own:
            return ""
        ready = {u: r for u in urls if now - seen.setdefault(u, now) >= HELPER_GRACE and (r := self._get(u)) is not None}
        pages = [u for u, r in ready.items() if "text/html" in r.headers.get("content-type", "")]
        return next(iter([*pages, *ready]), "")

    def log_tail(self, lines: int = 25) -> str:
        path = self.workdir / LOG_NAME if self.workdir else None
        if path is None or not path.exists():
            return ""
        return "\n".join(path.read_text(encoding="utf-8", errors="replace").splitlines()[-lines:]).strip()

    def stop(self) -> None:
        proc, self.proc = self.proc, None
        bridge, self._bridge = self._bridge, None
        if bridge is not None:
            bridge.close()
        if proc is None:
            return
        atexit.unregister(self.stop)
        process.stop(proc, grace=4)

    def restart(self) -> str:
        """Restart the app with the patches. Returns its log if it won't start; empty if fine."""
        if self._launch is None or self._spawn(self._launch):
            return ""
        return self.log_tail() or "The application didn't answer in time."

    @contextmanager
    def clean_slate(self, keep: Collection[str] = ()) -> Iterator[None]:
        """Run the app with its initial data for a moment, then put back what it had."""
        if self._data is None or self.workdir is None:
            yield
            return
        self.stop()
        now = Data(self.workdir)
        try:
            self._data.restore(keep)
            self.restart()
            yield
        finally:
            self.stop()
            now.restore(keep)
            if why := self.restart():
                self.bus.log(f"The app didn't come back after a check: {why.splitlines()[-1]}", "target", "warn")

    @staticmethod
    def _get(url: str, timeout: float = 5.0) -> httpx.Response | None:
        """Does it answer over HTTP? Any response counts, even a 404."""
        try:
            return httpx.get(url + "/", timeout=timeout, trust_env=False)
        except (httpx.HTTPError, httpx.InvalidURL):
            return None
