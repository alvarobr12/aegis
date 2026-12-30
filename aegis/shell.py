"""The AEGIS shell: '/' commands or natural language, always with a next step in sight."""
from __future__ import annotations

import difflib
import shlex
import socket
import sys
import threading
import urllib.parse
import webbrowser
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from prompt_toolkit.completion import Completer, Completion, PathCompleter
from prompt_toolkit.document import Document
from prompt_toolkit.styles import Style
from rich.markup import escape
from rich.padding import Padding
from rich.text import Text

from . import anim, dashboard, providers, results, settings, views
from .config import CONFIG, EFFORTS, MODES, PRACTICE, TargetSpec, resolve_target
from .console import WIDTH, console, heading, hint, note, ok, say, table, warn
from .events import Cancelled, EventBus
from .screen import Log, Screen
from .target.manager import TargetError
from .theme import INK, LINE, MUTE, RED, findings_table, is_open, plural

STYLE = Style.from_dict({
    "prompt": "bold",
    "mute": MUTE,
    "edge": LINE,
})

GROUPS: dict[str, dict[str, tuple[str, str]]] = {
    "Combat": {
        "/engage": ("[target] [mode]", "Attack and defend your project"),
        "/target": ("<folder>", "Choose which project to analyze"),
        "/web": ("", "Open the panel in the browser"),
    },
    "Results": {
        "/findings": ("[number]", "The findings; with a number, one up close"),
        "/patches": ("", "The changes the Blue Team proposes"),
        "/apply": ("", "Copy those changes to your project"),
        "/check": ("", "Replay the attacks, no new combat"),
        "/report": ("", "Open the full report"),
    },
    "Settings": {
        "/connect": ("[provider] [key]", "Connect an AI"),
        "/model": ("[id]", "Choose the provider's model"),
        "/set": ("[setting] [value]", "Change the mode, the effort…"),
        "/set command": ("<command>", "Tell AEGIS how your project starts"),
        "/doctor": ("", "Check that everything is ready"),
    },
    "Session": {
        "/help": ("", "Show this help"),
        "/clear": ("", "Clear the screen"),
        "/quit": ("", "Quit AEGIS"),
    },
}
COMMANDS = {cmd: what for group in GROUPS.values() for cmd, (_, what) in group.items()}
ALIASES = {"/config": "/set", "/exit": "/quit", "/q": "/quit"}
SETTINGS = {
    "mode": "How hard it tries: quick, normal or deep",
    "effort": "How much the AI thinks before acting: low to max",
    "rounds": "Max defense rounds (0: the mode's)",
    "command": "The command to start this project, if AEGIS can't tell",
    "real_services": "Let the attack reach your real keys and services: yes or no",
}
CHOICES = {"effort": EFFORTS, "mode": tuple(MODES), "real_services": ("no", "yes")}


def masked(line: str) -> str:
    """What was typed, without exposing keys in the terminal history."""
    words = line.split()
    if len(words) > 2 and words[0] == "/connect":
        return " ".join([*words[:2], "••••••"])
    return line


class ShellCompleter(Completer):
    """Completes commands, settings, providers and folders, and explains each option."""

    def __init__(self) -> None:
        self.paths = PathCompleter(only_directories=True, expanduser=True)

    def get_completions(self, document: Document, complete_event: Any) -> Any:
        words = document.text_before_cursor.split(" ")
        last, first = words[-1], ALIASES.get(words[0], words[0])
        options: Any = ()
        if len(words) == 1:
            options = COMMANDS.items() if last.startswith("/") else ()
        elif first == "/set":
            options = SETTINGS.items() if len(words) == 2 else ((v, "") for v in CHOICES.get(words[1], ())) if len(words) == 3 else ()
        elif first == "/model" and len(words) == 2:
            options = ((m, "in use" if m == CONFIG.model else "") for m in providers.cached_models())
        elif first == "/connect" and len(words) == 2:
            options = ((p.key, providers.menu_note(p) or p.label) for p in providers.PRESETS.values())
        elif first == "/connect" and words[1] == "openai" and len(words) == 3:
            options = (("https://", "its address, then your key and the model"),)
        elif first == "/engage" and not last.startswith((".", "/", "~")) and not MODES.keys() & words[1:-1]:
            options = ((m.key, m.note) for m in MODES.values())
        elif first in ("/target", "/engage") and len(words) == 2 and last:
            yield from self.paths.get_completions(Document(last), complete_event)
        for value, what in options:
            if value.startswith(last):
                yield Completion(value, start_position=-len(last), display_meta=what)


class Shell:
    def __init__(self, target: str | None = None) -> None:
        settings.load()
        providers.autoconnect()
        self.spec = resolve_target(target or settings.last_target())
        self.report = results.latest()
        self.todo: list[tuple[str, str]] = []
        self.web_url = ""
        self.copilot: Any = None
        self.log: Log | None = None

    def facts(self) -> anim.Facts:
        ink = anim.INK
        practice = self.spec.source_dir and PRACTICE in self.spec.source_dir.parents
        rows = [
            ("Target", f"{self.spec.name}{', test app' if practice else ''}", ink),
            ("AI", CONFIG.model, ink) if CONFIG.has_credentials() else ("AI", "not connected", RED),
            ("Mode", f"{CONFIG.profile.label}, {plural(CONFIG.max_rounds, 'round', 'rounds')} of defense", ink),
        ]
        if self.web_url:
            rows.append(("Web", self.web_url, ink))
        if self.report and results.is_about(self.report, self.spec) and not self.report["inconclusive"]:
            fs = self.report["final_score"]
            rows.append(("Last combat", f"{fs['score']}/100, {plural(fs['open'], 'open finding', 'open findings')}", RED if fs["open"] else ink))
        return rows

    def suggestion(self) -> tuple[str, str]:
        """The command that helps most right now and what it does."""
        if not CONFIG.has_credentials():
            return "/connect ", "connect an AI"
        return self.todo[0] if self.todo else ("/engage", f"attack {self.spec.name}")

    def status(self) -> str:
        """The situation in one line, for the copilot."""
        facts = "; ".join(f"{name}: {value}" for name, value, _ in self.facts())
        command, what = self.suggestion()
        return f"{facts}. Recommended next step: {command.strip()} ({what})"

    def run(self) -> None:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            for line in sys.stdin:
                if line.strip() and not self.handle(line.strip()):
                    return
            return

        terminal = sys.stdout
        self.log = console.file = Log(terminal)
        scene = anim.Scene(self.facts, lambda: self.report if results.is_about(self.report, self.spec) else None)
        screen = Screen(self.log, scene, self.handle, completer=ShellCompleter(), style=STYLE, suggest=self.suggestion,
                        interrupt=self.interrupt, truecolor=console.color_system == "truecolor")

        @contextmanager
        def takeover():
            with screen.terminal():
                console.file = terminal
                try:
                    yield
                finally:
                    console.file = self.log

        dashboard.takeover, dashboard.stop = takeover, screen.stop
        self.welcome()
        try:
            screen.run()
        finally:
            console.file = terminal

    def welcome(self) -> None:
        """On open: where to start."""
        command, what = self.suggestion()
        rows = [(command.strip(), what)]
        if results.is_about(self.report, self.spec):
            rows.append(("/findings", "review the last combat"))
        rows += [("/target <folder>", "choose what to analyze"), ("/help", "see all commands")]
        heading("To start", "you can also ask in your own words")
        table(rows, "bold", MUTE)
        if self.log:
            self.log.top = 0

    def interrupt(self, thread: int) -> None:
        """Ctrl+C while working: silence the copilot. The rest finishes on its own, quickly."""
        if self.copilot:
            self.copilot.bus.cancel(thread)

    def handle(self, line: str) -> bool:
        """Handles what is typed. Returns False if it should quit."""
        console.print()
        say("[bold]›[/]", Text(masked(line), "bold"))
        try:
            self.dispatch(line) if line.startswith("/") else self.converse(line)
        except SystemExit:
            return False
        except Cancelled:
            console.print()
            hint("Interrupted.")
        except TargetError as e:
            views.aborted({"reason": str(e), "hint": e.hint, "log": e.log})
        except Exception as e:
            warn(escape(str(e)))
        return True

    def dispatch(self, line: str) -> None:
        try:
            cmd, *args = shlex.split(line)
        except ValueError:
            return warn("You left a quote open.")
        cmd = ALIASES.get(cmd.lower(), cmd.lower())
        if cmd not in COMMANDS:
            near = difflib.get_close_matches(cmd, [*COMMANDS, *ALIASES], n=1)
            return warn(f"No such command {escape(cmd)}. " + (f"Did you mean [bold]{near[0]}[/]?" if near else "See them all in [bold]/help[/]."))
        self.todo = [step for step in self.todo if step[0].split()[0] != cmd]
        getattr(self, f"c_{cmd[1:]}")(args)

    def converse(self, text: str) -> None:
        """Natural language: the copilot handles it and types the commands for you."""
        if not CONFIG.has_credentials():
            warn("To understand you I need an AI connected. Meanwhile, commands work: [bold]/help[/]")
            return self.c_connect([])
        if self.copilot is None:
            from .assistant import Copilot

            commands = "\n".join(f"{c} {args}: {what}" for g in GROUPS.values() for c, (args, what) in g.items())
            self.copilot = Copilot(self, commands)
        self.copilot.turn(text)

    def c_engage(self, args: list[str]) -> None:
        for a in args:
            if a.lower() in MODES:
                CONFIG.mode = a.lower()
            elif a.isdigit():
                CONFIG.max_rounds = int(a)
            else:
                self.spec = self._target(a)
        settings.save_target(self.spec)
        state = dashboard.fight(self.spec)
        if state.report is None:
            return views.aborted(state.aborted or {"reason": "The combat did not finish in time."})
        self.report = state.report
        views.summary(self.report)
        self.todo = views.next_steps(self.report)

    def _target(self, text: str) -> TargetSpec:
        """The named target; the current one also works by its bare name."""
        return self.spec if text == self.spec.name else resolve_target(text)

    def c_target(self, args: list[str]) -> None:
        if args:
            self.spec, self.todo = self._target(" ".join(args)), []
            settings.save_target(self.spec)
        ok(f"Target: [bold]{escape(self.spec.name)}[/]")
        if self.spec.source_dir:
            hint(f"{escape(str(self.spec.source_dir))}. AEGIS works on a copy.")
        if not args:
            hint("Change it with [bold]/target <folder>[/]. [bold]/target test-app[/] returns to the bundled app.")

    def c_web(self, args: list[str]) -> None:
        if not self.web_url:
            import uvicorn

            from .web.server import create_app

            wanted = int(args[0]) if args and args[0].isdigit() else 7000
            try:
                sock = socket.create_server(("127.0.0.1", wanted))
            except OSError:
                sock = socket.create_server(("127.0.0.1", 0))
            server = uvicorn.Server(uvicorn.Config(create_app(), log_level="critical"))
            threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True).start()
            self.web_url = f"http://127.0.0.1:{sock.getsockname()[1]}"
        ok(f"Panel at [bold]{self.web_url}[/]")
        webbrowser.open(self.web_url)

    def _last(self) -> dict[str, Any] | None:
        """The last report, also if the combat was launched from the web."""
        self.report = results.latest() or self.report
        if self.report is None:
            hint("No results yet: run a combat with [bold]/engage[/].")
        return self.report

    def c_findings(self, args: list[str]) -> None:
        r = self._last()
        if r is None:
            return
        if args:
            f = views.pick(r, args[0])
            return views.finding(f) if f else warn(f"No finding «{escape(args[0])}». See them with [bold]/findings[/]")
        n = sum(map(is_open, r["findings"]))
        heading("Findings", f"{r['target']['name']}, {plural(n, 'open', 'open')} of {len(r['findings'])}")
        if not r["findings"]:
            return console.print(Text("  The Red Team proved none. That doesn't guarantee there aren't any.", MUTE))
        console.print(Padding(findings_table(r["findings"], numbers=True), (0, 2)), width=min(console.width, WIDTH))
        note("Look at one up close by its number: [bold]/findings 1[/]")

    def c_patches(self, args: list[str]) -> None:
        r = self._last()
        if r is None:
            return
        if not r["patches"]:
            return hint("The last combat left no changes.")
        views.patches(r)
        if any(not why for _, why in results.pending(r)):
            note("If they convince you, copy them to your project with [bold]/apply[/]")

    def c_apply(self, args: list[str]) -> None:
        r = self._last()
        if r is None:
            return
        plan = results.pending(r)
        todo = [p["path"] for p, why in plan if not why]
        if args and args[0].lower() == "yes" and todo:
            done, backup = results.apply(r)
            ok(f"Copied to your project: [bold]{escape(', '.join(done))}[/]")
            return hint(f"The originals are in {escape(str(backup))}. Check the fix with [bold]/check[/]")
        for p, why in plan:
            (warn if why else ok)(f"{escape(p['path'])}{f': {why}' if why else ''}")
        if not todo:
            return hint("Nothing to copy.")
        hint(f"Will change in {escape(r['target']['source'])}. To confirm: [bold]/apply yes[/]")
        self.todo.insert(0, ("/apply yes", "confirm it"))

    def c_check(self, args: list[str]) -> None:
        r = self._last()
        if r is None:
            return
        views.recheck(r, results.recheck(EventBus(), r))

    def c_report(self, args: list[str]) -> None:
        r = self._last()
        if r is None:
            return
        path = Path(r["html_report"])
        if not path.exists():
            return warn("That report is no longer on disk.")
        webbrowser.open(path.as_uri())
        ok("Report opened in the browser")
        console.print(Text(f"  {path}", MUTE), soft_wrap=True)

    def c_connect(self, args: list[str]) -> None:
        if not args:
            heading("Connect an AI", "/connect <provider> <key>")
            rows = []
            for p in providers.PRESETS.values():
                ready = providers.ready(p)
                state = "in use" if providers.in_use(p) else "ready" if ready else "off" if p.local else "needs a key"
                rows.append((p.key, Text(state, INK if ready or state == "in use" else MUTE), providers.menu_note(p)))
            table(rows, "bold", INK, MUTE)
            note("Any other AI: [bold]/connect openai https://its-address/v1 YOUR_KEY MODEL[/]")
            note(f"For a pentest, a model that won't refuse: [bold]{escape(providers.unblocked_hint())}[/].")
            return note("The key is stored on your machine, readable only by you. [bold]/connect forget[/] deletes them all.")
        if args[0].lower() == "forget":
            CONFIG.api_key = ""
            return ok(f"{plural(settings.forget_keys(), 'key removed', 'keys removed')} from this machine")
        if why := providers.apply(*args):
            return warn(escape(why))
        settings.save()
        self._warm_models()
        p = providers.PRESETS[args[0].lower()]
        where = p.label if p.base_url else urllib.parse.urlsplit(CONFIG.base_url).hostname
        ok(f"Connected to [bold]{escape(where)}[/] with model {escape(CONFIG.model)}")
        hint("Check that it answers: [bold]/doctor[/]. Other models from this provider: [bold]/model[/]")

    def c_set(self, args: list[str]) -> None:
        if not args:
            heading("Settings", "/set <setting> <value>")
            return table([(key, self._setting(key), what) for key, what in SETTINGS.items()], "bold", INK, MUTE)
        key, value = args[0].lower(), " ".join(args[1:])
        if key not in SETTINGS:
            return warn(f"No setting {escape(key)}. See them in [bold]/set[/]")
        if key in CHOICES and value not in CHOICES[key]:
            return hint(f"{key}: {escape(self._setting(key))}. Can be {', '.join(CHOICES[key])}.")
        if key == "rounds" and not value.isdigit():
            return hint("rounds is a number. 0 lets the mode decide.")
        if key in ("command", "real_services"):
            if self.spec.source_dir is None:
                return warn("Only makes sense with a project: pick its folder with [bold]/target[/]")
            if key == "real_services":
                settings.save_project(self.spec.source_dir, real_services=value)
                if value == "yes":
                    warn("The attack can change or delete data in the services of this project. Only for test ones.")
                return ok(f"{key}: [bold]{value}[/]")
            if not value:
                note(f"{escape(self.spec.name)} starts with: [bold]{escape(self._setting(key))}[/]")
                return hint("Change it with [bold]/set command npm run dev[/]. [bold]/set command automatic[/] lets AEGIS work it out.")
            settings.save_project(self.spec.source_dir, command="" if value == "automatic" else value)
        else:
            setattr(CONFIG, key, int(value) if key == "rounds" else value)
            settings.save()
        ok(f"{key}: [bold]{escape(self._setting(key))}[/]")
        if key == "mode":
            hint(f"{CONFIG.profile.label}: {CONFIG.profile.note}.")

    def c_model(self, args: list[str]) -> None:
        """With nothing, lists the provider's models; with an id, picks it."""
        if not CONFIG.has_credentials():
            return warn("Connect an AI first with [bold]/connect[/]")
        if args:
            CONFIG.model = args[0]
            settings.save()
            self._warm_models()
            return ok(f"Model: [bold]{escape(CONFIG.model)}[/]")
        heading("Models", f"{escape(CONFIG.model)} in use")
        ids = providers.model_ids(refresh=True)
        if not ids:
            return note("This provider won't list them. Pick one by hand: [bold]/model <id>[/]")
        table([(m, Text("in use", INK) if m == CONFIG.model else Text("", MUTE)) for m in ids[:80]], "bold", INK)
        if len(ids) > 80:
            note(f"…and {len(ids) - 80} more.")
        note("Choose one with [bold]/model <id>[/] (tab completes them).")

    def _warm_models(self) -> None:
        """Fetch the provider's models in the background so tab-completion is ready."""
        threading.Thread(target=providers.model_ids, kwargs={"refresh": True}, daemon=True).start()

    def _setting(self, key: str) -> str:
        """A setting's current value, as shown."""
        if key == "command":
            folder = self.spec.source_dir
            return (settings.project(folder).get("command") if folder else "") or "automatic"
        if key == "real_services":
            folder = self.spec.source_dir
            return (settings.project(folder).get(key) if folder else "") or "no"
        if key == "rounds":
            return str(CONFIG.max_rounds)
        return str(getattr(CONFIG, key))

    def c_doctor(self, args: list[str]) -> None:
        if views.doctor(self.spec):
            note("All set. Start with [bold]/engage[/]")

    def c_help(self, args: list[str]) -> None:
        heading("Commands", "you can also ask in your own words")
        wide = console.width >= 90
        for i, (group, commands) in enumerate(GROUPS.items()):
            if i:
                console.print()
            rows = [(Text.assemble((cmd, "bold"), (f" {params}", MUTE)), what) for cmd, (params, what) in commands.items()]
            if wide:
                table([("" if j else group, *row) for j, row in enumerate(rows)], MUTE, INK, INK, first=(12, 28))
            else:
                table(rows, INK, INK, first=(28,))
        note("The wheel, or PgUp/PgDn, scrolls the conversation.")

    def c_clear(self, args: list[str]) -> None:
        self.log.clear() if self.log else console.clear()

    def c_quit(self, args: list[str]) -> None:
        raise SystemExit(0)
