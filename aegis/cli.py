"""AEGIS entry point: the shell and the commands for scripts and CI."""
from __future__ import annotations

import argparse
from pathlib import Path

from rich.markup import escape
from rich.text import Text

from . import __version__, results, settings, views
from .catalog import LEVELS
from .config import CONFIG, MODES, resolve_target
from .console import console, warn
from .events import Event, EventBus
from .target.manager import TargetError
from .theme import RED

EPILOG = """\
examples:
  aegis                             open AEGIS
  aegis ./my-app                    open it with that target already chosen
  aegis run ./my-app --mode quick   a headless run, for scripts and CI
  aegis check report.json           replay a report's attacks, no new combat

exit code of run and check: 0 if no findings, 1 if any, 2 if it couldn't check
"""


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aegis", description="One agent attacks your app. Another defends it.",
                                epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=f"AEGIS {__version__}")
    sub = p.add_subparsers(dest="action", metavar="", title="commands")
    s = sub.add_parser("open", help="open AEGIS (what it does if you say nothing)")
    s.add_argument("target", nargs="?", help="project folder")
    s = sub.add_parser("run", help="a headless combat")
    s.add_argument("target", help="project folder")
    s.add_argument("--mode", choices=list(MODES), help="how hard it tries")
    s.add_argument("--fail-on", choices=[*LEVELS, "never"], default="low", help="minimum severity that fails the command (low)")
    s = sub.add_parser("check", help="replay a report's attacks, no new combat")
    s.add_argument("report", nargs="?", type=Path, help="report .json; if omitted, the last combat's")
    s.add_argument("folder", nargs="?", type=Path, help="project folder, if not the report's")
    s = sub.add_parser("doctor", help="check that everything is ready")
    s.add_argument("target", nargs="?", help="project folder")
    return p


def _narrate(ev: Event) -> None:
    """The combat told line by line, for a log."""
    d = ev.data
    if ev.type == "phase":
        console.print(f"■ {d['title']}")
    elif ev.type == "finding":
        console.print(Text.assemble("  ", (d["fid"], RED), f" {d['title']}"))
    elif ev.type == "verdict":
        console.print(f"  {d['finding_id']}: {d['evidence']}", markup=False)
    elif ev.type == "log":
        console.print(f"  {d['message']}", markup=False)


def _run(args: argparse.Namespace) -> int:
    from .orchestrator import Orchestrator

    CONFIG.mode = args.mode or CONFIG.mode
    bus = EventBus()
    bus.subscribe(_narrate)
    report = Orchestrator(bus, resolve_target(args.target)).run()
    if report.get("aborted"):
        views.aborted(report)
        return 2
    views.summary(report)
    views.saved(report)
    if args.fail_on != "never" and any(LEVELS.index(f["severity"]) >= LEVELS.index(args.fail_on) for f in report["findings"]):
        return 1
    return 2 if report["inconclusive"] else 0


def _check(args: argparse.Namespace) -> int:
    report = results.load(args.report) if args.report else results.latest()
    if report is None:
        raise ValueError("No reports yet: run a combat first.")
    return views.recheck(report, results.recheck(EventBus(), report, args.folder))


def main(argv: list[str] | None = None) -> int:
    import sys

    argv = sys.argv[1:] if argv is None else argv
    if not argv or argv[0] not in ("open", "run", "check", "doctor") and not argv[0].startswith("-"):
        argv = ["open", *argv]
    args = _parser().parse_args(argv)
    try:
        if args.action == "open":
            from .shell import Shell

            Shell(args.target).run()
            return 0
        settings.load()
        if args.action == "doctor":
            return 0 if views.doctor(resolve_target(args.target or settings.last_target())) else 2
        return _run(args) if args.action == "run" else _check(args)
    except ValueError as e:
        warn(escape(str(e)))
    except TargetError as e:
        views.aborted({"reason": str(e), "hint": e.hint, "log": e.log})
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
