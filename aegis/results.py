"""What remains after a combat: saved reports, patches to apply and attacks to replay.

None of this is a new combat: it only replays what was already proven.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from . import config
from .agents.tools import ToolContext, digest, write_text
from .config import CONFIG, PRACTICE, TargetSpec
from .events import EventBus
from .evidence import Poc, Slate, trapping
from .target.manager import TargetError, TargetManager
from .target.privacy import secrets
from .target.trap import Trap

Report = dict[str, Any]


def load(path: Path) -> Report:
    """Read a report. ValueError if that file is not one."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = None
    if not isinstance(data, dict) or "patches" not in data:
        raise ValueError(f"{path} is not an AEGIS report.")
    return data


def latest() -> Report | None:
    """The last combat's report, if one remains."""
    for path in sorted(config.RUNS_DIR.glob("report-*.json"), reverse=True):
        try:
            return load(path)
        except ValueError:
            continue
    return None


def is_about(report: Report | None, spec: TargetSpec) -> bool:
    """Is this report for the target chosen now?"""
    if report is None:
        return False
    t = report["target"]
    return bool(spec.source_dir) and t["source"] == str(spec.source_dir)


def _patched(report: Report, patch: dict[str, Any], ctx: ToolContext) -> tuple[Path, str]:
    """The project file and how it should end up, with its secrets back in place."""
    source = Path(report["target"]["source"])
    return (source / patch["path"]).resolve(), ctx.reveal(patch["after"])


def pending(report: Report) -> list[tuple[dict[str, Any], str]]:
    """Each patch with the reason it can't be copied; empty if it can."""
    source = Path(report["target"]["source"]).resolve()
    if PRACTICE in source.parents:
        return [(p, "the test app is left as is, so you can replay") for p in report["patches"]]
    ctx = ToolContext(bus=EventBus(), secrets=secrets(source))
    out = []
    for p in report["patches"]:
        path, after = _patched(report, p, ctx)
        now = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
        if source not in path.parents:
            why = "is outside the project"
        elif now == after:
            why = "already applied"
        elif now is None and not p["new"]:
            why = "isn't in your project"
        elif now is not None and p["new"]:
            why = "you already have a file with that name"
        elif now is not None and digest(now) != p["sha256"]:
            why = "you changed it after the combat"
        elif "\ufffd" in after:
            why = "not UTF-8: copy the change by hand"
        else:
            why = ""
        out.append((p, why))
    return out


def apply(report: Report) -> tuple[list[str], Path]:
    """Copy the patches that can be to the project. Returns which and where the originals go."""
    backup = config.RUNS_DIR / Path(report["report_path"]).stem.replace("report", "originales")
    ctx = ToolContext(bus=EventBus(), secrets=secrets(Path(report["target"]["source"]).resolve()))
    done = []
    for p, why in pending(report):
        if why:
            continue
        path, after = _patched(report, p, ctx)
        if path.exists():
            saved = backup / p["path"]
            saved.parent.mkdir(parents=True, exist_ok=True)
            saved.write_bytes(path.read_bytes())
        path.parent.mkdir(parents=True, exist_ok=True)
        write_text(path, after)
        done.append(p["path"])
    return done, backup


def recheck(bus: EventBus, report: Report, folder: Path | None = None) -> Iterator[tuple[dict[str, Any], str, str]]:
    """Replay the report's attacks against the application as it is now.

    For each finding, says whether it still holds ("open"), no longer does ("resolved") or is unknown.
    """
    t = report["target"]
    spec = TargetSpec(source_dir=folder or (Path(t["source"]) if t["source"] else None), upstream_url=t["upstream"], name=t["name"])
    if not spec.source_dir or not spec.source_dir.is_dir():
        raise TargetError(f"Can't find the project at {spec.source_dir or t['source']} anymore.")
    manager = TargetManager(bus, spec)
    trap = Trap()
    try:
        manager.prepare_workdir()
        ctx = ToolContext(bus=bus, secrets=manager.secrets)
        manager.start()
        CONFIG.target_url = spec.upstream_url
        with trapping(trap):
            for f in report["findings"]:
                yield f, *_repeat([Poc.from_dict(ctx.reveal(p)) for p in f["pocs"]], spec.upstream_url, manager.clean_slate)
    finally:
        manager.stop()
        trap.close()


def _repeat(pocs: list[Poc], base: str, slate: Slate | None = None) -> tuple[str, str]:
    """One variant working is enough for the finding to still be there."""
    status, why = "resolved", ""
    for poc in pocs:
        run = poc.run(base, slate=slate)
        if run.ok:
            return "open", "the attack still works"
        if not poc.stable:
            status, why = "unknown", "can't be replayed on a freshly started application: check by hand"
        elif run.last is None or run.last.error:
            status, why = "unknown", run.why
        else:
            why = why or run.why
    return status, why
