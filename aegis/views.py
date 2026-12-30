"""What the terminal shows outside combat: the verdict, a finding, the changes and the doctor."""
from __future__ import annotations

import platform
from pathlib import Path
from typing import Any, Iterable

from rich.align import Align
from rich.console import Group
from rich.markup import escape
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from . import __version__, config, pixels, results
from .config import CONFIG, PRACTICE, TargetSpec
from .console import PROSE, WIDTH, console, heading, hint, note, ok, table, warn
from .theme import (
    MEANING, MUTE, RED, STATUS,
    bar, findings_table, kv, plural, posture, ranked, score_color, severity,
)

Report = dict[str, Any]


def stage_name(phase: str) -> str:
    return "Attack" if phase == "post-attack" else phase.replace("round-", "Defense ")


def aborted(why: dict[str, str]) -> None:
    """The combat never started or was cut short: what happened, what to do and the detail."""
    console.print()
    warn(escape(why["reason"]))
    if why.get("hint"):
        hint(escape(why["hint"]))
    if why.get("log"):
        console.print(Padding(Text(why["log"], MUTE), (1, 4)))


def _score(r: Report, beside: Table | None) -> Table:
    """The score in large, the path to it and, if there's room, the findings beside it."""
    fs = r["final_score"]
    color = score_color(fs["score"])
    track = Table.grid(padding=(0, 2, 0, 0))
    for s in r["score_timeline"]:
        track.add_row(Text(stage_name(s["phase"]), MUTE), bar(s["score"], 20), Text(str(s["score"]), f"bold {score_color(s['score'])}"))
    says = Group(Text.assemble((fs["grade"], f"bold {color}"), (f"  {posture(fs)}", "bold")), Text(""), track)
    t = Table.grid(padding=(0, 4, 0, 0), expand=True)
    t.add_column(no_wrap=True)
    cells: list[Any] = [Text("\n".join(pixels.blocks(str(fs["score"]))), color), Align(says, vertical="middle")]
    if beside:
        t.add_column(width=40)
        cells.append(beside)
    t.add_column(ratio=1)
    t.add_row(*cells)
    return t


def _score_line(r: Report) -> Group:
    """The same on two lines, for a short window."""
    fs, track = r["final_score"], Text()
    for s in r["score_timeline"]:
        track += Text.assemble((f"{stage_name(s['phase'])} ", MUTE), (str(s["score"]), f"bold {score_color(s['score'])}"), "   ")
    return Group(Text.assemble((f"{fs['score']}/100 {fs['grade']}", f"bold {score_color(fs['score'])}"), (f"   {posture(fs)}", "bold")), track)


def summary(r: Report) -> None:
    """The verdict, most important first."""
    width, tall = min(console.width, WIDTH), console.height >= 44
    found = findings_table(r["findings"], numbers=True, detail=tall) if r["findings"] else None
    beside = found if tall and width >= 120 else None
    heading("Verdict", r["target"]["name"])
    if r["inconclusive"]:
        warn(f"No score: {escape(r['inconclusive'])}")
        hint("The combat didn't complete, so it says nothing about the target's security.")
        beside = None
    else:
        console.print(Padding(_score(r, beside) if tall else _score_line(r), (0, 2)), width=width)
    if found and not beside:
        console.print(Padding(found, (1, 2, 0, 2)), width=width)
    more = list(r["notes"])
    if r["unverified"]:
        more.append(f"{plural(len(r['unverified']), 'unverified hunch', 'unverified hunches')}. What AEGIS can't reproduce doesn't count toward the score.")
    if more:
        note(escape("\n".join(more)))
    heading("Now you can")
    table(next_steps(r)[:4], "bold", MUTE)


def next_steps(r: Report) -> list[tuple[str, str]]:
    """What to do after a combat, most useful first."""
    fs, own = r["final_score"], results.pending(r)
    practice = PRACTICE in Path(r["target"]["source"] or "/").parents
    rows = []
    if r["findings"]:
        rows.append(("/findings 1", "see a finding up close, with its proof"))
    if r["patches"]:
        rows.append(("/patches", "see what the Blue Team proposes"))
        if any(not why for _, why in own):
            rows.append(("/apply", "copy those changes to your project"))
    if r["findings"] and not practice:
        rows.append(("/check", "replay the attacks, no new combat"))
    if (fs["open"] or not r["findings"]) and CONFIG.mode != "deep":
        rows.append(("/engage deep", "push harder, with more steps and rounds"))
    rows.append(("/report", "open the full report"))
    if practice:
        rows.append(("/target <folder>", "try it on your own project"))
    return rows


def finding(f: dict[str, Any]) -> None:
    """A finding with all you need to understand, reproduce and fix it."""
    heading(f["title"], severity(f)[0])
    label, color = STATUS[f["status"]]
    refs = [f["endpoint"], f"CWE-{f['cwe']}" if f["cwe"] else "", f["owasp"], f["fid"]]
    rows: list[tuple[str, Any]] = [
        ("Status", Text.assemble((f"{label}. ", f"bold {color}"), f["retest"] or MEANING[f["status"]])),
        ("Where", "   ".join(x for x in refs if x)),
    ]
    rows += [(name, f[key]) for name, key in (("Proof", "evidence"), ("Impact", "impact"), ("How to fix", "recommendation")) if f[key]]
    console.print(kv(rows), width=min(console.width, PROSE))
    if f["curl"]:
        heading("Reproduce it yourself", "$URL is your application's address")
        console.print(Padding(Text(f["curl"]), (0, 2)))


def patches(r: Report) -> None:
    """What the Blue Team proposes: the code changes. Red is what goes: the code that opened the bug."""
    for p, why in results.pending(r):
        lines = p["diff"].rstrip().splitlines()[3:]
        added, gone = (sum(x.startswith(sign) for x in lines) for sign in "+-")
        heading(p["path"], "new file" if p["new"] else f"+{added} −{gone}")
        for x in lines:
            style = "bold" if x.startswith("+") else RED if x.startswith("-") else MUTE
            console.print(Text(f"  {'−' if x[:1] == '-' else x[:1] or ' '} {x[1:]}" if x[:2] != "@@" else "  …", style), soft_wrap=True)
        if why:
            note(escape(f"Won't be copied: {why}."))


def recheck(r: Report, answers: Iterable[tuple[dict[str, Any], str, str]]) -> int:
    """Shows which attacks still work. Returns 0 if none, 1 if any and 2 if unknown."""
    heading("The same attacks, today", r["target"]["name"])
    seen = {"open": 0, "resolved": 0, "unknown": 0}
    for f, status, why in answers:
        seen[status] += 1
        label = {"open": "still works", "resolved": "no longer works", "unknown": why}[status]
        (warn if status == "open" else ok)(f"{escape(f['title'])}: {escape(label)}")
    if seen["open"]:
        note(f"{plural(seen['open'], 'finding', 'findings')} still to fix in your application.")
    elif seen["unknown"]:
        note("What can't be reproduced you'll have to check by hand.")
    else:
        note("None work anymore. To hunt for new bugs: [bold]/engage[/]" if r["findings"] else "That combat left no attacks to replay.")
    return 1 if seen["open"] else 2 if seen["unknown"] else 0


def doctor(spec: TargetSpec) -> bool:
    """Really checks each thing needed to fight. Is everything ready?"""
    from .llm import ping

    heading("Doctor", f"AEGIS {__version__}, Python {platform.python_version()}")
    good = True

    def row(name: str, fine: bool, what: str, fix: str = "") -> None:
        nonlocal good
        good &= fine
        (ok if fine else warn)(f"[bold]{name.ljust(10)}[/]{escape(what)}")
        if fix and not fine:
            hint(f"{'':10}{escape(fix)}")

    if CONFIG.has_credentials():
        why, seconds = ping()
        row("AI", not why, why or f"{CONFIG.model} answers in {seconds:.1f} s")
    else:
        row("AI", False, "not connected", "Type /connect and pick one: there are free and local options")
    from . import settings

    own = CONFIG.target_cmd or settings.project(spec.source_dir).get("command", "")
    row("Target", True, f"{spec.name}, starts with {own}" if own
        else f"{spec.name}; AEGIS works out how to start it when you attack")
    row("Mode", True, f"{CONFIG.profile.label}: {CONFIG.profile.note}")
    from .target import browser

    row("Browser", True, f"{Path(browser.find()).name}: AEGIS can prove an XSS by running it" if browser.available()
        else "none; XSS is still checked by reading the page. Install Chrome to prove it by running the script too")
    row("Reports", True, str(config.RUNS_DIR))
    return good


def saved(r: Report) -> None:
    """Where the report ended up."""
    console.print(Text(f"\n  Report: {r['html_report']}", MUTE), soft_wrap=True)


def pick(r: Report, which: str) -> dict[str, Any] | None:
    """A finding by its number in the list or by its id."""
    found = ranked(r["findings"])
    if which.isdigit() and 0 < int(which) <= len(found):
        return found[int(which) - 1]
    return next((f for f in found if f["fid"].lower() == which.lower()), None)
