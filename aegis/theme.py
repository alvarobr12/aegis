"""AEGIS visual language and vocabulary, shared by the terminal, the web and the report.

White on black. Red is the only signal and always means the same: something attacks or is
still open. What's defended is white. And the words are plain: a finding is open or fixed.
"""
from __future__ import annotations

import re
from typing import Any

from rich.table import Table
from rich.text import Text

INK = "not dim"
MUTE = "#949494"
LINE = "#4a4a4a"
RED = "#ff3333"

SEVERITY = {"critical": ("Critical", 4), "high": ("High", 3), "medium": ("Medium", 2), "low": ("Low", 1), "info": ("Info", 0)}
STATUS = {"open": ("Open", RED), "resolved": ("Fixed", INK)}
MEANING = {
    "open": "The attack still works.",
    "resolved": "The code no longer allows it.",
}


def score_color(score: int) -> str:
    return INK if score >= 50 else RED


def is_open(f: dict[str, Any]) -> bool:
    return f.get("status", "open") == "open"


def severity(f: dict[str, Any]) -> tuple[str, int]:
    return SEVERITY.get(f.get("severity", "medium"), SEVERITY["medium"])


def ranked(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Open findings first, then fixed; within each, most severe first."""
    order = list(STATUS)
    return sorted(findings, key=lambda f: (order.index(f.get("status", "open")), -severity(f)[1]))


def plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def posture(s: dict[str, Any]) -> str:
    """The standing in one sentence, from the score."""
    if s["open"]:
        return f"{plural(s['open'], 'open finding', 'open findings')} left."
    if s["resolved"]:
        return "Everything proven is fixed in the code."
    return "The Red Team found no bugs. That doesn't prove there are none."


def describe_tool(name: str, inp: dict[str, Any] | None) -> tuple[str, str]:
    """Describe a tool call: ("GET", "/login")."""
    i = inp or {}
    if name == "http_request":
        params = i.get("params")
        q = "?" + "&".join(f"{k}={v}" for k, v in params.items()) if isinstance(params, dict) and params else ""
        return str(i.get("method") or "GET"), f"{i.get('path') or '/'}{q}"
    known = {
        "record_finding": ("Prove", i.get("title")),
        "record_mitigation": ("Note", i.get("action")),
        "check_defense": ("Check", "its defense"),
        "list_files": ("Look", "the project files"),
        "search_code": ("Search", i.get("text")),
        "read_file": ("Read", i.get("path")),
        "run": ("Run", i.get("command")),
        "launch": ("Start", i.get("command")),
        "edit_file": ("Fix", i.get("path")),
        "write_file": ("Rewrite", i.get("path")),
    }
    verb, what = known.get(name, (name, ""))
    return verb, " ".join(str(what or "").split())


def outcome(name: str, result: str, failed: bool = False) -> tuple[str, str]:
    """How the call ended: (label, tone). Tone: bad (red) or nothing."""
    if failed or result.startswith("[error"):
        return "Error", "bad"
    if name == "http_request":
        status = re.search(r"^HTTP (\d+)", result, re.M)
        return (status[1], "bad" if status[1].startswith("5") else "") if status else ("Error", "bad")
    if name == "record_finding":
        return ("Not reproduced", "") if result.startswith("NOT") else ("Already recorded", "") if "already recorded" in result else ("Proven", "bad")
    if name == "check_defense":
        n = result.count("STILL OPEN")
        return ("Breaks the app", "bad") if result.startswith("YOU BROKE") else (plural(n, "open", "open"), "bad") if n else ("Holds", "")
    return ("Done", "") if name in ("edit_file", "write_file") else ("", "")


def bar(value: int, width: int) -> Text:
    """A 0-100 bar in the score's color. Never empty: a 0 shows too."""
    width = max(1, width)
    filled = min(width, max(1, round(width * value / 100)))
    return Text.assemble(("━" * filled, score_color(value)), ("━" * (width - filled), LINE))


def severity_bar(f: dict[str, Any]) -> Text:
    """Four segments, as on the web: red if still open, white if not."""
    n = severity(f)[1]
    return Text.assemble(("▌" * n, RED if is_open(f) else INK), ("▌" * (4 - n), LINE))


def status_text(f: dict[str, Any]) -> Text:
    return Text(*STATUS[f.get("status", "open")])


def kv(rows: list[tuple[str, Any]]) -> Table:
    """Borderless key / value list."""
    t = Table.grid(padding=(0, 3))
    t.add_column(style=MUTE, no_wrap=True)
    t.add_column(style=INK, overflow="fold")
    for k, v in rows:
        t.add_row(f"  {k}", v if isinstance(v, Text) else Text(str(v)))
    return t


def findings_table(findings: list[dict[str, Any]], *, detail: bool = True, numbers: bool = False) -> Table:
    """The findings, with severity and status. Titles aren't cut: they wrap."""
    t = Table.grid(expand=True, padding=(0, 2, 0, 0), pad_edge=False)
    if numbers:
        t.add_column(style=MUTE, justify="right", no_wrap=True)
    t.add_column(width=4, no_wrap=True)
    t.add_column(ratio=1, overflow="fold")
    t.add_column(justify="right", no_wrap=True)
    for i, f in enumerate(ranked(findings), 1):
        number, blank = ([Text(str(i))], [""]) if numbers else ([], [])
        t.add_row(*number, severity_bar(f), Text(f.get("title", ""), "bold"), status_text(f))
        if detail:
            t.add_row(*blank, "", Text("  ".join(x for x in (severity(f)[0], f.get("endpoint", "")) if x), MUTE), "")
    return t
