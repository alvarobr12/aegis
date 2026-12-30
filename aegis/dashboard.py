"""The combat panel in the terminal.

Answers a single question: what's happening? Up top, the scene and the score; in the middle,
where the combat is going and a sentence explaining it; below, the story of what each team
does and the findings with their status.
"""
from __future__ import annotations

import math
import random
import threading
import time
from collections import deque
from contextlib import nullcontext
from dataclasses import dataclass
from typing import Any, Callable, ContextManager

from rich.align import Align
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.padding import Padding
from rich.segment import Segment
from rich.table import Table
from rich.text import Text

from . import pixels
from .config import CONFIG, TargetSpec
from .console import console
from .events import Event, EventBus
from .scene import Canvas, blink
from .theme import (
    INK, LINE, MUTE, RED, STATUS,
    bar, describe_tool, findings_table, is_open, outcome, plural, score_color,
)

takeover: Callable[[], ContextManager[None]] = nullcontext
stop = threading.Event()

SCORE_WIDTH = 34
GAP = Text(" ")
LEG_SECONDS = 0.55
TEAMS = {"red": ("■", RED, "Red Team"), "blue": ("■", INK, "Blue Team"), "aegis": ("◉", INK, "AEGIS")}


@dataclass
class Line:
    """A line of the story."""

    team: str
    kind: str
    text: str
    verb: str = ""
    label: str = ""
    tone: str = ""


def _aim() -> tuple[float, float]:
    """The shield point a request heads for."""
    a, r = random.random() * math.tau, .15 + random.random() * .6
    return math.cos(a) * r, math.sin(a) * r


class DashboardState:
    def __init__(self) -> None:
        self.target = "—"
        self.url = ""
        self.model = CONFIG.model
        self.rounds = CONFIG.max_rounds
        self.phase = ""
        self.round = 0
        self.headline = "Preparing the combat"
        self.started = time.time()
        self.story: deque[Line] = deque(maxlen=120)
        self.findings: dict[str, dict[str, Any]] = {}
        self.score: dict[str, Any] | None = None
        self.scores: dict[str, int] = {}
        self.patches = 0
        self.http_calls = 0
        self.shots: deque[dict[str, Any]] = deque(maxlen=12)
        self.done = False
        self.aborted: dict[str, str] | None = None
        self.report: dict[str, Any] | None = None

    def _say(self, team: str, kind: str, text: str) -> None:
        last = self.story[-1] if self.story else None
        if last and (last.team, last.kind) == (team, kind):
            last.text = (last.text + text)[-3000:]
        elif text.strip():
            self.story.append(Line(team, kind, text.lstrip()))

    def handle(self, ev: Event) -> None:
        t, d = ev.type, ev.data
        if t == "engagement_start":
            self.target, self.model = d["target"], d["model"]
        elif t == "target_up":
            self.url = d.get("url") or self.url
        elif t == "phase":
            self.phase, self.round, self.headline = d["name"], d["round"], d["title"]
        elif t in ("agent_text", "agent_think"):
            self._say(ev.actor, t[6:], d["text"])
        elif t == "tool_call":
            verb, what = describe_tool(d["name"], d.get("input"))
            self.story.append(Line(ev.actor, "tool", what, verb))
            if d["name"] == "http_request":
                self.http_calls += 1
                self.shots.append({"t": time.time(), "row": random.random(), "q": _aim(), "blocked": False})
        elif t == "tool_result":
            if call := next((x for x in reversed(self.story) if x.kind == "tool" and x.team == ev.actor), None):
                call.label, call.tone = outcome(d["name"], d["result"], d["is_error"])
        elif t == "finding":
            self.findings[d["fid"]] = dict(d)
        elif t == "verdict":
            f = self.findings.get(d["finding_id"])
            if f:
                f["status"], f["retest"] = d["status"], d["evidence"]
                self.story.append(Line("aegis", "note", f["title"], label=STATUS[d["status"]][0], tone="bad" if d["status"] == "open" else ""))
        elif t == "patch":
            self.patches += 1
            if self.shots:
                self.shots[-1]["blocked"] = True
        elif t == "score":
            self.score = d
            self.scores[d["phase"]] = d["score"]
        elif t == "log":
            self.story.append(Line("aegis", "note", d["message"], tone="" if d.get("level", "info") == "info" else "bad"))
        elif t == "engagement_end":
            self.report, self.done, self.headline = d, True, "Combat finished"
        elif t == "aborted":
            self.aborted, self.done = d, True


class Tail:
    """Shows the last lines that fit: the newest is never trimmed."""

    def __init__(self, renderable: Any) -> None:
        self.renderable = renderable

    def __rich_console__(self, con: Console, options):
        lines = con.render_lines(self.renderable, options.update(height=None), pad=False)
        for line in lines[-(options.height or len(lines)):]:
            yield from line
            yield Segment.line()


class Fill:
    """Something drawn at the exact width it gets."""

    def __init__(self, draw: Callable[[int], Text]) -> None:
        self.draw = draw

    def __rich_console__(self, con: Console, options):
        yield self.draw(options.max_width)


class Front:
    """The front: each request leaves the Red Team, hits the AEGIS aegis or reaches the target."""

    def __init__(self, state: DashboardState) -> None:
        self.state = state

    def __rich_console__(self, con: Console, options):
        s, w, h = self.state, options.max_width, options.height or 12
        now = time.time()
        t = now - s.started
        c = Canvas(w, h, t)
        c.rain(t)

        rows = h - 1
        radius = rows / 2 - .3
        sx, cy = max(w * .32, radius * 2 + 2), rows / 2
        size = rows * .27
        tx = min(max(w * .78, sx + radius * 2 + size * 3.2), w - size * 2.9)
        waves, trails, look = [], [], (-.5, 0.0)
        for shot in list(s.shots):
            p = (now - shot["t"]) / LEG_SECONDS
            qx, qy = shot["q"]
            hit = (sx + qx * radius * 1.4, cy - qy * radius)
            if shot["blocked"] and p >= 1:
                if p < 3.5:
                    waves.append((qx, qy, (p - 1) * LEG_SECONDS))
                continue
            if p >= 2:
                continue

            def at(q: float) -> tuple[float, float]:
                if q < 1:
                    return hit[0] * q, shot["row"] * rows * (1 - q) + hit[1] * q
                return hit[0] + (tx - hit[0]) * (q - 1), hit[1] + (cy - hit[1]) * (q - 1)

            trails.append((at(p), at(max(0.0, p - .4))))
            look = (1.0, 0.0) if p > 1 else (-1.0, .5 - shot["row"])

        wounds = tuple(i for i, f in enumerate(list(s.findings.values())) if is_open(f))
        c.cube(tx, cy, size, t=t, wounds=wounds, scan=s.phase == "defense")
        c.shield(sx, cy, radius, t=t, lit=s.patches, yaw=.45 + .07 * math.sin(t * .5), blink=blink(t), look=look,
                 red=float(s.phase in ("attack", "bypass")), waves=tuple(waves))
        for head, tail in trails:
            c.shot(*head, tail)
        wall = plural(s.patches, "patch", "patches") if s.patches else "idle"
        for x, label in ((sx, wall), (tx, s.target)):
            c.text(max(0, min(w - len(label), int(x - len(label) / 2))), h - 1, label, MUTE)
        yield c


def _split(left: Text, right: Text) -> Table:
    t = Table.grid(expand=True, padding=(0, 1, 0, 0), pad_edge=False)
    t.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
    t.add_column(justify="right", no_wrap=True)
    t.add_row(left, right)
    return t


def _title(s: DashboardState) -> Table:
    secs = int(time.time() - s.started)
    beat = INK if not s.done and int(time.time() * 1.6) % 2 else LINE
    calls = f"{plural(s.http_calls, 'request', 'requests')}   " if s.http_calls and console.width >= 80 else ""
    left = Text.assemble(("AEGIS", "bold"), (f"   {s.target}", MUTE))
    if s.url and console.width >= 72:
        left.append(f"   {s.url}", LINE)
    return _split(
        left,
        Text.assemble((f"{calls}{s.model}   ", MUTE), ("■ ", beat), (f"{secs // 60:02d}:{secs % 60:02d}", "bold")),
    )


def _standing(s: DashboardState) -> str:
    """Reads off the score shown beside it, so the two never disagree while a phase recomputes."""
    if not s.score:
        return "The score comes after the attack"
    n = s.score.get("open", 0)
    if n:
        return plural(n, "open finding", "open findings")
    return "Nothing is still open" if s.score.get("total") else "No findings"


def _score(s: DashboardState) -> Align:
    """The score, to the right of the front."""
    score = s.score["score"] if s.score else None
    color = LINE if score is None else score_color(score)
    one: dict[str, Any] = dict(no_wrap=True, overflow="ellipsis", justify="right")
    return Align(Group(
        *(Text(line.rjust(SCORE_WIDTH), color, no_wrap=True) for line in pixels.blocks("--" if score is None else str(score))),
        Text(""),
        Text.assemble((f"{s.score['grade']}   " if s.score else "", f"bold {color}"), (_standing(s), INK), **one),
    ), "right", vertical="bottom")


def _score_line(s: DashboardState) -> Text:
    """The same on one line, when there's no height for the scene."""
    t = Text(no_wrap=True, overflow="ellipsis")
    if s.score:
        t.append(f"{s.score['score']}/100 {s.score['grade']}   ", f"bold {score_color(s.score['score'])}")
    return t.append(_standing(s), INK)


def _track(s: DashboardState) -> Table:
    """The combat's path: each stage keeps the score it left."""
    stages = [("post-attack", "Attack"), *((f"round-{r}", f"Defense {r}") for r in range(1, s.rounds + 1)), ("final", "Verdict")]
    now = f"round-{s.round}" if s.round else "post-attack"
    t = Table.grid(expand=True, padding=(0, 2, 0, 0), pad_edge=False)
    names, bars = [], []
    for key, name in stages:
        t.add_column(ratio=1, no_wrap=True, overflow="ellipsis")
        if key in s.scores:
            v = s.scores[key]
            names.append(_split(Text(name, INK), Text(str(v), f"bold {score_color(v)}")))
            bars.append(Fill(lambda w, v=v: bar(v, w)))
        elif key == now and s.phase:
            hot = s.phase in ("attack", "bypass")
            col = RED if hot else INK
            label = f"Counter {s.round}" if s.phase == "bypass" else name
            names.append(Text(label, f"bold {RED}" if hot else "bold"))
            shift = int(time.time() * 8) % 4
            bars.append(Fill(lambda w, col=col: Text("".join("━" if (i - shift) % 4 else " " for i in range(w)), col)))
        else:
            names.append(Text(name, MUTE))
            bars.append(Fill(lambda w: Text("━" * w, LINE)))
    t.add_row(*bars)
    t.add_row(*names)
    return t


def _story(s: DashboardState, airy: bool) -> Tail:
    """The story: who acts, what they do and how it ends. What they say stands out; what they do accompanies."""
    rows: list[Any] = []
    team, row = "", False
    for x in list(s.story)[-60:]:
        was, row = row, x.kind == "tool" or bool(x.label)
        if rows and (x.team != team or airy and was != row):
            rows.append(Text(""))
        if x.team != team:
            team = x.team
            mark, color, name = TEAMS[team]
            rows.append(Text.assemble((mark, color), (f" {name}", "bold")))
        if row:
            label = Text(x.label, {"bad": RED, "stop": "bold"}.get(x.tone, MUTE))
            rows.append(_split(Text.assemble((f"{x.verb.ljust(11)}" if x.verb else "", INK), (x.text, MUTE if x.verb else INK)), label))
        else:
            rows.append(Text(x.text.rstrip(), MUTE if x.kind == "think" else RED if x.tone == "bad" else INK))
    return Tail(Group(*rows) if rows else Text("Starting the application.", MUTE))


def _findings(s: DashboardState, rows: int) -> Any:
    found = list(s.findings.values())
    if not found:
        return Text("Each bug AEGIS can reproduce on its own will show here.", MUTE)
    return findings_table(found, detail=len(found) * 3 <= rows)


def _render(s: DashboardState) -> Padding:
    width, height = console.size
    width -= 4
    stage = min(18, max(11, int(height * .34))) if height >= 32 and width >= 76 else 0
    root = Layout()
    top = Layout(name="stage", size=stage) if stage else Layout(_score_line(s), size=1)
    root.split_column(
        Layout(_title(s), size=2), top, Layout(GAP, size=1), Layout(_track(s), size=3),
        Layout(Text(s.headline, "bold", no_wrap=True, overflow="ellipsis"), size=2), Layout(name="panes", ratio=1),
        Layout(GAP, size=1), Layout(Text.assemble("Ctrl+C", (" interrupts and keeps what was found", MUTE)), size=1),
    )
    if stage:
        top.split_row(Layout(Front(s), ratio=1), Layout(_score(s), size=SCORE_WIDTH))

    n = sum(map(is_open, s.findings.values()))
    count = f"{n} open of {len(s.findings)}" if s.findings else ""
    room = height - (stage or 1) - 12
    story, findings = Layout(_story(s, room >= 16)), Layout()
    findings.split_column(Layout(_split(Text("Findings", "bold"), Text(count, MUTE)), size=2), Layout(_findings(s, room)))
    if width >= 76:
        story.ratio, findings.ratio = 56, 44
        root["panes"].split_row(story, Layout(GAP, size=4), findings)
    else:
        findings.size = max(5, room // 3) + 2
        root["panes"].split_column(story, Layout(GAP, size=1), findings)
    return Padding(root, (0, 2))


def fight(spec: TargetSpec) -> DashboardState:
    """A live combat panel. Ctrl+C interrupts it and keeps what was found."""
    from .orchestrator import Orchestrator

    bus, state = EventBus(), DashboardState()
    bus.subscribe(state.handle)
    worker = threading.Thread(target=Orchestrator(bus, spec).run, daemon=True)
    stop.clear()
    patience = 20.0
    recording, console.record = console.record, False
    try:
        with takeover(), Live(_render(state), console=console, auto_refresh=False, screen=True) as live:
            worker.start()
            while worker.is_alive() and patience > 0:
                if stop.is_set():
                    if patience == 20.0:
                        bus.cancel(worker.ident or 0)
                    state.headline = "Interrupting the combat"
                    patience -= .08
                live.update(_render(state), refresh=True)
                time.sleep(.08)
    finally:
        console.record = recording
    return state
