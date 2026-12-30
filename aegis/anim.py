"""The shell's live scene: the splash and the panel beside the prompt.

The screen redraws it on every refresh, so it never stops. The eye follows the cursor as
you type.
"""
from __future__ import annotations

import math
import time
from typing import Any, Callable

from prompt_toolkit.application import get_app
from prompt_toolkit.layout import Dimension, UIContent, UIControl

from .scene import PLATES, Canvas, blink, noise
from .theme import MUTE, RED, is_open

INK = "default"

PITCH = "One agent attacks your app. Another defends it."
FPS = 12
REVEAL = 1.1
PROBE = 3.6
LEG = .55
DOCK_HEIGHT = 8

Facts = list[tuple[str, str, str]]


def cover_height(w: int, rows: int) -> int:
    """Splash height, or 0 if it doesn't fit beside the wordmark leaving room for the conversation."""
    h = min(20, rows - 16, (w - 60) // 2)
    return h if h >= 13 else 0


def _probe(t: float, sx: float, cy: float, radius: float, h: int):
    """A shot that always meets the shield: (path, wave), either may be missing."""
    n, p = int(t / PROBE), (t % PROBE) / LEG
    a, r = noise(n, 1) * math.tau, .2 + .5 * noise(n, 2)
    qx, qy = math.cos(a) * r, math.sin(a) * r
    x, y, y0 = sx + qx * radius * 1.6, cy - qy * radius, noise(n, 3) * h
    if p >= 1:
        return None, ((qx, qy, (p - 1) * LEG),) if p < 4 else ()
    back = max(0.0, p - .3)
    return ((x * p, y0 + (y - y0) * p), (x * back, y0 + (y - y0) * back)), ()


def _gaze(t: float, typing: float | None) -> tuple[float, float]:
    """Toward the cursor while typing (0 to 1 across the width); otherwise it wanders."""
    if typing is not None:
        return typing * 2 - 1, -1.0
    return math.sin(t * .6) * .8, math.sin(t * .37) * .8


def _facts(c: Canvas, x: int, y: int, facts: Facts, limit: int) -> None:
    pad = max(len(name) for name, _, _ in facts) + 3
    for i, (name, value, style) in enumerate(facts):
        room = max(4, limit - x - pad)
        c.text(x, y + i, name, MUTE)
        c.text(x + pad, y + i, value if len(value) <= room else value[: room - 1] + "…", style)


def cover(w: int, h: int, t: float, facts: Facts, typing: float | None = None) -> Canvas:
    """The web splash: wordmark on the left, aegis on the right."""
    c = Canvas(w, h, t)
    c.rain(t + 2)
    out = 1 - (1 - min(1.0, t / REVEAL)) ** 3
    radius, cy = h / 2 - .6, h / 2
    sx = max(w * .74, 56 + h)
    shot, waves = _probe(t - REVEAL, sx, cy, radius, h) if t > REVEAL else (None, ())
    c.shield(sx, cy, radius, t=t, lit=PLATES * out, yaw=1.1 - .68 * out + .2 * math.sin(max(0, t - REVEAL) * .45),
             blink=max(.02, min(1.0, t * 1.8 - .8)) if t < REVEAL else blink(t), look=_gaze(t, typing), waves=waves)
    if shot:
        c.shot(*shot[0], shot[1])
    c.clear(0, 0, 56, h)
    shown = facts if len(facts) <= h - 10 else [*facts[: h - 11], facts[-1]]
    y = (h - 9 - len(shown)) // 2
    c.logo(2, y, "AEGIS", out, INK)
    c.text(2, y + 8, PITCH[: int(len(PITCH) * out)], INK)
    if out > .8:
        _facts(c, 2, y + 10, shown, int(sx - radius * 2) - 2)
    return c


def _shade(u: float, v: float, look: tuple[float, float], lid: float, t: float) -> float | None:
    """The web icon in -1 to 1 coordinates: disc, eye, iris and pupil. None is outside."""
    if u * u + v * v > 1:
        return None
    if abs(u) > .88 or abs(v) > .6 * lid * (1 - (u / .88) ** 2):
        return .8 + .2 * math.cos(math.atan2(v, u) - t * 1.3)
    x, y = u - look[0], v - look[1]
    if x * x + y * y > .17:
        return 0.0
    return 0.0 if abs(x) < .125 and abs(y) < .3 else 1.0


def _icon(c: Canvas, left: int, top: int, rows: int, look: tuple[float, float], lid: float, t: float) -> None:
    """The eye in half-blocks: two pixels per character."""
    look = (round(look[0] * 2) / rows, round(look[1] * .6) / rows)

    def pixel(px: int, py: int) -> str | None:
        v = _shade((px + .5) / rows - 1, 1 - (py + .5) / rows, look, lid, t)
        return None if v is None else "#" + f"{int(v * 30) * 255 // 30:02x}" * 3

    for x in range(rows * 2):
        for y in range(rows):
            up, down = pixel(x, y * 2), pixel(x, y * 2 + 1)
            if up and down:
                c.text(left + x, top + y, "▀", f"{up} on {down}")
            elif up or down:
                c.text(left + x, top + y, "▀" if up else "▄", up or down)


def dock(w: int, t: float, facts: Facts, report: dict[str, Any] | None = None, typing: float | None = None) -> Canvas:
    """Compact panel: the eye, the standing and, if there was a combat, the target and its score."""
    h = DOCK_HEIGHT
    c = Canvas(w, h, t)
    _icon(c, 2, 0, h, _gaze(t * 1.6, typing), blink(t), t)
    score = report["final_score"]["score"] if report else None
    x, limit = 2 + h * 2 + 3, w - 2
    if report and score is not None and w >= 84:
        digits = str(score)
        limit = w - 10 * len(digits) - 2
        c.logo(limit, 0, digits, color=INK if score >= 50 else RED)
        if w >= 112:
            limit -= 20
            c.cube(limit + 8, h / 2, h * .27, t=t, wounds=tuple(i for i, f in enumerate(report["findings"]) if is_open(f)))
        limit -= 3
    _facts(c, x, max(0, (h - len(facts)) // 2), facts, limit)
    return c


class Scene(UIControl):
    """The splash if it fits; otherwise the panel. Pinned to the top of the screen."""

    def __init__(self, facts: Callable[[], Facts], report: Callable[[], dict[str, Any] | None]) -> None:
        self.facts, self.report = facts, report
        self.started = time.monotonic()

    def draw(self, w: int, rows: int, typing: float | None = None) -> Canvas:
        t = time.monotonic() - self.started
        if h := cover_height(w, rows):
            return cover(w, h, t, self.facts(), typing)
        return dock(w, t, self.facts(), self.report(), typing)

    def height(self) -> Dimension:
        size = get_app().output.get_size()
        h = cover_height(size.columns, size.rows) or DOCK_HEIGHT
        return Dimension.exact(h if size.rows >= h + 10 else 0)

    def create_content(self, width: int, height: int | None) -> UIContent:
        app = get_app()
        text = app.current_buffer.document.current_line_before_cursor
        lines = self.draw(width, app.output.get_size().rows, min(1.0, (len(text) + 8) / width) if text else None).fragments()
        return UIContent(get_line=lines.__getitem__, line_count=len(lines), show_cursor=False)
