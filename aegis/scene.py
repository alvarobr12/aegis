"""The web scene, in the terminal: the aegis and the target made of glyphs.

It's the same drawing as `web/static/scene.js` at character resolution. Each cell holds two
intensities, red and rest, because the palette is black and white with red as the only signal.
"""
from __future__ import annotations

import math
import random
from functools import lru_cache
from itertools import groupby

from rich.segment import Segment
from rich.style import Style

from . import pixels

PLATES = 12
RAMP = [" ", ".,':`", ";-~^|", "=+/<>", "ﾉｿﾝﾊｰ", "ｱｲｳｶｸｼﾂﾃ", "ｷｻｾﾈﾎﾓﾑ", "1234570", "ABEGHKRS", "#8&@MN"]
WOUNDS = [(1, .3, -.3), (-.3, 1, .2), (-1, -.2, .4), (.4, .1, 1), (-.4, .4, -1), (.5, 1, -.5), (1, -.5, .5), (-1, .5, -.5)]


@lru_cache(maxsize=2048)
def _tone(r: int, g: int) -> str:
    return f"#{r:02x}{g:02x}{g:02x}"


def blink(t: float) -> float:
    """The eye opening: a quick blink every five seconds."""
    return min(1.0, abs(t % 5 - 4.8) * 9 + .05)


def noise(a: float, b: float) -> float:
    n = math.sin(a * 127.1 + b * 311.7) * 43758.5453
    return n - math.floor(n)


def _step(a: float, b: float, x: float) -> float:
    t = max(0.0, min(1.0, (x - a) / (b - a)))
    return t * t * (3 - 2 * t)


class Canvas:
    """A canvas of w x h characters. One scene unit is half its height."""

    def __init__(self, w: int, h: int, t: float = 0.0) -> None:
        self.w, self.h, self.t = w, h, t
        self.light: list[list[tuple[float, float]]] = [[(0.0, 0.0)] * w for _ in range(h)]
        self.over: dict[tuple[int, int], tuple[str, str]] = {}

    def _cell(self, x: int, y: int) -> tuple[str, str]:
        if (x, y) in self.over:
            return self.over[x, y]
        r, g = self.light[y][x]
        l = min(1.0, max(r, g))
        if l <= .02:
            return " ", ""
        group = RAMP[min(len(RAMP) - 1, int(l ** .8 * len(RAMP)))]
        h = noise(x, y)
        glyph = group[int(noise(x + int(self.t * (.4 + h * 2.5) + h * 9), y) * len(group))]
        tone = [int(min(1.0, .16 + .9 * v) * 15) * 17 if v > .02 else 0 for v in (r, g)]
        return glyph, _tone(*tone)

    def _runs(self, y: int):
        """A row in segments (style, text): consecutive cells of the same color go together."""
        for style, run in groupby((self._cell(x, y) for x in range(self.w)), key=lambda c: c[1]):
            yield style, "".join(ch for ch, _ in run)

    def __rich_console__(self, console, options):
        for y in range(self.h):
            for style, text in self._runs(y):
                yield Segment(text, Style.parse(style) if style else None)
            yield Segment.line()

    def fragments(self) -> list[list[tuple[str, str]]]:
        """The rows in prompt_toolkit's format."""
        return [[(style.replace("on ", "bg:"), text) for style, text in self._runs(y)] for y in range(self.h)]

    def text(self, x: int, y: int, text: str, style: str = "#ffffff") -> None:
        for i, ch in enumerate(text):
            if 0 <= x + i < self.w and 0 <= y < self.h:
                self.over[x + i, y] = (ch, style)

    def logo(self, x: int, y: int, text: str, reveal: float = 1.0, color: str = "#ffffff") -> None:
        """Pixel wordmark; while it reveals, the front is glyph noise."""
        for j, line in enumerate(pixels.blocks(text)):
            edge = reveal * (len(line) + 6)
            for i, ch in enumerate(line):
                if ch != " " and i < edge:
                    self.text(x + i, y + j, ch if i < edge - 6 else random.choice(RAMP[7]), color)

    def rain(self, t: float) -> None:
        for x in range(self.w):
            if noise(x, 3) < .86:
                continue
            speed = .05 + .16 * noise(x, 9)
            for y in range(self.h):
                k = (-y / self.h * .8 + t * speed + noise(x, 5) * 17) % 1
                v = k ** 9 * .2
                self.light[y][x] = (v, v)

    def clear(self, x: int, y: int, w: int, h: int) -> None:
        """Turns off a region of the background."""
        for row in self.light[y:y + h]:
            row[x:x + w] = [(0.0, 0.0)] * len(row[x:x + w])

    def _area(self, cx: float, cy: float, rx: float, ry: float):
        """Cells around a center, in columns and rows."""
        for y in range(max(0, int(cy - ry)), min(self.h, int(cy + ry) + 2)):
            for x in range(max(0, int(cx - rx)), min(self.w, int(cx + rx) + 2)):
                yield x, y

    def shield(self, cx: float, cy: float, radius: float, *, t: float = 0.0, lit: float = PLATES, yaw: float = .42,
               blink: float = 1.0, look: tuple[float, float] = (0.0, 0.0), red: float = 0.0,
               waves: tuple[tuple[float, float, float], ...] = ()) -> None:
        """The aegis. `radius` in rows; `waves` are impacts (x, y, age)."""
        pitch, sr = .10 + .04 * math.sin(t * .7), 1.35
        depth = math.sqrt(sr * sr - 1)
        n = (-math.sin(yaw) * math.cos(pitch), math.sin(pitch), -math.cos(yaw) * math.cos(pitch))
        k = math.hypot(n[0], n[2])
        u = (-n[2] / k, 0.0, n[0] / k)
        v = (u[1] * n[2] - u[2] * n[1], u[2] * n[0] - u[0] * n[2], u[0] * n[1] - u[1] * n[0])
        cen = tuple(-c * depth for c in n)
        for x, y in self._area(cx, cy, radius * 2, radius):
            total_r = total_g = hits = 0.0
            for dy in (.25, .75):
                px, py = (x + .5 - cx) / (2 * radius), (cy - y - dy) / radius
                s = self._shield_at(px, py, cen, n, u, v, sr, depth, t, lit, blink, look, red, waves)
                if s:
                    hits += 1
                    total_r += s[0]
                    total_g += s[1]
            if hits:
                self.light[y][x] = (total_r / 2, total_g / 2)

    @staticmethod
    def _shield_at(px, py, cen, n, u, v, sr, depth, t, lit, blink, look, red, waves):
        ox, oy = px - cen[0], py - cen[1]
        disc = sr * sr - ox * ox - oy * oy
        if disc < 0:
            return None
        front = -math.sqrt(disc)
        if ox * n[0] + oy * n[1] + front * n[2] < depth:
            if ox * n[0] + oy * n[1] - front * n[2] < depth:
                return None
            return (.10, .10)
        hx, hy, hz = ox + cen[0], oy + cen[1], front + cen[2]
        qx, qy = hx * u[0] + hy * u[1] + hz * u[2], hx * v[0] + hy * v[1] + hz * v[2]
        r, a = math.hypot(qx, qy), math.atan2(qy, qx)
        nx, ny, nz = ox / sr, oy / sr, front / sr
        dif = max(0.0, nx * -.482 + ny * .657 + nz * -.657 + .08)
        if r > .87:
            l = .42 + .6 * dif
        elif r > .5:
            s = (a / math.tau + .75) % 1 * PLATES
            f = s % 1
            on = max(0.0, min(1.0, lit - int(s)))
            gap = _step(.06, .16, min(f, 1 - f)) * _step(.5, .56, r) * _step(.87, .82, r)
            l = gap * (.13 + .08 * dif + on * (.18 + .55 * dif))
        else:
            l = .07
            ex = qx / .47
            lid = .29 * (1 - ex * ex) * blink
            if abs(ex) < 1.1:
                rim = _step(.10, .03, abs(abs(qy) - max(lid, 0) - .02))
                if abs(qy) < lid:
                    ix, iy = qx - look[0] * .17, qy - look[1] * .07
                    er = math.hypot(ix, iy)
                    l = .04
                    if er < .23:
                        l = .95 * _step(.23, .17, er)
                    if abs(ix) < .06 * (1 - (iy / .21) ** 2):
                        l = 0.0
                l = max(l, rim * (.6 + .4 * dif))
        r_glow = red * .3 * max(0.0, -nx) ** 2 * (r > .5)
        for wx, wy, age in waves:
            d = math.hypot(qx - wx, qy - wy)
            l += 1.2 * math.exp(-((d - age * 1.5) * 6) ** 2 - age * 2) + 1.6 * math.exp(-d * d * 30 - age * 5)
        return (l + r_glow, l)

    def cube(self, cx: float, cy: float, size: float, *, t: float = 0.0, wounds: tuple[int, ...] = (), scan: bool = False) -> None:
        """The target: a block of code that spins. Each wound is an open vulnerability."""
        ca, sa, cb, sb = math.cos(t * .22), math.sin(t * .22), math.cos(.52), math.sin(.52)

        def turn(x, y, z):
            y, z = cb * y - sb * z, sb * y + cb * z
            return ca * x + sa * z, y, -sa * x + ca * z

        rd = [c or 1e-6 for c in turn(0, 0, 1)]
        for x, y in self._area(cx, cy, size * 3.6, size * 1.8):
            ro = turn((x + .5 - cx) / (2 * size), (cy - y - .5) / size, -6)
            spans = [sorted(((-1 - o) / d, (1 - o) / d)) for o, d in zip(ro, rd)]
            near = max(s[0] for s in spans)
            if near > min(s[1] for s in spans):
                continue
            h = [o + d * near for o, d in zip(ro, rd)]
            if abs(h[1]) > .999:
                face, fx, fy, shade = 1, h[0], h[2], .95
            elif abs(h[0]) > .999:
                face, fx, fy, shade = 2 + (h[0] > 0), h[2], h[1], .65
            else:
                face, fx, fy, shade = 4 + (h[2] > 0), h[0], h[1], .45
            row = int((fy + 1) * 3)
            code = .12 < fx * .5 + .5 < .25 + .65 * noise(row, face)
            l = shade * (.10 + .34 * code)
            if max(abs(fx), abs(fy)) > .86:
                l = max(l, .85 * shade)
            if scan:
                l += .8 * math.exp(-((h[1] - ((t * .5) % 1 * 2.6 - 1.3)) * 4) ** 2)
            r = l
            for i in wounds:
                w = WOUNDS[i % len(WOUNDS)]
                d2 = sum((p - q) ** 2 for p, q in zip(h, w))
                heat = min(1.0, 1.3 * math.exp(-d2 * 5) * (.85 + .2 * math.sin(t * 4 + i * 2)))
                r, l = max(r, heat), l * (1 - heat) + .2 * heat
            self.light[y][x] = (r, l)

    def shot(self, x: float, y: float, tail: tuple[float, float]) -> None:
        """A Red Team request: white head and red trail."""
        steps = max(1, int(abs(x - tail[0])))
        for i in range(steps, -1, -1):
            k = i / steps
            cx, cy = int(x + (tail[0] - x) * k), int(y + (tail[1] - y) * k)
            if 0 <= cx < self.w and 0 <= cy < self.h:
                self.light[cy][cx] = (1.0, 1.0) if i == 0 else (1 - .7 * k, .2 * (1 - k))
