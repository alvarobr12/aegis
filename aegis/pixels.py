"""Wordmarks from the pixels of DotGothic16, the web's typeface.

Each character is 14 rows of 8 pixels, one row per byte. In the terminal they are drawn with
half-blocks (7 lines); in the report, as SVG.
"""
from __future__ import annotations

FONT = {
    "0": "3c 7e c3 c3 c3 c3 c3 c3 c3 c3 c3 e6 7e 3c",
    "1": "3c 1c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c 0c",
    "2": "3c 7e c3 c3 c3 06 0c 38 70 e0 c0 c0 ff ff",
    "3": "3c 7e c3 c3 03 06 3c 1e 07 c3 c3 e6 7e 3c",
    "4": "02 06 06 0e 0e 1e 12 32 22 62 ff ff 02 02",
    "5": "fe fc c0 c0 c0 fc fe c7 43 03 c3 e6 7e 3c",
    "6": "3c 7e c3 c3 c0 fc fe c7 c3 c3 c3 e6 7e 3c",
    "7": "ff 7f 06 06 0c 0c 0c 18 18 18 38 30 30 30",
    "8": "3c 7e c3 c3 c3 66 3c 7e e7 c3 c3 e6 7e 3c",
    "9": "3c 7e c3 c3 c3 c3 c3 67 3f 3f c3 e6 7e 3c",
    "A": "18 18 18 3c 3c 3c 66 66 66 7e ff c3 c3 c3",
    "E": "ff fe c0 c0 c0 c0 fe fc c0 c0 c0 c0 ff ff",
    "G": "3c 7e c3 c3 c0 c0 df cf c3 c3 c3 e6 7e 3c",
    "I": "18 18 18 18 18 18 18 18 18 18 18 18 18 18",
    "S": "3c 7e c3 c3 c0 60 3c 1e 07 c3 c3 e6 7e 3c",
    "B": "fc fe c3 c3 c3 c6 fc fe c7 c3 c3 c6 fe fc",
    "C": "3c 7e c3 c3 c0 c0 c0 c0 c3 c3 c3 e6 7e 3c",
    "D": "fc fe c3 c3 c3 c3 c3 c3 c3 c3 c3 c6 fe fc",
    "F": "ff fe c0 c0 c0 c0 fe fc c0 c0 c0 c0 c0 c0",
    "+": "00 00 00 00 18 18 18 18 ff 7f 18 18 18 18",
    "-": "00 00 00 00 00 00 00 00 7e 7e 00 00 00 00",
}
HEIGHT = 14
GAP = 2


def bitmap(text: str) -> list[str]:
    """Rows of "0" and "1"; characters with no glyph are skipped."""
    glyphs = [FONT[c].split() for c in text if c in FONT]
    return [("0" * GAP).join(f"{int(g[y], 16):08b}" for g in glyphs) for y in range(HEIGHT)]


def blocks(text: str) -> list[str]:
    """Seven lines of half-blocks."""
    rows = bitmap(text)
    pair = {"00": " ", "10": "▀", "01": "▄", "11": "█"}
    return ["".join(pair[a + b] for a, b in zip(rows[y], rows[y + 1])) for y in range(0, HEIGHT, 2)]


def svg(text: str, height: int, label: str) -> str:
    """The wordmark as inline SVG, in the color of the surrounding text."""
    rows = bitmap(text)
    path = "".join(f"M{x} {y}h1v1h-1z" for y, row in enumerate(rows) for x, bit in enumerate(row) if bit == "1")
    return (f'<svg role="img" aria-label="{label}" height="{height}" viewBox="0 0 {len(rows[0])} {HEIGHT}" '
            f'fill="currentColor" shape-rendering="crispEdges"><path d="{path}"/></svg>')
