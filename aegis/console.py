"""AEGIS's text output: a console and a few ways to say things."""
from __future__ import annotations

from typing import Iterable

from rich.console import Console, RenderableType
from rich.padding import Padding
from rich.syntax import ANSISyntaxTheme
from rich.table import Table
from rich.text import Text
from rich.theme import Theme

from .theme import INK, LINE, MUTE, RED

_MD_THEME = Theme(
    {
        "markdown.h1": "bold", "markdown.h2": "bold", "markdown.h3": "bold",
        "markdown.h4": "bold", "markdown.h5": "bold", "markdown.h6": "bold",
        "markdown.item.bullet": MUTE, "markdown.item.number": MUTE,
        "markdown.code": "bold", "markdown.code_block": INK,
        "markdown.block_quote": MUTE, "markdown.hr": LINE,
        "markdown.link": "underline", "markdown.link_url": MUTE,
        "markdown.strong": "bold", "markdown.emph": "italic",
    },
    inherit=True,
)
PLAIN_CODE = ANSISyntaxTheme({})
WIDTH = 140
PROSE = 100
console = Console(highlight=False, theme=_MD_THEME)


def say(mark: str, what: RenderableType) -> None:
    """Something said, marked with who says it. If it wraps, it keeps the indent."""
    row = Table.grid(padding=(0, 1, 0, 0))
    row.add_column(no_wrap=True)
    row.add_column(overflow="fold")
    row.add_row(Text.from_markup(mark), what)
    console.print(Padding(row, (0, 2), expand=False), width=min(console.width, PROSE))


def ok(msg: str) -> None:
    say("■", Text.from_markup(msg))


def warn(msg: str) -> None:
    say(f"[{RED}]■[/]", Text.from_markup(msg))


def hint(msg: str) -> None:
    say(" ", Text.from_markup(f"[{MUTE}]{msg.replace('[bold]', '[bold default]')}[/]"))


def note(msg: str) -> None:
    """A loose note, under a table or a block."""
    console.print(Padding(Text.from_markup(f"[{MUTE}]{msg.replace('[bold]', '[bold default]')}[/]"), (1, 2, 0, 2)), width=min(console.width, PROSE))


def heading(title: str, note: str = "") -> None:
    """Title, line and note, with air above and below."""
    rule = min(console.width, WIDTH) - len(title) - len(note) - (8 if note else 6)
    line = ("─" * rule + "  ", LINE) if rule > 1 else ""
    console.print(Padding(Text.assemble((title, "bold"), "  ", line, (note, MUTE)), (1, 2)))


def table(rows: Iterable[tuple[str | Text, ...]], *styles: str, first: tuple[int, ...] = ()) -> None:
    """Aligned, borderless rows: one style per column and, if it must be pinned, the width of the first ones."""
    t = Table.grid(padding=(0, 3, 0, 0))
    for i, style in enumerate(styles):
        t.add_column(style=style, overflow="fold", width=first[i] if i < len(first) else None)
    for row in rows:
        t.add_row(*(cell if isinstance(cell, Text) else Text(cell) for cell in row))
    console.print(Padding(t, (0, 2)), width=min(console.width, WIDTH))
