"""The shell screen: the fixed scene on top, the conversation below and the input at the end.

What's printed to the console goes to `Log`, which stores it, wraps it to width and scrolls
it. Commands run on a separate thread, so the scene stays alive while they work. The menu
opens below the input: it never covers what you're reading.
"""
from __future__ import annotations

import asyncio
import contextvars
import threading
import time
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from prompt_toolkit.application import Application, in_terminal
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.completion import Completer, Completion
from prompt_toolkit.filters import Condition
from prompt_toolkit.formatted_text import ANSI, to_formatted_text
from prompt_toolkit.history import InMemoryHistory
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import (
    BufferControl, Dimension, FormattedTextControl, HorizontalAlign, HSplit, Layout, UIContent, UIControl, VSplit, Window,
)
from prompt_toolkit.layout.processors import AfterInput, ConditionalProcessor
from prompt_toolkit.mouse_events import MouseEventType
from prompt_toolkit.output import ColorDepth
from prompt_toolkit.styles import BaseStyle
from prompt_toolkit.utils import get_cwidth

from .anim import FPS, Scene
from .console import WIDTH
from .theme import plural

Row = list[tuple[str, str]]
KEEP = 4000
WHEEL = 3
MENU = 8
EYE = "◉◉◉◎○◎"
HINTS = (("/", "commands"), ("↑", "previous"), ("Ctrl+C", "quit"))


def wrap(line: str, width: int) -> list[Row]:
    """Split a line with ANSI codes by words; what follows keeps the indent."""
    cells = [(style, ch) for style, text, *_ in to_formatted_text(ANSI(line)) for ch in text]
    while cells and cells[-1][1] == " ":
        cells.pop()
    plain = "".join(ch for _, ch in cells)
    indent = min(len(plain) - len(plain.lstrip(" ")), width // 3)
    rows: list[Row] = []
    while True:
        used = cut = 0
        room = width - (indent if rows else 0)
        while cut < len(cells) and used + get_cwidth(cells[cut][1]) <= room:
            used += get_cwidth(cells[cut][1])
            cut += 1
        if cut < len(cells):
            space = next((i for i in range(cut, 0, -1) if cells[i][1] == " "), 0)
            cut = space if space > indent else max(1, cut)
        rows.append(([("", " " * indent)] if rows and indent else []) + cells[:cut])
        cells = cells[cut:]
        while cells and cells[0][1] == " ":
            cells.pop(0)
        if not cells:
            return rows


class Log(UIControl):
    """The conversation. Written like a file and drawn like a control."""

    size: Callable[[], tuple[int, int]] = staticmethod(lambda: (80, 10))

    def __init__(self, terminal: Any) -> None:
        self.terminal = terminal
        self.changed: Callable[[], None] = lambda: None
        self.lock = threading.RLock()
        self.width = 0
        self.clear()

    def __getattr__(self, name: str) -> Any:
        return getattr(self.__dict__["terminal"], name)

    def write(self, text: str) -> int:
        with self.lock:
            first, *rest = text.replace("\r", "").split("\n")
            self._unwrap(len(self.lines) - 1)
            self.lines[-1] += first
            self.lines.extend(rest)
            if len(self.lines) > KEEP * 1.2:
                extra = len(self.lines) - KEEP
                del self.lines[:extra]
                self.begins = [b - extra for b in self.begins if b >= extra] or [0]
                self._unwrap(0)
        self.changed()
        return len(text)

    def flush(self) -> None:
        pass

    def clear(self) -> None:
        with self.lock:
            self.lines: list[str] = [""]
            self.begins = [0]
            self.flat: list[Row] = []
            self.starts: list[int] = []
            self.top: int | None = None

    def _unwrap(self, line: int) -> None:
        if line < len(self.starts):
            del self.flat[self.starts[line]:], self.starts[line:]

    def rows(self, width: int) -> list[Row]:
        """Everything, wrapped to width. Trailing blanks don't count: they only separate from what comes next."""
        with self.lock:
            if width != self.width:
                self.width = width
                self._unwrap(0)
            for line in self.lines[len(self.starts):]:
                self.starts.append(len(self.flat))
                self.flat += wrap(line, width)
            end = len(self.flat)
            while end and not self.flat[end - 1]:
                end -= 1
            return self.flat[:end]

    def start(self) -> None:
        """Here the incoming response starts: jump back to the end."""
        with self.lock:
            self.begins.append(len(self.lines))
            self.top = None

    def rewind(self) -> None:
        """If the last response doesn't fit, show it from the start."""
        with self.lock:
            columns, room = self.size()
            total, begin = len(self.rows(columns)), self._row(self.begins[-1])
            self.top = begin if total - begin > room else None

    def _row(self, line: int) -> int:
        return self.starts[min(line, len(self.starts) - 1)]

    def _last(self, total: int, room: int) -> int:
        """The lowest row the view can start at: it never cuts off the response above."""
        low = max(0, total - room)
        return next((row for b in self.begins if low <= (row := self._row(b)) < total), low)

    def span(self) -> tuple[int, int, int]:
        """Rows in view, from and to, and how many there are."""
        with self.lock:
            columns, room = self.size()
            total = len(self.rows(columns))
            last = self._last(total, room)
            top = last if self.top is None else min(self.top, last)
            return top, min(total, top + room), total

    def scroll(self, delta: int) -> None:
        with self.lock:
            top, _, total = self.span()
            top = max(0, top + delta)
            self.top = None if top >= self._last(total, self.size()[1]) else top
        self.changed()

    def create_content(self, width: int, height: int | None) -> UIContent:
        top, end, _ = self.span()
        shown = self.rows(width)[top:end]
        return UIContent(get_line=shown.__getitem__, line_count=len(shown), show_cursor=False)

    def mouse_handler(self, event: Any) -> Any:
        if event.event_type == MouseEventType.SCROLL_UP:
            self.scroll(-WHEEL)
        elif event.event_type == MouseEventType.SCROLL_DOWN:
            self.scroll(WHEEL)
        else:
            return NotImplemented
        return None


class Screen:
    """The full-screen application."""

    def __init__(self, log: Log, scene: Scene, handle: Callable[[str], bool], *, completer: Completer, style: BaseStyle,
                 suggest: Callable[[], tuple[str, str]], interrupt: Callable[[int], None], truecolor: bool) -> None:
        self.log, self.scene, self.handle, self.suggest, self.interrupt = log, scene, handle, suggest, interrupt
        self.busy = ""
        self.since = 0.0
        self.fighting = False
        self.stop = threading.Event()
        self.worker: threading.Thread | None = None
        scene.mouse_handler = log.mouse_handler
        self.buffer = Buffer(history=InMemoryHistory(), completer=completer, complete_while_typing=True,
                             multiline=False, accept_handler=self._accept)
        entry = Window(
            BufferControl(self.buffer, input_processors=[
                ConditionalProcessor(AfterInput(self._placeholder), Condition(lambda: not self.buffer.text)),
            ]),
            wrap_lines=True, dont_extend_height=True, height=Dimension(min=1), width=lambda: Dimension.exact(self._width() - 5),
        )

        def edge(left: str, right: str) -> Window:
            return Window(FormattedTextControl(lambda: [("class:edge", left + "─" * (self._width() - 2) + right)]), height=1)

        def side() -> Window:
            return Window(char="│", width=1, style="class:edge")

        def spoken() -> int:
            top, end, _ = log.span()
            return end - top

        body = HSplit([
            Window(scene, height=scene.height),
            Window(height=1),
            Window(log, height=lambda: Dimension(min=0, preferred=(n := spoken()), max=n)),
            Window(height=lambda: 1 if spoken() else 0),
            edge("╭", "╮"),
            VSplit([side(), Window(FormattedTextControl(self._mark), width=3), entry, side()], align=HorizontalAlign.LEFT),
            edge("╰", "╯"),
            Window(FormattedTextControl(self._below), height=self._under),
            Window(),
        ])
        self.app: Application[None] = Application(
            layout=Layout(body, focused_element=entry),
            key_bindings=self._keys(), style=style, full_screen=True, mouse_support=True, refresh_interval=1 / FPS,
            color_depth=ColorDepth.TRUE_COLOR if truecolor else None,
        )
        log.changed, log.size = self.app.invalidate, self._room

    def _size(self):
        return self.app.output.get_size()

    def _width(self) -> int:
        """What the input takes up: the same as titles and tables."""
        return min(self._size().columns, WIDTH)

    def _under(self) -> int:
        """Rows below the input: the menu or the footer."""
        return min(MENU, len(self._options())) or 1

    def _room(self) -> tuple[int, int]:
        """What's left for the conversation: everything but the scene, two separators, the input with its frame and what's below."""
        size = self._size()
        entry = 1 + get_cwidth(self.buffer.text) // max(1, self._width() - 5)
        return size.columns, max(1, size.rows - (self.scene.height().preferred or 0) - 4 - entry - self._under())

    def _mark(self) -> Row:
        t = time.monotonic()
        return [("class:mute", f" {EYE[int(t * 5) % len(EYE)]} ")] if self.busy else [("class:prompt", " › ")]

    def _placeholder(self) -> Row:
        if self.busy:
            seconds = int(time.monotonic() - self.since)
            text = self.busy + (f", {seconds} s" if seconds > 2 else "")
        else:
            text = f"Press Enter to {self.suggest()[1]}"
            more = ", or tell me what you want to do"
            text += more if len(text + more) <= self._width() - 7 else ""
        return [("class:mute", text[: max(0, self._width() - 7)])]

    def _options(self) -> list[Completion]:
        state = self.buffer.complete_state
        return state.completions if state else []

    def _below(self) -> list[Any]:
        """Below the input: the options while typing; otherwise the keys and whatever is off-screen."""
        if options := self._options():
            return self._menu(options)
        above, end, total = self.log.span()
        more = f"▼ {plural(total - end, 'line', 'lines')} more" if end < total else f"▲ {plural(above, 'line', 'lines')} more" if above else ""
        room, row = self._width() - 4 - len(more), [("", "  ")]
        for key, what in (("Ctrl+C", "interrupt"),) if self.busy else HINTS:
            if (room := room - len(key) - len(what) - 4) >= 0:
                row += [("", key), ("class:mute", f" {what}   ")]
        used = sum(len(text) for _, text in row)
        return [*row, ("class:mute", more.rjust(self._width() - 2 - used))]

    def _menu(self, options: list[Completion]) -> list[Any]:
        chosen = self.buffer.complete_state.complete_index if self.buffer.complete_state else None
        top = max(0, min((chosen or 0) - MENU + 2, len(options) - MENU))
        pad = max(len(o.display_text) for o in options) + 3
        room = max(0, self._size().columns - pad - 5)
        rows: list[Any] = []
        for i, o in enumerate(options[top:top + MENU], top):
            def pick(event: Any, option: Completion = o) -> None:
                if event.event_type == MouseEventType.MOUSE_UP:
                    self.buffer.apply_completion(option)

            on = i == chosen
            rows += [("class:prompt", "  › " if on else "    ", pick), ("class:prompt" if on else "", o.display_text.ljust(pad), pick),
                     ("" if on else "class:mute", o.display_meta_text[:room] + "\n", pick)]
        return rows

    def _keys(self) -> KeyBindings:
        keys = KeyBindings()

        @keys.add("pageup")
        def _(event: Any) -> None:
            self.log.scroll(-max(1, self.log.size()[1] - 2))

        @keys.add("pagedown")
        def _(event: Any) -> None:
            self.log.scroll(max(1, self.log.size()[1] - 2))

        @keys.add("tab", filter=Condition(lambda: not self.buffer.text))
        def _(event: Any) -> None:
            self._offer()

        @keys.add("c-c")
        @keys.add("<sigint>")
        def _(event: Any) -> None:
            if self.fighting:
                self.stop.set()
            elif self.busy and self.worker:
                self.interrupt(self.worker.ident or 0)
            elif self.buffer.text:
                self.buffer.reset()
            else:
                event.app.exit()

        @keys.add("c-d", filter=Condition(lambda: not self.buffer.text))
        def _(event: Any) -> None:
            event.app.exit()

        return keys

    def _offer(self) -> None:
        """Type the suggested command, without running it: so you see what will happen and learn."""
        if not self.busy:
            command, _, blank = self.suggest()[0].partition(" <")
            self.buffer.insert_text(command + (" " if blank else ""))

    def _accept(self, buffer: Buffer) -> bool:
        line = buffer.text.strip()
        if self.busy:
            return True
        if not line:
            self._offer()
            return True
        self.busy, self.since = "Trabajando" if line.startswith("/") else "Pensando", time.monotonic()
        self.log.start()
        context = contextvars.copy_context()
        self.worker = threading.Thread(target=context.run, args=(self._work, line), daemon=True)
        self.worker.start()
        return False

    def _work(self, line: str) -> None:
        go_on = True
        try:
            go_on = self.handle(line)
        finally:
            self.busy = ""
            if line.startswith("/"):
                self.log.rewind()
            if not go_on and self.app.loop:
                self.app.loop.call_soon_threadsafe(self._leave)
            self.app.invalidate()

    def _leave(self) -> None:
        if self.app.is_running and not self.app.is_done:
            self.app.exit()

    @contextmanager
    def terminal(self) -> Iterator[None]:
        """Lends the terminal, from the worker thread, to whoever paints their own panel."""
        ready, done = threading.Event(), threading.Event()
        loop = self.app.loop
        assert loop is not None

        async def lend() -> None:
            async with in_terminal():
                ready.set()
                while not done.is_set():
                    await asyncio.sleep(.05)

        self.fighting = True
        lent = asyncio.run_coroutine_threadsafe(lend(), loop)
        ready.wait()
        try:
            yield
        finally:
            self.fighting = False
            done.set()
            lent.result(timeout=5)

    def run(self) -> None:
        self.app.run()
        text = "\n".join(self.log.lines).rstrip()
        if text:
            print(text, file=self.log.terminal, flush=True)
