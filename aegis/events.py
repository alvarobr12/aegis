"""In-memory event bus: the orchestrator emits; the terminal and the web listen."""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Event:
    type: str
    actor: str
    data: dict[str, Any] = field(default_factory=dict)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "actor": self.actor, "data": self.data, "ts": self.ts}


class Cancelled(BaseException):
    """The user interrupted the combat.

    Deliberately not an `Exception`: the `except` blocks that guard against a failing tool
    or AI must not swallow it.
    """


class EventBus:
    """Dispatches events to all subscribers, safely across threads."""

    def __init__(self) -> None:
        self._subs: list[Callable[[Event], None]] = []
        self._lock = threading.Lock()
        self._cancel: int | None = None

    def subscribe(self, fn: Callable[[Event], None]) -> None:
        with self._lock:
            self._subs.append(fn)

    def emit(self, event: Event) -> None:
        if self._cancel == threading.get_ident():
            self._cancel = None
            raise Cancelled
        with self._lock:
            subs = list(self._subs)
        for fn in subs:
            try:
                fn(event)
            except Exception:
                pass

    def cancel(self, thread: int) -> None:
        """Interrupt whoever emits from that thread, the next time it has something to say."""
        self._cancel = thread

    def log(self, message: str, actor: str = "system", level: str = "info") -> None:
        self.emit(Event("log", actor, {"message": message, "level": level}))
