"""A headless browser used only to confirm that an XSS really runs.

AEGIS proves client-side execution the honest way: it opens the attacked page in a real
browser and watches whether the injected script calls back to AEGIS's trap. No browser
installed means this proof is simply unavailable; nothing else changes.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from functools import lru_cache
from pathlib import Path

from . import process

_CANDIDATES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome", "msedge")
_APPS = (
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
)
_FLAGS = (
    "--headless=new", "--disable-gpu", "--no-sandbox", "--no-first-run", "--no-default-browser-check",
    "--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-translate",
    "--mute-audio", "--disable-default-apps",
)


@lru_cache(maxsize=1)
def find() -> str:
    """The path to a Chrome-family browser, or empty if there is none."""
    for name in _CANDIDATES:
        if found := shutil.which(name):
            return found
    for app in _APPS:
        if sys.platform == "darwin" and Path(app).is_file():
            return app
    return ""


def available() -> bool:
    return bool(find())


def executes(url: str, trap: object, token: str, timeout: float = 25.0) -> bool:
    """Open `url` in a throwaway headless browser and report whether the page called the trap.

    The page runs with a fresh, empty profile and is torn down with its whole process group,
    so it leaves nothing behind.
    """
    chrome = find()
    if not chrome:
        return False
    with tempfile.TemporaryDirectory(prefix="aegis-chrome-") as profile:
        cmd = [chrome, *_FLAGS, f"--user-data-dir={profile}", "--virtual-time-budget=4000", "--dump-dom", url]
        try:
            p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=not process.WINDOWS)
        except OSError:
            return False
        try:
            p.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        finally:
            process.stop(p)
    return trap.hit(token, wait=1.0)  # type: ignore[attr-defined]
