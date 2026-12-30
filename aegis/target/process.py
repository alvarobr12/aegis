"""Run the project's commands the same way on every system."""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
from functools import lru_cache
from pathlib import Path

import psutil

WINDOWS = sys.platform == "win32"


@lru_cache(maxsize=1)
def git_bash() -> str:
    """The bash that comes with Git for Windows; not the one in System32, which is WSL's."""
    git = shutil.which("git")
    for folder in Path(git).resolve().parents if git else ():
        if (bash := folder / "bin" / "bash.exe").is_file():
            return str(bash)
    return ""


def shell(cmd: str) -> list[str] | str:
    """What to give Popen to run a shell command. Commands are written for a Unix shell."""
    if not WINDOWS:
        return ["/bin/sh", "-c", cmd]
    if bash := git_bash():
        return [bash, "-c", cmd]
    cmd = re.sub(r"\$\{?([A-Za-z_]\w*)\}?", r"%\1%", cmd)
    return f'{os.environ.get("COMSPEC", "cmd.exe")} /d /s /c "{cmd}"'


def stop(p: subprocess.Popen, *, grace: float = 0) -> None:
    """Stop a command (started in its own session) and everything it left running."""
    if WINDOWS:
        try:
            tree = psutil.Process(p.pid).children(recursive=True)
        except psutil.Error:
            tree = []
        for child in (p, *tree):
            try:
                child.kill()
            except (OSError, psutil.Error):
                pass
        psutil.wait_procs(tree, timeout=4)
    else:
        for how in (signal.SIGTERM, signal.SIGKILL) if grace else (signal.SIGKILL,):
            try:
                os.killpg(p.pid, how)
                p.wait(timeout=grace or 4)
            except subprocess.TimeoutExpired:
                continue
            except (ProcessLookupError, PermissionError):
                break
    p.wait(timeout=4)


def link(where: Path, target: Path) -> None:
    """Link a folder. Windows only lets administrators make symbolic links, but anyone a junction."""
    try:
        where.symlink_to(target, target_is_directory=True)
    except OSError:
        if not WINDOWS:
            raise
        import _winapi
        _winapi.CreateJunction(str(target), str(where))
