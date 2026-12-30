"""Settings remembered across sessions, in ~/.aegis/config.json.

Only its owner can read the file, because it stores the AI providers' keys. Environment
variables always win over what's stored.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from . import config
from .config import CONFIG, TargetSpec

SAVED = {
    "provider": "AEGIS_PROVIDER", "model": "AEGIS_MODEL", "base_url": "AEGIS_BASE_URL",
    "effort": "AEGIS_EFFORT", "mode": "AEGIS_MODE", "rounds": "AEGIS_MAX_ROUNDS",
}


def path() -> Path:
    return config.HOME / "config.json"


def read() -> dict[str, Any]:
    try:
        data = json.loads(path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write(data: dict[str, Any]) -> bool:
    try:
        path().parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp = path().with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, path())
        return True
    except OSError:
        return False


def key_id() -> str:
    """Under what name the key is stored: the service it belongs to."""
    return CONFIG.base_url or CONFIG.provider


def load() -> None:
    """Applies what was saved to CONFIG, except what already comes from the environment."""
    data = read()
    env_model = any(os.getenv(SAVED[k]) for k in ("provider", "model", "base_url"))
    for name, env in SAVED.items():
        if name not in data or os.getenv(env):
            continue
        if env_model and name in ("provider", "model", "base_url"):
            continue
        setattr(CONFIG, name, data[name])
    if not CONFIG.api_key:
        CONFIG.api_key = str((data.get("keys") or {}).get(key_id(), ""))


def save() -> bool:
    """Saves the current settings and the key of the provider in use."""
    data = read()
    data.update({name: getattr(CONFIG, name) for name in SAVED})
    if CONFIG.api_key:
        data.setdefault("keys", {})[key_id()] = CONFIG.api_key
    return _write(data)


def saved_key(name: str) -> str:
    return str((read().get("keys") or {}).get(name, ""))


def last_target() -> str | None:
    """Last time's target, if it's still there."""
    where = str(read().get("target") or "")
    return where if where.startswith("http") or where and Path(where).is_dir() else None


def save_target(spec: TargetSpec) -> None:
    _write({**read(), "target": str(spec.source_dir or "")})


def forget_keys() -> int:
    """Delete all saved keys. Returns how many there were."""
    data = read()
    n = len(data.pop("keys", None) or {})
    if n:
        _write(data)
    return n


def project(folder: Path) -> dict[str, Any]:
    return dict((read().get("projects") or {}).get(str(folder), {}))


def save_project(folder: Path, **changes: Any) -> None:
    data = read()
    mine = data.setdefault("projects", {}).setdefault(str(folder), {})
    mine.update(changes)
    _write(data)
