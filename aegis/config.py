"""Central AEGIS configuration: environment, saved settings and target."""
from __future__ import annotations

import os
import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

PKG = Path(__file__).resolve().parent
ROOT = PKG.parent
CHECKOUT = (ROOT / "pyproject.toml").exists() and (ROOT / "aegis").is_dir()

HOME = Path(os.getenv("AEGIS_HOME") or "~/.aegis").expanduser()
RUNS_DIR = ROOT / ".aegis_runs" if CHECKOUT else HOME / "runs"
PRACTICE = PKG / "practice"
DEFAULT_TARGET_SRC = PRACTICE / "test-app"

LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")
EFFORTS = ("low", "medium", "high", "xhigh", "max")


def _split(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, "") or default)
    except ValueError:
        return default


@dataclass(frozen=True)
class Mode:
    """How hard AEGIS tries: more steps find more but take longer and cost more."""

    key: str
    label: str
    steps: int
    rounds: int
    variants: bool
    note: str


MODES: dict[str, Mode] = {m.key: m for m in [
    Mode("quick", "Quick", 24, 1, False, "the obvious issues, fast and cheap"),
    Mode("normal", "Normal", 45, 3, True, "balanced, the recommended one"),
    Mode("deep", "Deep", 90, 5, True, "twice the steps and more rounds: finds more, takes longer and costs more"),
]}


@dataclass
class TargetSpec:
    """The local project under attack and defense.

    AEGIS runs the app from `source_dir` (on a working copy) and the Blue Team patches its
    code. `upstream_url` is set at startup: where the app ended up listening.
    """

    source_dir: Path | None = None
    upstream_url: str = ""
    name: str = "target"


@dataclass
class Config:
    provider: str = field(default_factory=lambda: os.getenv("AEGIS_PROVIDER", "openai"))
    model: str = field(default_factory=lambda: os.getenv("AEGIS_MODEL", "deepseek-v4-pro"))
    base_url: str = field(default_factory=lambda: os.getenv("AEGIS_BASE_URL", ""))
    api_key: str = field(default_factory=lambda: os.getenv("AEGIS_API_KEY", ""))
    effort: str = field(default_factory=lambda: os.getenv("AEGIS_EFFORT", "high"))
    mode: str = field(default_factory=lambda: os.getenv("AEGIS_MODE", "normal"))
    rounds: int = field(default_factory=lambda: _int("AEGIS_MAX_ROUNDS", 0))
    steps: int = field(default_factory=lambda: _int("AEGIS_MAX_AGENT_STEPS", 0))
    host: str = "127.0.0.1"
    target_url: str = ""
    target_cmd: str = field(default_factory=lambda: os.getenv("AEGIS_TARGET_CMD", ""))
    target_env: list[str] = field(default_factory=lambda: _split(os.getenv("AEGIS_TARGET_ENV", "")))

    @property
    def profile(self) -> Mode:
        return MODES.get(self.mode, MODES["normal"])

    @property
    def max_rounds(self) -> int:
        return self.rounds or self.profile.rounds

    @max_rounds.setter
    def max_rounds(self, n: int) -> None:
        self.rounds = max(0, int(n))

    @property
    def max_agent_steps(self) -> int:
        return self.steps or self.profile.steps

    @max_agent_steps.setter
    def max_agent_steps(self, n: int) -> None:
        self.steps = max(0, int(n))

    def is_local_ai(self) -> bool:
        return urllib.parse.urlparse(self.base_url).hostname in LOCAL_HOSTS

    def has_credentials(self) -> bool:
        return bool(self.api_key) or self.is_local_ai()


CONFIG = Config()


def resolve_target(spec: str | None) -> TargetSpec:
    """Turn a CLI argument (project path or None) into a TargetSpec.

    None or "test-app" -> the bundled vulnerable app; a directory -> that local project.
    AEGIS only analyzes local projects: a URL is rejected.
    """
    text = (spec or "").strip().strip("'\"")
    if not text or text.lower() in ("test-app", "test", "practice") and not Path(text).exists():
        return TargetSpec(source_dir=DEFAULT_TARGET_SRC, name=DEFAULT_TARGET_SRC.name)
    if text.lower().startswith(("http://", "https://")) or (re.match(r"^[\w.-]+:\d+/?$", text) and not Path(text).exists()):
        raise ValueError("AEGIS only analyzes local projects. Give me your project folder, not a URL.")

    p = Path(text.replace("\\ ", " ")).expanduser().resolve()
    if p.is_file():
        p = p.parent
    if p.is_dir():
        return TargetSpec(source_dir=p, name=p.name)

    raise ValueError(f"Can't find the project \u00ab{spec}\u00bb. Type your application's folder.")
