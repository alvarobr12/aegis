"""AI providers: connect in one step.

Each one already carries its API type, address and a recommended model: the user only sets
the key, and not even that if it's in the environment, saved before, or the AI is local.
Any other service that speaks the OpenAI API goes through `openai`, by its address.
"""
from __future__ import annotations

import os
import urllib.parse
from dataclasses import dataclass

import httpx

from . import settings
from .config import CONFIG, LOCAL_HOSTS


@dataclass(frozen=True)
class Preset:
    key: str
    label: str
    provider: str
    model: str = ""
    base_url: str = ""
    env: tuple[str, ...] = ()
    local: bool = False
    permissive: bool = False
    signup: str = ""
    note: str = ""


PRESETS: dict[str, Preset] = {p.key: p for p in [
    Preset("deepseek", "DeepSeek", "openai", "deepseek-v4-pro", base_url="https://api.deepseek.com/v1",
           env=("DEEPSEEK_API_KEY",), signup="https://platform.deepseek.com/api_keys", note="very cheap", permissive=True),
    Preset("near", "NEAR AI", "openai", "moonshotai/kimi-k3.1-pro", base_url="https://cloud-api.near.ai/v1",
           env=("NEARAI_API_KEY",), signup="https://cloud.near.ai", note="private (TEE)", permissive=True),
    Preset("ollama", "Ollama", "openai", base_url="http://localhost:11434/v1", local=True, signup="https://ollama.com/search?c=tools",
           note="free, on your machine", permissive=True),
    Preset("lmstudio", "LM Studio", "openai", base_url="http://localhost:1234/v1", local=True, signup="https://lmstudio.ai/models",
           note="free, on your machine", permissive=True),
    Preset("openai", "OpenAI API", "openai", note="any other AI with the OpenAI API"),
]}


def menu_note(p: Preset) -> str:
    """The line next to a provider in the menu: its edge, if any."""
    return p.note


def permissive() -> list[Preset]:
    """Providers meant so a model will not refuse an authorized pentest."""
    return [p for p in PRESETS.values() if p.permissive]


def unblocked_hint() -> str:
    """Hint for when the model refuses: providers that do not block, ready ones first."""
    picks = sorted(permissive(), key=lambda p: not ready(p))
    return ", ".join(p.key for p in picks[:4])


def key_for(p: Preset) -> str:
    """The key already available for this provider: from the environment or saved."""
    return next((v for v in map(os.getenv, p.env) if v), "") or settings.saved_key(p.base_url)


_MODELS: dict[tuple, list[str]] = {}


def fetch_models(provider: str, base_url: str, api_key: str, *, timeout: float = 6.0) -> list[str] | None:
    """The models a service offers right now; None if it cannot be asked."""
    try:
        url = (base_url or "https://api.openai.com/v1").rstrip("/") + "/models"
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        data = httpx.get(url, headers=headers, timeout=timeout, trust_env=False).json()
        return [str(m["id"]) for m in (data.get("data") or data.get("models") or []) if m.get("id")]
    except (httpx.HTTPError, ValueError, KeyError, AttributeError, TypeError):
        return None


def installed(p: Preset) -> list[str] | None:
    """The models a local AI has; None if it is off."""
    return fetch_models(p.provider, p.base_url, key_for(p), timeout=1.0)


def _mkey() -> tuple:
    return (CONFIG.provider, CONFIG.base_url, bool(CONFIG.api_key))


def cached_models() -> list[str]:
    """What is already known about the current provider, without hitting the network (instant completion)."""
    return sorted(_MODELS.get(_mkey()) or [])


def model_ids(*, refresh: bool = False, timeout: float = 6.0) -> list[str]:
    """The current provider models, asking if needed. Remembers what it saw."""
    k = _mkey()
    if refresh or k not in _MODELS:
        got = fetch_models(CONFIG.provider, CONFIG.base_url, CONFIG.api_key, timeout=timeout)
        if got is not None or k not in _MODELS:
            _MODELS[k] = got or []
    return sorted(_MODELS.get(k) or [])


def in_use(p: Preset) -> bool:
    """An address that belongs to none of the others is `openai`'s."""
    owner = next((q for q in PRESETS.values() if q.base_url == CONFIG.base_url), PRESETS["openai"])
    return CONFIG.has_credentials() and p is owner


def ready(p: Preset) -> bool:
    """Can it connect already, without asking for anything?"""
    return bool(installed(p)) if p.local else bool(key_for(p))


def apply(name: str, *args: str) -> str:
    """Connect a provider with its key and model; a local one takes no key. Returns what is missing; empty if connected."""
    p = PRESETS.get(name.lower())
    if p is None:
        return f"Unknown provider «{name}». You have: {', '.join(PRESETS)}."
    if p.key == "openai":
        return _other(*args)
    if p.local:
        models = installed(p)
        if models is None:
            return f"{p.label} is not running. Open it and type again: /connect {p.key}"
        if not models:
            return f"{p.label} has no models. Download one that can use tools: {p.signup}"
        return _use(p.base_url, "", args[0] if args else models[0])
    key, model, *_ = *args, "", ""
    key = key or key_for(p)
    if not key:
        return f"Missing {p.label} key. Get it at {p.signup} and type: /connect {p.key} YOUR_KEY"
    return _use(p.base_url, key, model or p.model)


def _other(url: str = "", *args: str) -> str:
    """Any service with the OpenAI API: address, key and model. The key can be left out if it's local or already saved."""
    parts, command = urllib.parse.urlsplit(url), "/connect openai"
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return f"Type its address, your key and the model: {command} https://api.openai.com/v1 YOUR_KEY MODEL"
    url = url.rstrip("/")
    word, model, *_ = *args, "", ""
    if word and model:
        return _use(url, word, model)
    key = settings.saved_key(url)
    models = fetch_models("openai", url, key or word)
    keyless = models and (key or parts.hostname in LOCAL_HOSTS)
    if keyless and word in models:
        return _use(url, key, word)
    usage = f"Type the model: {command} {url} MODEL." if keyless else f"Type your key and the model: {command} {url} YOUR_KEY MODEL."
    if models is None:
        return f"{usage} Nothing answers there now: check the address."
    return usage + (f" It has: {', '.join(models[:8])}{'…' if len(models) > 8 else ''}" if models else "")


def _use(url: str, key: str, model: str) -> str:
    CONFIG.provider, CONFIG.base_url, CONFIG.api_key, CONFIG.model = "openai", url, key, model
    _MODELS.pop(_mkey(), None)
    return ""


def autoconnect() -> None:
    """Connect only if there is no doubt: no AI chosen and a single ready option."""
    if CONFIG.has_credentials():
        return
    found = [p for p in PRESETS.values() if ready(p)]
    if len(found) == 1:
        apply(found[0].key)
