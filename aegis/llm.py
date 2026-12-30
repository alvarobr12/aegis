"""AEGIS's LLM engine: AI providers and the agent loop.

A provider only knows how to request a turn and report it in a common format (`Turn`). The
loop (tools, limits, warnings, errors) is the same for all and lives in `Agent`:
Every provider speaks the OpenAI API: DeepSeek, NEAR AI, Ollama, LM Studio and any
compatible service.
"""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable

import httpx

from .config import CONFIG
from .events import Event, EventBus

ToolHandler = Callable[[dict[str, Any]], str]
Messages = list[dict[str, Any]]

WRAP_UP_STEPS = 3
RESULT_LIMIT = 12_000
THINK_LIMIT = 80_000
SILENCE = 120.0
LOCAL_SILENCE = 900.0
SPINNING = ("[AEGIS] You have been thinking too long without acting and this turn was cut off. Pick the most reasonable option, "
            "apply it with your tools and check it. If something has no solution, say so and finish.")
CUT_OFF = "[AEGIS] Your response was cut off by length and nothing ran. Be brief and continue with your tools."


_HIDDEN: dict[str, str] = {}


def never_send(secrets: dict[str, str]) -> None:
    """Values that must not reach any AI, whatever part of AEGIS writes them. Also encoded."""
    for name, value in secrets.items():
        raw = value.encode("utf-8", "surrogateescape")
        for form in (value, json.dumps(value)[1:-1], urllib.parse.quote(raw, safe=""), base64.b64encode(raw).decode().rstrip("=")):
            _HIDDEN[form] = f"‹{name}›"


def mask(text: str, names: dict[str, str]) -> str:
    """Replace each value with its name, longest first. Short ones only as whole words: they'd match anywhere."""
    for value in sorted(names, key=len, reverse=True):
        if value and value in text:
            text = text.replace(value, names[value]) if len(value) >= 6 else re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", lambda _: names[value], text)
    return text


def _clean(data: Any) -> Any:
    """The last filter before the network: everything that goes to the AI passes through here."""
    if isinstance(data, str):
        return mask(data, _HIDDEN)
    if isinstance(data, list):
        return [_clean(x) for x in data]
    if isinstance(data, dict):
        return {k: _clean(v) for k, v in data.items()}
    return data


@dataclass
class Turn:
    """A model response, wherever it comes from."""

    text: str = ""
    calls: list[dict[str, Any]] = field(default_factory=list)
    stop: str = "done"


def _wrap_up(left: int) -> str:
    """A warning so the agent records what it has before it runs out of turns."""
    if not 0 < left <= WRAP_UP_STEPS:
        return ""
    return (f"[AEGIS] You have {'1 turn left' if left == 1 else f'{left} turns left'}. Stop exploring: record now with "
            "your tools everything you have confirmed and not recorded, and finish.")


def _code(e: Exception) -> int | None:
    return getattr(e, "status_code", None) or getattr(getattr(e, "response", None), "status_code", None)


def _transient(e: Exception) -> bool:
    """Worth retrying? A mid-response cut, an overloaded server…"""
    return (isinstance(e, httpx.TransportError) or type(e).__name__ in ("APIConnectionError", "APITimeoutError")
            or _code(e) in (408, 429, 500, 502, 503, 504, 529) or "overloaded" in str(e).lower())


def _too_long(e: Exception) -> bool:
    return _code(e) in (400, 413, 422) and any(w in str(e).lower() for w in ("context", "too long", "too large", "maximum length"))


def friendly_error(e: Exception) -> str:
    """Translates an API error into something the user can understand and fix."""
    code = _code(e)
    known = {
        401: "the key is invalid or missing: set it again with /connect",
        402: "the provider account has no balance",
        403: f"your account can't access model «{CONFIG.model}»",
        404: f"the provider doesn't know model «{CONFIG.model}»: pick another with /model",
        429: "the provider is rate-limiting your account: wait a bit or use another model",
        529: "the provider is overloaded: try again in a while",
    }
    if code in known:
        return known[code]
    if isinstance(e, httpx.TransportError) or type(e).__name__ in ("APIConnectionError", "APITimeoutError"):
        return "no connection to the provider: check your network" + (" and that the local AI is on" if CONFIG.is_local_ai() else "")
    body = getattr(e, "body", None)
    detail = body.get("message") or (body.get("error") or {}).get("message") if isinstance(body, dict) and isinstance(body.get("error") or {}, dict) else None
    return " ".join(str(detail or e).split())[:300]


class Agent:
    def __init__(self, name: str, actor: str, system: str, tool_schemas: list[dict[str, Any]], handlers: dict[str, ToolHandler]) -> None:
        self.name = name
        self.actor = actor
        self.system = system
        self.tool_schemas = tool_schemas
        self.handlers = handlers
        self.outcome = "done"
        self.detail = ""
        self.tokens = {"input": 0, "output": 0}

    def run(self, bus: EventBus, task: str, max_steps: int | None = None) -> None:
        """Carry out a task, using tools, until it's done or out of turns."""
        self._loop(bus, [{"role": "user", "content": task}], max_steps or CONFIG.max_agent_steps, warn=True)

    def chat(self, bus: EventBus, messages: Messages, max_steps: int = 12) -> str:
        """Answer the last message. `messages` grows: it is the conversation's memory."""
        return self._loop(bus, messages, max_steps)

    def _loop(self, bus: EventBus, messages: Messages, max_steps: int, warn: bool = False) -> str:
        provider = get_provider()
        said: list[str] = []
        self.outcome, self.detail = "steps", ""
        for step in range(max_steps):
            turn = self._turn(provider, bus, messages)
            if turn is None:
                break
            said.append(turn.text)
            if turn.stop == "refusal":
                bus.log(f"The model refused to continue ({self.name}).", self.actor, "warn")
                self.outcome = "refusal"
                break
            if turn.stop == "spinning":
                bus.log(f"{self.name} was going in circles: AEGIS asks it to act.", self.actor, "warn")
                messages.append({"role": "user", "content": SPINNING})
                continue
            if turn.stop == "length":
                if turn.calls:
                    provider.answer(messages, [{**c, "result": CUT_OFF, "is_error": True} for c in turn.calls])
                else:
                    messages.append({"role": "user", "content": CUT_OFF})
                continue
            if not turn.calls:
                self.outcome = "done"
                break
            provider.answer(messages, self._use_tools(bus, turn.calls), _wrap_up(max_steps - step - 1) if warn else "")
        return "".join(said).strip()

    def _turn(self, provider: "Provider", bus: EventBus, messages: Messages) -> Turn | None:
        """Asks for a turn and recovers from what is recoverable. None if it wasn't."""
        cuts = 0
        while True:
            try:
                return provider.turn(self, bus, messages)
            except Exception as e:
                if provider.relax(e) or (_too_long(e) and provider.shrink(messages)):
                    continue
                if _transient(e) and cuts < 3:
                    cuts += 1
                    bus.log(f"Lost the connection to the AI. Retry {cuts} of 3…", self.actor, "warn")
                    time.sleep(2 ** cuts)
                    continue
                self.outcome, self.detail = "error", friendly_error(e)
                bus.log(f"The AI failed: {self.detail}", self.actor, "error")
                return None

    def _use_tools(self, bus: EventBus, calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results = []
        required = {t["name"]: t["input_schema"].get("required", []) for t in self.tool_schemas}
        for c in calls:
            name, args = c["name"], c["input"]
            bus.emit(Event("tool_call", self.actor, {"name": name, "input": args or {}}))
            failed = True
            if name not in self.handlers:
                result = f"[error] no such tool {name}. You have: {', '.join(self.handlers)}"
            elif args is None:
                result = "[error] the arguments are not a valid JSON object; repeat the call"
            elif missing := [k for k in required.get(name, []) if k not in args]:
                result = f"[error] {name} is missing: {', '.join(missing)}"
            else:
                try:
                    result, failed = self.handlers[name](args), False
                except Exception as e:
                    result = f"[error] {e}"
            bus.emit(Event("tool_result", self.actor, {"name": name, "result": result[:4000], "is_error": failed}))
            results.append({**c, "result": result[:RESULT_LIMIT], "is_error": failed})
        return results

    def bill(self, input_tokens: int | None, output_tokens: int | None) -> None:
        self.tokens["input"] += input_tokens or 0
        self.tokens["output"] += output_tokens or 0


_EXTRAS: dict[tuple[str, ...], dict[str, Any]] = {}


class Provider:
    OPTIONAL: tuple[tuple[str, str], ...] = ()

    @property
    def extras(self) -> dict[str, Any]:
        key = (type(self).__name__, CONFIG.base_url, CONFIG.model, CONFIG.effort)
        if key not in _EXTRAS:
            _EXTRAS[key] = self.defaults()
        return _EXTRAS[key]

    def defaults(self) -> dict[str, Any]:
        raise NotImplementedError

    def turn(self, agent: Agent, bus: EventBus, messages: Messages) -> Turn:
        """Request a response, stream it and append it to `messages`."""
        raise NotImplementedError

    def answer(self, messages: Messages, results: list[dict[str, Any]], note: str = "") -> None:
        """Returns to the model what its tools produced."""
        raise NotImplementedError

    def relax(self, e: Exception) -> bool:
        """If the model rejects an optional parameter, lower it or drop it. Worth retrying?"""
        if _code(e) not in (400, 422):
            return False
        for word, name in self.OPTIONAL:
            if word in str(e).lower() and name in self.extras:
                if self.extras[name] in ("xhigh", "max"):
                    self.extras[name] = "high"
                else:
                    del self.extras[name]
                return True
        return False

    def shrink(self, messages: Messages) -> bool:
        """The conversation doesn't fit: summarize the old part. Did it help?"""
        return False


@lru_cache(maxsize=4)
def _openai(api_key: str, base_url: str, silence: float) -> Any:
    """`silence`: seconds without receiving anything before the connection is given up for dead."""
    from openai import OpenAI, Timeout

    return OpenAI(api_key=api_key, base_url=base_url or None, max_retries=4, timeout=Timeout(silence, connect=15.0))


class OpenAIProvider(Provider):
    OPTIONAL = (("thinking", "extra_body"), ("thinking", "reasoning_effort"), ("reasoning", "reasoning_effort"),
                ("effort", "reasoning_effort"), ("stream_options", "stream_options"), ("include_usage", "stream_options"))

    def defaults(self) -> dict[str, Any]:
        extras: dict[str, Any] = {"reasoning_effort": CONFIG.effort, "stream_options": {"include_usage": True}}
        host = urllib.parse.urlparse(CONFIG.base_url).hostname or ""
        if host.endswith("deepseek.com"):
            extras["extra_body"] = {"thinking": {"type": "enabled"}}
        return extras

    def turn(self, agent: Agent, bus: EventBus, messages: Messages) -> Turn:
        client = _openai(CONFIG.api_key or "no-key", CONFIG.base_url, LOCAL_SILENCE if CONFIG.is_local_ai() else SILENCE)
        kw = dict(self.extras)
        if agent.tool_schemas:
            kw["tools"] = [{"type": "function", "function": {
                "name": t["name"], "description": t.get("description", ""), "parameters": t["input_schema"]}} for t in agent.tool_schemas]
        text: list[str] = []
        thought: list[str] = []
        slots: dict[int, dict[str, str]] = {}
        finish, usage, pondered = "", None, 0
        stream = client.chat.completions.create(
            model=CONFIG.model, messages=_clean([{"role": "system", "content": agent.system}, *messages]), stream=True, **kw)
        for chunk in stream:
            usage = getattr(chunk, "usage", None) or usage
            if not chunk.choices:
                continue
            delta, finish = chunk.choices[0].delta, chunk.choices[0].finish_reason or finish
            if piece := _text_of(getattr(delta, "content", None)):
                text.append(piece)
                bus.emit(Event("agent_text", agent.actor, {"text": piece}))
            if getattr(delta, "refusal", None):
                finish = "content_filter"
            own = _text_of(getattr(delta, "reasoning_content", None))
            if own:
                thought.append(own)
            if idea := own or _text_of(getattr(delta, "reasoning", None)):
                bus.emit(Event("agent_think", agent.actor, {"text": idea}))
                pondered += len(idea)
                if pondered > THINK_LIMIT and not text and not slots:
                    stream.close()
                    agent.bill(0, pondered // 4)
                    messages.append({"role": "assistant", "content": "(turn cut off)",
                                     **({"reasoning_content": "".join(thought)[-2000:]} if thought else {})})
                    return Turn(stop="spinning")
            for tc in getattr(delta, "tool_calls", None) or []:
                index = tc.index
                if index is None or (tc.id and slots.get(index, {"id": ""})["id"] not in ("", tc.id)):
                    index = len(slots) if tc.id else max(len(slots) - 1, 0)
                slot = slots.setdefault(index, {"id": "", "name": "", "args": ""})
                slot["id"] = tc.id or slot["id"]
                if tc.function:
                    slot["name"] = tc.function.name or slot["name"]
                    slot["args"] += tc.function.arguments or ""
        if usage:
            agent.bill(getattr(usage, "prompt_tokens", 0), getattr(usage, "completion_tokens", 0))

        turn = Turn(text="".join(text), stop={"length": "length", "content_filter": "refusal"}.get(finish, "done"))
        said: dict[str, Any] = {"role": "assistant", "content": turn.text or None}
        for i, s in sorted(slots.items()):
            args = _json_object(s["args"])
            turn.calls.append({"id": s["id"] or f"call_{len(messages)}_{i}", "name": s["name"], "input": args})
        if turn.calls:
            said["tool_calls"] = [{"id": c["id"], "type": "function", "function": {
                "name": c["name"], "arguments": json.dumps(c["input"] or {}, ensure_ascii=False)}} for c in turn.calls]
        if thought:
            said["reasoning_content"] = "".join(thought)
        if not turn.text and not turn.calls:
            said["content"] = "(no answer)"
        messages.append(said)
        return turn

    def answer(self, messages: Messages, results: list[dict[str, Any]], note: str = "") -> None:
        for r in results:
            messages.append({"role": "tool", "tool_call_id": r["id"], "content": r["result"]})
        if note:
            messages[-1]["content"] += "\n\n" + note

    def shrink(self, messages: Messages) -> bool:
        """Keep old tool results on their first line: what was recorded stays recorded."""
        saved = 0
        for m in [m for m in messages if m["role"] == "tool"][:-6]:
            if len(m["content"]) > 300:
                saved += len(m["content"]) - 200
                m["content"] = m["content"][:200] + "\n…(trimmed to save space)"
        return saved > 0


def _text_of(content: Any) -> str:
    """Some services send the text as a list of blocks instead of a string."""
    if isinstance(content, list):
        parts = (p if isinstance(p, dict) else getattr(p, "__dict__", {"text": p if isinstance(p, str) else ""}) for p in content)
        return "".join(str(p.get("text") or p.get("content") or "") for p in parts)
    return str(content or "")


def _json_object(raw: str) -> dict[str, Any] | None:
    """A tool's arguments; None if the JSON came broken or half-formed."""
    try:
        args = json.loads(raw or "{}")
    except ValueError:
        return None
    return args if isinstance(args, dict) else None


def ping() -> tuple[str, float]:
    """Ask the AI something minimal: what fails (empty if it answers) and how long it took."""
    agent, start = Agent("Ping", "system", "Reply only: ready.", [], {}), time.monotonic()
    said = agent.chat(EventBus(), [{"role": "user", "content": "Are you there?"}], max_steps=1)
    return agent.detail or ("" if said else "no answer"), time.monotonic() - start


def get_provider() -> Provider:
    return OpenAIProvider()
