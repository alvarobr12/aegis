"""Reproducible proof: what an agent claims counts only if AEGIS can replay it.

Each request leaves a receipt (REQ-001). To accept a finding, the Red Team points out which
requests prove it and what response text is the proof. AEGIS replays them on its own, without
AI and with freshly opened sessions, and looks for the proof again. That same recipe (`Poc`)
later tells whether the defense really works.

Replaying has two traps, both solved here:
  * Values the server gives (a token, the id of something just created) change every time:
    they are located in the new response and substituted (`Link`).
  * A user signup can't be replayed with the same name: it is replayed with another.
"""
from __future__ import annotations

import html
import json
import re
import secrets
import time
import urllib.parse
from contextlib import contextmanager, nullcontext
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, ContextManager, Iterable, Iterator

import httpx

from .config import CONFIG
from .markup import live
from .target.privacy import is_local

Slate = Callable[[], ContextManager[None]]

BODY_LIMIT = 400_000
MAX_HOPS = 6
UNIQ = "{{uniq}}"
TRAP = "{{trap}}"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

_TRAP: Any = None


@contextmanager
def trapping(trap: Any) -> Iterator[Any]:
    """While this is open, `{{trap}}` becomes a live callback URL and callback proofs can be judged."""
    global _TRAP
    old, _TRAP = _TRAP, trap
    try:
        yield trap
    finally:
        _TRAP = old


def _fill(text: str, uniq: str) -> str:
    """Expand the placeholders a request may carry: a per-run id and the callback URL."""
    text = text.replace(UNIQ, uniq)
    if _TRAP is not None:
        text = text.replace(TRAP, f"http://{_TRAP.netloc}/aegis-{uniq}")
    return text


def _strings(value: Any, fn: Callable[[str], str]) -> Any:
    """Applies `fn` to every string in a structure, keys included."""
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        return {fn(str(k)): _strings(v, fn) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_strings(v, fn) for v in value]
    return value


@dataclass
class Step:
    """A request just as the agent asked for it."""

    method: str = "GET"
    path: str = "/"
    params: Any = None
    headers: dict[str, str] = field(default_factory=dict)
    body: str | None = None
    follow: bool = True
    session: str = "main"

    @classmethod
    def parse(cls, inp: dict[str, Any]) -> "Step":
        path = str(inp.get("path") or "/").strip() or "/"
        if re.match(r"https?://", path, re.IGNORECASE):
            u = urllib.parse.urlsplit(path)
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        if not path.startswith("/"):
            path = "/" + path
        headers = {str(k): str(v) for k, v in (inp.get("headers") or {}).items()} if isinstance(inp.get("headers"), dict) else {}
        body = inp.get("body")
        kind = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        if isinstance(body, (dict, list)):
            body = urllib.parse.urlencode(body, doseq=True) if "urlencoded" in kind and isinstance(body, dict) else json.dumps(body, ensure_ascii=False)
        elif body is not None:
            body = str(body)
        if body and not kind:
            headers["Content-Type"] = _content_type(body)
        return cls(
            method=str(inp.get("method") or "GET").upper(), path=path, params=inp.get("params") or None, headers=headers,
            body=body or None, follow=bool(inp.get("follow_redirects", True)), session=str(inp.get("session") or "main"),
        )

    def mapped(self, fn: Callable[[str], str]) -> "Step":
        return Step(self.method, fn(self.path), _strings(self.params, fn), _strings(self.headers, fn),
                    fn(self.body) if self.body is not None else None, self.follow, self.session)

    @property
    def text(self) -> str:
        """Everything the client sends, to search inside."""
        return "\n".join((self.path, json.dumps(self.params, ensure_ascii=False) if self.params else "",
                          *(f"{k}: {v}" for k, v in self.headers.items()), self.body or ""))

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}{'?' + self._query() if self.params else ''}"

    def _query(self) -> str:
        if isinstance(self.params, dict):
            return urllib.parse.urlencode({k: v if isinstance(v, (list, tuple)) else str(v) for k, v in self.params.items()}, doseq=True)
        if isinstance(self.params, list):
            return urllib.parse.urlencode([tuple(map(str, p[:2])) for p in self.params if isinstance(p, (list, tuple)) and len(p) >= 2])
        return str(self.params or "").lstrip("?")

    def target(self) -> str:
        """Path and query as sent: `../` and `%2e` arrive as the agent wrote them."""
        path = self.path
        if self.params:
            path += ("&" if "?" in path else "?") + self._query()
        return "".join(c if "!" <= c <= "~" and c not in '"<>\\^`{|}#' else urllib.parse.quote(c, safe="") for c in path)

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in (None, {}, "") and (k, v) not in (("follow", True), ("session", "main"))}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Step":
        return cls(**{k: v for k, v in d.items() if k in cls.__dataclass_fields__})


def _content_type(body: str) -> str:
    try:
        json.loads(body)
        return "application/json"
    except ValueError:
        pass
    if body.lstrip().startswith("<"):
        return "application/xml"
    return "application/x-www-form-urlencoded" if "=" in body else "text/plain"


@dataclass
class Exchange:
    """The receipt: what was asked and what the application answered."""

    rid: str
    step: Step
    status: int = 0
    headers: list[tuple[str, str]] = field(default_factory=list)
    text: str = ""
    size: int = 0
    ms: int = 0
    error: str = ""
    real: Step | None = None

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    @property
    def said(self) -> str:
        """Everything the client sent, as the application may have read it: filled in and decoded."""
        step, parts = self.real or self.step, []
        try:
            body = json.loads(step.body or "")
        except ValueError:
            body = step.body or ""

        def keep(text: str) -> str:
            parts.append(text)
            return text

        _strings([step.path, step.params, step.headers, body], keep)
        text = "\n".join(parts)
        return "\n".join((text, urllib.parse.unquote(text), urllib.parse.unquote_plus(text), html.unescape(text)))

    @property
    def raw(self) -> str:
        return f"HTTP {self.status}\n" + "\n".join(f"{k}: {v}" for k, v in self.headers) + f"\n\n{self.text}"

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 400


class _Jar:
    """A session's cookies. Deliberately minimal: there is only one host.

    A browser wouldn't send a `Secure` cookie over http, nor accept on 127.0.0.1 the one for
    `mydomain.com`. Here it does: the app runs locally and, without this, proving anything
    with a logged-in session would be impossible.
    """

    def __init__(self) -> None:
        self.items: dict[str, tuple[str, str]] = {}

    def learn(self, headers: Iterable[tuple[str, str]]) -> None:
        for k, v in headers:
            if k.lower() != "set-cookie":
                continue
            first, *attrs = v.split(";")
            name, _, value = first.strip().partition("=")
            meta = {a.partition("=")[0].strip().lower(): a.partition("=")[2].strip() for a in attrs}
            gone = meta.get("max-age", "1").lstrip("-") in ("0",) or meta.get("max-age", "").startswith("-") or "1970" in meta.get("expires", "")
            if gone:
                self.items.pop(name, None)
            elif name:
                self.items[name] = (value, meta.get("path") or "/")

    def header(self, path: str) -> str:
        return "; ".join(f"{n}={v}" for n, (v, where) in self.items.items() if path.startswith(where))


class Lab:
    """A set of clean sessions against a single address, which it never leaves."""

    def __init__(self, base: str | None = None, timeout: float = 15.0) -> None:
        self._base = base
        self.jars: dict[str, _Jar] = {}
        self.uniq = secrets.token_hex(3)
        self.client = httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False)

    @property
    def base(self) -> str:
        return (self._base or CONFIG.target_url).rstrip("/")

    def inside(self, url: str) -> bool:
        """Is the URL still the authorized destination?"""
        def origin(u: str) -> tuple[Any, ...]:
            p = urllib.parse.urlsplit(u)
            return p.scheme, p.hostname, p.port or (443 if p.scheme == "https" else 80)
        try:
            return origin(url) == origin(self.base)
        except ValueError:
            return False

    def send(self, step: Step, rid: str = "") -> Exchange:
        real = step.mapped(lambda s: _fill(s, self.uniq))
        jar = _Jar() if real.session == "anon" else self.jars.setdefault(real.session, _Jar())
        ex = Exchange(rid, step, real=real)
        own_cookie = next((v for k, v in real.headers.items() if k.lower() == "cookie"), None)
        method, target, body = real.method, real.target(), real.body
        headers = {k: v for k, v in real.headers.items() if k.lower() not in ("cookie", "host", "content-length")}
        started = time.perf_counter()
        try:
            for hop in range(MAX_HOPS + 1):
                path = target.split("?", 1)[0]
                cookie = own_cookie if own_cookie is not None else jar.header(path)
                req = self.client.build_request(
                    method, self.base + "/", content=body.encode() if body is not None else None,
                    headers={**headers, **({"Cookie": cookie} if cookie else {})},
                    extensions={"target": target.encode()},
                )
                self._receive(req, ex)
                jar.learn(ex.headers)
                where = ex.header("location")
                if not (step.follow and ex.status in (301, 302, 303, 307, 308) and where) or hop == MAX_HOPS:
                    break
                url = urllib.parse.urljoin(self.base + target, where)
                if not self.inside(url):
                    break
                u = urllib.parse.urlsplit(url)
                target = Step(path=(u.path or "/") + (f"?{u.query}" if u.query else "")).target()
                if ex.status == 303 or (ex.status in (301, 302) and method not in SAFE_METHODS):
                    method, body = "GET", None
                    headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
        except (httpx.HTTPError, httpx.InvalidURL, ValueError, UnicodeError) as e:
            ex.error = f"{type(e).__name__}: {e}"
        ex.ms = int((time.perf_counter() - started) * 1000)
        return ex

    def _receive(self, req: httpx.Request, ex: Exchange) -> None:
        r = self.client.send(req, stream=True)
        try:
            chunks, size = [], 0
            for chunk in r.iter_bytes():
                size += len(chunk)
                if size - len(chunk) < BODY_LIMIT:
                    chunks.append(chunk)
                elif size > BODY_LIMIT * 20:
                    break
            raw = b"".join(chunks)[:BODY_LIMIT]
        finally:
            r.close()
        self.client.cookies.clear()
        ex.status, ex.headers, ex.size = r.status_code, list(r.headers.multi_items()), size
        ex.text = raw.decode(r.encoding or "utf-8", errors="replace")

    def close(self) -> None:
        self.client.close()


@dataclass
class Proof:
    """What must appear in the last response to consider the finding proven."""

    kind: str = "text"
    value: str = ""

    def __post_init__(self) -> None:
        code = re.fullmatch(r"(\d{3})|HTTP\S*\s+(\d{3})(\s+[A-Za-z ]+)?", self.value.strip())
        if code and self.kind in ("text", "status"):
            self.kind, self.value = "status", code[1] or code[2]

    def describe(self) -> str:
        return {"status": f"returns {self.value}", "missing_header": f"the {self.value} header is missing",
                "missing_cookie_flag": f"sends a cookie without {self.value}", "callback": "makes the app call AEGIS's trap",
                "xss": "runs an injected script in a real browser", "access": "serves another identity data that isn't theirs",
                "delay": f"takes longer than {self.value} ms"}.get(self.kind, f"«{self.value}» appears")

    def seen(self, ex: Exchange) -> bool:
        if self.kind == "status":
            return str(ex.status) == self.value.strip()
        if self.kind == "missing_header":
            return ex.ok and not ex.header(self.value.strip())
        if self.kind == "missing_cookie_flag":
            flag = self.value.strip().lower()
            cookies = [v.split(";") for k, v in ex.headers if k.lower() == "set-cookie"]
            return bool(flag) and any(flag not in (a.partition("=")[0].strip().lower() for a in attrs) for _, *attrs in cookies)
        if self.kind == "delay":
            return ex.ms >= float(re.sub(r"[^\d.]", "", self.value) or 1e9) * .8
        return bool(self.value.strip()) and _squeeze(self.value) in _squeeze(ex.raw)


def _squeeze(s: str) -> str:
    """Without spaces: `"role": "admin"` and `"role":"admin"` are the same proof."""
    return re.sub(r"\s+", "", s)


def judge(proof: Proof, ex: Exchange, *, reflects: str = "", sent: str = "") -> str:
    """Why this response does NOT prove the finding; empty if it does.

    `reflects` is where your own text proves something (see `catalog.Kind`) and `sent`, all you have sent."""
    if ex.error:
        return f"the request failed ({ex.error})"
    if proof.kind in ("callback", "xss"):
        return ""  # the response can't show these: they are judged by the trap / a real browser (see Poc.run)
    if reflects and proof.kind != "text":
        return "that does not show it: quote the text your attack leaves in the response (proof_type text)"
    if proof.kind in ("text", "access") and len(_squeeze(proof.value)) < 3:
        return "the proof is too short to mean anything"
    if not proof.seen(ex):
        return f"the proof does not hold: {proof.describe()[:160]} (responded HTTP {ex.status})"
    if reflects:
        return _not_run(proof.value, ex, sent) if reflects == "page" else _not_outside(reflects, proof.value, ex, sent)
    if proof.kind in ("text", "access") and _squeeze(proof.value) in _squeeze(ex.step.text):
        return "the proof is just what you sent, echoed back: that does not prove it ran"
    return ""


def _not_run(proof: str, ex: Exchange, sent: str) -> str:
    """Why a browser would not run the script you sent; empty if it would."""
    kind = ex.header("content-type")
    if not re.search(r"html|svg", kind, re.IGNORECASE):
        return f"the response is not a page ({kind or 'no type'}): a browser would not run that code"
    if 300 <= ex.status < 400 or "attachment" in ex.header("content-disposition").lower():
        return "a browser would not open that response as a page"
    quoted, said = _squeeze(proof), _squeeze(sent)
    for code, tag in ((_squeeze(c), _squeeze(t)) for c, t in live(ex.text)):
        yours = len(code) > 3 and re.search(r"(?<![\w$.])" + re.escape(code), said)
        if yours and (code in quoted or (quoted in tag and quoted not in tag.replace(code, ""))):
            return "the page's Content-Security-Policy stops that script" if _forbids_scripts(ex) else ""
    return ("a browser would show that text, not run it. It counts only if what you sent became a script, an on… handler or a "
            "javascript: link: quote that whole tag and cite the request that planted it, or use proof_type xss")


def _forbids_scripts(ex: Exchange) -> bool:
    for policy in (p for k, v in ex.headers if k.lower() == "content-security-policy" for p in v.split(",")):
        rules = {name.lower(): " ".join(values) for name, *values in (rule.split() for rule in policy.split(";") if rule.strip())}
        scripts = rules.get("script-src", rules.get("default-src"))
        if scripts is not None and ("'unsafe-inline'" not in scripts or re.search(r"'(nonce-|sha\d|strict-dynamic)", scripts)):
            return True
    return False


def _not_outside(where: str, proof: str, ex: Exchange, sent: str) -> str:
    """Why that header does not lead to the outside site you sent; empty if it does."""
    value = ex.header(where)
    if _squeeze(proof) not in _squeeze(f"{where}: {value}"):
        return f"that text is not in the {where} header, the only one that counts here"
    if where != "location" and value in ("*", "null"):
        return ""
    host, sites = _host(value), re.findall(r"[\w.-]+", sent.lower())
    if host and not is_local(host) and any(host == s or (s.startswith(".") and host.endswith(s)) for s in sites):
        return ""
    return f"«{where}: {value[:120]}» does not lead to an outside site that you made up"


def _host(address: str) -> str:
    """The site a browser would go to: it reads `\\` as `/` and forgives extra slashes."""
    try:
        return urllib.parse.urlsplit(re.sub(r"^((?:https?:)?//)/*", r"\1", _squeeze(address).replace("\\", "/"), flags=re.IGNORECASE)).hostname or ""
    except ValueError:
        return ""


@dataclass
class Link:
    """The `dst` request uses a value the `src` response handed over."""

    src: int
    dst: int
    where: str
    value: str
    whole: bool


_ID_KEY = re.compile(r"(^|_)(id|uid|pk|code|pin|otp)$|(Id|ID)$")


def served(ex: Exchange) -> dict[str, tuple[str, bool]]:
    """Response values another request could reuse: where -> (value, short?)."""
    out: dict[str, tuple[str, bool]] = {}

    def add(where: str, value: Any, key: str = "") -> None:
        if isinstance(value, bool) or value is None or len(out) > 400:
            return
        text = str(value)
        if len(text) >= 8:
            out[where] = (text, False)
        elif text and _ID_KEY.search(key):
            out[where] = (text, True)

    def walk(node: Any, path: str, key: str, depth: int) -> None:
        if depth > 8:
            return
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}" if path else str(k), str(k), depth + 1)
        elif isinstance(node, list):
            for i, v in enumerate(node[:50]):
                walk(v, f"{path}.{i}" if path else str(i), key, depth + 1)
        else:
            add("json:" + path, node, key)

    try:
        walk(json.loads(ex.text), "", "", 0)
    except (ValueError, RecursionError):
        for tag in re.findall(r"<(?:input|meta)\b[^>]*>", ex.text[:200_000], re.IGNORECASE):
            attrs = {k.lower(): html.unescape(v) for k, v in re.findall(r"([\w-]+)\s*=\s*[\"']([^\"']*)[\"']", tag)}
            if attrs.get("name"):
                add("input:" + attrs["name"], attrs.get("value") or attrs.get("content"), attrs["name"])
    for k, v in ex.headers:
        low = k.lower()
        if low == "set-cookie":
            name, _, value = v.split(";")[0].partition("=")
            add("cookie:" + name.strip(), value)
        elif low in ("location", "authorization") or low.startswith("x-"):
            add("header:" + low, v)
    return out


def _forms(value: str) -> list[str]:
    """The value as-is and as it would travel inside a URL."""
    quoted = urllib.parse.quote(value, safe="")
    return [value] if quoted == value else [value, quoted]


def _swap(step: Step, old: str, new: str, whole: bool) -> Step:
    """Replace one value with another throughout the request."""
    if not whole:
        pairs = list(zip(_forms(old), _forms(new) * 2))
        def loose(s: str) -> str:
            for a, b in pairs:
                s = s.replace(a, b)
            return s
        return step.mapped(loose)

    def exact(s: str) -> str:
        return new if s == old else s

    def path(s: str) -> str:
        main, q, query = s.partition("?")
        main = "/".join(exact(seg) for seg in main.split("/"))
        return main + q + "&".join("=".join((k, exact(v))) if eq else k for k, eq, v in (p.partition("=") for p in query.split("&")))

    def body(s: str) -> str:
        try:
            data = json.loads(s)
        except ValueError:
            return "&".join(f"{k}{eq}{exact(v)}" for k, eq, v in (p.partition("=") for p in s.split("&")))
        def walk(v: Any) -> Any:
            if isinstance(v, dict):
                return {k: walk(x) for k, x in v.items()}
            if isinstance(v, list):
                return [walk(x) for x in v]
            if isinstance(v, str):
                return exact(v)
            if isinstance(v, int) and not isinstance(v, bool) and str(v) == old:
                return int(new) if new.lstrip("-").isdigit() else new
            return v
        swapped = walk(data)
        return s if swapped == data else json.dumps(swapped, ensure_ascii=False)

    return Step(step.method, path(step.path), _strings_values(step.params, exact), _strings_values(step.headers, exact),
                body(step.body) if step.body is not None else None, step.follow, step.session)


def _strings_values(value: Any, fn: Callable[[str], str]) -> Any:
    if isinstance(value, dict):
        return {k: _strings_values(v, fn) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_strings_values(v, fn) for v in value]
    return fn(str(value)) if isinstance(value, (str, int)) and not isinstance(value, bool) else value


def link(chain: list[Exchange]) -> list[Link]:
    """Find which requests reuse something the server gave a moment earlier."""
    out: list[Link] = []
    given = [served(ex) for ex in chain]
    for j in range(1, len(chain)):
        step, text = chain[j].step, chain[j].step.text
        taken: set[str] = set()
        for i in range(j - 1, -1, -1):
            for where, (value, whole) in given[i].items():
                if value in taken or value in chain[i].step.text:
                    continue
                used = _swap(step, value, value + "\0", True).text != text if whole else any(f in text for f in _forms(value))
                if used:
                    taken.add(value)
                    out.append(Link(i, j, where, value, whole))
    return out


_SIGNUP = re.compile(r"regist|sign-?_?up|signup|join|enrol|create|crear|nuev|alta|/users?/?$|/accounts?/?$|/usuarios?/?$", re.IGNORECASE)
_IDENTITY = {"username", "user", "user_name", "email", "mail", "e-mail", "login", "nick", "nickname", "handle", "usuario", "correo", "phone"}


def _fields(step: Step) -> dict[str, str]:
    """The fields a request sends, whether as JSON or a form."""
    if not step.body:
        return {}
    try:
        data = json.loads(step.body)
        return {str(k): str(v) for k, v in data.items() if isinstance(v, (str, int))} if isinstance(data, dict) else {}
    except ValueError:
        return {k: v[0] for k, v in urllib.parse.parse_qs(step.body, keep_blank_values=True).items()}


def identities(steps: list[Step]) -> list[str]:
    """Users who sign up within the recipe itself."""
    out: list[str] = []
    for s in steps:
        if s.method not in SAFE_METHODS and _SIGNUP.search(s.path.split("?")[0]):
            out += [v for k, v in _fields(s).items() if k.lower() in _IDENTITY and len(v) >= 2 and v not in out and UNIQ not in v]
    return out


_SECRET = {"password", "pass", "passwd", "pwd", "password2", "password_confirmation", "confirm", "contrasena", "contraseña", "clave"}


def own_account(poc: "Poc", base: str | None = None) -> bool:
    """Does the recipe only prove that whoever signs up can log into their own account?

    Registering a free name before anyone else is not stealing an account; re-registering the
    name of someone who already existed is. If nobody used that name before, and the other
    sessions leave a plain sign-up and login where the proof still holds, there is no finding.
    """
    last = poc.steps[-1]
    mine = [s for s in poc.steps if s.session == last.session]
    if last.session == "anon" or last.method in SAFE_METHODS or len(mine) == len(poc.steps) or not identities(mine[:-1]):
        return False
    who = [{v for k, v in _fields(s).items() if k.lower() in _IDENTITY} for s in mine]
    plain = all(_fields(s) and {k.lower() for k in _fields(s)} <= _IDENTITY | _SECRET for s in mine)
    if not plain or any(w != who[0] for w in who):
        return False
    earlier = poc.steps[:next(i for i, s in enumerate(poc.steps) if s is mine[0])]
    if any(who[0] & set(_fields(s).values()) for s in earlier):
        return False
    return Poc(mine, [], poc.proof, poc.reflects).run(base, rename=True).ok


def _another(value: str, tag: str) -> str:
    """Another identity of the same shape: ana@x.com -> ana3f9@x.com."""
    name, at, host = value.partition("@")
    return f"{name}{tag[:4]}{at}{host}"


@dataclass
class Run:
    """The result of replaying a recipe."""

    ok: bool
    why: str
    trace: list[Exchange]

    @property
    def last(self) -> Exchange | None:
        return self.trace[-1] if self.trace else None


@dataclass
class Poc:
    """Steps to reproduce a finding and, if known, the legitimate use of the same thing."""

    steps: list[Step]
    links: list[Link]
    proof: Proof
    reflects: str = ""
    fresh: bool = False
    stable: bool = True
    once: bool = False
    rids: list[str] = field(default_factory=list)
    control: list[Step] = field(default_factory=list)
    control_links: list[Link] = field(default_factory=list)
    control_status: list[int] = field(default_factory=list)

    def _play(self, steps: list[Step], links: list[Link], base: str | None, rename: bool) -> tuple[list[Exchange], dict[str, str]]:
        lab, trace, swaps = Lab(base), [], {}
        try:
            if rename:
                swaps = {old: _another(old, lab.uniq) for old in identities(steps)}
            for j, step in enumerate(steps):
                for old, new in swaps.items():
                    step = _swap(step, old, new, True)
                for l in (l for l in links if l.dst == j and l.src < len(trace)):
                    fresh = served(trace[l.src]).get(l.where)
                    if fresh and fresh[0] != l.value:
                        step = _swap(step, l.value, fresh[0], l.whole)
                        swaps.setdefault(l.value, fresh[0]) if not l.whole else None
                trace.append(lab.send(step))
            swaps[UNIQ] = lab.uniq
        finally:
            lab.close()
        return trace, swaps

    def ground(self, slate: Slate | None) -> ContextManager[None]:
        """Where it runs: what works only once needs the application's initial data."""
        return slate() if self.once and slate else nullcontext()

    def run(self, base: str | None = None, rename: bool | None = None, slate: Slate | None = None) -> Run:
        """Runs the attack from scratch and says whether it works again."""
        with self.ground(slate):
            trace, swaps = self._play(self.steps, self.links, base, self.fresh if rename is None else rename)
        if self.proof.kind == "callback":
            hit = _TRAP is not None and _TRAP.hit(swaps.get(UNIQ, ""))
            why = "" if hit else "the app never called AEGIS's trap: the SSRF can't be confirmed"
            if trace[-1].error:
                why = f"the request failed ({trace[-1].error})"
            return Run(not why, why, trace)
        if self.proof.kind == "xss":
            return Run(*self._browser_verdict(trace, swaps.get(UNIQ, ""), base), trace=trace)
        if self.proof.kind == "access":
            return self._access_verdict(trace, swaps, base)
        value = self.proof.value
        for old, new in swaps.items():
            value = value.replace(old, new)
        why = judge(Proof(self.proof.kind, value), trace[-1], reflects=self.reflects, sent="\n".join(e.said for e in trace))
        return Run(not why, why, trace)

    def _access_verdict(self, trace: list[Exchange], swaps: dict[str, str], base: str | None) -> Run:
        """Broken access control: a non-owner identity must see, on the same request, data that another
        identity also gets (its owner), and stripping the session must stop it (or it is merely public)."""
        value = self.proof.value
        for old, new in swaps.items():
            value = value.replace(old, new)
        marker = Proof("access", value)
        if why := judge(marker, trace[-1], reflects=self.reflects):
            return Run(False, why, trace)
        last = trace[-1].step
        same = lambda e: (e.step.method, e.step.target()) == (last.method, last.target())
        if not any(marker.seen(e) and e.step.session != last.session and same(e) for e in trace[:-1]):
            return Run(False, "read the same thing as its owner too, in a different session, so AEGIS can tell it is not "
                              "the attacker's own data", trace)
        if last.session != "anon":
            bare = [s if i < len(self.steps) - 1 else Step(s.method, s.path, s.params, s.headers, s.body, s.follow, "anon")
                    for i, s in enumerate(self.steps)]
            clean, sw = self._play(bare, self.links, base, False)
            guard = value
            for old, new in sw.items():
                guard = guard.replace(old, new)
            if clean and Proof("access", guard).seen(clean[-1]):
                return Run(False, "that resource is served to anyone, even without logging in: that is public exposure, "
                                  "not broken access control", trace)
        return Run(True, "", trace)

    def _browser_verdict(self, trace: list[Exchange], run_uniq: str, base: str | None) -> tuple[bool, str]:
        """Open the attacked page in a real browser and see if the injected script runs."""
        from .target import browser

        last = self.steps[-1]
        if trace[-1].error:
            return False, f"the request failed ({trace[-1].error})"
        if last.method != "GET":
            return False, "to confirm the script in a browser, the last step must be a GET page it can open"
        if _TRAP is None or not browser.available():
            return False, "a real browser is needed to confirm the script runs, and none is available here"
        url = (base or CONFIG.target_url).rstrip("/") + last.mapped(lambda s: _fill(s, run_uniq)).target()
        if browser.executes(url, _TRAP, run_uniq):
            return True, ""
        return False, "a real browser opened the page and the injected script did not run"

    def legit(self, base: str | None = None, slate: Slate | None = None) -> Run:
        """Replay normal use: it must keep working after the defense."""
        if not self.control:
            return Run(True, "", [])
        with self.ground(slate):
            trace, _ = self._play(self.control, self.control_links, base, True)
        for want, ex in zip(self.control_status, trace):
            if ex.error or (want < 400) != (0 < ex.status < 400):
                what = ex.error or f"responds HTTP {ex.status}, was {want} before"
                return Run(False, f"normal use {ex.step.label[:120]} stopped working: {what}", trace)
        return Run(True, "", trace)

    def to_dict(self) -> dict[str, Any]:
        return {
            "steps": [s.to_dict() for s in self.steps], "links": [asdict(l) for l in self.links],
            "proof": asdict(self.proof), "reflects": self.reflects, "fresh": self.fresh, "stable": self.stable, "once": self.once,
            "control": [s.to_dict() for s in self.control], "control_links": [asdict(l) for l in self.control_links],
            "control_status": self.control_status,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Poc":
        return cls(
            [Step.from_dict(s) for s in d["steps"]], [Link(**l) for l in d.get("links", [])], Proof(**d["proof"]),
            str(d.get("reflects") or ""), bool(d.get("fresh")), bool(d.get("stable", True)), bool(d.get("once")), [],
            [Step.from_dict(s) for s in d.get("control", [])], [Link(**l) for l in d.get("control_links", [])],
            list(d.get("control_status", [])),
        )

    def curl(self, base: str = "$URL") -> str:
        """The recipe as curl commands, to replay by hand."""
        def q(s: str) -> str:
            return "'" + s.replace("'", "'\\''") + "'"
        lines = []
        for i, s in enumerate(self.steps):
            jar = "" if s.session == "anon" else f" -b {s.session}.txt -c {s.session}.txt"
            head = "".join(f" -H {q(f'{k}: {v}')}" for k, v in s.headers.items())
            data = f" --data-raw {q(s.body)}" if s.body else ""
            for l in (l for l in self.links if l.dst == i):
                lines.append(f"# uses the value «{l.where.partition(':')[2]}» returned by step {l.src + 1}")
            lines.append(f"curl -isS --path-as-is{' -L' if s.follow else ''} -X {s.method}{jar}{head}{data} \"{base}\"{q(s.target())}")
        return "\n".join(lines).replace(UNIQ, "x1")

    def _reduce(self) -> dict[str, Any] | None:
        """The recipe as plain steps a standalone script can replay, or None if only AEGIS can judge it."""
        from . import replay

        if not replay.supported(self.proof.kind) or self.links or self.once or (self.reflects and "<" not in self.proof.value):
            return None
        steps = []
        for s in self.steps:
            m = s.mapped(lambda x: x.replace(UNIQ, replay.SENTINEL))
            if TRAP in m.text:
                return None
            steps.append({"method": m.method, "target": m.target(), "headers": m.headers,
                          "body": m.body, "follow": m.follow, "session": m.session})
        return {"steps": steps, "proof": {"kind": self.proof.kind, "value": self.proof.value.replace(UNIQ, replay.SENTINEL)}}

    def replay_py(self) -> str:
        """A standalone Python 3 script that replays the finding against a patched build, or '' if only AEGIS can judge it."""
        from . import replay

        recipe = self._reduce()
        return replay.render_py(recipe) if recipe else ""

    def replay_sh(self) -> str:
        """The recipe as a runnable curl script that takes the app's address as its first argument."""
        return '#!/bin/sh\nset -u\nURL="${1:-${URL:-http://127.0.0.1:8000}}"\n\n' + self.curl("$URL") + "\n"


def _number(rid: str) -> int:
    return int(re.sub(r"\D", "", rid) or 0)


def _complete(book: dict[str, Exchange], chain: list[Exchange]) -> list[Exchange]:
    """Add the earlier steps the agent forgot to cite: signup, login, the CSRF token…"""
    last = max(_number(e.rid) for e in chain)
    sessions = {e.step.session for e in chain}
    keep = {e.rid: e for e in chain}
    earlier = [e for e in book.values() if _number(e.rid) < last]
    acts = [e for e in earlier if e.step.method not in SAFE_METHODS and e.ok]
    names = {v for e in chain for k, v in _fields(e.step).items() if k.lower() in _IDENTITY}
    for e in acts:
        if e.step.session in sessions and e.step.session != "anon":
            names |= {v for k, v in _fields(e.step).items() if k.lower() in _IDENTITY}
    for e in acts[-24:]:
        mine = e.step.session in sessions and e.step.session != "anon"
        if mine or names & set(_fields(e.step).values()):
            keep[e.rid] = e
    for e in reversed([e for e in earlier if e.step.method == "GET" and e.ok][-30:]):
        tokens = {v for v, whole in served(e).values() if not whole and len(v) >= 16 and v not in e.step.text}
        if any(t in x.step.text for x in list(keep.values()) if _number(x.rid) > _number(e.rid) for t in tokens):
            keep[e.rid] = e
    return sorted(keep.values(), key=lambda e: _number(e.rid))[-16:]


def _snippet(ex: Exchange | None, n: int = 220) -> str:
    if ex is None:
        return ""
    return " ".join((ex.error or f"HTTP {ex.status} {ex.text}").split())[:n]


def _once(chain: list[Exchange], last: Exchange | None) -> bool:
    """Could the replay have failed only because the attack already used something up?

    A booked slot, a spent coupon or a deleted record: it worked once and can't work twice.
    """
    if last is None or last.error or all(e.step.method in SAFE_METHODS for e in chain):
        return False
    return chain[-1].step.method not in SAFE_METHODS or (chain[-1].ok and not last.ok)


def prove(book: dict[str, Exchange], requests: list[str], proof: Proof, *, reflects: str = "",
          base: str | None = None, slate: Slate | None = None) -> tuple[Poc | None, str]:
    """Turn what the agent cites into a verified recipe, or explain why it doesn't hold."""
    ids = [r.strip().upper() for r in requests if str(r).strip()]
    unknown = [r for r in ids if r not in book]
    if unknown:
        return None, f"{', '.join(unknown)} does not exist. Use the REQ-… ids your requests return"
    if not ids:
        return None, "missing the requests that prove it (requests: [\"REQ-…\"])"
    chain = sorted({r: book[r] for r in ids}.values(), key=lambda e: _number(e.rid))

    sent = "\n".join(e.said for e in book.values()) if reflects else ""
    while chain and (why := judge(proof, chain[-1], reflects=reflects, sent=sent)):
        if len(chain) == 1 or not any(not judge(proof, e, reflects=reflects, sent=sent) for e in chain[:-1]):
            return None, f"in {chain[-1].rid}, {why}. Copy a literal fragment of that response into proof"
        chain.pop()

    poc, run = _recipe(book, [chain, _complete(book, chain)], proof, reflects, base)
    if poc is not None:
        return poc, ""
    if slate and _once(chain, run.last):
        poc, clean = _recipe(book, [chain, _complete(book, chain)], proof, reflects, base, slate)
        if poc is not None:
            return poc, ""
        run = clean if clean.last is not None else run
    return None, (f"AEGIS replayed those steps with a clean session and it did not work: {run.why}. Last response: "
                  f"{_snippet(run.last)}. Also cite the prior steps needed (sign-up, login…)")


def _recipe(book: dict[str, Exchange], options: list[list[Exchange]], proof: Proof, reflects: str,
            base: str | None, slate: Slate | None = None) -> tuple[Poc | None, Run]:
    """The first of these request chains that, replayed, proves the finding again.

    With `slate`, each try starts from the application's initial data."""
    run = Run(False, "no steps to replay", [])
    tried: list[list[str]] = []
    for option in options:
        rids = [e.rid for e in option]
        if not rids or rids in tried:
            continue
        tried.append(rids)
        poc = Poc([e.step for e in option], link(option), proof, reflects, once=slate is not None, rids=rids)
        for rename in ([True, False] if identities(poc.steps) else [False]):
            run = poc.run(base, rename=rename, slate=slate)
            if run.ok:
                poc.fresh = rename
                return poc, run
    return None, run


def settle(poc: Poc, book: dict[str, Exchange], base: str | None = None, slate: Slate | None = None) -> Poc:
    """The same recipe, ready for a freshly started application.

    Many applications keep their data in memory and lose it on restart. If the recipe
    depended on a user created during the attack, it would stop working after the
    first restart and would look like a fixed bug when nobody fixed anything.
    """
    if not poc.run(base, slate=slate).ok:
        longer, _ = _recipe(book, [_complete(book, [book[r] for r in poc.rids if r in book])] if poc.rids else [],
                            poc.proof, poc.reflects, base, slate if poc.once else None)
        if longer is None:
            poc.stable = False
            return poc
        longer.control, longer.control_links, longer.control_status = poc.control, poc.control_links, poc.control_status
        poc = longer
    if not poc.legit(base, slate).ok:
        poc.control, poc.control_links, poc.control_status = [], [], []
    return poc


def set_control(poc: Poc, book: dict[str, Exchange], requests: list[str], *, base: str | None = None,
                slate: Slate | None = None) -> str:
    """Add the normal use of the same thing to the recipe. Returns why it's unusable, if it is.

    Does two things: it checks that the proof does NOT appear in normal use (if it does, it
    proves nothing) and leaves something to verify the defense doesn't break the feature.
    """
    alone = "" if poc.proof.kind != "status" else (
        "a status code alone proves nothing: any page can return it. Quote text that only the attack brings out, "
        "or add a control: a normal use of the same route that returns another code")
    chain = [book[r] for r in (str(x).strip().upper() for x in requests) if r in book] or _guess_control(poc, book)
    if not chain:
        return alone
    chain = _complete(book, sorted(chain, key=lambda e: _number(e.rid)))
    steps, links = [e.step for e in chain], link(chain)
    trial = Poc(steps, links, poc.proof, poc.reflects)
    with poc.ground(slate):
        trace, swaps = trial._play(steps, links, base, True)
    if any(t.error for t in trace) or (alone and route(chain[-1].step) not in map(route, poc.steps)):
        return alone
    value = poc.proof.value
    for old, new in swaps.items():
        value = value.replace(old, new)
    if poc.proof.kind in ("text", "status") and Proof(poc.proof.kind, value).seen(trace[-1]):
        return (f"the same proof appears in a normal use ({chain[-1].rid}), so it proves nothing. "
                "Pick text that only shows up with the attack")
    if poc.proof.kind == "delay" and poc.proof.seen(trace[-1]):
        return "a normal use takes just as long: your payload is not what causes the delay"
    if trace[-1].ok:
        poc.control, poc.control_links, poc.control_status = steps, links, [t.status for t in trace]
    return ""


def route(step: Step) -> tuple[str, str]:
    """The entry point a request reaches."""
    return step.method, step.path.split("?")[0]


def _guess_control(poc: Poc, book: dict[str, Exchange]) -> list[Exchange]:
    """A normal use of the same route as the attack, if the agent made one."""
    routes, texts = {route(s) for s in poc.steps}, {s.text for s in poc.steps}
    for e in reversed(list(book.values())):
        if route(e.step) in routes and e.ok and e.step.text not in texts and not poc.proof.seen(e) and not suspicious(e.step):
            return [e]
    return []


_ATTACK = re.compile(
    r"('|%27)\s*(or|and|union|;|--|\|\|)|union\s+select|sleep\(|<script|onerror\s*=|onload\s*=|javascript:|\.\./|\.\.%2f|%2e%2e|/etc/passwd|"
    r"\{\{.*\}\}|\$\{|<%|;\s*(id|ls|cat)\b|\$\(|\|\s*(id|cat)\b|169\.254|file://|\$ne\b|\$gt\b|is_?admin|\brole\b|<!entity",
    re.IGNORECASE)


def suspicious(step: Step) -> bool:
    """Does the request look like an attack? One like that is no good as an example of normal use."""
    return bool(_ATTACK.search(step.text.replace(UNIQ, "")) or _ATTACK.search(urllib.parse.unquote_plus(step.text)))


def _alnum(text: str) -> str:
    """Only letters and digits, lowercased: compares two bodies without getting lost in punctuation."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


HIDDEN_FIELDS = ["is_admin", "admin", "isAdmin", "role", "is_staff", "is_superuser", "superuser", "debug", "verified",
                 "is_verified", "is_active", "owner", "approved", "enabled", "account_id", "user_id", "price", "amount", "balance"]


def _coerce(value: str) -> Any:
    low = value.lower()
    if low in ("true", "false"):
        return low == "true"
    return int(value) if value.lstrip("-").isdigit() else value


def _with_field(step: Step, name: str, value: str) -> Step:
    """The same request with one extra field, in the body if it has one, otherwise in the query."""
    if step.body is not None:
        try:
            data = json.loads(step.body)
        except ValueError:
            data = None
        if isinstance(data, dict):
            body = json.dumps({**data, name: _coerce(value)}, ensure_ascii=False)
        else:
            body = step.body + ("&" if step.body else "") + f"{name}={urllib.parse.quote(value)}"
        return Step(step.method, step.path, step.params, step.headers, body, step.follow, step.session)
    if isinstance(step.params, dict):
        params: Any = {**step.params, name: value}
    elif isinstance(step.params, list):
        params = list(step.params) + [[name, value]]
    else:
        params = {name: value}
    return Step(step.method, step.path, params, step.headers, step.body, step.follow, step.session)


def probe_fields(base: Step, names: list[str], base_url: str | None = None, lab: Lab | None = None) -> dict[str, Any]:
    """Which of these fields does the target read, though the request never showed them? No AI reads the pages."""
    own = lab is None
    lab = lab or Lab(base_url)
    try:
        first, again = lab.send(base), lab.send(base)
        key = _alnum(first.text)
        unstable = first.error or again.error or first.status != again.status or _alnum(again.text) != key
        reads = []
        for name in names[:20]:
            value = "admin" if re.search(r"role|perm|group|type|level", name, re.I) else "true"
            ex = lab.send(_with_field(base, name, value))
            if ex.error:
                continue
            clean = lambda s: s.replace(_alnum(name), "").replace(_alnum(value), "")
            if ex.status != first.status or (not unstable and clean(_alnum(ex.text)) != clean(key)):
                reads.append({"field": name, "value": value, "status": ex.status})
    finally:
        if own:
            lab.close()
    return {"reads": reads, "unstable": unstable}


_DB_ERROR = re.compile(
    r"sql syntax|syntax error|unclosed quotation|unterminated|not properly terminated|quoted string|near \"|no such column|"
    r"sqlite3?|sqlite_error|psycopg|OperationalError|ProgrammingError|IntegrityError|you have an error in your sql|ORA-\d|"
    r"PG::|mysqli?|mariadb|unexpected token|unrecognized token", re.IGNORECASE)


def _mutate(step: Step, param: str, where: str, suffix: str) -> Step:
    """The same request with `suffix` appended to one parameter's value."""
    place = where or ("json" if step.body and step.body.lstrip().startswith(("{", "[")) else "form" if step.body else "query")
    if place == "json" and step.body:
        try:
            data = json.loads(step.body)
        except ValueError:
            data = None
        if isinstance(data, dict) and param in data:
            return Step(step.method, step.path, step.params, step.headers,
                        json.dumps({**data, param: f"{data[param]}{suffix}"}, ensure_ascii=False), step.follow, step.session)
    if place == "form" and step.body:
        pairs = urllib.parse.parse_qsl(step.body, keep_blank_values=True)
        if any(k == param for k, _ in pairs):
            body = urllib.parse.urlencode([(k, f"{v}{suffix}" if k == param else v) for k, v in pairs])
            return Step(step.method, step.path, step.params, step.headers, body, step.follow, step.session)
    if isinstance(step.params, dict) and param in step.params:
        return Step(step.method, step.path, {**step.params, param: f"{step.params[param]}{suffix}"},
                    step.headers, step.body, step.follow, step.session)
    return step


def probe_sqli(base: Step, param: str, where: str = "", base_url: str | None = None, lab: Lab | None = None) -> dict[str, str]:
    """Is this parameter open to SQL injection? Only appends quotes: it never reads or changes data."""
    own = lab is None
    lab = lab or Lab(base_url)
    try:
        plain = lab.send(base)
        broken, again = lab.send(_mutate(base, param, where, "'")), lab.send(_mutate(base, param, where, "'"))
        balanced = lab.send(_mutate(base, param, where, "''"))
        if _mutate(base, param, where, "'").text == base.text:
            return {"verdict": "inconclusive", "detail": f"couldn't place a quote in «{param}»: name the parameter and where it is"}
        err = lambda ex: not ex.error and bool(_DB_ERROR.search(ex.text))
        if broken.status in (403, 406) or (not broken.error and "block" in broken.text.lower()):
            return {"verdict": "filtered", "detail": f"a filter answered the unbalanced value (HTTP {broken.status})"}
        if err(broken) and err(again) and not err(plain) and not err(balanced):
            return {"verdict": "confirmed", "detail": "an unbalanced quote makes the database error and a balanced one does not"}
        changed = lambda ex: ex.status != plain.status or _alnum(ex.text) != _alnum(plain.text)
        if not broken.error and not balanced.error and changed(broken) and not changed(balanced):
            return {"verdict": "likely", "detail": "the unbalanced quote breaks the page and the balanced one repairs it: the value reaches a query"}
        return {"verdict": "not_detected", "detail": "nothing broke on an unbalanced quote; a blind injection is still possible"}
    finally:
        if own:
            lab.close()
