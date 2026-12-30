"""Keep the user's real keys and services out of the combat.

The copy is attacked for real, so it must never hold what reaches production. Three independent
layers: the copy's .env files get fake keys and dead addresses; the app and the AI's commands are shut
in the copy (macOS, and Linux with bubblewrap); and there it has no internet, which covers whatever is
written in the code. The AI sees names, not values.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import urllib.parse
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..config import LOCAL_HOSTS
from .net import Bridge

NOWHERE = "aegis.invalid"  # .invalid never resolves (RFC 2606)

_ENV_FILE = re.compile(r"^\.(env|dev\.vars|flaskenv)")
_TEMPLATE = re.compile(r"example|sample|template|dist", re.IGNORECASE)
_LINE = re.compile(r"""^(?P<head>\s*(?P<off>\#[\s#]*)?(?:export\s+)?(?P<name>[A-Za-z_][\w.]*)\s*=\s*)
                       (?:"(?P<dq>[^"]*)"|'(?P<sq>[^']*)'|(?P<raw>.*?))(?P<tail>\s*(?:\s\#.*)?)$""", re.VERBOSE)
_SKIP_DIRS = {"node_modules", "vendor", ".git", ".venv", "venv", "__pycache__", ".next", ".nuxt", ".open-next", ".wrangler",
              ".vercel", ".netlify", ".output", ".svelte-kit", ".aegis_work", ".aegis_runs"}

SECRET_NAME = re.compile(r"key|token|secret|passw|pwd$|(^|_)(pass|pin)$|credential|auth|cookie|private|dsn", re.IGNORECASE)
_WITH_PASSWORD = re.compile(r"://[^/\s:@]*:[^/\s@]+@")
_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.\w+")
_PASSWORD = re.compile(r"(passw(or)?d|pwd|secret|(^|_)(pass|pin))$", re.IGNORECASE)
_PLAIN = re.compile(r"^(\d+|true|false|yes|no|on|off|none|null)$", re.IGNORECASE)
# Secrets the app only uses with itself: changing them protects nothing and may lock out its own data.
_INTERNAL = re.compile(r"^(?!.*supabase).*(admin|session|cookie|csrf|jwt|nextauth|auth_secret|encryption|salt|pepper)"
                       r"|^(app|django|flask|rails)?_?(secret|key|secret_key|secret_key_base)$", re.IGNORECASE)
_DATABASE = re.compile(r"^(db|database|pg|postgres|mysql|mariadb|mongo|redis|sql)", re.IGNORECASE)
_DB_SCHEME = re.compile(r"^(postgres(ql)?|mysql2?|mariadb|mongodb|rediss?|amqps?|mssql|sqlserver|libsql)(\+\w+)?://", re.IGNORECASE)
_HOST_NAME = re.compile(r"(host|hostname|server|endpoint)$", re.IGNORECASE)
_SERVICE_NAME = re.compile(r"api|backend|service|database|db|webhook|endpoint|supabase|redis|kv|storage|bucket|dsn", re.IGNORECASE)
_CLOUD = (r"supabase\.(?:co|in)|neon\.tech|firebaseio\.com|firebasedatabase\.app|upstash\.io|psdb\.cloud|mongodb\.net|convex\.cloud"
          r"|turso\.io|rds\.amazonaws\.com|hasura\.app|appwrite\.io|xata\.sh")

_CODE = (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte", ".php", ".rb", ".java", ".kt", ".go", ".rs", ".cs",
         ".ex", ".exs", ".json", ".yml", ".yaml", ".toml", ".ini", ".properties", ".xml", ".conf", ".cfg")
_KNOWN_KEY = re.compile(r"\b(?:sk_live_\w{10,}|rk_live_\w{10,}|sk-[\w-]{20,}|re_\w{16,}|gh[pousr]_\w{30,}|github_pat_\w{30,}|AKIA[A-Z0-9]{16}"
                        r"|xox[abps]-[\w-]{10,}|SG\.[\w-]{16,}\.[\w-]{16,}|sb_secret_\w{16,}|eyJ[\w-]{15,}\.eyJ[\w-]{15,}\.[\w-]{20,})")
_DB_URL = re.compile(r"\b(?:postgres(?:ql)?|mysql2?|mariadb|mongodb|rediss?|amqps?)(?:\+\w+)?://[^\s'\"`<>${}]+:[^\s'\"`<>${}@]+@[^\s'\"`<>${}]+", re.IGNORECASE)
_CLOUD_URL = re.compile(rf"https://[\w-]+(?:\.[\w-]+)*\.(?:{_CLOUD})\b", re.IGNORECASE)
_WP_DEFINE = re.compile(r"""^\s*define\(\s*['"](DB_\w+|\w+_KEY|\w+_SALT)['"]\s*,\s*['"]([^'"]+)['"]""", re.MULTILINE)

# name = "value" with a name that announces a secret, whatever format the value has.
_ASSIGNED = re.compile(r"""[\w.-]*(?:secret|passw(?:or)?d|pwd|token|credential|(?:api|private|access|auth|service|encryption)[_-]?key)[\w-]*["']?\]?
                           \s*(?::\s*\w+\s*=|=>|:=|[:=]|,)\s*["'`]([^"'`\s]{6,})["'`]""", re.IGNORECASE | re.VERBOSE)
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.+?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)

_PRIVATE_DIRS = (".ssh", ".aws", ".azure", ".gnupg", ".kube", ".config/gh", ".config/gcloud", ".aegis", ".claude", "Library/Keychains",
                 "AppData/Roaming/gcloud", "AppData/Roaming/GitHub CLI", "AppData/Roaming/Microsoft/Credentials", "AppData/Local/Microsoft/Credentials")
# Where package managers keep what they download: without it nothing installs.
_CACHES = (".npm", ".cache", ".yarn", ".bun/install/cache", ".local/share/pnpm", ".local/state/pnpm", ".local/share/uv/python", ".composer",
           ".gem", ".bundle", ".cargo/registry", ".cargo/git", "go/pkg", ".m2", ".gradle", ".nuget", "Library/Caches", "Library/pnpm")
WSL_INTEROP = Path("/run/WSL")
_PRIVATE_FILES = (".netrc", ".git-credentials", ".pgpass", ".my.cnf", ".pypirc")


def _looks_real(value: str) -> bool:
    """Letters and digits mixed, and not an address, a path or a template."""
    return bool(re.search(r"\d", value) and re.search(r"[A-Za-z]", value)) and not re.search(r"://|^[./@#]|\$\{|\{\{|<|\(", value)


def _written(text: str) -> Iterator[str]:
    """Keys written in the code."""
    yield from _KNOWN_KEY.findall(text)
    yield from _DB_URL.findall(text)
    yield from (v for v in _ASSIGNED.findall(text) if _looks_real(v))
    for block in _PEM.findall(text):
        yield from (line for line in re.split(r"\\n|\s*\n\s*", block) if len(line) > 20 and "-----" not in line)


def is_secret(name: str, value: str) -> bool:
    return bool(SECRET_NAME.search(name) or _WITH_PASSWORD.search(value))


def is_local(host: str) -> bool:
    """This machine, or a name without dots (a docker service), which leads nowhere outside."""
    host = host.strip("[]").lower()
    return host in (*LOCAL_HOSTS, "0.0.0.0", "host.docker.internal") or host.endswith(".localhost") or not re.search(r"[.:]", host)


def _files(folder: Path) -> Iterator[Path]:
    for root, dirs, files in os.walk(folder):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        yield from (Path(root) / f for f in sorted(files))


def _env_files(folder: Path) -> list[Path]:
    return [p for p in _files(folder) if _ENV_FILE.match(p.name) and not _TEMPLATE.search(p.name) and p.is_file()]


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return ""


def _value(m: re.Match[str]) -> str:
    return next((v for v in (m["dq"], m["sq"], m["raw"]) if v is not None), "")


def _entries(text: str) -> list[tuple[str, str]]:
    """Every NAME=value, also the commented ones: a disabled key is still a real key."""
    return [(m["name"], v) for line in text.splitlines() if (m := _LINE.match(line)) and (v := _value(m))]


def _code(folder: Path) -> Iterator[str]:
    for p in _files(folder):
        try:
            if p.suffix.lower() in _CODE and "lock" not in p.name and p.is_file() and p.stat().st_size < 1_000_000:
                yield _read(p)
        except OSError:
            continue


def secrets(folder: Path) -> dict[str, str]:
    """The project's secrets, in its .env files and in its code, that must not reach the AI or a report."""
    out: dict[str, str] = {}

    def add(name: str, value: str) -> None:
        weak = len(value) < 6 or _PLAIN.match(value)
        if value in out.values() or weak and not (_PASSWORD.search(name) and not re.fullmatch(r"(?i)true|false|yes|no|on|off|none|null", value)):
            return
        n, free = 1, name
        while free in out:
            n += 1
            free = f"{name}_{n}"
        out[free] = value

    for p in _env_files(folder):
        for name, value in _entries(_read(p)):
            if is_secret(name, value) or _fake(name, value, True) != value or _EMAIL.search(value):
                add(name, value)
    for text in _code(folder):
        for name, value in _WP_DEFINE.findall(text):
            if is_secret(name, value) or name.endswith("_SALT"):
                add(name, value)
        for value in _written(text):
            add(f"CODE_{hashlib.sha256(value.encode('utf-8', 'surrogateescape')).hexdigest()[:6]}", value)
    return out


def real_services(folder: Path) -> list[str]:
    """Hosts of remote databases and backends written in the code, where the .env can't cut them off."""
    found: set[str] = set()
    for text in _code(folder):
        for url in (*_DB_URL.findall(text), *_CLOUD_URL.findall(text)):
            found.add(_host(url))
        found |= {v.split(":")[0] for name, v in _WP_DEFINE.findall(text) if name == "DB_HOST"}
    return sorted(h for h in found if h and not is_local(h) and h != NOWHERE)


def remote_hosts(folder: Path) -> set[str]:
    """Every real service of the project, from its .env files and its code."""
    found = set(real_services(folder))
    for p in _env_files(folder):
        for name, value in _entries(_read(p)):
            if _fake(name, value, True) != value:
                found.add(_host(value) if "://" in value else value.partition(":")[0] if _HOST_NAME.search(name) else "")
    return {h for h in found if h and not is_local(h)}


def _host(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _scramble(value: str) -> str:
    """Another value with the same shape, so the app's own format checks still pass."""
    rng = random.SystemRandom()
    if value.count(".") == 2 and value.startswith("eyJ"):
        head, _, sign = value.rpartition(".")
        return f"{head}.{_scramble(sign)}"
    keep = re.match(r"(base64:|(?:[a-z]{2,8}[-_]){1,3})?", value)
    prefix = keep.group() if keep else ""
    body = value[len(prefix):]
    letters = "abcdef" if re.fullmatch(r"[0-9a-fA-F]+", body) else string.ascii_lowercase

    def other(c: str) -> str:
        if c in string.digits:
            return rng.choice(string.digits)
        if c in string.ascii_letters:
            new = rng.choice(letters)
            return new.upper() if c.isupper() else new
        return c

    return prefix + "".join(map(other, body))


def _fake(name: str, value: str, remote_db: bool) -> str:
    """What the copy gets instead of `value`; the same if it can't reach anything real."""
    if not value or _PLAIN.match(value):
        return value
    if "://" in value:
        host = _host(value)
        if _DB_SCHEME.match(value):
            hosts = value.split("://", 1)[1].rsplit("@", 1)[-1].split("/")[0].split(",")
            if all(is_local(re.sub(r":\d+$", "", h)) for h in hosts):
                return value
            tail = value.split("://", 1)[1].rsplit("@", 1)[-1].partition("/")[2].split("?")[0]
            return f"{value.split('://')[0].removesuffix('+srv')}://aegis:aegis@{NOWHERE}/{tail}"
        if host and is_local(host):
            return value
        if re.search(rf"\.(?:{_CLOUD})$", host, re.IGNORECASE) or _SERVICE_NAME.search(name) or _WITH_PASSWORD.search(value):
            return f"{value.split('://')[0]}://{NOWHERE}"
        return value
    if _HOST_NAME.search(name) and re.fullmatch(r"[\w.-]+(:\d+)?", value):
        host, _, port = value.partition(":")
        return value if is_local(host) else NOWHERE + (f":{port}" if port else "")
    if not is_secret(name, value) or len(value) < 6 or _INTERNAL.search(name) or (_DATABASE.search(name) and not remote_db):
        return value
    return _scramble(value)


def variables(folder: Path) -> dict[str, list[str]]:
    """Names, never values, of the active variables in each .env file."""
    out = {}
    for p in _env_files(folder):
        names = [m["name"] for line in _read(p).splitlines() if (m := _LINE.match(line)) and not m["off"]]
        if names:
            out[p.relative_to(folder).as_posix()] = names
    return out


def disarm(copy: Path) -> dict[str, str]:
    """Rewrite the copy's .env files without anything that reaches real services. Returns what changed."""
    files = {p: _read(p) for p in _env_files(copy)}
    every = [e for text in files.values() for e in _entries(text)]
    remote_db = any(_DATABASE.search(n) and _HOST_NAME.search(n) and not is_local(v.partition(":")[0]) for n, v in every)
    fakes: dict[tuple[str, str], str] = {}
    changed: dict[str, str] = {}
    for p, text in files.items():
        lines = text.splitlines(keepends=True)
        for i, line in enumerate(lines):
            body = line.rstrip("\r\n")
            m = _LINE.match(body)
            if not m or not (value := _value(m)):
                continue
            name = m["name"]
            new = fakes.setdefault((name, value), _fake(name, value, remote_db))
            if new != value:
                quote = '"' if m["dq"] is not None else "'" if m["sq"] is not None else ""
                lines[i] = f"{m['head']}{quote}{new}{quote}{m['tail']}{line[len(body):]}"
                if not m["off"]:
                    changed[name] = new
        if (after := "".join(lines)) != text:
            p.chmod(p.stat().st_mode | 0o200)
            p.write_bytes(after.encode("utf-8", "surrogateescape"))
    return changed


def can_lock() -> bool:
    """Can this system keep the copy's commands away from the user's files?"""
    if sys.platform == "darwin":
        return shutil.which("sandbox-exec") is not None
    return sys.platform == "linux" and _bubblewrap()


def can_cut_net() -> bool:
    """And away from the internet, leaving localhost open?"""
    return can_lock()


@lru_cache(maxsize=1)
def _bubblewrap() -> bool:
    """Installed and allowed: some distributions forbid it to normal users."""
    try:
        return subprocess.run(["bwrap", "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "true"],
                              capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def locked(cmd: str, copy: Path, *, cwd: Path | None = None, online: bool = False, bridge: Bridge | None = None) -> list[str]:
    """The shell command shut in the copy: it can't write outside it (except temporary files and package
    caches) nor read the user's other keys. Unless `online`, it only reaches localhost: on Linux through
    the `bridge`, and without one not even that."""
    home, copy = Path.home().resolve(), copy.resolve()
    if sys.platform == "linux":
        return _linux(cmd, home, copy, (cwd or copy).resolve(), online, bridge)

    def paths(kind: str, names: Iterable[Any]) -> str:
        return "".join(f"({kind} {json.dumps(str(n))})" for n in names)

    private = paths("subpath", (home / d for d in _PRIVATE_DIRS)) + paths("literal", (home / f for f in _PRIVATE_FILES))
    temp = {Path(p).resolve() for p in ("/tmp", "/var/tmp", tempfile.gettempdir())}
    # The user's temporary folder has a sibling for caches (…/T and …/C).
    temp |= {p.parent / "C" for p in temp if p.name == "T"}
    writable = paths("subpath", ["/dev", *sorted(temp), *(home / d for d in _CACHES), copy])
    rules = ["(version 1)(allow default)", f"(deny file-write*)(allow file-write* {writable})",
             f"(deny file-read* file-write* {private})",
             f'(deny file-read-data (regex #"^{re.escape(str(home))}/(.*/)?\\.(env|dev\\.vars)[^/]*$"))',
             # The copy may be inside ~/.aegis, and programs look at every folder above theirs.
             f"(allow file-read-metadata {private})(allow file-read* file-read-data file-write* {paths('subpath', [copy])})"]
    if not online:
        rules.append('(deny network-outbound)(allow network-outbound (remote ip "localhost:*"))(allow network-outbound (remote unix-socket))')
    return ["sandbox-exec", "-p", "".join(rules), "/bin/sh", "-c", cmd]


def _windows_homes(mounts: Path = Path("/mnt")) -> list[Path]:
    """In WSL, the Windows users' folders are in sight."""
    return sorted(mounts.glob("[a-z]/Users/*")) if WSL_INTEROP.is_dir() else []


def _linux(cmd: str, home: Path, copy: Path, cwd: Path, online: bool, bridge: Bridge | None) -> list[str]:
    """The same with bubblewrap. Everything is read-only but the copy; what is private looks empty."""
    out = ["bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--bind", "/tmp", "/tmp"]
    for d in _CACHES:
        if (home / d).is_dir():
            out += ["--bind", str(home / d), str(home / d)]
    for user in (home, *_windows_homes()):
        for d in _PRIVATE_DIRS:
            if (user / d).is_dir():
                out += ["--tmpfs", str(user / d)]
        for f in _PRIVATE_FILES:
            if (user / f).is_file():
                out += ["--ro-bind", "/dev/null", str(user / f)]
    if WSL_INTEROP.is_dir():  # through it a command could start Windows programs, out of the lock
        out += ["--tmpfs", str(WSL_INTEROP)]
    if not online:
        out.append("--unshare-net")
    command = ["/bin/sh", "-c", cmd]
    return [*out, "--bind", str(copy), str(copy), "--chdir", str(cwd), *(bridge.wrap(command) if bridge else command)]
