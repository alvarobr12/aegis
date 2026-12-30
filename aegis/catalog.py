"""Vulnerability families: name, standard reference and how they are checked.

Each model names things its own way ("SQLi", "sql_injection", "SQL injection"). Here they
are unified, given their CWE and OWASP category, and capped in severity: a missing header is
never critical, no matter who says so.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

LEVELS = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Kind:
    key: str
    label: str
    cwe: int
    owasp: str
    match: str
    cap: str = "critical"
    reflects: str = ""  # where the attacker's own text does the harm: run in the "page" or in a header


KINDS: list[Kind] = [
    Kind("mass-assignment", "Mass assignment", 915, "API3:2023", r"mass.?assign|asignaci.n.?masiva|overpost|autobind"),
    Kind("sqli", "SQL injection", 89, "A05:2025", r"sql.?i\b|sql.?inj|inyecci.n.?sql|nosql|blind.?sql"),
    Kind("ssti", "Template injection", 1336, "A05:2025", r"ssti|template.?inj|plantilla"),
    Kind("cmdi", "Command injection", 78, "A05:2025", r"command.?inj|cmd.?i\b|os.?command|rce\b|remote.?code|inyecci.n.?de.?comandos|ejecuci.n.?de.?c.digo"),
    Kind("xxe", "XML external entities", 611, "A02:2025", r"\bxxe\b|xml.?external"),
    Kind("ssrf", "Server-side request forgery (SSRF)", 918, "A01:2025", r"ssrf|server.?side.?request"),
    Kind("traversal", "Reading other files (path traversal)", 22, "A01:2025", r"travers|lfi\b|rfi\b|file.?inclusion|local.?file|arbitrary.?file|lectura.?de.?archivos"),
    Kind("deserialization", "Insecure deserialization", 502, "A08:2025", r"deseriali|unserialize|pickle"),
    Kind("upload", "Unrestricted file upload", 434, "A06:2025", r"upload|subida.?de.?archivo"),
    Kind("xss", "Scripts on another user's page (XSS)", 79, "A05:2025", r"\bxss\b|cross.?site.?script|html.?inj|script.?inj", reflects="page"),
    Kind("csrf", "Forced actions (CSRF)", 352, "A01:2025", r"csrf|cross.?site.?request", cap="high"),
    Kind("redirect", "Open redirect", 601, "A01:2025", r"open.?redirect|redirecci.n.?abierta", cap="medium", reflects="location"),
    Kind("cors", "Overly open CORS", 942, "A02:2025", r"\bcors\b", cap="high", reflects="access-control-allow-origin"),
    Kind("idor", "Access to others' data (IDOR)", 639, "A01:2025", r"idor|bola\b|insecure.?direct|object.?level"),
    Kind("jwt", "Forgeable session token", 347, "A07:2025", r"\bjwt\b|token.?forg|firma.?del.?token|alg.?none"),
    Kind("auth", "Weak authentication", 287, "A07:2025", r"auth(entication)?.?(bypass|weak|broken|fail|d.bil)|weak.?(pass|cred|auth)|default.?cred|brute|credencial|session|sesi.n|autenticaci.n|rate.?limit|login|contrase.a|password"),
    Kind("access", "Broken access control", 862, "A01:2025", r"access.?control|acceso|authori[sz]|bfla\b|function.?level|privile|escalad|escalat|role|rol\b|forced.?brows"),
    Kind("logic", "Business logic flaw", 840, "A06:2025", r"logic|l.gica|business|race|price|precio|workflow"),
    Kind("secrets", "Exposed secrets", 200, "A02:2025", r"secret|credential.?(leak|expos)|api.?key|\.env\b|\.git\b|expos.*(key|clave)|clave.?expuesta|sensitive.?data|data.?expos|datos.?sensibles"),
    Kind("headers", "Missing security headers", 693, "A02:2025", r"header|cabecera|csp\b|clickjack|x.?frame|hsts|cookie.?(flag|sin|without)|samesite|httponly", cap="low"),
    Kind("disclosure", "Exposed technical information", 200, "A02:2025", r"disclos|version|banner|fingerprint|stack.?trace|traceback|verbose|debug|information|informaci.n|enumerat|enumeraci.n", cap="medium"),
    Kind("dos", "Resource exhaustion", 400, "A06:2025", r"\bdos\b|denial|redos|exhaust|agotamiento", cap="high"),
    Kind("config", "Insecure configuration", 16, "A02:2025", r"config|misconf|default"),
]
OTHER = Kind("other", "Other issue", 0, "", r"$^")
BY_KEY = {k.key: k for k in KINDS} | {"other": OTHER}
GENERIC = {"access", "logic", "auth", "secrets", "disclosure", "config", "other"}


def kind_of(category: str, title: str = "") -> Kind:
    """The family a finding belongs to, by its category and, failing that, its title."""
    def find(text: str) -> Kind | None:
        return next((k for k in KINDS if text and re.search(k.match, text, re.IGNORECASE)), None)

    by_category = BY_KEY.get(category.strip().lower()) or find(category)
    if by_category and by_category.key not in GENERIC:
        return by_category
    by_title = find(title)
    if by_title and (by_title.key not in GENERIC or by_category in (None, OTHER)):
        return by_title
    return by_category or OTHER


def related(a: str, b: str) -> bool:
    """Could they be the same bug? Models call an IDOR 'access control' and vice versa."""
    return a == b or {a, b} == {"idor", "access"} or OTHER.key in (a, b)


def clamp(severity: str, kind: Kind) -> str:
    """A valid severity, no higher than the family allows."""
    alias = {"crítica": "critical", "critica": "critical", "alta": "high", "media": "medium", "moderate": "medium",
             "baja": "low", "informational": "info", "none": "info"}
    sev = severity.strip().lower()
    sev = alias.get(sev, sev)
    if sev not in LEVELS:
        sev = "medium"
    return LEVELS[min(LEVELS.index(sev), LEVELS.index(kind.cap))]
