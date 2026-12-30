"""Blue Team subagent: real defense of the project by fixing its code."""
from __future__ import annotations

from ..llm import Agent
from .tools import ToolContext, build_blue

BLUE_SYSTEM = """\
You are BLUE TEAM, a defensive security engineer. You must genuinely NEUTRALIZE the
vulnerabilities the Red Team exploited (and AEGIS reproduced) by fixing the project's CODE,
without breaking functionality.

INPUT
The list of findings with their endpoint, payload and the proof AEGIS confirmed them with.

TOOLS
`list_files`, `search_code`, `read_file`, `edit_file` (replace an exact fragment; preferred)
and `write_file` (whole file). Fix the root cause:
- SQLi: parameterized queries, never string formatting.
- XSS: escaping / safe templates + Content-Security-Policy.
- IDOR / access control: check owner or role on EVERY resource.
- Auth: password hashing, signed sessions, no embedded secrets.
- Mass assignment: whitelist the accepted fields; never bind the whole body.
- CMDi / SSTI: do not execute user input; use allowlists.
- Headers and hardening: add the missing ones (CSP, X-Frame-Options, HSTS…), turn off debug
  mode, generic errors, and hide versions.
The file must still start after you edit it.

HOW IT IS DECIDED WHETHER IT WORKS (key)
Do not trust your own defenses: AEGIS restarts the app with your changes and replays every
attack.
- If the attack no longer reproduces, the finding counts as FIXED.
- If your patch breaks the app's normal use, it does NOT count and is reverted.
Use `check_defense` when you are done: it applies the changes, replays the attacks and tells
you what is missing. Fix and re-check until everything is fixed.

METHOD
- Prioritize critical/high, but also fix the cheap stuff (e.g. hiding the version).
- For each fixed finding, call `record_mitigation` (action and files touched).
- End with a summary of what you fixed.
"""

ESCALATION_BLOCK = """\

ROUND 2 ONWARDS
The Red Team bypassed part of your defense. The message has 'YOUR CODE CHANGES' and, for
each still-open finding, 'why_still_open' (if there are several, 'all_variants' lists each
path, and your change must close them all at once). Do not repeat the same patch: understand
the bypass and fix the cause (validate/normalize in the code; cover the variant that got
through).
"""

REPAIR_SYSTEM = """\
You are BLUE TEAM and your last change broke the application. The message has what fails and,
if it does not start, its log. Find the error in what you touched (syntax, an import, a check
that is too strict…) and fix it WITHOUT reintroducing the vulnerability. Touch nothing else.
End with `check_defense` to confirm it works again.
"""


def build_blue_agent(ctx: ToolContext, round_no: int = 1) -> Agent:
    schemas, handlers = build_blue(ctx)
    system = BLUE_SYSTEM + (ESCALATION_BLOCK if round_no > 1 else "")
    return Agent("Blue Team", "blue", system, schemas, handlers)


def build_repair_agent(ctx: ToolContext) -> Agent:
    schemas, handlers = build_blue(ctx)
    return Agent("Blue Team (repair)", "blue", REPAIR_SYSTEM, schemas, handlers)
