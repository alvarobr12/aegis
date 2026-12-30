"""AEGIS Red vs Blue combat orchestrator.

AEGIS takes nobody's word for the verdict: after the defense it restarts the app with the
changes, replays every attack with clean sessions and decides on its own whether a finding
is still open or the code fixes it (resolved). A defense that breaks the app does not count:
the Blue Team gets one chance to fix it and, if it can't, the change is reverted.
"""
from __future__ import annotations

import json
import threading
import time
import traceback
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from typing import Any

from . import config
from . import providers
from . import report as reporter
from . import scoring
from .agents.blue_team import build_blue_agent, build_repair_agent
from .agents.red_team import build_red_agent, build_red_retest_agent
from .agents.tools import Finding, ToolContext
from .config import CONFIG, TargetSpec
from .events import Cancelled, Event, EventBus
from .evidence import Lab, Poc, Proof, Run, Step, settle, suspicious, trapping
from .llm import Agent
from .target.manager import TargetError, TargetManager
from .target.trap import Trap

_RING = threading.Lock()
VERDICT = {"open": "STILL OPEN", "resolved": "FIXED"}


def _brief(f: Finding) -> dict[str, Any]:
    """What an agent needs to know about a finding."""
    variants = [{"proof": Proof(**p["proof"]).describe(), "steps": Poc.from_dict(p).curl()} for p in f.pocs]
    return {
        "id": f.fid, "title": f.title, "severity": f.severity, "cwe": f.cwe, "where": f.endpoint, "payload": f.payload,
        "proof": f.evidence, "steps": f.curl, **({"all_variants": variants} if len(variants) > 1 else {}), "recommendation": f.recommendation,
        "status": VERDICT[f.status], "why_still_open": f.retest,
    }


def _answer(run: Run) -> str:
    ex = run.last
    return f"HTTP {ex.status} {' '.join(ex.text.split())[:240]}" if ex else run.why


class Orchestrator:
    def __init__(self, bus: EventBus, spec: TargetSpec) -> None:
        self.bus = bus
        self.spec = spec
        self.manager = TargetManager(bus, spec)
        self._trap: Trap | None = None
        self.ctx = ToolContext(bus=bus, check=self._check, slate=self._slate)
        self.scores: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.settled: set[int] = set()
        self.normal: list[Step] = []
        self.tokens = {"input": 0, "output": 0}
        self.started = time.monotonic()

    def run(self) -> dict[str, Any]:
        if not CONFIG.has_credentials():
            return self._abort("No AI connected.", "Type /connect and pick a provider: a free local one works too.")
        if not _RING.acquire(timeout=10):
            return self._abort("A combat is already running.", "Wait for it to finish or interrupt it.")

        try:
            self.bus.emit(Event("engagement_start", "orchestrator", {
                "target": self.spec.name, "model": CONFIG.model, "mode": CONFIG.profile.label,
                "rounds": CONFIG.max_rounds}))
            self.ctx.workdir = self.manager.prepare_workdir()
            self.ctx.secrets = self.manager.secrets
            self.manager.start()
            CONFIG.target_url = self.spec.upstream_url
            self._trap = Trap()
            with trapping(self._trap):
                return self._fight()
        except TargetError as e:
            return self._abort(str(e), e.hint, e.log)
        except Cancelled:
            return self._finish(inconclusive="you interrupted it.") if self.ctx.findings else self._abort("Combat interrupted.")
        except Exception as e:
            return self._abort(f"Internal AEGIS error: {type(e).__name__}: {e}", log=traceback.format_exc())
        finally:
            self.ctx.reset_lab()
            self.manager.stop()
            if self._trap is not None:
                self._trap.close()
            _RING.release()

    def _abort(self, reason: str, hint: str = "", log: str = "") -> dict[str, Any]:
        out = {"reason": reason, "hint": hint, "log": log}
        self.bus.emit(Event("aborted", "system", out))
        return {"aborted": True, **out}

    def _fight(self) -> dict[str, Any]:
        ctx = self.ctx
        self._phase("attack", 0, "The Red Team looks for bugs and proves them")
        red = self._play(build_red_agent(ctx), (
            f"Attack the target app at {CONFIG.target_url}. Do a full recon and exploit the real "
            "vulnerabilities you find. For each one, gather the requests that prove it and record it "
            "with record_finding: AEGIS will replay it."
            + (f"\n\n{self.manager.brief}" if self.manager.brief else "")))
        gap = self._attack_gap(red)
        if gap and not ctx.findings:
            return self._finish(inconclusive=gap)
        if gap:
            self.notes.append(f"The attack didn't finish: {gap} There may be more bugs to find.")
        self._score("post-attack")

        if ctx.findings and (why := self._settle()):
            self.notes.append(f"No defense ran: {why}")
            return self._finish()
        for rnd in range(1, CONFIG.max_rounds + 1):
            if not self._pending() or not self._round(rnd):
                break
        return self._finish()

    def _round(self, rnd: int) -> bool:
        """One round of defense and check. Returns whether it's worth continuing."""
        ctx = self.ctx
        ctx.round_no = rnd
        self._phase("defense", rnd, "The Blue Team fixes what was proven" if rnd == 1 else "The Blue Team keeps at what still holds")
        if rnd > 1 and (why := self._settle()):
            self.notes.append(f"No further defense: {why}")
            return False
        ctx.round_files.clear()
        blue = self._play(build_blue_agent(ctx, rnd), self._blue_task(rnd))

        self._phase("retest", rnd, "AEGIS replays every attack to see if it still works")
        why = self._broken()
        if why:
            self._phase("defense", rnd, "The defense broke the app: the Blue Team repairs it")
            self._play(build_repair_agent(ctx), f"Your last defense broke the app.\n\n{why}")
            why = self._broken()
        if why:
            ctx.rollback()
            self._apply()
            self.notes.append(f"Round {rnd}'s defense broke the app and was reverted. {why.splitlines()[0]}")
            self.bus.log(self.notes[-1], "orchestrator", "warn")
        self._verdict()

        closed = [f for f in ctx.findings.values() if f.status != "open"]
        if closed and CONFIG.profile.variants:
            self._phase("bypass", rnd, "The Red Team tries to bypass the defense")
            self._play(build_red_retest_agent(ctx), self._variant_task(closed))
        self._score(f"round-{rnd}")
        if blue.outcome in ("error", "refusal"):
            extra = f" Use a model that doesn't block security: /connect {providers.unblocked_hint()}." if blue.outcome == "refusal" else ""
            self.notes.append("The defense was left half-done: " + (blue.detail or "the model refused to continue") + "." + extra)
            return False
        return True

    def _phase(self, name: str, rnd: int, title: str) -> None:
        """Announce what happens now: `title` is the sentence the user sees."""
        self.bus.emit(Event("phase", "orchestrator", {"name": name, "round": rnd, "title": title}))

    def _play(self, agent: Agent, task: str) -> Agent:
        self.ctx.reset_lab()
        agent.run(self.bus, task=task)
        for k in self.tokens:
            self.tokens[k] += agent.tokens[k]
        return agent

    def _pending(self) -> list[Finding]:
        """What's left to defend: everything not fixed in the code."""
        done = ("resolved",)
        return [f for f in self.ctx.findings.values() if f.status not in done]

    def _score(self, phase: str) -> None:
        s = {**scoring.compute([f.to_dict() for f in self.ctx.findings.values()]), "phase": phase}
        self.scores.append(s)
        self.bus.emit(Event("score", "orchestrator", s))

    def _attack_gap(self, red: Agent) -> str:
        """Why the attack wasn't complete; empty if it was."""
        if red.outcome == "error":
            return f"the AI failed ({red.detail[:200]})."
        if red.outcome == "refusal":
            return f"the model refused to attack an authorized target. Use one that doesn't block security: /connect {providers.unblocked_hint()}."
        if not self.ctx.http_calls:
            return "the Red Team made no requests. This model may not know how to use tools: try another one."
        if red.outcome == "steps":
            return f"the Red Team used up its {CONFIG.max_agent_steps} steps. With /set mode deep it gets more."
        return ""

    def _blue_task(self, rnd: int) -> str:
        pending = json.dumps([_brief(f) for f in self._pending()], ensure_ascii=False, indent=2)
        if rnd == 1:
            return ("The Red Team exploited these vulnerabilities and AEGIS reproduced them. Neutralize them at the "
                    f"root, starting with the most severe.\n\nPENDING (JSON):\n{pending}")
        diffs = "\n".join(p["diff"] for p in self.ctx.patches())
        return (f"ROUND {rnd}. Your previous defenses were not enough. Do not repeat the same patch: understand why "
                "the attack still works and fix the cause.\n\n"
                f"YOUR CODE CHANGES:\n{diffs[:8000] or '(none)'}\n\nPENDING (JSON):\n{pending}")

    def _variant_task(self, closed: list[Finding]) -> str:
        return ("The defense is live. Try to BYPASS it: variants of the already-closed attacks (another encoding, "
                "another parameter or verb, another entry point that reaches the same place) and new bugs it left "
                "exposed. If a variant works, record it with record_finding and set variant_of to the one it reopens."
                "\n\nCLOSED (JSON):\n" + json.dumps([_brief(f) for f in closed], ensure_ascii=False, indent=2))

    def _apply(self) -> str:
        """Restart the application with the changes. Returns why it won't start; empty if fine."""
        why = self.manager.restart()
        CONFIG.target_url = self.spec.upstream_url
        self.ctx.reset_lab()
        return why

    @contextmanager
    def _slate(self) -> Iterator[None]:
        """The application with its initial data, for attacks that only work once."""
        try:
            with self.manager.clean_slate(self.ctx.originals):
                CONFIG.target_url = self.spec.upstream_url
                yield
        finally:
            CONFIG.target_url = self.spec.upstream_url
            self.ctx.reset_lab()

    def _settle(self) -> str:
        """Prepare the recipes to judge the defense. Returns why it can't, if it can't."""
        ctx = self.ctx
        fresh = [fid for fid, pocs in ctx.pocs.items() if any(id(p) not in self.settled for p in pocs)]
        if not fresh:
            return ""
        if self._apply():
            return "the app did not start again after the attack, not even without changes."
        for fid in fresh:
            ctx.pocs[fid] = [p if id(p) in self.settled else settle(p, ctx.book, slate=self._slate) for p in ctx.pocs[fid]]
            self.settled |= {id(p) for p in ctx.pocs[fid]}
            ctx.publish(fid)
        if self.normal:
            return ""
        seen: dict[str, Step] = {}
        for ex in ctx.book.values():
            if ex.step.method == "GET" and ex.ok and not suspicious(ex.step):
                seen.setdefault(ex.step.path.split("?")[0], ex.step)
        self.normal = [s for s, ex in self._send(list(seen.values())[:12]) if ex.ok]
        return ""

    @staticmethod
    def _send(steps: list[Step]) -> list[tuple[Step, Any]]:
        lab = Lab()
        try:
            return [(s, lab.send(s)) for s in steps]
        finally:
            lab.close()

    def _broken(self) -> str:
        """Apply the changes and see what stopped working; empty if all is well."""
        if log := self._apply():
            return f"The app does not start with your changes.\nStartup log:\n{log}"
        for fid, pocs in self.ctx.pocs.items():
            for run in (p.legit(slate=self._slate) for p in pocs):
                if not run.ok:
                    return f"While defending {fid}, {run.why}."
        for step, ex in self._send(self.normal):
            if ex.error or ex.status >= 500:
                return f"{step.label} worked and now returns {ex.error or f'HTTP error {ex.status}'}."
        return ""

    def _replay(self, poc: Poc) -> tuple[str, str]:
        """Replay an attack against the just-restarted app and say whether it still works."""
        run = poc.run(slate=self._slate)
        if not run.ok:
            run = poc.run(slate=self._slate)
        if run.ok:
            return "open", f"The attack still works: {_answer(run)}"
        if not poc.stable:
            return "open", "Can't be reproduced on a freshly started app: check it by hand."
        if run.last is None or run.last.error:
            return "open", f"Couldn't check: {run.why}."
        return "resolved", f"The attack no longer works: {run.why}."

    def _judge(self, pocs: list[Poc]) -> tuple[str, str]:
        """A finding stays open if at least one of its variants works again."""
        for n, poc in enumerate(pocs, 1):
            status, why = self._replay(poc)
            if status == "open":
                if len(pocs) > 1:
                    why = f"Variant {n} of {len(pocs)} ({' → '.join(f'{s.label} [{s.session}]' for s in poc.steps)[:400]}). {why}"
                return status, why
        return "resolved", ""

    def _verdict(self) -> None:
        for fid, pocs in self.ctx.pocs.items():
            self.ctx.set_status(self.ctx.findings[fid], *self._judge(pocs))

    def _check(self) -> str:
        """The same exam AEGIS will run at the end, so the Blue Team can fix itself first."""
        if why := self._broken():
            return f"YOU BROKE THE APP. {why}\nIf you don't fix it, your defense won't count."
        rows = [(fid, *self._judge(pocs)) for fid, pocs in self.ctx.pocs.items()]
        return "The app works with your changes.\n" + "\n".join(f"{fid}: {VERDICT[status]}. {why}" for fid, status, why in rows)

    def _finish(self, inconclusive: str = "") -> dict[str, Any]:
        ctx = self.ctx
        findings = [f.to_dict() for f in ctx.findings.values()]
        final = scoring.compute(findings)
        if inconclusive:
            final.update(score=None, grade="")
        now = datetime.now()
        report: dict[str, Any] = {
            "generated_at": now.isoformat(timespec="seconds"),
            "target": {"name": self.spec.name, "upstream": self.spec.upstream_url,
                       "source": str(self.spec.source_dir or "")},
            "model": CONFIG.model, "mode": CONFIG.profile.label, "final_score": final, "inconclusive": inconclusive,
            "notes": self.notes, "score_timeline": self.scores, "findings": findings,
            "unverified": [{"title": t, "why": why} for t, why in ctx.unverified.items()],
            "patches": ctx.patches(), "mitigations": ctx.mitigations,
            "http_calls": ctx.http_calls, "tokens": self.tokens, "seconds": round(time.monotonic() - self.started),
        }
        config.RUNS_DIR.mkdir(parents=True, exist_ok=True)
        path = config.RUNS_DIR / f"report-{now:%Y%m%d-%H%M%S}.json"
        report["report_path"], report["html_report"] = str(path), str(path.with_suffix(".html"))
        path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        path.with_suffix(".html").write_text(reporter.build_html(report), encoding="utf-8")
        self.bus.emit(Event("engagement_end", "orchestrator", report))
        return report
