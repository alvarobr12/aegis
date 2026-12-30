"""Score of the target's security posture.

100 = no open exploitable vulnerabilities. Each finding proven and still open subtracts by
its severity. A bug fixed in the code doesn't subtract. What AEGIS couldn't reproduce never
reaches here: it isn't a finding.
"""
from __future__ import annotations

from typing import Any

SEVERITY_WEIGHT = {"critical": 40, "high": 25, "medium": 12, "low": 5, "info": 0}


def compute(findings: list[dict[str, Any]]) -> dict[str, Any]:
    penalty = 0
    open_count = resolved_count = 0
    by_sev = {k: {"total": 0, "open": 0} for k in SEVERITY_WEIGHT}

    for f in findings:
        sev = str(f.get("severity", "medium")).lower()
        if sev not in SEVERITY_WEIGHT:
            sev = "medium"
        by_sev[sev]["total"] += 1
        if f.get("status") == "resolved":
            resolved_count += 1
        else:
            open_count += 1
            by_sev[sev]["open"] += 1
            penalty += SEVERITY_WEIGHT[sev]

    score = max(0, 100 - penalty)
    grade = _grade(score)
    if open_count and grade == "A+":
        grade = "A"
    return {
        "score": score, "grade": grade, "penalty": penalty,
        "open": open_count, "resolved": resolved_count,
        "total": len(findings), "by_severity": by_sev,
    }


def _grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"
