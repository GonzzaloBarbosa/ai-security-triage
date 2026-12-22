"""Triage policy v1. The scanner severity is evidence, never a business impact score."""

from dataclasses import asdict
from .inputs import collect, context

PLAYBOOKS = {
    "B501": (
        "Certificate validation",
        "Use certificate verification and configure the intended trust store.",
        "Check that the client accepts the test CA and rejects an untrusted certificate.",
    ),
    "B101": (
        "Runtime validation",
        "Use explicit validation for production checks that must always run.",
        "Run the same negative test with and without Python optimisation.",
    ),
    "B105": (
        "Possible embedded credential",
        "Check whether the value is a credential. If confirmed, revoke it and use managed secrets.",
        "Confirm the old credential no longer works and no secret is present in build output.",
    ),
    "dependency": (
        "Dependency advisory",
        "Check applicability and upstream guidance before changing the pinned version.",
        "Run compatibility tests and repeat the dependency audit on the rebuilt environment.",
    ),
    "other": (
        "Code review",
        "Consult the rule documentation and confirm whether the flagged behaviour is intentional.",
        "Record the expected behaviour and add a regression test before closing the finding.",
    ),
}


def priority(score):
    if score is None:
        return "UNRATED"
    if score >= 6:
        return "HIGH"
    if score >= 3:
        return "MEDIUM"
    return "LOW"


def assess(finding, rating):
    play = "dependency" if finding.source == "pip-audit" else finding.rule
    title, action, verify = PLAYBOOKS.get(play, PLAYBOOKS["other"])
    score = rating["likelihood"] * rating["impact"] if rating else None
    return {
        "key": finding.key, "evidence": asdict(finding), "title": title,
        "assessment": rating, "score": score, "priority": priority(score),
        "action": action, "verify": verify, "review": "pending",
        "assistant": {"status": "off"},
    }


def evaluate(sast, sca, profile):
    findings, raw_count = collect(sast, sca)
    ratings = context(profile)["assessments"]
    unused = len(ratings.keys() - findings.keys())
    queue = [assess(f, ratings.get(key)) for key, f in findings.items()]
    queue.sort(key=lambda row: (-(row["score"] or 0), row["key"]))
    blocked = unused > 0 or any(r["priority"] in ("HIGH", "UNRATED") for r in queue)
    return {
        "policy": "v1", "asset": profile["asset"], "imported": raw_count,
        "unique": len(queue), "unmatched_assessments": unused,
        "gate": "HOLD" if blocked else "NO AUTOMATIC HOLD", "findings": queue,
    }
