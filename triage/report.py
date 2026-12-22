"""Write a standalone review packet. Untrusted text is rendered as literal text."""

import json
from pathlib import Path


def literal(text):
    # A printable, one-line value inside a code span cannot add Markdown links or HTML.
    return "`" + text.replace("`", "'") + "`"


def markdown(report):
    rows = report["findings"]
    lines = [
        f"# Security review for {literal(report['asset'])}", "",
        f"**{report['gate']}** under policy {report['policy']}. A person must decide on release.",
        "",
        f"Imported {report['imported']} records. Retained {len(rows)} distinct findings. "
        f"Unmatched assessments: {report['unmatched_assessments']}.",
        "",
    ]
    if report["unmatched_assessments"]:
        lines += ["Reconcile stale assessments with the original evidence before continuing.", ""]
    if not rows:
        lines += ["No findings in the supplied reports. Confirm scope and coverage manually.", ""]
    else:
        lines += [
            "| Priority | Likelihood × impact | Evidence | Review |",
            "| --- | --- | --- | --- |",
        ]
    for row in rows:
        rating = row["assessment"]
        formula = (f"{rating['likelihood']} × {rating['impact']} = {row['score']}"
                   if rating else "Needs assessment")
        lines.append(f"| {row['priority']} | {formula} | {literal(row['key'])} | Pending |")
    for i, row in enumerate(rows, 1):
        evidence = row["evidence"]
        lines += [
            "", f"## {i}. {row['title']}", "",
            f"**{row['priority']}** &nbsp; {literal(row['key'])}", "",
            f"Scanner severity: {evidence['severity']}.",
        ]
        if evidence["source"] == "pip-audit":
            fixes = ", ".join(map(literal, evidence["fixes"])) or "none supplied"
            lines += [f"Reported fix versions: {fixes}."]
        basis = row["assessment"]
        lines += [
            "", literal(basis["basis"]) if basis else "A reviewer must supply likelihood, impact and rationale.",
            "", f"**Action.** {row['action']}", "", f"**Retest.** {row['verify']}",
        ]
        draft = row["assistant"]
        if draft["status"] == "unverified":
            lines += ["", "**Unverified AI suggestion**", "", literal(draft["recommendation"]),
                      "", literal(draft["question"])]
            if draft["repeats_guidance"]:
                lines += ["", "Review note: high word overlap with existing guidance."]
        elif draft["status"] != "off":
            lines += ["", f"AI suggestion: {draft['status']}. Use the baseline guidance."]
        lines += ["", "- [ ] Record the owner, decision and retest evidence in the change record."]
    lines += ["", "## Traceability", "",
              "AI mode: " + report.get("model", "off") + ". Input fingerprints use SHA-256.", ""]
    for label, digest in report["inputs"].items():
        lines.append(f"- {label} {literal(digest)}")
    return "\n".join(lines) + "\n"


def write(report, destination: Path):
    # Exclusive directory creation prevents clobbering a previous review.
    destination.mkdir(parents=True, exist_ok=False)
    for name, content in (
        ("review.json", json.dumps(report, indent=2, ensure_ascii=False) + "\n"),
        ("review.md", markdown(report)),
    ):
        with (destination / name).open("x", encoding="utf-8", newline="\n") as out:
            out.write(content)
