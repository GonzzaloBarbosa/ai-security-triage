"""Opt-in smoke test. Never loaded during unittest discovery."""

from copy import deepcopy
from triage.assistant import enrich
from triage.policy import evaluate
from tests.test_review import example


def main():
    report = evaluate(*example())
    baseline = deepcopy(report)
    enrich(report)
    model = report.pop("model")
    accepted = 0
    for row in report["findings"]:
        draft = row.pop("assistant")
        print(row["title"], draft["status"])
        if draft["status"] == "unverified":
            accepted += 1
            print("  High overlap:", draft["repeats_guidance"])
            print("  Draft:", draft["recommendation"])
            print("  Check:", draft["question"])
        row["assistant"] = {"status": "off"}
    if report != baseline:
        raise SystemExit("Assistant changed deterministic output.")
    if accepted == 0:
        raise SystemExit("No usable draft. Verify model availability and response format.")
    print(f"{model} returned {accepted} valid drafts. Risk policy unchanged. Human review required.")


if __name__ == "__main__":
    main()
