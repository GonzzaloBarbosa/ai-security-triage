import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from triage.__main__ import main
from triage.inputs import read_json
from triage.policy import evaluate, priority
from triage.report import markdown

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
FILES = ["bandit.json", "pip-audit.json", "context.json"]


def example():
    return [read_json(EXAMPLES / name)[0] for name in FILES]


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.code, self.deps, self.context = example()

    def run_review(self):
        return evaluate(self.code, self.deps, self.context)

    def test_example_deduplicates_and_prioritises(self):
        report = self.run_review()
        self.assertEqual((report["imported"], report["unique"]), (4, 3))
        self.assertEqual([r["score"] for r in report["findings"]], [6, 4, 1])
        self.assertEqual(report["gate"], "HOLD")
        self.assertTrue(all(r["review"] == "pending" for r in report["findings"]))

    def test_matrix_cells(self):
        matrix = [[priority(i * j) for j in (1, 2, 3)] for i in (1, 2, 3)]
        self.assertEqual(matrix, [["LOW", "LOW", "MEDIUM"],
                                  ["LOW", "MEDIUM", "HIGH"],
                                  ["MEDIUM", "HIGH", "HIGH"]])

    def test_same_scanner_severity_with_different_context(self):
        rating = self.context["assessments"]["bandit:B501:fleet/client.py:41"]
        rating.update(likelihood=1, impact=1, basis="Isolated test system with synthetic data.")
        report = self.run_review()
        row = next(r for r in report["findings"] if r["evidence"]["rule"] == "B501")
        self.assertEqual((row["evidence"]["severity"], row["priority"]), ("HIGH", "LOW"))
        self.assertEqual(report["gate"], "NO AUTOMATIC HOLD")

    def test_missing_context_blocks_without_guessing(self):
        self.context["assessments"].clear()
        result = self.run_review()
        self.assertEqual(result["gate"], "HOLD")
        self.assertTrue(all(r["score"] is None for r in result["findings"]))

    def test_stale_rating_cannot_carry_over_after_a_line_change(self):
        self.code["results"] = [dict(self.code["results"][0], line_number=42)]
        report = self.run_review()
        self.assertEqual(report["unmatched_assessments"], 2)
        self.assertEqual(report["findings"][-1]["priority"], "UNRATED")
        self.assertEqual(report["gate"], "HOLD")

    def test_unmatched_context_alone_blocks(self):
        self.code["results"] = []
        self.assertEqual(self.run_review()["gate"], "HOLD")

    def test_removal_requires_reconciliation_before_hold_can_clear(self):
        self.code["results"] = [r for r in self.code["results"] if r["test_id"] != "B501"]
        self.assertEqual(self.run_review()["gate"], "HOLD")
        del self.context["assessments"]["bandit:B501:fleet/client.py:41"]
        report = self.run_review()
        self.assertEqual(report["gate"], "NO AUTOMATIC HOLD")
        self.assertEqual([r["score"] for r in report["findings"]], [4, 1])

    def test_invalid_ratings_are_rejected(self):
        rating = next(iter(self.context["assessments"].values()))
        for value in (0, 4, True, 2.0, "2", None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                rating["impact"] = value
                self.run_review()

    def test_incomplete_bandit_is_rejected(self):
        self.code["errors"] = [{"reason": "unreadable"}]
        with self.assertRaises(ValueError):
            self.run_review()

    def test_skipped_dependency_is_rejected(self):
        self.deps["dependencies"].append({"name": "unknown", "skip_reason": "unavailable"})
        with self.assertRaises(ValueError):
            self.run_review()

    def test_conflicting_duplicates_are_rejected(self):
        self.code["results"][-1]["issue_severity"] = "LOW"
        with self.assertRaises(ValueError):
            self.run_review()

    def test_audit_list_and_wrapped_formats_match(self):
        expected = self.run_review()
        self.deps = self.deps["dependencies"]
        self.assertEqual(self.run_review(), expected)
        self.assertEqual(expected["findings"][1]["evidence"]["severity"], "UNKNOWN")

    def test_unsafe_locations_are_rejected(self):
        for path in ("../hidden.py", "/root/path", "X:/x.py", "a|b", "x\ny", "<i>"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.code["results"][0]["filename"] = path
                self.run_review()

    def test_markdown_and_html_are_limited_to_literal_text(self):
        self.context["assessments"]["bandit:B101:fleet/export.py:18"]["basis"] = (
            "Analyst note `<script>alert(1)</script>`"
        )
        report = self.run_review()
        report["inputs"] = {}
        self.assertIn("`Analyst note '<script>alert(1)</script>'`", markdown(report))

    def test_empty_evidence_is_not_a_release_approval(self):
        result = evaluate({"results": [], "errors": []}, [], {"asset": "demo", "assessments": {}})
        result["inputs"] = {}
        self.assertIn("Confirm scope", markdown(result))
        self.assertEqual(result["unique"], 0)


class CommandTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.out = self.root / "result"
        self.args = ["--bandit", str(EXAMPLES / FILES[0]), "--audit", str(EXAMPLES / FILES[1]),
                     "--context", str(EXAMPLES / FILES[2]), "--out", str(self.out)]

    def cli(self, *extra):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return main(self.args + list(extra))

    def test_offline_by_default_and_matches_published_evidence(self):
        with patch("triage.assistant.HTTPConnection") as client:
            self.assertEqual(self.cli("--gate"), 1)
            client.assert_not_called()
        for name in ("review.md", "review.json"):
            self.assertEqual((self.out / name).read_bytes(), (EXAMPLES / "output" / name).read_bytes())

    def test_fresh_output_required(self):
        self.assertEqual(self.cli(), 0)
        existing = self.out / "review.md"
        existing.write_text("already reviewed", encoding="utf-8")
        self.assertEqual(self.cli(), 2)
        self.assertEqual(existing.read_text(encoding="utf-8"), "already reviewed")

    def test_invalid_input_never_produces_a_report(self):
        broken = self.root / "broken.json"
        self.args[1] = str(broken)
        for data in (b"{", b'{"a":1,"a":2}', b'{"results":[null]}', b"[" * 5000,
                     b" " * 2_000_001, b"\xff"):
            broken.write_bytes(data)
            self.assertEqual(self.cli(), 2)
            self.assertFalse(self.out.exists())

    def test_ai_failure_preserves_risk_decision(self):
        with patch("triage.assistant.request_draft", side_effect=TimeoutError) as request:
            self.assertEqual(self.cli("--ai", "--gate"), 1)
            request.assert_called_once()
        data = json.loads((self.out / "review.json").read_text(encoding="utf-8"))
        self.assertEqual(data["gate"], "HOLD")
        self.assertEqual([r["assistant"]["status"] for r in data["findings"]],
                         ["unavailable or rejected", "skipped", "skipped"])
