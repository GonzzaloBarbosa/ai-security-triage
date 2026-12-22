"""Command-line entry point."""

import argparse
from pathlib import Path
import sys

from . import __version__
from .assistant import enrich
from .inputs import read_json
from .policy import evaluate
from .report import write


def main(args=None):
    parser = argparse.ArgumentParser(description="Review existing Bandit and pip-audit evidence.")
    parser.add_argument("--bandit", required=True, type=Path, help="Bandit JSON")
    parser.add_argument("--audit", required=True, type=Path, help="pip-audit JSON")
    parser.add_argument("--context", required=True, type=Path, help="Analyst risk estimates")
    parser.add_argument("--out", required=True, type=Path, help="New, private output directory")
    parser.add_argument("--ai", action="store_true", help="Request optional local Ollama drafts")
    parser.add_argument("--gate", action="store_true", help="Return 1 if policy requires a hold")
    opt = parser.parse_args(args)
    try:
        sources = {k: read_json(getattr(opt, k)) for k in ("bandit", "audit", "context")}
        report = evaluate(sources["bandit"][0], sources["audit"][0], sources["context"][0])
        report["inputs"] = {name: pair[1] for name, pair in sources.items()}
        report["version"] = __version__
        if opt.ai:
            enrich(report)
        write(report, opt.out)
    except FileExistsError:
        print("Choose a new output directory. Existing data was preserved.", file=sys.stderr)
        return 2
    except OSError:
        print("File access failed. Discard any partial output.", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"Review aborted: {exc}", file=sys.stderr)
        return 2
    print(f"{report['gate']} | {report['unique']} distinct findings | review.md and review.json")
    if opt.ai:
        drafts = sum(r["assistant"]["status"] == "unverified" for r in report["findings"])
        print(f"{drafts} unverified AI drafts. See each finding for status.")
    return int(opt.gate and report["gate"] == "HOLD")


if __name__ == "__main__":
    sys.exit(main())
