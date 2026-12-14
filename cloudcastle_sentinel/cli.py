"""Command-line interface for running CloudCastle Sentinel evaluations and topology checks."""

from __future__ import annotations

import argparse
import json
import sys

from cloudcastle_sentinel.evaluation.harness import run_golden_evaluation
from cloudcastle_sentinel.orchestration.agents import build_sentinel_bundle


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cloudcastle-sentinel",
        description="CloudCastle Sentinel multi-agent Cloud Security CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    eval_parser = sub.add_parser("eval", help="Run the automated golden evaluation suite.")
    eval_parser.add_argument(
        "--min-score",
        type=float,
        default=0.95,
        help="Minimum passing score (0.0 - 1.0) required for CI exit code 0.",
    )

    sub.add_parser("topology", help="Print the assembled ADK multi-agent topology as JSON.")

    args = parser.parse_args(argv)
    if args.command == "eval":
        report = run_golden_evaluation()
        print(json.dumps(report.to_dict(), indent=2))
        return 0 if report.score >= args.min_score else 1

    if args.command == "topology":
        bundle = build_sentinel_bundle()
        summary = {
            "app_name": bundle.app.name,
            "root_agent": bundle.root_agent.name,
            "root_model": str(bundle.root_agent.model),
            "plugins": [p.name for p in (bundle.app.plugins or [])],
            "parallel_recon_branches": [
                {"name": a.name, "model": str(getattr(a, "model", "")), "output_key": getattr(a, "output_key", None)}
                for a in bundle.recon_parallel_squad.sub_agents
            ],
            "refinement_loop_agents": [
                {"name": a.name, "model": str(getattr(a, "model", "")), "output_key": getattr(a, "output_key", None)}
                for a in bundle.remediation_refinement_loop.sub_agents
            ],
        }
        print(json.dumps(summary, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    sys.exit(main())
