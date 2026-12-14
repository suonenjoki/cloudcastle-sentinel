"""Automated golden evaluation harness for CloudCastle Sentinel."""

from cloudcastle_sentinel.evaluation.harness import (
    CaseEvalResult,
    EvaluationReport,
    default_golden_dataset_path,
    run_golden_evaluation,
)

__all__ = [
    "CaseEvalResult",
    "EvaluationReport",
    "default_golden_dataset_path",
    "run_golden_evaluation",
]
