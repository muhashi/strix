"""Recall/precision measurement for Strix scans.

The harness scores a scan's filed findings against a suite's ground-truth
list, aggregates repeated runs, and renders the recall, precision, and cost
per true positive needed to compare releases and default models.

Entry point: ``python -m benchmarks.harness``.
"""

from benchmarks.harness.models import GroundTruth, Suite, SuiteError, load_suite
from benchmarks.harness.runner import run_suite
from benchmarks.harness.scoring import (
    AggregateScore,
    RunScore,
    aggregate_scores,
    score_findings,
    score_run_dir,
)


__all__ = [
    "AggregateScore",
    "GroundTruth",
    "RunScore",
    "Suite",
    "SuiteError",
    "aggregate_scores",
    "load_suite",
    "run_suite",
    "score_findings",
    "score_run_dir",
]
