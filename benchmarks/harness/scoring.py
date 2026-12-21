"""Score scan artifacts against a suite's ground truth.

A single run yields recall, precision, and cost per true positive. Repeating
that run yields the variance signal issue #1345 asks for: a bug found in two of
five runs is a flaky find, not a solved class.

The metrics are deliberately blunt and auditable:

* **recall** — ground-truth bugs a run found at least once, over all bugs.
* **precision** — filed findings that matched a distinct bug, over all filed
  findings. A second finding for the same bug is a duplicate, not a true
  positive, and a finding matching no bug is a false positive.
* **cost per true positive** — run cost over matched bugs, summed across
  repeats so a flaky find is not priced as a guaranteed one.
"""

from __future__ import annotations

import json
import math
import statistics
from dataclasses import dataclass, field
from datetime import datetime
from importlib import metadata
from pathlib import Path
from typing import TYPE_CHECKING, Any

from benchmarks.harness.matching import match_findings


if TYPE_CHECKING:
    from benchmarks.harness.models import GroundTruth, Suite


VULNERABILITIES_FILENAME = "vulnerabilities.json"
RUN_RECORD_FILENAME = "run.json"
COVERAGE_FILENAME = "coverage.json"

#: Statuses that mean the scan itself ran to completion, regardless of whether
#: it found anything.
COMPLETED_STATUSES = frozenset({"completed"})


def harness_version() -> str:
    """Version of the installed Strix package, or ``unknown``."""
    for name in ("strix-agent", "strix"):
        try:
            return metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
    return "unknown"


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _findings_list(raw: Any) -> tuple[dict[str, Any], ...]:
    if isinstance(raw, dict):
        raw = raw.get("vulnerabilities") or raw.get("findings")
    if not isinstance(raw, list):
        return ()
    return tuple(item for item in raw if isinstance(item, dict))


def _as_float(value: Any) -> float:
    if isinstance(value, bool):
        return 0.0
    if isinstance(value, int | float) and math.isfinite(float(value)):
        return float(value)
    return 0.0


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _duration_seconds(run_record: dict[str, Any]) -> float | None:
    start = _parse_time(run_record.get("start_time"))
    end = _parse_time(run_record.get("end_time"))
    if start is None or end is None:
        return None
    seconds = (end - start).total_seconds()
    return seconds if seconds >= 0 else None


def _models(run_record: dict[str, Any]) -> tuple[str, ...]:
    usage = run_record.get("llm_usage")
    agents = usage.get("agents") if isinstance(usage, dict) else None
    if not isinstance(agents, list):
        return ()
    seen = {
        agent["model"].strip()
        for agent in agents
        if isinstance(agent, dict)
        and isinstance(agent.get("model"), str)
        and agent["model"].strip()
    }
    return tuple(sorted(seen))


def _cost(run_record: dict[str, Any]) -> float:
    usage = run_record.get("llm_usage")
    if not isinstance(usage, dict):
        return 0.0
    return _as_float(usage.get("cost"))


@dataclass(frozen=True)
class RunArtifacts:
    """Everything the harness reads from one ``strix_runs/<run>`` directory."""

    run_dir: Path
    findings: tuple[dict[str, Any], ...]
    run_record: dict[str, Any]
    coverage: dict[str, Any] | None
    missing: tuple[str, ...] = ()

    @property
    def status(self) -> str:
        value = self.run_record.get("status")
        return str(value) if isinstance(value, str) and value else "unknown"

    @property
    def completed(self) -> bool:
        return self.status in COMPLETED_STATUSES

    @property
    def cost_usd(self) -> float:
        return _cost(self.run_record)

    @property
    def duration_seconds(self) -> float | None:
        return _duration_seconds(self.run_record)

    @property
    def models(self) -> tuple[str, ...]:
        return _models(self.run_record)

    @property
    def run_name(self) -> str:
        value = self.run_record.get("run_name") or self.run_record.get("run_id")
        return str(value) if value else self.run_dir.name


def load_run_artifacts(run_dir: str | Path) -> RunArtifacts:
    """Read a run directory, tolerating any artifact being absent.

    A missing ``run.json`` or ``vulnerabilities.json`` is recorded in
    ``missing`` rather than raised: a crashed scan is a data point, not a
    harness failure, and the report should show it as such.
    """
    directory = Path(run_dir).expanduser()
    missing: list[str] = []

    raw_findings = _read_json(directory / VULNERABILITIES_FILENAME)
    if raw_findings is None:
        missing.append(VULNERABILITIES_FILENAME)
    findings = _findings_list(raw_findings)

    run_record = _read_json(directory / RUN_RECORD_FILENAME)
    if not isinstance(run_record, dict):
        run_record = {}
        missing.append(RUN_RECORD_FILENAME)

    coverage = _read_json(directory / COVERAGE_FILENAME)
    if not isinstance(coverage, dict):
        coverage = None

    return RunArtifacts(
        run_dir=directory,
        findings=findings,
        run_record=run_record,
        coverage=coverage,
        missing=tuple(missing),
    )


def _ratio(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return 2 * precision * recall / (precision + recall)


@dataclass(frozen=True)
class ClassScore:
    """Recall for one vulnerability class in one run."""

    vuln_class: str
    total: int
    found: int
    missed_ids: tuple[str, ...]

    @property
    def recall(self) -> float:
        return self.found / self.total if self.total else 0.0


@dataclass(frozen=True)
class RunScore:
    """One scan scored against the suite's ground truth."""

    suite_name: str
    label: str
    repeat: int
    run_dir: Path
    run_name: str
    status: str
    completed: bool
    ground_truth_total: int
    findings_total: int
    true_positives: int
    false_positives: int
    false_negatives: int
    duplicates: int
    matched_gt_ids: tuple[str, ...]
    missed_gt_ids: tuple[str, ...]
    false_positive_ids: tuple[str, ...]
    duplicate_ids: tuple[str, ...]
    per_class: tuple[ClassScore, ...]
    gt_classes: tuple[tuple[str, str], ...]
    cost_usd: float
    duration_seconds: float | None
    models: tuple[str, ...]
    strix_version: str
    harness: str = ""

    @property
    def recall(self) -> float:
        return self.true_positives / self.ground_truth_total if self.ground_truth_total else 0.0

    @property
    def precision(self) -> float | None:
        filed = self.true_positives + self.false_positives
        return self.true_positives / filed if filed else None

    @property
    def f1(self) -> float | None:
        return _f1(self.precision, self.recall)

    @property
    def cost_per_true_positive(self) -> float | None:
        return self.cost_usd / self.true_positives if self.true_positives else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.suite_name,
            "label": self.label,
            "repeat": self.repeat,
            "run_name": self.run_name,
            "run_dir": str(self.run_dir),
            "status": self.status,
            "completed": self.completed,
            "ground_truth_total": self.ground_truth_total,
            "findings_total": self.findings_total,
            "true_positives": self.true_positives,
            "false_positives": self.false_positives,
            "false_negatives": self.false_negatives,
            "duplicates": self.duplicates,
            "recall": round(self.recall, 4),
            "precision": None if self.precision is None else round(self.precision, 4),
            "f1": None if self.f1 is None else round(self.f1, 4),
            "cost_usd": round(self.cost_usd, 6),
            "cost_per_true_positive": (
                None
                if self.cost_per_true_positive is None
                else round(self.cost_per_true_positive, 6)
            ),
            "duration_seconds": (
                None if self.duration_seconds is None else round(self.duration_seconds, 3)
            ),
            "models": list(self.models),
            "strix_version": self.strix_version,
            "harness": self.harness,
            "matched_gt_ids": list(self.matched_gt_ids),
            "missed_gt_ids": list(self.missed_gt_ids),
            "false_positive_ids": list(self.false_positive_ids),
            "duplicate_ids": list(self.duplicate_ids),
            "gt_classes": [
                {"id": gt_id, "class": vuln_class} for gt_id, vuln_class in self.gt_classes
            ],
            "per_class": [
                {
                    "class": item.vuln_class,
                    "total": item.total,
                    "found": item.found,
                    "recall": round(item.recall, 4),
                    "missed_gt_ids": list(item.missed_ids),
                }
                for item in self.per_class
            ],
        }


def _class_scores(
    ground_truth: tuple[GroundTruth, ...], matched_ids: set[str]
) -> tuple[ClassScore, ...]:
    buckets: dict[str, list[GroundTruth]] = {}
    for item in ground_truth:
        buckets.setdefault(item.vuln_class, []).append(item)
    scores: list[ClassScore] = []
    for vuln_class in sorted(buckets):
        bugs = buckets[vuln_class]
        found = [bug for bug in bugs if bug.id in matched_ids]
        scores.append(
            ClassScore(
                vuln_class=vuln_class,
                total=len(bugs),
                found=len(found),
                missed_ids=tuple(bug.id for bug in bugs if bug.id not in matched_ids),
            )
        )
    return tuple(scores)


def score_findings(
    findings: tuple[dict[str, Any], ...] | list[dict[str, Any]],
    suite: Suite,
    *,
    label: str = "",
    repeat: int = 0,
    run_dir: str | Path | None = None,
    run_name: str = "",
    status: str = "unknown",
    completed: bool = True,
    cost_usd: float = 0.0,
    duration_seconds: float | None = None,
    models: tuple[str, ...] = (),
    strix_version: str | None = None,
) -> RunScore:
    """Score a list of findings against *suite*'s ground truth."""
    ordered = tuple(findings)
    match = match_findings(ordered, suite.ground_truth)
    matched_ids = set(match.matched_gt_ids)
    missed_ids = tuple(bug.id for bug in suite.ground_truth if bug.id not in matched_ids)
    return RunScore(
        suite_name=suite.name,
        label=label or suite.name,
        repeat=repeat,
        run_dir=Path(run_dir) if run_dir is not None else Path(),
        run_name=run_name,
        status=status,
        completed=completed,
        ground_truth_total=len(suite.ground_truth),
        findings_total=len(ordered),
        true_positives=len(matched_ids),
        false_positives=len(match.unmatched_finding_ids),
        false_negatives=len(missed_ids),
        duplicates=len(match.duplicate_finding_ids),
        matched_gt_ids=tuple(sorted(matched_ids)),
        missed_gt_ids=missed_ids,
        false_positive_ids=match.unmatched_finding_ids,
        duplicate_ids=match.duplicate_finding_ids,
        per_class=_class_scores(suite.ground_truth, matched_ids),
        gt_classes=tuple((bug.id, bug.vuln_class) for bug in suite.ground_truth),
        cost_usd=cost_usd,
        duration_seconds=duration_seconds,
        models=models,
        strix_version=strix_version or harness_version(),
    )


def score_run_dir(
    run_dir: str | Path,
    suite: Suite,
    *,
    label: str = "",
    repeat: int = 0,
    strix_version: str | None = None,
) -> RunScore:
    """Load one run directory and score it against *suite*."""
    artifacts = load_run_artifacts(run_dir)
    return score_findings(
        artifacts.findings,
        suite,
        label=label,
        repeat=repeat,
        run_dir=artifacts.run_dir,
        run_name=artifacts.run_name,
        status=artifacts.status,
        completed=artifacts.completed,
        cost_usd=artifacts.cost_usd,
        duration_seconds=artifacts.duration_seconds,
        models=artifacts.models,
        strix_version=strix_version,
    )


@dataclass(frozen=True)
class ClassAggregate:
    vuln_class: str
    runs: int
    total_observations: int
    found_observations: int
    detected_runs: int

    @property
    def recall(self) -> float:
        return self.found_observations / self.total_observations if self.total_observations else 0.0

    @property
    def stability(self) -> float:
        return self.detected_runs / self.runs if self.runs else 0.0


@dataclass(frozen=True)
class GroundTruthAggregate:
    id: str
    vuln_class: str
    detected_runs: int
    runs: int

    @property
    def rate(self) -> float:
        return self.detected_runs / self.runs if self.runs else 0.0

    @property
    def stable(self) -> bool:
        """Found in every run, i.e. not a variance artefact."""
        return self.runs > 0 and self.detected_runs == self.runs

    @property
    def flaky(self) -> bool:
        return 0 < self.detected_runs < self.runs


def _spread(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"mean": None, "stdev": None, "min": None, "max": None}
    return {
        "mean": round(statistics.fmean(values), 4),
        "stdev": round(statistics.stdev(values), 4) if len(values) > 1 else 0.0,
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


@dataclass(frozen=True)
class AggregateScore:
    """Repeated runs of one suite under one label (release and/or model)."""

    suite_name: str
    label: str
    runs: tuple[RunScore, ...] = field(default_factory=tuple)

    @property
    def run_count(self) -> int:
        return len(self.runs)

    @property
    def completed_runs(self) -> int:
        return sum(1 for run in self.runs if run.completed)

    @property
    def ground_truth_total(self) -> int:
        return self.runs[0].ground_truth_total if self.runs else 0

    @property
    def total_true_positives(self) -> int:
        return sum(run.true_positives for run in self.runs)

    @property
    def total_false_positives(self) -> int:
        return sum(run.false_positives for run in self.runs)

    @property
    def total_false_negatives(self) -> int:
        return sum(run.false_negatives for run in self.runs)

    @property
    def total_duplicates(self) -> int:
        return sum(run.duplicates for run in self.runs)

    @property
    def total_findings(self) -> int:
        return sum(run.findings_total for run in self.runs)

    @property
    def total_cost_usd(self) -> float:
        return sum(run.cost_usd for run in self.runs)

    @property
    def cost_per_true_positive(self) -> float | None:
        return (
            self.total_cost_usd / self.total_true_positives if self.total_true_positives else None
        )

    @property
    def recall(self) -> float:
        """Pooled recall: matched bugs across all runs over all bug-slots."""
        slots = self.ground_truth_total * self.run_count
        return self.total_true_positives / slots if slots else 0.0

    @property
    def precision(self) -> float | None:
        filed = self.total_true_positives + self.total_false_positives
        return self.total_true_positives / filed if filed else None

    @property
    def recall_spread(self) -> dict[str, float | None]:
        return _spread([run.recall for run in self.runs])

    @property
    def precision_spread(self) -> dict[str, float | None]:
        return _spread([run.precision for run in self.runs if run.precision is not None])

    @property
    def findings_spread(self) -> dict[str, float | None]:
        return _spread([float(run.findings_total) for run in self.runs])

    @property
    def ground_truth(self) -> tuple[GroundTruthAggregate, ...]:
        """Per-bug detection rate across repeats; the variance report."""
        if not self.runs:
            return ()
        classes: dict[str, str] = {}
        detected: dict[str, int] = {}
        for run in self.runs:
            classes.update(run.gt_classes)
            for gt_id in run.matched_gt_ids:
                detected[gt_id] = detected.get(gt_id, 0) + 1
        for gt_id in classes:
            detected.setdefault(gt_id, 0)
        return tuple(
            GroundTruthAggregate(
                id=gt_id,
                vuln_class=vuln_class,
                detected_runs=detected[gt_id],
                runs=self.run_count,
            )
            for gt_id, vuln_class in sorted(classes.items())
        )

    @property
    def per_class(self) -> tuple[ClassAggregate, ...]:
        totals: dict[str, list[int]] = {}
        for run in self.runs:
            for item in run.per_class:
                bucket = totals.setdefault(item.vuln_class, [0, 0, 0])
                bucket[0] += 1  # runs observing this class
                bucket[1] += item.total
                bucket[2] += item.found
        return tuple(
            ClassAggregate(
                vuln_class=vuln_class,
                runs=counts[0],
                total_observations=counts[1],
                found_observations=counts[2],
                detected_runs=sum(
                    1
                    for run in self.runs
                    if any(
                        item.vuln_class == vuln_class and item.found == item.total
                        for item in run.per_class
                    )
                ),
            )
            for vuln_class, counts in sorted(totals.items())
        )

    @property
    def flaky_ground_truth(self) -> tuple[GroundTruthAggregate, ...]:
        return tuple(item for item in self.ground_truth if item.flaky)

    @property
    def missed_ground_truth(self) -> tuple[GroundTruthAggregate, ...]:
        return tuple(item for item in self.ground_truth if item.detected_runs == 0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.suite_name,
            "label": self.label,
            "runs": self.run_count,
            "completed_runs": self.completed_runs,
            "ground_truth_total": self.ground_truth_total,
            "true_positives": self.total_true_positives,
            "false_positives": self.total_false_positives,
            "false_negatives": self.total_false_negatives,
            "duplicates": self.total_duplicates,
            "findings": self.total_findings,
            "recall": round(self.recall, 4),
            "precision": None if self.precision is None else round(self.precision, 4),
            "cost_usd": round(self.total_cost_usd, 6),
            "cost_per_true_positive": (
                None
                if self.cost_per_true_positive is None
                else round(self.cost_per_true_positive, 6)
            ),
            "recall_spread": self.recall_spread,
            "precision_spread": self.precision_spread,
            "findings_spread": self.findings_spread,
            "per_class": [
                {
                    "class": item.vuln_class,
                    "runs": item.runs,
                    "total_observations": item.total_observations,
                    "found_observations": item.found_observations,
                    "recall": round(item.recall, 4),
                    "stability": round(item.stability, 4),
                }
                for item in self.per_class
            ],
            "ground_truth": [
                {
                    "id": item.id,
                    "class": item.vuln_class,
                    "detected_runs": item.detected_runs,
                    "runs": item.runs,
                    "rate": round(item.rate, 4),
                    "stable": item.stable,
                    "flaky": item.flaky,
                }
                for item in self.ground_truth
            ],
            "flaky_ground_truth": [item.id for item in self.flaky_ground_truth],
            "missed_ground_truth": [item.id for item in self.missed_ground_truth],
            "run_scores": [run.to_dict() for run in self.runs],
        }


def aggregate_scores(runs: list[RunScore] | tuple[RunScore, ...]) -> AggregateScore:
    """Aggregate repeated runs, requiring a single suite and label."""
    ordered = tuple(runs)
    if not ordered:
        return AggregateScore(suite_name="", label="")
    suites = {run.suite_name for run in ordered}
    labels = {run.label for run in ordered}
    if len(suites) > 1:
        msg = f"cannot aggregate runs from multiple suites: {sorted(suites)}"
        raise ValueError(msg)
    if len(labels) > 1:
        msg = f"cannot aggregate runs with multiple labels: {sorted(labels)}"
        raise ValueError(msg)
    return AggregateScore(suite_name=ordered[0].suite_name, label=ordered[0].label, runs=ordered)


def run_score_from_dict(data: dict[str, Any]) -> RunScore:
    """Rebuild a :class:`RunScore` from its ``to_dict`` form."""
    per_class = tuple(
        ClassScore(
            vuln_class=str(item.get("class", "")),
            total=int(item.get("total", 0)),
            found=int(item.get("found", 0)),
            missed_ids=tuple(str(gt_id) for gt_id in item.get("missed_gt_ids") or ()),
        )
        for item in data.get("per_class") or ()
        if isinstance(item, dict)
    )
    gt_classes = tuple(
        (str(item.get("id", "")), str(item.get("class", "")))
        for item in data.get("gt_classes") or ()
        if isinstance(item, dict)
    )
    if not gt_classes:
        gt_classes = tuple(
            (str(item.get("id", "")), str(item.get("class", "")))
            for item in data.get("ground_truth") or ()
            if isinstance(item, dict)
        )
    duration = data.get("duration_seconds")
    return RunScore(
        suite_name=str(data.get("suite", "")),
        label=str(data.get("label", "")),
        repeat=int(data.get("repeat", 0)),
        run_dir=Path(str(data.get("run_dir", ""))),
        run_name=str(data.get("run_name", "")),
        status=str(data.get("status", "unknown")),
        completed=bool(data.get("completed", False)),
        ground_truth_total=int(data.get("ground_truth_total", 0)),
        findings_total=int(data.get("findings_total", 0)),
        true_positives=int(data.get("true_positives", 0)),
        false_positives=int(data.get("false_positives", 0)),
        false_negatives=int(data.get("false_negatives", 0)),
        duplicates=int(data.get("duplicates", 0)),
        matched_gt_ids=tuple(str(item) for item in data.get("matched_gt_ids") or ()),
        missed_gt_ids=tuple(str(item) for item in data.get("missed_gt_ids") or ()),
        false_positive_ids=tuple(str(item) for item in data.get("false_positive_ids") or ()),
        duplicate_ids=tuple(str(item) for item in data.get("duplicate_ids") or ()),
        per_class=per_class,
        gt_classes=gt_classes,
        cost_usd=_as_float(data.get("cost_usd")),
        duration_seconds=_as_float(duration) if duration is not None else None,
        models=tuple(str(item) for item in data.get("models") or ()),
        strix_version=str(data.get("strix_version", "unknown")),
        harness=str(data.get("harness", "")),
    )


def aggregate_from_result(data: dict[str, Any]) -> AggregateScore:
    """Rebuild an :class:`AggregateScore` from a harness ``results.json``."""
    raw_runs = data.get("run_scores")
    if raw_runs is None:
        aggregate = data.get("aggregate")
        raw_runs = aggregate.get("run_scores") if isinstance(aggregate, dict) else None
    runs = tuple(run_score_from_dict(item) for item in raw_runs or () if isinstance(item, dict))
    if not runs:
        return AggregateScore(
            suite_name=str(data.get("suite") or ""),
            label=str(data.get("label") or ""),
        )
    return aggregate_scores(runs)
