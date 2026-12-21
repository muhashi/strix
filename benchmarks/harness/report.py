"""Markdown rendering for single-suite reports and cross-run comparisons."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import Sequence

    from benchmarks.harness.scoring import AggregateScore


def _rate(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:.1f}%"


def _cost(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"${value:.4f}"


def _number(value: float | None) -> str:
    if value is None:
        return "n/a"
    return f"{value:.3f}"


def _headline_lines(aggregate: AggregateScore) -> list[str]:
    slots = aggregate.ground_truth_total * aggregate.run_count
    return [
        f"{aggregate.run_count} repeat(s), {aggregate.completed_runs} completed, "
        f"{aggregate.ground_truth_total} ground-truth bug(s) per run.",
        "",
        "## Headline",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Recall (pooled) | {_rate(aggregate.recall)} |",
        f"| Precision (pooled) | {_rate(aggregate.precision)} |",
        f"| True positives | {aggregate.total_true_positives} / {slots} |",
        f"| False positives | {aggregate.total_false_positives} |",
        f"| False negatives | {aggregate.total_false_negatives} |",
        f"| Duplicates | {aggregate.total_duplicates} |",
        f"| Findings filed | {aggregate.total_findings} |",
        f"| Total cost | {_cost(aggregate.total_cost_usd)} |",
        f"| Cost per true positive | {_cost(aggregate.cost_per_true_positive)} |",
        "",
    ]


def _variance_lines(aggregate: AggregateScore) -> list[str]:
    recall = aggregate.recall_spread
    precision = aggregate.precision_spread
    findings = aggregate.findings_spread
    return [
        "## Repeat variance",
        "",
        "| Metric | Mean | Stdev | Min | Max |",
        "|--------|------|-------|-----|-----|",
        f"| Recall | {_rate(recall['mean'])} | {_rate(recall['stdev'])} | "
        f"{_rate(recall['min'])} | {_rate(recall['max'])} |",
        f"| Precision | {_rate(precision['mean'])} | {_rate(precision['stdev'])} | "
        f"{_rate(precision['min'])} | {_rate(precision['max'])} |",
        f"| Findings filed | {_number(findings['mean'])} | {_number(findings['stdev'])} | "
        f"{_number(findings['min'])} | {_number(findings['max'])} |",
        "",
        f"Flaky bugs (found in some but not all repeats): "
        f"{len(aggregate.flaky_ground_truth)}. "
        f"Never found: {len(aggregate.missed_ground_truth)}.",
        "",
    ]


def _class_lines(aggregate: AggregateScore) -> list[str]:
    lines = [
        "## Recall by vulnerability class",
        "",
        "| Class | Bugs | Pooled recall | Stable runs | Missed ids |",
        "|-------|------|---------------|-------------|------------|",
    ]
    for item in aggregate.per_class:
        missed = [
            gt.id
            for gt in aggregate.ground_truth
            if gt.vuln_class == item.vuln_class and gt.detected_runs == 0
        ]
        bugs = item.total_observations // item.runs if item.runs else 0
        lines.append(
            f"| {item.vuln_class} | {bugs} | {_rate(item.recall)} | "
            f"{item.detected_runs}/{item.runs} | {', '.join(missed) or '—'} |"
        )
    lines.append("")
    return lines


def _ground_truth_lines(aggregate: AggregateScore) -> list[str]:
    lines = [
        "## Ground truth detection",
        "",
        "| Bug | Class | Detected | Rate | Verdict |",
        "|-----|-------|----------|------|---------|",
    ]
    for item in aggregate.ground_truth:
        if item.detected_runs == 0:
            verdict = "missed"
        elif item.stable:
            verdict = "stable"
        else:
            verdict = "flaky"
        lines.append(
            f"| {item.id} | {item.vuln_class} | {item.detected_runs}/{item.runs} | "
            f"{_rate(item.rate)} | {verdict} |"
        )
    lines.append("")
    return lines


def _repeat_lines(aggregate: AggregateScore) -> list[str]:
    header = [
        "## Per-repeat runs",
        "",
        "| Repeat | Status | Recall | Precision | TP | FP | FN | Dup | "
        "Cost | Cost/TP | Findings | Run |",
        "|--------|--------|--------|-----------|----|----|----|-----|"
        "------|---------|----------|-----|",
    ]
    rows = [
        f"| {run.repeat} | {run.status} | {_rate(run.recall)} | "
        f"{_rate(run.precision)} | {run.true_positives} | {run.false_positives} | "
        f"{run.false_negatives} | {run.duplicates} | {_cost(run.cost_usd)} | "
        f"{_cost(run.cost_per_true_positive)} | {run.findings_total} | "
        f"`{run.run_name}` |"
        for run in aggregate.runs
    ]
    return [*header, *rows, ""]


DEFINITIONS = (
    "## Metric definitions",
    "",
    "- **Recall** — ground-truth bugs detected at least once, over all bugs, "
    "pooled across repeats.",
    "- **Precision** — findings matching a distinct ground-truth bug, over all "
    "findings. A second finding for the same bug is a duplicate, not a true "
    "positive; a finding matching no bug is a false positive.",
    "- **Cost per true positive** — total scan cost over matched bugs, pooled across repeats.",
    "- **Stable** — found in every repeat; **flaky** — found in some but not "
    "all; **missed** — never found.",
    "",
)


def render_report(aggregate: AggregateScore) -> str:
    """Render one suite/label's repeated runs as Markdown."""
    title = f"Benchmark report — `{aggregate.suite_name}`"
    if aggregate.label:
        title += f" / `{aggregate.label}`"
    lines = [f"# {title}", ""]
    if not aggregate.runs:
        lines.append("No runs were executed (dry run or empty result).")
        lines.append("")
        return "\n".join(lines)
    lines.extend(_headline_lines(aggregate))
    lines.extend(_variance_lines(aggregate))
    lines.extend(_class_lines(aggregate))
    lines.extend(_ground_truth_lines(aggregate))
    lines.extend(_repeat_lines(aggregate))
    lines.extend(DEFINITIONS)
    return "\n".join(lines)


def render_comparison(aggregates: Sequence[AggregateScore]) -> str:
    """Compare repeated runs across labels (releases and/or models)."""
    lines: list[str] = ["# Benchmark comparison", ""]
    if not aggregates:
        lines.append("No results to compare.")
        lines.append("")
        return "\n".join(lines)
    lines.extend(
        [
            "| Label | Suite | Runs | Recall | Precision | Cost | Cost/TP | "
            "Recall stdev | Flaky | Missed |",
            "|-------|-------|------|--------|-----------|------|---------|"
            "--------------|-------|--------|",
        ]
    )
    for aggregate in aggregates:
        spread = aggregate.recall_spread
        lines.append(
            f"| {aggregate.label or '—'} | {aggregate.suite_name} | "
            f"{aggregate.run_count} | {_rate(aggregate.recall)} | "
            f"{_rate(aggregate.precision)} | {_cost(aggregate.total_cost_usd)} | "
            f"{_cost(aggregate.cost_per_true_positive)} | "
            f"{_rate(spread['stdev'])} | "
            f"{len(aggregate.flaky_ground_truth)} | "
            f"{len(aggregate.missed_ground_truth)} |"
        )
    lines.append("")

    suites = {aggregate.suite_name for aggregate in aggregates}
    if len(suites) == 1:
        classes = sorted(
            {item.vuln_class for aggregate in aggregates for item in aggregate.per_class}
        )
        if classes:
            header = " | ".join(f"`{aggregate.label or '—'}`" for aggregate in aggregates)
            lines.append("## Recall by vulnerability class")
            lines.append("")
            lines.append(f"| Class | {header} |")
            lines.append("|-------|" + "|".join("-------" for _ in aggregates) + "|")
            for vuln_class in classes:
                cells = [
                    _rate(item.recall)
                    if (
                        item := next(
                            (row for row in aggregate.per_class if row.vuln_class == vuln_class),
                            None,
                        )
                    )
                    is not None
                    else "n/a"
                    for aggregate in aggregates
                ]
                lines.append(f"| {vuln_class} | " + " | ".join(cells) + " |")
            lines.append("")
    return "\n".join(lines)


def write_report(path: str | Path, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text.rstrip() + "\n", encoding="utf-8")
