"""Command-line entry point for the benchmark harness.

Subcommands:

* ``run`` — execute a suite's repeats through Strix and write ``results.json``
  and ``report.md``;
* ``score`` — score existing run directories against a suite's ground truth;
* ``compare`` — compare saved ``results.json`` files across releases or models.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from benchmarks.harness.report import render_comparison, render_report
from benchmarks.harness.runner import RunnerError, require_suite, run_suite
from benchmarks.harness.scoring import aggregate_from_result, aggregate_scores, score_run_dir


if TYPE_CHECKING:
    from collections.abc import Callable, Mapping


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m benchmarks.harness",
        description=(
            "Measure Strix recall, precision, cost per true positive, and "
            "repeat-run variance against a suite's ground truth."
        ),
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    run_parser = subparsers.add_parser("run", help="run a suite and score it")
    _add_suite_argument(run_parser)
    run_parser.add_argument(
        "--label",
        default=None,
        help="Name for this result (e.g. release or model). Defaults to $STRIX_LLM.",
    )
    run_parser.add_argument("--output", type=Path, help="Output directory for this result.")
    run_parser.add_argument("--repeats", type=int, help="Override the suite's repeat count.")
    run_parser.add_argument(
        "--scan-mode", choices=["quick", "standard", "deep"], help="Override the suite's mode."
    )
    run_parser.add_argument("--max-budget", type=float, help="Override max budget in USD.")
    run_parser.add_argument("--max-turns", type=int, help="Override max turns.")
    run_parser.add_argument(
        "--timeout", type=float, help="Per-repeat timeout in seconds (default: none)."
    )
    run_parser.add_argument(
        "--strix-cmd",
        default=None,
        help="Command that launches Strix (default: installed strix, else this checkout).",
    )
    run_parser.add_argument(
        "--extra-arg",
        action="append",
        default=[],
        help="Extra argument appended to the Strix command (repeatable).",
    )
    run_parser.add_argument(
        "--dry-run", action="store_true", help="Print the command without running it."
    )

    score_parser = subparsers.add_parser("score", help="score existing run directories")
    _add_suite_argument(score_parser)
    score_parser.add_argument(
        "--run-dir",
        action="append",
        required=True,
        type=Path,
        help="A strix_runs/<run-name> directory to score (repeatable).",
    )
    score_parser.add_argument("--label", default="", help="Label for the result.")
    score_parser.add_argument("--json", action="store_true", help="Print JSON.")

    compare_parser = subparsers.add_parser("compare", help="compare saved results.json files")
    compare_parser.add_argument(
        "results",
        nargs="+",
        type=Path,
        help="One or more results.json files written by the run command.",
    )
    compare_parser.add_argument("--json", action="store_true", help="Print JSON.")
    return parser


def _add_suite_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--suite", required=True, type=Path, help="Path to a suite manifest JSON.")


def _emit(text: str, *, stream: Any = None) -> None:
    """Write *text* and a newline, keeping the CLI free of ``print``."""
    target = stream or sys.stdout
    target.write(text if text.endswith("\n") else f"{text}\n")


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        msg = f"could not read {path}: {exc}"
        raise RunnerError(msg) from exc
    except json.JSONDecodeError as exc:
        msg = f"{path} is not valid JSON: {exc}"
        raise RunnerError(msg) from exc


def _cmd_run(args: argparse.Namespace) -> int:
    suite = require_suite(args.suite)
    label = args.label if args.label is not None else os.environ.get("STRIX_LLM", "")
    if label and not label.strip():
        label = ""
    strix_command = shlex.split(args.strix_cmd) if args.strix_cmd else None
    if args.dry_run:
        result = run_suite(
            suite,
            label=label,
            output_dir=args.output,
            repeats=args.repeats,
            scan_mode=args.scan_mode,
            max_budget_usd=args.max_budget,
            max_turns=args.max_turns,
            strix_command=strix_command,
            timeout_seconds=args.timeout,
            dry_run=True,
            extra_args=tuple(args.extra_arg),
        )
        for command in result.commands:
            _emit(shlex.join(command))
        return 0
    result = run_suite(
        suite,
        label=label,
        output_dir=args.output,
        repeats=args.repeats,
        scan_mode=args.scan_mode,
        max_budget_usd=args.max_budget,
        max_turns=args.max_turns,
        strix_command=strix_command,
        timeout_seconds=args.timeout,
        extra_args=tuple(args.extra_arg),
    )
    _emit(result.report_path.read_text(encoding="utf-8"))
    _emit(f"\nResults written to {result.result_path}")
    return 0


def _cmd_score(args: argparse.Namespace) -> int:
    suite = require_suite(args.suite)
    runs = [
        score_run_dir(run_dir, suite, label=args.label or suite.name, repeat=index)
        for index, run_dir in enumerate(args.run_dir, start=1)
    ]
    aggregate = aggregate_scores(runs)
    if args.json:
        _emit(json.dumps(aggregate.to_dict(), indent=2))
    else:
        _emit(render_report(aggregate))
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    aggregates = []
    for path in args.results:
        data = _load_json(path)
        if not isinstance(data, dict):
            msg = f"{path} does not contain a result object"
            raise RunnerError(msg)
        aggregates.append(aggregate_from_result(data))
    if args.json:
        _emit(json.dumps([aggregate.to_dict() for aggregate in aggregates], indent=2))
    else:
        _emit(render_comparison(aggregates))
    return 0


def _dispatch(
    handlers: Mapping[str, Callable[[argparse.Namespace], int]], args: argparse.Namespace
) -> int:
    handler = handlers.get(args.command)
    if handler is None:
        msg = f"unknown command: {args.command}"
        raise RunnerError(msg)
    return handler(args)


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handlers: dict[str, Callable[[argparse.Namespace], int]] = {
        "run": _cmd_run,
        "score": _cmd_score,
        "compare": _cmd_compare,
    }
    try:
        return _dispatch(handlers, args)
    except RunnerError as exc:
        _emit(f"error: {exc}", stream=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
