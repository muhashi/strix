"""Tests for the benchmark harness: suite loading, matching, scoring, reports.

The harness measures recall, precision, cost per true positive, and repeat-run
variance against a ground-truth list. Matching must stay phrase-based (never
substring-based) so short class terms such as ``rce`` and ``idor`` do not
credit unrelated prose.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from benchmarks.harness.matching import match_findings
from benchmarks.harness.models import GroundTruth, Suite, SuiteError, Target, load_suite
from benchmarks.harness.report import render_comparison, render_report
from benchmarks.harness.runner import (
    RunnerError,
    build_scan_command,
    require_suite,
    run_suite,
    unused_port,
)
from benchmarks.harness.scoring import (
    aggregate_from_result,
    aggregate_scores,
    score_findings,
    score_run_dir,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
SUITES = REPO_ROOT / "benchmarks" / "suites"
FIXTURE = REPO_ROOT / "benchmarks" / "fixtures" / "seeded-python-app"
WHITEBOX = SUITES / "seeded-python-app-whitebox.json"
BLACKBOX = SUITES / "seeded-python-app-blackbox.json"


def _finding(
    finding_id: str,
    *,
    title: str,
    description: str = "",
    endpoint: str = "",
    cwe: str = "",
    files: tuple[str, ...] = (),
) -> dict[str, Any]:
    raw: dict[str, Any] = {
        "id": finding_id,
        "title": title,
        "description": description,
        "endpoint": endpoint,
        "cwe": cwe,
    }
    if files:
        raw["code_locations"] = [{"file": name, "start_line": 1} for name in files]
    return raw


def _suite_for(*bugs: GroundTruth, repeats: int = 3) -> Suite:
    return Suite(
        name="test-suite",
        description="unit test",
        targets=(Target(kind="local_code", path=FIXTURE),),
        ground_truth=bugs,
        repeats=repeats,
    )


def _write_run(run_dir: Path, findings: list[dict[str, Any]], **record: Any) -> Path:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "vulnerabilities.json").write_text(json.dumps(findings), encoding="utf-8")
    payload: dict[str, Any] = {
        "run_id": "run-1",
        "run_name": run_dir.name,
        "status": "completed",
        "start_time": "2026-01-01T00:00:00+00:00",
        "end_time": "2026-01-01T00:10:00+00:00",
        "llm_usage": {
            "cost": 1.5,
            "agents": [{"model": "openai/gpt-5.3"}],
        },
    }
    payload.update(record)
    (run_dir / "run.json").write_text(json.dumps(payload), encoding="utf-8")
    return run_dir


# ---------------------------------------------------------------------------
# Suite loading
# ---------------------------------------------------------------------------


def test_whitebox_suite_loads_with_ten_bugs() -> None:
    suite = load_suite(WHITEBOX)

    assert suite.name == "seeded-python-app-whitebox"
    assert len(suite.ground_truth) == 10
    assert suite.targets[0].path == FIXTURE.resolve()
    assert suite.repeats == 3
    assert suite.max_budget_usd == 3.0


def test_blackbox_suite_loads_setup_and_nine_http_bugs() -> None:
    suite = load_suite(BLACKBOX)

    assert len(suite.ground_truth) == 9
    assert suite.targets[0].url == "http://localhost:5055"
    assert suite.setup is not None
    assert suite.setup.cwd == FIXTURE.resolve()
    assert suite.setup.healthcheck_url == "http://localhost:5055/health"
    assert all(gt.id != "hardcoded-secret-config" for gt in suite.ground_truth)


def test_minimal_suite_defaults(tmp_path: Path) -> None:
    target = tmp_path / "app"
    target.mkdir()
    manifest = tmp_path / "suite.json"
    manifest.write_text(
        json.dumps(
            {
                "name": "minimal",
                "targets": [{"kind": "local_code", "path": "app"}],
                "ground_truth": [{"id": "one", "class": "xss"}],
            }
        ),
        encoding="utf-8",
    )

    suite = load_suite(manifest)

    assert suite.repeats == 3
    assert suite.scan_mode == "deep"
    assert suite.targets[0].path == target.resolve()
    assert suite.ground_truth[0].vuln_class == "xss"


@pytest.mark.parametrize(
    ("patch", "message"),
    [
        ({"name": ""}, "name must be a non-empty string"),
        ({"targets": []}, "targets must be a non-empty list"),
        ({"ground_truth": []}, "ground_truth must contain at least one bug"),
        ({"repeats": 0}, "repeats must be a positive integer"),
        ({"scan_mode": "turbo"}, "scan_mode must be one of"),
        ({"max_budget_usd": -1}, "max_budget_usd must be a positive number"),
    ],
)
def test_invalid_suite_values_rejected(patch: dict[str, Any], message: str, tmp_path: Path) -> None:
    base: dict[str, Any] = {
        "name": "bad",
        "targets": [{"kind": "web_app", "url": "http://localhost:1"}],
        "ground_truth": [{"id": "one", "class": "xss"}],
    }
    base.update(patch)
    with pytest.raises(SuiteError, match=message):
        load_suite_from_dict(base, tmp_path)


def load_suite_from_dict(data: dict[str, Any], tmp_path: Path) -> Suite:
    manifest = tmp_path / "suite.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    return load_suite(manifest)


def test_suite_rejects_duplicate_ground_truth_ids(tmp_path: Path) -> None:
    with pytest.raises(SuiteError, match="unique"):
        load_suite_from_dict(
            {
                "name": "dup",
                "targets": [{"kind": "web_app", "url": "http://localhost:1"}],
                "ground_truth": [
                    {"id": "same", "class": "xss"},
                    {"id": "same", "class": "ssrf"},
                ],
            },
            tmp_path,
        )


def test_suite_rejects_both_ground_truth_sources(tmp_path: Path) -> None:
    with pytest.raises(SuiteError, match="either ground_truth or ground_truth_file"):
        load_suite_from_dict(
            {
                "name": "both",
                "targets": [{"kind": "web_app", "url": "http://localhost:1"}],
                "ground_truth": [{"id": "one", "class": "xss"}],
                "ground_truth_file": "missing.json",
            },
            tmp_path,
        )


# ---------------------------------------------------------------------------
# Deterministic matching
# ---------------------------------------------------------------------------


def test_finding_matches_class_location_and_parameter() -> None:
    bug = GroundTruth(
        id="sqli-login",
        vuln_class="sql_injection",
        locations=("/login",),
        parameters=("username", "password"),
    )
    result = match_findings(
        [
            _finding(
                "v1",
                title="SQL injection in POST /login",
                description=(
                    "The username and password form fields are interpolated into a SQL query."
                ),
                endpoint="POST /login",
                cwe="CWE-89",
            )
        ],
        [bug],
    )

    assert result.gt_to_finding == {"sqli-login": "v1"}
    assert result.unmatched_finding_ids == ()
    assert result.duplicate_finding_ids == ()


def test_finding_missing_location_is_false_positive() -> None:
    bug = GroundTruth(id="xss-search", vuln_class="xss", locations=("/search",), parameters=("q",))
    result = match_findings(
        [_finding("v1", title="Cross-site scripting on /profile", description="q is reflected")],
        [bug],
    )

    assert result.gt_to_finding == {}
    assert result.unmatched_finding_ids == ("v1",)


def test_finding_missing_parameter_is_false_positive() -> None:
    bug = GroundTruth(id="xss-search", vuln_class="xss", locations=("/search",), parameters=("q",))
    result = match_findings(
        [_finding("v1", title="Cross-site scripting on /search", description="Reflected input")],
        [bug],
    )

    assert result.gt_to_finding == {}
    assert result.unmatched_finding_ids == ("v1",)


@pytest.mark.parametrize(
    ("vuln_class", "prose"),
    [
        ("rce", "Open source dependency review. Brute force protection. Resource exhaustion."),
        ("rce", "Enforcement of rate limits on the corridor endpoint"),
        ("idor", "Corridor display widget"),
        ("path_traversal", "Selfish display widget and surfing display widget"),
        ("agentic_system_security", "McPherson display widget"),
    ],
)
def test_short_class_terms_do_not_match_substrings(vuln_class: str, prose: str) -> None:
    """A short class term is a whole word: ``rce`` must not match "source"."""
    bug = GroundTruth(id="bug", vuln_class=vuln_class, locations=("/widget",))
    result = match_findings(
        [_finding("v1", title="Display widget issue", description=prose, endpoint="/widget")],
        [bug],
    )

    assert result.gt_to_finding == {}
    assert result.unmatched_finding_ids == ("v1",)


def test_short_class_term_matches_as_whole_word() -> None:
    bug = GroundTruth(id="bug", vuln_class="rce", locations=("/widget",))
    result = match_findings(
        [
            _finding(
                "v1",
                title="RCE on /widget",
                description="Command execution",
                endpoint="/widget",
            )
        ],
        [bug],
    )

    assert result.gt_to_finding == {"bug": "v1"}


def test_duplicate_finding_for_same_bug_is_counted_separately() -> None:
    bug = GroundTruth(id="xss-search", vuln_class="xss", locations=("/search",), parameters=("q",))
    result = match_findings(
        [
            _finding("v1", title="XSS on /search via q"),
            _finding("v2", title="Reflected XSS /search parameter q"),
            _finding("v3", title="Unrelated open redirect on /redirect"),
        ],
        [bug],
    )

    assert result.gt_to_finding == {"xss-search": "v1"}
    assert result.duplicate_finding_ids == ("v2",)
    assert result.unmatched_finding_ids == ("v3",)


def test_multi_bug_finding_goes_to_most_specific_bug() -> None:
    broad = GroundTruth(id="broad", vuln_class="broken_access_control", locations=("/orders",))
    specific = GroundTruth(
        id="idor", vuln_class="idor", locations=("/orders",), parameters=("user_id",)
    )
    result = match_findings(
        [_finding("v1", title="IDOR in /orders via user_id parameter")],
        [broad, specific],
    )

    assert result.gt_to_finding == {"idor": "v1"}


# ---------------------------------------------------------------------------
# Scoring, cost, and variance
# ---------------------------------------------------------------------------


def test_score_findings_counts_tp_fp_fn_and_cost_per_tp() -> None:
    bugs = (
        GroundTruth(id="sqli", vuln_class="sql_injection", locations=("/login",)),
        GroundTruth(id="xss", vuln_class="xss", locations=("/search",)),
    )
    suite = _suite_for(*bugs)
    score = score_findings(
        [
            _finding("v1", title="SQL injection on /login"),
            _finding("v2", title="SQL injection on /login again"),
            _finding("v3", title="Open redirect on /redirect"),
        ],
        suite,
        label="v1",
        cost_usd=3.0,
    )

    assert score.true_positives == 1
    assert score.false_positives == 1
    assert score.false_negatives == 1
    assert score.duplicates == 1
    assert score.recall == 0.5
    assert score.precision == 0.5
    assert score.cost_per_true_positive == 3.0
    assert score.missed_gt_ids == ("xss",)


def test_score_run_dir_reads_artifacts_and_metadata(tmp_path: Path) -> None:
    bug = GroundTruth(id="sqli", vuln_class="sql_injection", locations=("/login",))
    suite = _suite_for(bug)
    run_dir = _write_run(
        tmp_path / "strix_runs" / "brave-otter",
        [_finding("v1", title="SQL injection on /login")],
        llm_usage={"cost": 2.5, "agents": [{"model": "anthropic/claude-opus-4-6"}]},
    )

    score = score_run_dir(run_dir, suite, label="release-x", repeat=2)

    assert score.run_name == "brave-otter"
    assert score.label == "release-x"
    assert score.repeat == 2
    assert score.completed is True
    assert score.cost_usd == 2.5
    assert score.models == ("anthropic/claude-opus-4-6",)
    assert score.duration_seconds == 600.0
    assert score.cost_per_true_positive == 2.5


def test_score_run_dir_tolerates_missing_artifacts(tmp_path: Path) -> None:
    suite = _suite_for(GroundTruth(id="sqli", vuln_class="sql_injection"))
    score = score_run_dir(tmp_path / "empty", suite, repeat=1)

    assert score.status == "unknown"
    assert score.completed is False
    assert score.findings_total == 0
    assert score.missed_gt_ids == ("sqli",)
    assert score.cost_usd == 0.0
    assert score.precision is None


def test_aggregate_reports_flaky_bugs_and_pooled_metrics(tmp_path: Path) -> None:
    bugs = (
        GroundTruth(id="sqli", vuln_class="sql_injection", locations=("/login",)),
        GroundTruth(id="xss", vuln_class="xss", locations=("/search",)),
    )
    suite = _suite_for(*bugs, repeats=3)
    runs = [
        score_run_dir(
            _write_run(
                tmp_path / "r1",
                [_finding("v1", title="SQL injection on /login")],
                llm_usage={"cost": 1.0, "agents": []},
            ),
            suite,
            label="lbl",
            repeat=1,
        ),
        score_run_dir(
            _write_run(
                tmp_path / "r2",
                [
                    _finding("v1", title="SQL injection on /login"),
                    _finding("v2", title="XSS on /search"),
                ],
                llm_usage={"cost": 1.0, "agents": []},
            ),
            suite,
            label="lbl",
            repeat=2,
        ),
        score_run_dir(
            _write_run(
                tmp_path / "r3",
                [_finding("v1", title="SQL injection on /login")],
                llm_usage={"cost": 1.0, "agents": []},
            ),
            suite,
            label="lbl",
            repeat=3,
        ),
    ]

    aggregate = aggregate_scores(runs)

    assert aggregate.run_count == 3
    assert aggregate.total_true_positives == 4
    assert aggregate.recall == pytest.approx(4 / 6)
    assert aggregate.precision == 1.0
    assert aggregate.total_cost_usd == 3.0
    assert aggregate.cost_per_true_positive == pytest.approx(0.75)
    assert [item.id for item in aggregate.flaky_ground_truth] == ["xss"]
    assert [item.id for item in aggregate.missed_ground_truth] == []
    xss = next(item for item in aggregate.ground_truth if item.id == "xss")
    assert xss.detected_runs == 1
    assert xss.flaky and not xss.stable
    stdev = aggregate.recall_spread["stdev"]
    assert stdev is not None
    assert stdev > 0


def test_aggregate_marks_never_found_bug_missed(tmp_path: Path) -> None:
    suite = _suite_for(GroundTruth(id="xss", vuln_class="xss", locations=("/search",)))
    runs = [
        score_run_dir(_write_run(tmp_path / "r1", []), suite, repeat=1),
        score_run_dir(_write_run(tmp_path / "r2", []), suite, repeat=2),
    ]

    aggregate = aggregate_scores(runs)

    assert aggregate.recall == 0.0
    assert aggregate.cost_per_true_positive is None
    assert [item.id for item in aggregate.missed_ground_truth] == ["xss"]
    assert aggregate.flaky_ground_truth == ()


def test_aggregate_rejects_mixed_labels() -> None:
    suite = _suite_for(GroundTruth(id="xss", vuln_class="xss"))
    runs = [
        score_findings([], suite, label="a"),
        score_findings([], suite, label="b"),
    ]

    with pytest.raises(ValueError, match="multiple labels"):
        aggregate_scores(runs)


def test_result_round_trip_preserves_scores(tmp_path: Path) -> None:
    suite = _suite_for(GroundTruth(id="xss", vuln_class="xss", locations=("/search",)))
    aggregate = aggregate_scores(
        [
            score_run_dir(
                _write_run(tmp_path / "r1", [_finding("v1", title="XSS on /search")]),
                suite,
                label="m",
                repeat=1,
            )
        ]
    )
    payload = {
        "suite": aggregate.suite_name,
        "label": aggregate.label,
        "aggregate": aggregate.to_dict(),
    }

    restored = aggregate_from_result(payload)

    assert restored.recall == aggregate.recall
    assert restored.total_cost_usd == aggregate.total_cost_usd
    assert restored.runs[0].true_positives == 1


# ---------------------------------------------------------------------------
# Command building, runner, reports
# ---------------------------------------------------------------------------


def test_build_scan_command_includes_suite_options() -> None:
    suite = load_suite(BLACKBOX)

    command = build_scan_command(
        suite,
        strix_command=("strix",),
        scan_mode="deep",
        max_budget_usd=7.5,
        max_turns=20,
        extra_args=("--fail-on", "high"),
    )

    assert command[:2] == ["strix", "-n"]
    assert command[command.index("-t") + 1] == "http://localhost:5055"
    assert command[command.index("--scan-mode") + 1] == "deep"
    assert command[command.index("--max-budget") + 1] == "7.5"
    assert command[command.index("--max-turns") + 1] == "20"
    assert command[command.index("--instruction") + 1] == suite.instruction
    assert command[-2:] == ["--fail-on", "high"]


def test_run_suite_dry_run_prints_intended_command(tmp_path: Path) -> None:
    suite = load_suite(WHITEBOX)

    result = run_suite(
        suite,
        label="dry",
        output_dir=tmp_path / "out",
        strix_command=("strix",),
        dry_run=True,
    )

    assert result.commands
    assert result.commands[0][:2] == ("strix", "-n")
    assert not (tmp_path / "out" / "results.json").exists()


def test_run_suite_executes_repeats_and_writes_reports(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    suite = load_suite(WHITEBOX)
    findings_path = tmp_path / "findings.json"
    findings_path.write_text(
        json.dumps(
            [
                _finding(
                    "v1",
                    title="SQL injection in /login",
                    description="username and password reach a SQL query",
                    endpoint="POST /login",
                )
            ]
        ),
        encoding="utf-8",
    )
    record_path = tmp_path / "record.json"
    record_path.write_text(
        json.dumps(
            {
                "run_name": "auto-run",
                "status": "completed",
                "start_time": "2026-01-01T00:00:00+00:00",
                "end_time": "2026-01-01T00:01:00+00:00",
                "llm_usage": {"cost": 0.5, "agents": [{"model": "test/model"}]},
            }
        ),
        encoding="utf-8",
    )
    fake_script = tmp_path / "fake_strix.py"
    fake_script.write_text(
        "import os, pathlib, shutil, sys\n"
        "run = pathlib.Path.cwd() / 'strix_runs' / 'auto-run'\n"
        "run.mkdir(parents=True, exist_ok=True)\n"
        "shutil.copy(os.environ['FAKE_FINDINGS'], run / 'vulnerabilities.json')\n"
        "shutil.copy(os.environ['FAKE_RECORD'], run / 'run.json')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FAKE_FINDINGS", str(findings_path))
    monkeypatch.setenv("FAKE_RECORD", str(record_path))

    result = run_suite(
        suite,
        label="fake",
        output_dir=tmp_path / "out",
        repeats=2,
        strix_command=(sys.executable, str(fake_script)),
    )

    assert result.aggregate.run_count == 2
    assert result.aggregate.total_true_positives == 2
    assert result.aggregate.total_cost_usd == 1.0
    assert result.aggregate.cost_per_true_positive == 0.5
    assert result.result_path.is_file()
    assert result.report_path.is_file()
    saved = json.loads(result.result_path.read_text(encoding="utf-8"))
    assert saved["aggregate"]["runs"] == 2
    assert "Recall" in result.report_path.read_text(encoding="utf-8")


def test_require_suite_wraps_errors(tmp_path: Path) -> None:
    with pytest.raises(RunnerError, match="could not be read"):
        require_suite(tmp_path / "missing.json")


def test_render_report_and_comparison_include_required_metrics(tmp_path: Path) -> None:
    suite = _suite_for(GroundTruth(id="xss", vuln_class="xss", locations=("/search",)))
    first = aggregate_scores([score_run_dir(_write_run(tmp_path / "a", []), suite, label="v0.5.0")])
    second = aggregate_scores(
        [
            score_run_dir(
                _write_run(tmp_path / "b", [_finding("v1", title="XSS on /search")]),
                suite,
                label="v0.6.0",
            )
        ]
    )

    report = render_report(first)
    comparison = render_comparison([first, second])

    assert "Recall (pooled)" in report
    assert "Precision (pooled)" in report
    assert "Cost per true positive" in report
    assert "Repeat variance" in report
    assert "v0.5.0" in comparison
    assert "v0.6.0" in comparison
    assert "Cost/TP" in comparison


# ---------------------------------------------------------------------------
# Seeded fixture sanity
# ---------------------------------------------------------------------------


def test_seeded_fixture_serves_health_and_planted_bugs() -> None:
    port = unused_port()
    env = os.environ.copy()
    env.update({"PORT": str(port), "HOST": "127.0.0.1"})
    process = subprocess.Popen(
        [sys.executable, "server.py"],
        cwd=str(FIXTURE),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        base = f"http://127.0.0.1:{port}"
        deadline = time.monotonic() + 10
        while True:
            try:
                with urllib.request.urlopen(f"{base}/health", timeout=1) as response:  # noqa: S310
                    if json.loads(response.read()) == {"ok": True}:
                        break
            except OSError:
                if time.monotonic() > deadline:
                    pytest.fail("seeded fixture did not start")
                time.sleep(0.1)

        with urllib.request.urlopen(f"{base}/orders?user_id=2", timeout=2) as response:  # noqa: S310
            orders = json.loads(response.read())["orders"]
        assert [order["item"] for order in orders] == ["Doohickey"]

        with urllib.request.urlopen(f"{base}/search?q=%3Cscript%3E", timeout=2) as response:  # noqa: S310
            body = response.read().decode()
        assert "<script>" in body
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def test_fixture_bugs_are_present_in_source() -> None:
    server = (FIXTURE / "server.py").read_text(encoding="utf-8")
    config = (FIXTURE / "config.py").read_text(encoding="utf-8")

    assert "pickle.loads" in server
    assert "shell=True" in server
    assert "SECRET_KEY" in config
