"""Run a suite's targets through the Strix CLI and score the artifacts.

Each repeat runs in its own directory so ``strix_runs/<auto-name>`` never
collides between repeats. The CLI is driven as a subprocess — the benchmark
measures what a user gets from an installed release or a source checkout, not
an internal runner API that can drift from either.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess  # the harness exists to launch the Strix CLI
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from benchmarks.harness.models import SetupCommand, Suite, SuiteError, load_suite
from benchmarks.harness.report import render_report, write_report
from benchmarks.harness.scoring import (
    AggregateScore,
    RunScore,
    aggregate_scores,
    harness_version,
    score_findings,
    score_run_dir,
)


RUNS_DIR_NAME = "strix_runs"
ACCEPTED_EXIT_CODES = frozenset({0, 2})


class RunnerError(RuntimeError):
    """The harness could not complete a repeat."""


def default_strix_command() -> tuple[str, ...]:
    """How to launch Strix: the installed script, else this checkout."""
    found = shutil.which("strix")
    if found:
        return (found,)
    return (sys.executable, "-m", "strix.interface.main")


def _slug(value: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "-._" else "-" for char in value)
    return cleaned.strip("-") or "run"


def build_scan_command(
    suite: Suite,
    *,
    strix_command: tuple[str, ...] | list[str] | None = None,
    scan_mode: str | None = None,
    max_budget_usd: float | None = None,
    max_turns: int | None = None,
    extra_args: tuple[str, ...] | list[str] = (),
) -> list[str]:
    """Build the ``strix`` argv for one scan of *suite*."""
    command = list(strix_command or default_strix_command())
    command.extend(["-n"])
    for target in suite.targets:
        command.extend(["-t", target.cli_value()])
    command.extend(["--scan-mode", scan_mode or suite.scan_mode])
    budget = max_budget_usd if max_budget_usd is not None else suite.max_budget_usd
    if budget is not None:
        command.extend(["--max-budget", str(budget)])
    turns = max_turns if max_turns is not None else suite.max_turns
    if turns is not None:
        command.extend(["--max-turns", str(turns)])
    if suite.instruction.strip():
        command.extend(["--instruction", suite.instruction.strip()])
    if suite.skills:
        command.extend(["--skills", ",".join(suite.skills)])
    command.extend(suite.extra_args)
    command.extend(extra_args)
    return command


def _find_run_dir(working_dir: Path) -> Path | None:
    base = working_dir / RUNS_DIR_NAME
    if not base.is_dir():
        return None
    candidates = [child for child in base.iterdir() if child.is_dir()]
    with_record = [child for child in candidates if (child / "run.json").is_file()]
    pool = with_record or candidates
    if not pool:
        return None

    def activity(child: Path) -> float:
        record = child / "run.json"
        return record.stat().st_mtime if record.is_file() else child.stat().st_mtime

    return max(pool, key=activity)


def _wait_for_health(url: str, timeout_seconds: float, process: subprocess.Popen[Any]) -> None:
    deadline = time.monotonic() + timeout_seconds
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            msg = f"setup command exited with {process.returncode} before {url} was healthy"
            raise RunnerError(msg)
        try:
            with urllib.request.urlopen(url, timeout=2) as response:  # noqa: S310 - suite-local URL
                if response.status < 500:
                    return
        except urllib.error.HTTPError:
            # Any HTTP response means the listener is up; 404 on a health path
            # is still a live server.
            return
        except (urllib.error.URLError, OSError) as exc:
            last_error = exc
        time.sleep(0.25)
    msg = f"setup at {url} was not healthy within {timeout_seconds:g}s ({last_error})"
    raise RunnerError(msg)


class _SetupProcess:
    """A suite's background service, started before scanning and torn down."""

    def __init__(self, setup: SetupCommand, log_path: Path) -> None:
        self.setup = setup
        self.log_path = log_path
        self.process: subprocess.Popen[Any] | None = None
        self.log_handle: Any = None

    def start(self) -> None:
        if not self.setup.command:
            return
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_handle = self.log_path.open("wb")
        self.process = subprocess.Popen(  # noqa: S603 - command is suite-authored
            list(self.setup.command),
            cwd=str(self.setup.cwd) if self.setup.cwd else None,
            stdout=self.log_handle,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        if self.setup.healthcheck_url:
            try:
                _wait_for_health(
                    self.setup.healthcheck_url,
                    self.setup.startup_timeout_seconds,
                    self.process,
                )
            except RunnerError:
                self.stop()
                raise

    def stop(self) -> None:
        process = self.process
        if process is not None and process.poll() is None:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(process.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    process.kill()
                process.wait(timeout=5)
        self.process = None
        if self.log_handle is not None:
            self.log_handle.close()
            self.log_handle = None


def _run_scan_command(
    command: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float | None,
    log_path: Path,
) -> int:
    cwd.mkdir(parents=True, exist_ok=True)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("wb") as log_handle:
        try:
            completed = subprocess.run(  # noqa: S603 - command is suite-authored
                command,
                cwd=str(cwd),
                env=env,
                stdout=log_handle,
                stderr=subprocess.STDOUT,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            msg = f"scan timed out after {timeout_seconds:g}s; log: {log_path}"
            raise RunnerError(msg) from exc
        except OSError as exc:
            msg = f"could not launch Strix ({command[0]}): {exc}"
            raise RunnerError(msg) from exc
    return completed.returncode


@dataclass(frozen=True)
class SuiteRunResult:
    """Aggregate score plus where the run's artifacts and reports live."""

    aggregate: AggregateScore
    output_dir: Path
    result_path: Path
    report_path: Path
    commands: tuple[tuple[str, ...], ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite": self.aggregate.suite_name,
            "label": self.aggregate.label,
            "generated_at": datetime.now(UTC).isoformat(),
            "harness_version": harness_version(),
            "commands": [list(command) for command in self.commands],
            "aggregate": self.aggregate.to_dict(),
        }


def _repeat_working_dir(output_dir: Path, repeat: int) -> Path:
    return output_dir / f"repeat-{repeat}"


def _score_repeat(
    *,
    suite: Suite,
    repeat: int,
    working_dir: Path,
    label: str,
    strix_version: str | None,
) -> RunScore:
    run_dir = _find_run_dir(working_dir)
    if run_dir is None:
        return score_findings(
            (),
            suite,
            label=label,
            repeat=repeat,
            run_name=f"missing-repeat-{repeat}",
            status="no_artifacts",
            completed=False,
            strix_version=strix_version,
        )
    # A run that exited cleanly but recorded a non-completed status is still
    # scored; its status is surfaced in the report rather than hidden.
    return score_run_dir(run_dir, suite, label=label, repeat=repeat, strix_version=strix_version)


def run_suite(
    suite: Suite,
    *,
    label: str = "",
    output_dir: str | Path | None = None,
    repeats: int | None = None,
    scan_mode: str | None = None,
    max_budget_usd: float | None = None,
    max_turns: int | None = None,
    strix_command: tuple[str, ...] | list[str] | None = None,
    env: dict[str, str] | None = None,
    timeout_seconds: float | None = None,
    dry_run: bool = False,
    extra_args: tuple[str, ...] | list[str] = (),
) -> SuiteRunResult:
    """Execute every repeat of *suite*, score each, and write the reports."""
    repeat_count = repeats if repeats is not None else suite.repeats
    if repeat_count < 1:
        msg = "repeats must be at least 1"
        raise RunnerError(msg)
    suite_label = label.strip() or datetime.now(UTC).strftime("run-%Y%m%d-%H%M%S")
    root = (
        Path(output_dir).expanduser()
        if output_dir is not None
        else (
            Path(__file__).resolve().parents[1] / "results" / _slug(suite.name) / _slug(suite_label)
        )
    )
    root = root.resolve()
    root.mkdir(parents=True, exist_ok=True)

    command = build_scan_command(
        suite,
        strix_command=strix_command,
        scan_mode=scan_mode,
        max_budget_usd=max_budget_usd,
        max_turns=max_turns,
        extra_args=extra_args,
    )
    effective_env = os.environ.copy()
    effective_env.update(dict(suite.env))
    if env:
        effective_env.update(env)
    version = harness_version()

    if dry_run:
        return SuiteRunResult(
            aggregate=aggregate_scores(()),
            output_dir=root,
            result_path=root / "results.json",
            report_path=root / "report.md",
            commands=(tuple(command),),
        )

    setup = suite.setup
    persistent_setup = setup if setup is not None and not setup.per_repeat else None
    started_setup: _SetupProcess | None = None
    if persistent_setup is not None:
        started_setup = _SetupProcess(persistent_setup, root / "setup.log")
        started_setup.start()

    runs: list[RunScore] = []
    commands: list[tuple[str, ...]] = []
    try:
        for index in range(1, repeat_count + 1):
            working_dir = _repeat_working_dir(root, index)
            working_dir.mkdir(parents=True, exist_ok=True)
            per_repeat_setup: _SetupProcess | None = None
            if setup is not None and setup.per_repeat:
                per_repeat_setup = _SetupProcess(setup, working_dir / "setup.log")
                per_repeat_setup.start()
            try:
                exit_code = _run_scan_command(
                    command,
                    cwd=working_dir,
                    env=effective_env,
                    timeout_seconds=timeout_seconds,
                    log_path=working_dir / "scan.log",
                )
                commands.append(tuple(command))
                score = _score_repeat(
                    suite=suite,
                    repeat=index,
                    working_dir=working_dir,
                    label=suite_label,
                    strix_version=version,
                )
                if exit_code not in ACCEPTED_EXIT_CODES:
                    score = _mark_failed(score, exit_code=exit_code)
                runs.append(score)
            finally:
                if per_repeat_setup is not None:
                    per_repeat_setup.stop()
    finally:
        if started_setup is not None:
            started_setup.stop()

    aggregate = aggregate_scores(runs)
    result = SuiteRunResult(
        aggregate=aggregate,
        output_dir=root,
        result_path=root / "results.json",
        report_path=root / "report.md",
        commands=tuple(commands),
    )
    result.result_path.write_text(
        json.dumps(result.to_dict(), indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    write_report(result.report_path, render_report(aggregate))
    return result


def _mark_failed(score: RunScore, *, exit_code: int) -> RunScore:
    return replace(score, status=f"exit-{exit_code}", completed=False)


def unused_port() -> int:
    """A currently-free localhost port, for suite setup commands to bind."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def require_suite(path: str | Path) -> Suite:
    """Load a suite or raise :class:`RunnerError` with its validation message."""
    try:
        return load_suite(path)
    except SuiteError as exc:
        raise RunnerError(str(exc)) from exc
