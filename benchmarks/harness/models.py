"""Suite manifests and the dataclasses the harness scores against."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


SUPPORTED_SCAN_MODES = frozenset({"quick", "standard", "deep"})
TARGET_KINDS = frozenset({"local_code", "web_app"})


class SuiteError(ValueError):
    """A suite manifest is missing, unreadable, or malformed."""


@dataclass(frozen=True)
class Target:
    """One target handed to ``strix --target``."""

    kind: str
    path: Path | None = None
    url: str | None = None

    def cli_value(self) -> str:
        if self.kind == "local_code":
            if self.path is None:
                msg = "local_code target is missing a path"
                raise SuiteError(msg)
            return str(self.path)
        if self.url is None:
            msg = "web_app target is missing a url"
            raise SuiteError(msg)
        return self.url


@dataclass(frozen=True)
class GroundTruth:
    """One planted or curated vulnerability the scan is expected to find.

    ``locations`` is an any-of list of endpoint paths, route names, or file
    paths. ``parameters`` is an any-of list of parameters that must also appear
    in the finding. Matching is phrase-based, never substring-based, so a
    short term such as ``rce`` cannot match "source".
    """

    id: str
    vuln_class: str
    description: str = ""
    locations: tuple[str, ...] = ()
    parameters: tuple[str, ...] = ()
    cwe: str | None = None
    file: str | None = None
    lines: tuple[int, int] | None = None
    aliases: tuple[str, ...] = ()

    def location_phrases(self) -> tuple[str, ...]:
        phrases = list(self.locations)
        if self.file and self.file not in phrases:
            phrases.append(self.file)
        return tuple(phrases)


@dataclass(frozen=True)
class SetupCommand:
    """A service the suite starts before scanning (black-box suites)."""

    command: tuple[str, ...]
    cwd: Path | None = None
    healthcheck_url: str | None = None
    startup_timeout_seconds: float = 30.0
    per_repeat: bool = False


@dataclass(frozen=True)
class Suite:
    name: str
    description: str
    targets: tuple[Target, ...]
    ground_truth: tuple[GroundTruth, ...]
    repeats: int = 3
    scan_mode: str = "deep"
    max_budget_usd: float | None = None
    max_turns: int | None = None
    instruction: str = ""
    skills: tuple[str, ...] = ()
    extra_args: tuple[str, ...] = ()
    env: tuple[tuple[str, str], ...] = ()
    setup: SetupCommand | None = None
    manifest_path: Path | None = None


def _require_str(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        msg = f"{field} must be a non-empty string"
        raise SuiteError(msg)
    return value.strip()


def _string_tuple(value: Any, *, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        msg = f"{field} must be a list of strings"
        raise SuiteError(msg)
    return tuple(item.strip() for item in value if item.strip())


def _parse_lines(value: Any, *, field: str) -> tuple[int, int] | None:
    if value is None:
        return None
    if (
        not isinstance(value, list)
        or len(value) != 2
        or not all(isinstance(item, int) and item >= 1 for item in value)
    ):
        msg = f"{field} must be a [start_line, end_line] pair of positive integers"
        raise SuiteError(msg)
    start, end = value
    if end < start:
        msg = f"{field} end_line must be >= start_line"
        raise SuiteError(msg)
    return start, end


def _resolve_path(base: Path, raw: str, *, field: str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = base / path
    try:
        return path.resolve()
    except OSError as exc:
        msg = f"{field} could not be resolved: {raw!r} ({exc})"
        raise SuiteError(msg) from exc


def _parse_ground_truth(item: Any, *, index: int) -> GroundTruth:
    if not isinstance(item, dict):
        msg = f"ground_truth[{index}] must be an object"
        raise SuiteError(msg)
    gt_id = _require_str(item.get("id"), field=f"ground_truth[{index}].id")
    vuln_class = _require_str(item.get("class"), field=f"ground_truth[{index}].class")
    lines = _parse_lines(item.get("lines"), field=f"ground_truth[{index}].lines")
    cwe = item.get("cwe")
    if cwe is not None and not isinstance(cwe, str):
        msg = f"ground_truth[{index}].cwe must be a string"
        raise SuiteError(msg)
    file_value = item.get("file")
    if file_value is not None and not isinstance(file_value, str):
        msg = f"ground_truth[{index}].file must be a string"
        raise SuiteError(msg)
    return GroundTruth(
        id=gt_id,
        vuln_class=vuln_class,
        description=str(item.get("description") or ""),
        locations=_string_tuple(item.get("locations"), field=f"ground_truth[{index}].locations"),
        parameters=_string_tuple(item.get("parameters"), field=f"ground_truth[{index}].parameters"),
        cwe=cwe.strip() if isinstance(cwe, str) and cwe.strip() else None,
        file=file_value.strip() if isinstance(file_value, str) and file_value.strip() else None,
        lines=lines,
        aliases=_string_tuple(item.get("aliases"), field=f"ground_truth[{index}].aliases"),
    )


def _parse_target(item: Any, *, base: Path, index: int) -> Target:
    if not isinstance(item, dict):
        msg = f"targets[{index}] must be an object"
        raise SuiteError(msg)
    kind = _require_str(item.get("kind"), field=f"targets[{index}].kind")
    if kind not in TARGET_KINDS:
        msg = f"targets[{index}].kind must be one of {sorted(TARGET_KINDS)}"
        raise SuiteError(msg)
    if kind == "local_code":
        raw_path = _require_str(item.get("path"), field=f"targets[{index}].path")
        path = _resolve_path(base, raw_path, field=f"targets[{index}].path")
        if not path.exists():
            msg = f"targets[{index}].path does not exist: {path}"
            raise SuiteError(msg)
        return Target(kind=kind, path=path)
    url = _require_str(item.get("url"), field=f"targets[{index}].url")
    return Target(kind=kind, url=url)


def _parse_setup(item: Any, *, base: Path) -> SetupCommand | None:
    if item is None:
        return None
    if not isinstance(item, dict):
        msg = "setup must be an object"
        raise SuiteError(msg)
    command = item.get("command")
    if (
        not isinstance(command, list)
        or not command
        or not all(isinstance(part, str) and part for part in command)
    ):
        msg = "setup.command must be a non-empty list of strings"
        raise SuiteError(msg)
    raw_cwd = item.get("cwd")
    cwd = None
    if raw_cwd is not None:
        cwd = _resolve_path(base, _require_str(raw_cwd, field="setup.cwd"), field="setup.cwd")
        if not cwd.is_dir():
            msg = f"setup.cwd is not a directory: {cwd}"
            raise SuiteError(msg)
    timeout = item.get("startup_timeout_seconds", 30.0)
    if not isinstance(timeout, int | float) or timeout <= 0:
        msg = "setup.startup_timeout_seconds must be a positive number"
        raise SuiteError(msg)
    healthcheck = item.get("healthcheck_url")
    if healthcheck is not None and not isinstance(healthcheck, str):
        msg = "setup.healthcheck_url must be a string"
        raise SuiteError(msg)
    per_repeat = item.get("per_repeat", False)
    if not isinstance(per_repeat, bool):
        msg = "setup.per_repeat must be a boolean"
        raise SuiteError(msg)
    return SetupCommand(
        command=tuple(command),
        cwd=cwd,
        healthcheck_url=healthcheck,
        startup_timeout_seconds=float(timeout),
        per_repeat=per_repeat,
    )


def _load_ground_truth(data: dict[str, Any], *, base: Path) -> list[Any]:
    inline = data.get("ground_truth")
    file_name = data.get("ground_truth_file")
    if inline is not None and file_name is not None:
        msg = "suite must use either ground_truth or ground_truth_file, not both"
        raise SuiteError(msg)
    if inline is not None:
        if not isinstance(inline, list):
            msg = "ground_truth must be a list"
            raise SuiteError(msg)
        return inline
    if file_name is None:
        msg = "suite is missing ground_truth or ground_truth_file"
        raise SuiteError(msg)
    path = _resolve_path(
        base, _require_str(file_name, field="ground_truth_file"), field="ground_truth_file"
    )
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        msg = f"ground_truth_file could not be read: {path} ({exc})"
        raise SuiteError(msg) from exc
    except json.JSONDecodeError as exc:
        msg = f"ground_truth_file is not valid JSON: {path} ({exc})"
        raise SuiteError(msg) from exc
    if isinstance(raw, dict):
        raw = raw.get("bugs")
    if not isinstance(raw, list):
        msg = f"ground_truth_file must contain a list (or an object with a 'bugs' list): {path}"
        raise SuiteError(msg)
    return raw


def _parse_suite_options(data: dict[str, Any]) -> dict[str, Any]:
    repeats = data.get("repeats", 3)
    if not isinstance(repeats, int) or isinstance(repeats, bool) or repeats < 1:
        msg = "repeats must be a positive integer"
        raise SuiteError(msg)
    scan_mode = str(data.get("scan_mode") or "deep")
    if scan_mode not in SUPPORTED_SCAN_MODES:
        msg = f"scan_mode must be one of {sorted(SUPPORTED_SCAN_MODES)}"
        raise SuiteError(msg)
    max_budget = data.get("max_budget_usd")
    if max_budget is not None and (
        not isinstance(max_budget, int | float) or isinstance(max_budget, bool) or max_budget <= 0
    ):
        msg = "max_budget_usd must be a positive number"
        raise SuiteError(msg)
    max_turns = data.get("max_turns")
    if max_turns is not None and (
        not isinstance(max_turns, int) or isinstance(max_turns, bool) or max_turns < 1
    ):
        msg = "max_turns must be a positive integer"
        raise SuiteError(msg)
    raw_env = data.get("env") or {}
    if not isinstance(raw_env, dict) or not all(
        isinstance(key, str) and key and isinstance(value, str) for key, value in raw_env.items()
    ):
        msg = "env must be an object mapping variable names to string values"
        raise SuiteError(msg)
    return {
        "repeats": repeats,
        "scan_mode": scan_mode,
        "max_budget_usd": float(max_budget) if max_budget is not None else None,
        "max_turns": max_turns,
        "env": tuple((key, value) for key, value in raw_env.items()),
    }


def load_suite(path: str | Path) -> Suite:
    """Load and validate a suite manifest."""
    manifest_path = Path(path).expanduser()
    try:
        manifest_path = manifest_path.resolve()
    except OSError as exc:
        msg = f"suite path could not be resolved: {path!r} ({exc})"
        raise SuiteError(msg) from exc
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        msg = f"suite could not be read: {manifest_path} ({exc})"
        raise SuiteError(msg) from exc
    except json.JSONDecodeError as exc:
        msg = f"suite is not valid JSON: {manifest_path} ({exc})"
        raise SuiteError(msg) from exc
    if not isinstance(data, dict):
        msg = "suite must be a JSON object"
        raise SuiteError(msg)

    base = manifest_path.parent
    name = _require_str(data.get("name"), field="name")
    description = str(data.get("description") or "")
    raw_targets = data.get("targets")
    if not isinstance(raw_targets, list) or not raw_targets:
        msg = "targets must be a non-empty list"
        raise SuiteError(msg)
    targets = tuple(
        _parse_target(item, base=base, index=index) for index, item in enumerate(raw_targets)
    )

    raw_gt = _load_ground_truth(data, base=base)
    ground_truth = tuple(
        _parse_ground_truth(item, index=index) for index, item in enumerate(raw_gt)
    )
    if not ground_truth:
        msg = "ground_truth must contain at least one bug"
        raise SuiteError(msg)
    ids = [gt.id for gt in ground_truth]
    if len(set(ids)) != len(ids):
        msg = "ground_truth ids must be unique"
        raise SuiteError(msg)

    options = _parse_suite_options(data)

    return Suite(
        name=name,
        description=description,
        targets=targets,
        ground_truth=ground_truth,
        instruction=str(data.get("instruction") or ""),
        skills=_string_tuple(data.get("skills"), field="skills"),
        extra_args=_string_tuple(data.get("extra_args"), field="extra_args"),
        setup=_parse_setup(data.get("setup"), base=base),
        manifest_path=manifest_path,
        **options,
    )
