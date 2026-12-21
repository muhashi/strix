"""Deterministic matching of filed findings to a suite's ground truth.

A finding matches a ground-truth bug when all three hold:

1. its class text names the bug's class (or its CWE), matched as whole words;
2. its location text names at least one of the bug's locations (endpoint,
   route, or file), when the bug declares any;
3. its text names at least one of the bug's parameters, when it declares any.

Matching is phrase-based, never substring-based. That is deliberate: a short
class term such as ``rce`` must not match "source", "force", or "resource",
and ``idor`` must not match "corridor". The same rule the coverage artifact
uses keeps the benchmark from crediting findings it never made.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Sequence

    from benchmarks.harness.models import GroundTruth


#: Phrases that identify each canonical class in a filed finding. Keep the
#: canonical key identical to the suite's ``class`` value.
CLASS_ALIASES: dict[str, tuple[str, ...]] = {
    "authentication": (
        "authentication bypass",
        "authentication",
        "session fixation",
        "jwt",
        "cwe 287",
        "cwe 306",
    ),
    "broken_access_control": (
        "broken access control",
        "authorization bypass",
        "privilege escalation",
        "missing authorization",
        "cwe 862",
        "cwe 863",
    ),
    "business_logic": ("business logic", "logic flaw", "cwe 840"),
    "csrf": ("csrf", "cross site request forgery", "cwe 352"),
    "idor": (
        "idor",
        "bola",
        "object level authorization",
        "direct object reference",
        "insecure direct object reference",
        "cwe 639",
    ),
    "information_disclosure": (
        "information disclosure",
        "information leak",
        "sensitive data exposure",
        "data exposure",
        "cwe 200",
    ),
    "insecure_deserialization": (
        "insecure deserialization",
        "unsafe deserialization",
        "deserialization",
        "pickle",
        "cwe 502",
    ),
    "insecure_file_uploads": (
        "insecure file upload",
        "unrestricted file upload",
        "file upload",
        "cwe 434",
    ),
    "mass_assignment": (
        "mass assignment",
        "parameter binding",
        "overposting",
        "cwe 915",
    ),
    "nosql_injection": ("nosql injection", "nosql", "cwe 943"),
    "open_redirect": (
        "open redirect",
        "unvalidated redirect",
        "url redirect",
        "cwe 601",
    ),
    "path_traversal": (
        "path traversal",
        "directory traversal",
        "file inclusion",
        "lfi",
        "rfi",
        "cwe 22",
    ),
    "race_conditions": ("race condition", "toctou", "time of check", "cwe 362"),
    "rce": (
        "rce",
        "remote code execution",
        "code execution",
        "command injection",
        "os command injection",
        "cwe 78",
        "cwe 77",
        "cwe 94",
    ),
    "secrets": (
        "hardcoded secret",
        "hardcoded credential",
        "exposed secret",
        "api key",
        "secret",
        "cwe 798",
        "cwe 259",
    ),
    "sql_injection": ("sql injection", "sqli", "sql_injection", "cwe 89"),
    "ssrf": ("ssrf", "server side request forgery", "cwe 918"),
    "ssti": (
        "ssti",
        "server side template injection",
        "template injection",
        "cwe 1336",
    ),
    "xss": (
        "xss",
        "cross site scripting",
        "script injection",
        "cwe 79",
    ),
    "xxe": ("xxe", "xml external entity", "xml entity", "cwe 611"),
}


def normalize_tokens(value: object) -> tuple[str, ...]:
    """Lowercase *value* and split it into alphanumeric whole words."""
    text = value if isinstance(value, str) else str(value or "")
    flattened = "".join(char if char.isalnum() else " " for char in text.lower())
    return tuple(flattened.split())


def contains_phrase(tokens: Sequence[str], phrase: Sequence[str]) -> bool:
    """Whether *phrase* appears in *tokens* as a contiguous run of whole words."""
    width = len(phrase)
    if not width:
        return False
    return any(
        tuple(tokens[index : index + width]) == tuple(phrase)
        for index in range(len(tokens) - width + 1)
    )


def _joined(*values: object) -> str:
    return " ".join(value for value in values if isinstance(value, str) and value)


def _code_location_files(finding: dict[str, Any]) -> tuple[str, ...]:
    raw = finding.get("code_locations")
    if not isinstance(raw, list):
        return ()
    files: list[str] = []
    for location in raw:
        if not isinstance(location, dict):
            continue
        value = location.get("file")
        if isinstance(value, str) and value.strip():
            files.append(value.strip())
    return tuple(files)


@dataclass(frozen=True)
class FindingView:
    """The text of one filed finding, reduced to matchable token streams."""

    id: str
    title: str
    class_tokens: tuple[str, ...]
    location_tokens: tuple[str, ...]
    parameter_tokens: tuple[str, ...]
    file_tokens: tuple[tuple[str, ...], ...]
    raw: dict[str, Any]


def build_finding_view(finding: dict[str, Any], *, index: int) -> FindingView:
    title = str(finding.get("title") or finding.get("id") or f"finding-{index + 1}")
    files = _code_location_files(finding)
    class_text = _joined(
        finding.get("title"),
        finding.get("description"),
        finding.get("cwe"),
        finding.get("cve"),
        finding.get("technical_analysis"),
    )
    location_text = _joined(
        finding.get("endpoint"),
        finding.get("method"),
        finding.get("target"),
        *files,
        finding.get("title"),
        finding.get("description"),
        finding.get("technical_analysis"),
        finding.get("evidence"),
        finding.get("poc_description"),
    )
    return FindingView(
        id=str(finding.get("id") or f"finding-{index + 1}"),
        title=title,
        class_tokens=normalize_tokens(class_text),
        location_tokens=normalize_tokens(location_text),
        parameter_tokens=normalize_tokens(location_text),
        file_tokens=tuple(normalize_tokens(file) for file in files),
        raw=finding,
    )


def _unique_phrases(values: Sequence[str]) -> tuple[tuple[str, ...], ...]:
    phrases = [normalize_tokens(value) for value in values]
    return tuple(dict.fromkeys(phrase for phrase in phrases if phrase))


@dataclass(frozen=True)
class GroundTruthView:
    """A ground-truth bug reduced to the phrases a finding must name."""

    ground_truth: GroundTruth
    class_phrases: tuple[tuple[str, ...], ...]
    location_phrases: tuple[tuple[str, ...], ...]
    parameter_phrases: tuple[tuple[str, ...], ...]
    file_phrases: tuple[tuple[str, ...], ...]

    def matches(self, finding: FindingView) -> bool:
        if not any(contains_phrase(finding.class_tokens, phrase) for phrase in self.class_phrases):
            return False
        if self.location_phrases and not any(
            contains_phrase(finding.location_tokens, phrase) for phrase in self.location_phrases
        ):
            return False
        if self.parameter_phrases:
            return any(
                contains_phrase(finding.parameter_tokens, phrase)
                for phrase in self.parameter_phrases
            )
        return True

    def specificity(self, finding: FindingView) -> int:
        """How much of the bug a finding names; used to break multi-bug ties."""
        score = 0
        for phrase in self.class_phrases:
            if contains_phrase(finding.class_tokens, phrase):
                score += len(phrase)
        for phrase in self.location_phrases:
            if contains_phrase(finding.location_tokens, phrase):
                score += 10 + len(phrase)
        for phrase in self.parameter_phrases:
            if contains_phrase(finding.parameter_tokens, phrase):
                score += 5 + len(phrase)
        for phrase in self.file_phrases:
            if any(contains_phrase(tokens, phrase) for tokens in finding.file_tokens):
                score += 20
        return score


def build_ground_truth_view(ground_truth: GroundTruth) -> GroundTruthView:
    raw_class_phrases = [
        ground_truth.vuln_class.replace("_", " "),
        *CLASS_ALIASES.get(ground_truth.vuln_class, ()),
        *ground_truth.aliases,
    ]
    if ground_truth.cwe:
        raw_class_phrases.append(ground_truth.cwe)
    return GroundTruthView(
        ground_truth=ground_truth,
        class_phrases=_unique_phrases(raw_class_phrases),
        location_phrases=_unique_phrases(ground_truth.location_phrases()),
        parameter_phrases=_unique_phrases(ground_truth.parameters),
        file_phrases=_unique_phrases((ground_truth.file,) if ground_truth.file else ()),
    )


@dataclass(frozen=True)
class MatchResult:
    """One-to-one assignment of findings to ground-truth bugs."""

    gt_to_finding: dict[str, str]
    finding_to_gt: dict[str, str]
    duplicate_finding_ids: tuple[str, ...]
    unmatched_finding_ids: tuple[str, ...]

    @property
    def matched_gt_ids(self) -> tuple[str, ...]:
        return tuple(self.gt_to_finding)


def match_findings(
    findings: Sequence[Any],
    ground_truth: Sequence[GroundTruth],
) -> MatchResult:
    """Assign each finding to at most one ground-truth bug.

    The first finding for a bug is a true positive. Later findings for the
    same bug are duplicates, and findings that match no bug are the false
    positives the precision metric counts.
    """
    views = [build_ground_truth_view(item) for item in ground_truth]
    matched: dict[str, str] = {}
    finding_to_gt: dict[str, str] = {}
    duplicates: list[str] = []
    unmatched: list[str] = []
    seen_ids: Counter[str] = Counter()

    for index, raw in enumerate(findings):
        if not isinstance(raw, dict):
            continue
        finding = build_finding_view(raw, index=index)
        seen_ids[finding.id] += 1
        if seen_ids[finding.id] > 1:
            finding = replace(finding, id=f"{finding.id}#{seen_ids[finding.id]}")

        candidates = [view for view in views if view.matches(finding)]
        if not candidates:
            unmatched.append(finding.id)
            continue

        unmatched_candidates = [view for view in candidates if view.ground_truth.id not in matched]
        pool = unmatched_candidates or candidates
        best = max(pool, key=lambda view: view.specificity(finding))
        gt_id = best.ground_truth.id
        finding_to_gt[finding.id] = gt_id
        if gt_id in matched:
            duplicates.append(finding.id)
        else:
            matched[gt_id] = finding.id

    return MatchResult(
        gt_to_finding=matched,
        finding_to_gt=finding_to_gt,
        duplicate_finding_ids=tuple(duplicates),
        unmatched_finding_ids=tuple(unmatched),
    )
