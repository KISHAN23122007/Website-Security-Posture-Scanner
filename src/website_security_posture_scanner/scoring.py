"""Provisional website posture scoring engine separated from CVSS v4.0."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    Severity,
)

PROVISIONAL_SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 0,
}


class PostureLabel(StrEnum):
    """Provisional human-readable website configuration posture band labels."""

    STRONG = "Strong"
    GOOD = "Good"
    NEEDS_IMPROVEMENT = "Needs improvement"
    POOR = "Poor"
    CRITICAL_POSTURE = "Critical posture"
    UNSCORED = "Unscored"


@dataclass(frozen=True, slots=True)
class PostureScoreSummary:
    """Reproducible posture score summary computed strictly from completed check results.

    ``score`` is populated (``0..100``) **only** when every requested check completed
    without errors, skips, or incomplete coverage. Otherwise ``score`` is ``None``
    and ``label`` is :attr:`PostureLabel.UNSCORED` so partial or failed scans never
    appear clean. ``provisional_eligible_score`` preserves the weighted deduction score
    across completed checks for in-memory diagnostics only.
    """

    score: int | None
    provisional_eligible_score: int | None
    label: PostureLabel
    provisional_eligible_label: PostureLabel
    total_requested_checks: int
    completed_check_ids: tuple[str, ...]
    incomplete_check_ids: tuple[str, ...]
    deduplicated_finding_count: int
    critical_finding_count: int
    has_critical_findings: bool
    total_deduction: int
    is_complete_coverage: bool


def label_for_score(score: int | None) -> PostureLabel:
    """Return the provisional posture band label for an integer score or ``None``."""
    if score is None:
        return PostureLabel.UNSCORED
    if score >= 90:
        return PostureLabel.STRONG
    if score >= 75:
        return PostureLabel.GOOD
    if score >= 60:
        return PostureLabel.NEEDS_IMPROVEMENT
    if score >= 40:
        return PostureLabel.POOR
    return PostureLabel.CRITICAL_POSTURE


def is_check_eligible_for_scoring(result: CheckResult) -> bool:
    """Return True strictly for complete PASSED or FINDING check results."""
    return result.is_complete and result.status in (
        CheckStatus.PASSED,
        CheckStatus.FINDING,
    )


def compute_posture_score(
    check_results: Sequence[CheckResult],
    *,
    expected_check_ids: Sequence[str] | None = None,
) -> PostureScoreSummary:
    """Compute provisional posture score strictly from eligible completed check results.

    Args:
        check_results: Check results produced for a single scan execution.
        expected_check_ids: Optional ordered sequence of requested check IDs. When
            provided, any missing or non-completed expected check marks overall scan
            coverage incomplete and yields ``score=None``.

    Returns:
        A :class:`PostureScoreSummary` with deduplicated finding counts and weights.
    """
    results_by_id: dict[str, CheckResult] = {}
    for result in check_results:
        if result.check_id in results_by_id:
            raise ValueError(
                f"Duplicate CheckResult check_id in scoring input: {result.check_id!r}."
            )
        results_by_id[result.check_id] = result

    if expected_check_ids is not None:
        ordered_expected = tuple(dict.fromkeys(expected_check_ids))
        if len(ordered_expected) != len(expected_check_ids):
            raise ValueError("expected_check_ids must not contain duplicates.")
        if not ordered_expected:
            raise ValueError("expected_check_ids must not be empty.")
        unexpected = set(results_by_id) - set(ordered_expected)
        if unexpected:
            raise ValueError(
                f"Unexpected check_ids not in expected_check_ids: {sorted(unexpected)!r}."
            )
    else:
        ordered_expected = tuple(results_by_id.keys())

    completed_ids: list[str] = []
    incomplete_ids: list[str] = []
    dedup_findings: dict[str, FindingObservation] = {}

    for check_id in ordered_expected:
        result = results_by_id.get(check_id)
        if result is None or not is_check_eligible_for_scoring(result):
            incomplete_ids.append(check_id)
            continue
        completed_ids.append(check_id)
        for finding in result.findings:
            if finding.fingerprint_key not in dedup_findings:
                dedup_findings[finding.fingerprint_key] = finding

    total_deduction = sum(
        PROVISIONAL_SEVERITY_WEIGHTS[finding.severity]
        for finding in dedup_findings.values()
    )
    critical_count = sum(
        1
        for finding in dedup_findings.values()
        if finding.severity == Severity.CRITICAL
    )

    if completed_ids:
        eligible_score: int | None = max(0, 100 - total_deduction)
    else:
        eligible_score = None

    is_complete_coverage = bool(ordered_expected) and not incomplete_ids
    final_score = eligible_score if is_complete_coverage else None

    return PostureScoreSummary(
        score=final_score,
        provisional_eligible_score=eligible_score,
        label=label_for_score(final_score),
        provisional_eligible_label=label_for_score(eligible_score),
        total_requested_checks=len(ordered_expected),
        completed_check_ids=tuple(completed_ids),
        incomplete_check_ids=tuple(incomplete_ids),
        deduplicated_finding_count=len(dedup_findings),
        critical_finding_count=critical_count,
        has_critical_findings=critical_count > 0,
        total_deduction=total_deduction,
        is_complete_coverage=is_complete_coverage,
    )
