"""Unit tests for provisional website posture scoring separated from CVSS v4.0."""

from __future__ import annotations

import pytest

from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.scoring import (
    PROVISIONAL_SEVERITY_WEIGHTS,
    PostureLabel,
    compute_posture_score,
    is_check_eligible_for_scoring,
    label_for_score,
)


def _finding(
    *,
    check_id: str = "security_headers",
    rule_id: str = "headers.csp.missing",
    severity: Severity = Severity.MEDIUM,
    origin: str = "https://example.com",
) -> FindingObservation:
    return FindingObservation(
        check_id=check_id,
        rule_id=rule_id,
        fingerprint_key=f"{check_id}:{rule_id}:{origin}",
        title=f"Finding {rule_id}",
        severity=severity,
        condition=ObservationStatus.MISSING,
        affected_resource=origin,
        summary="Controlled configuration posture observation.",
        evidence={"header": "Content-Security-Policy"},
        remediation=RemediationGuidance(summary="Configure header properly."),
    )


def _passed(check_id: str) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.PASSED,
        target_origin="https://example.com",
        assessed_controls={},
        is_complete=True,
        findings=(),
    )


def _finding_result(
    check_id: str,
    *findings: FindingObservation,
    is_complete: bool = True,
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.FINDING,
        target_origin="https://example.com",
        assessed_controls={},
        is_complete=is_complete,
        findings=findings,
        error_code=None if is_complete else "partial_coverage",
        error_message=None if is_complete else "Check coverage incomplete.",
    )


def _error_result(check_id: str) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.ERROR,
        target_origin="https://example.com",
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="timeout_error",
        error_message="Timed out.",
    )


def _skipped_result(check_id: str) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.SKIPPED,
        target_origin="https://example.com",
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="check_skipped",
        error_message="Skipped.",
    )


class TestProvisionalPostureScoring:
    """Tests for severity weights, bands, deduplication, and incomplete coverage."""

    def test_severity_weights_and_hardened_full_score(self) -> None:
        assert PROVISIONAL_SEVERITY_WEIGHTS == {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFORMATIONAL: 0,
        }
        summary = compute_posture_score(
            [_passed("security_headers"), _passed("tls"), _passed("certificate")],
            expected_check_ids=("security_headers", "tls", "certificate"),
        )
        assert summary.score == 100
        assert summary.provisional_eligible_score == 100
        assert summary.label == PostureLabel.STRONG
        assert summary.is_complete_coverage is True
        assert summary.deduplicated_finding_count == 0
        assert summary.critical_finding_count == 0
        assert summary.has_critical_findings is False
        assert summary.total_deduction == 0

    @pytest.mark.parametrize(
        ("score", "expected_label"),
        [
            (None, PostureLabel.UNSCORED),
            (100, PostureLabel.STRONG),
            (90, PostureLabel.STRONG),
            (89, PostureLabel.GOOD),
            (75, PostureLabel.GOOD),
            (74, PostureLabel.NEEDS_IMPROVEMENT),
            (60, PostureLabel.NEEDS_IMPROVEMENT),
            (59, PostureLabel.POOR),
            (40, PostureLabel.POOR),
            (39, PostureLabel.CRITICAL_POSTURE),
            (0, PostureLabel.CRITICAL_POSTURE),
        ],
    )
    def test_label_band_boundaries(
        self, score: int | None, expected_label: PostureLabel
    ) -> None:
        assert label_for_score(score) == expected_label

    def test_all_severity_deductions_critical_flag_and_zero_floor(self) -> None:
        findings = (
            _finding(rule_id="r.crit", severity=Severity.CRITICAL),
            _finding(rule_id="r.high", severity=Severity.HIGH),
            _finding(rule_id="r.med", severity=Severity.MEDIUM),
            _finding(rule_id="r.low", severity=Severity.LOW),
            _finding(rule_id="r.info", severity=Severity.INFORMATIONAL),
        )
        # 25 + 15 + 8 + 3 + 0 = 51 deduction -> 49 (Poor)
        summary = compute_posture_score(
            [_finding_result("security_headers", *findings)],
            expected_check_ids=("security_headers",),
        )
        assert summary.total_deduction == 51
        assert summary.score == 49
        assert summary.label == PostureLabel.POOR
        assert summary.critical_finding_count == 1
        assert summary.has_critical_findings is True

        # Deduplication by fingerprint_key: duplicate finding within findings tuple counts once.
        dup_summary = compute_posture_score(
            [_finding_result("security_headers", findings[0], findings[0])],
            expected_check_ids=("security_headers",),
        )
        assert dup_summary.deduplicated_finding_count == 1
        assert dup_summary.total_deduction == 25
        assert dup_summary.score == 75
        assert dup_summary.label == PostureLabel.GOOD
        assert dup_summary.has_critical_findings is True

        # Floor clamping at 0 when total deductions exceed 100.
        many_crit = tuple(
            _finding(rule_id=f"r.crit.{i}", severity=Severity.CRITICAL) for i in range(5)
        )
        floored = compute_posture_score(
            [_finding_result("security_headers", *many_crit)],
            expected_check_ids=("security_headers",),
        )
        assert floored.total_deduction == 125
        assert floored.score == 0
        assert floored.label == PostureLabel.CRITICAL_POSTURE

    def test_incomplete_error_skipped_and_missing_checks_prevent_numeric_persisted_score(
        self,
    ) -> None:
        assert is_check_eligible_for_scoring(_passed("security_headers")) is True
        assert (
            is_check_eligible_for_scoring(
                _finding_result("tls", _finding(check_id="tls", rule_id="tls.weak"))
            )
            is True
        )
        assert (
            is_check_eligible_for_scoring(
                _finding_result(
                    "tls", _finding(check_id="tls", rule_id="tls.weak"), is_complete=False
                )
            )
            is False
        )
        assert is_check_eligible_for_scoring(_error_result("tls")) is False
        assert is_check_eligible_for_scoring(_skipped_result("certificate")) is False

        # One complete check + one error check -> score=None, Unscored, provisional_eligible_score=100.
        partial_clean = compute_posture_score(
            [_passed("security_headers"), _error_result("tls")],
            expected_check_ids=("security_headers", "tls", "certificate"),
        )
        assert partial_clean.score is None
        assert partial_clean.label == PostureLabel.UNSCORED
        assert partial_clean.provisional_eligible_score == 100
        assert partial_clean.provisional_eligible_label == PostureLabel.STRONG
        assert partial_clean.is_complete_coverage is False
        assert partial_clean.completed_check_ids == ("security_headers",)
        assert partial_clean.incomplete_check_ids == ("tls", "certificate")

        # Incomplete FINDING check does NOT contribute findings to provisional_eligible_score either.
        partial_with_incomplete_finding = compute_posture_score(
            [
                _passed("security_headers"),
                _finding_result(
                    "tls",
                    _finding(check_id="tls", rule_id="tls.weak", severity=Severity.HIGH),
                    is_complete=False,
                ),
            ],
            expected_check_ids=("security_headers", "tls"),
        )
        assert partial_with_incomplete_finding.score is None
        assert partial_with_incomplete_finding.provisional_eligible_score == 100
        assert partial_with_incomplete_finding.deduplicated_finding_count == 0

        # Zero completed checks -> both score and provisional_eligible_score are None.
        all_failed = compute_posture_score(
            [_error_result("security_headers"), _skipped_result("tls")],
            expected_check_ids=("security_headers", "tls"),
        )
        assert all_failed.score is None
        assert all_failed.provisional_eligible_score is None
        assert all_failed.label == PostureLabel.UNSCORED

    def test_invalid_inputs_rejected(self) -> None:
        with pytest.raises(ValueError, match="Duplicate"):
            compute_posture_score([_passed("tls"), _passed("tls")])
        with pytest.raises(ValueError, match="empty"):
            compute_posture_score([], expected_check_ids=())
        with pytest.raises(ValueError, match="Unexpected"):
            compute_posture_score([_passed("tls")], expected_check_ids=("security_headers",))
