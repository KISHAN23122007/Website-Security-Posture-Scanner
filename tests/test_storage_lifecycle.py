"""End-to-end persistence lifecycle, policy-boundary, and concurrency tests for Group 3."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
import pathlib
import socket
import sqlite3

import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError

from website_security_posture_scanner.checks import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.storage import (
    PersistenceValidationError,
    create_sqlite_engine,
    init_db,
)
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    EntityNotFoundError,
    InvalidStateTransitionError,
    RepositoryError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)

_T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)


def _step(seconds: int) -> datetime:
    return _T0 + timedelta(seconds=seconds)


def _setup_memory(
    *, trusted_labs: tuple[str, ...] = ("http://127.0.0.1:8080",)
) -> tuple[Engine, ScannerPolicyConfig, SiteRepository, ScanRepository]:
    engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=trusted_labs)
    return engine, policy, SiteRepository(engine, policy), ScanRepository(engine, policy)


def _hsts_finding(origin: str = "https://example.com") -> FindingObservation:
    rule_id = "headers.hsts.missing"
    return FindingObservation(
        check_id="security_headers",
        rule_id=rule_id,
        title="Missing Strict-Transport-Security header",
        severity=Severity.MEDIUM,
        condition=ObservationStatus.MISSING,
        affected_resource=origin,
        fingerprint_key=f"security_headers:{rule_id}:{origin}",
        summary="Strict-Transport-Security header was absent.",
        evidence={"header": "Strict-Transport-Security", "scheme": "https"},
        remediation=RemediationGuidance(summary="Configure Strict-Transport-Security."),
    )


def _csp_finding(origin: str = "https://example.com") -> FindingObservation:
    rule_id = "headers.csp.missing"
    return FindingObservation(
        check_id="security_headers",
        rule_id=rule_id,
        title="Missing Content-Security-Policy header",
        severity=Severity.HIGH,
        condition=ObservationStatus.MISSING,
        affected_resource=origin,
        fingerprint_key=f"security_headers:{rule_id}:{origin}",
        summary="Content-Security-Policy header was absent.",
        evidence={"header": "Content-Security-Policy", "report_only_present": False},
        remediation=RemediationGuidance(summary="Configure Content-Security-Policy."),
    )


def _hdr_pass(origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id="security_headers",
        status=CheckStatus.PASSED,
        target_origin=origin,
        assessed_controls={"hsts": ObservationStatus.PASS, "csp": ObservationStatus.PASS},
        is_complete=True,
        findings=(),
    )


def _hdr_finding(
    *findings: FindingObservation,
    origin: str = "https://example.com",
    is_complete: bool = True,
) -> CheckResult:
    return CheckResult(
        check_id="security_headers",
        status=CheckStatus.FINDING,
        target_origin=origin,
        assessed_controls={"hsts": ObservationStatus.MISSING},
        is_complete=is_complete,
        findings=findings,
        error_code=None if is_complete else "headers_incomplete",
        error_message=None if is_complete else "Partial header evaluation.",
    )


def _hdr_error(origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id="security_headers",
        status=CheckStatus.ERROR,
        target_origin=origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="timeout_error",
        error_message="Header check timed out cleanly.",
    )


def _hdr_skipped(origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id="security_headers",
        status=CheckStatus.SKIPPED,
        target_origin=origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="check_skipped",
        error_message="Check was skipped.",
    )


def _tls_pass(origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id="tls",
        status=CheckStatus.PASSED,
        target_origin=origin,
        assessed_controls={"tls_protocols": ObservationStatus.PASS},
        is_complete=True,
        findings=(),
    )


def _tls_error(origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id="tls",
        status=CheckStatus.ERROR,
        target_origin=origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="tls_handshake_error",
        error_message="TLS handshake failed cleanly.",
    )


def _tls_skipped(origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id="tls",
        status=CheckStatus.SKIPPED,
        target_origin=origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="check_skipped",
        error_message="TLS check skipped.",
    )


class TestSiteRegistrationVerificationAndLocalLabBoundaries:
    """Tests for site lifecycle, verification resets, and ScannerPolicyConfig boundaries."""

    def test_external_site_verification_soft_delete_and_reactivation_resets_verification(
        self,
    ) -> None:
        _, _, sites, scans = _setup_memory()
        site = sites.register_site(
            name="Prod App", target_url="https://Example.COM/app", now=_step(1)
        )
        assert site.normalized_origin == "https://example.com"
        assert site.target_path == "/app"
        assert site.verification_status == "unverified"
        assert site.verification_method == "none"
        assert site.verified_at is None
        assert site.is_local_lab is False

        with pytest.raises(AuthorizationPolicyError, match="unverified"):
            scans.enqueue_scan(site_id=site.id, requested_checks=("security_headers",), now=_step(2))

        with pytest.raises(AuthorizationPolicyError, match="local_lab"):
            sites.set_verification_status(
                site.id, status="verified", method="local_lab", now=_step(2)
            )

        verified = sites.set_verification_status(
            site.id, status="verified", method="dns_txt", now=_step(3)
        )
        assert verified.verification_status == "verified"
        assert verified.verification_method == "dns_txt"
        assert verified.verified_at == _step(3)

        scan1 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers",), now=_step(4)
        )
        scans.start_scan(scan1.id, now=_step(5))
        scans.finalize_scan(scan1.id, [_hdr_pass()], posture_score=100, now=_step(6))

        deleted = sites.soft_delete_site(site.id, now=_step(7))
        assert deleted.is_active is False
        assert deleted.deleted_at == _step(7)
        assert deleted.verification_status == "unverified"
        assert deleted.verification_method == "none"
        assert deleted.verified_at is None
        assert [s.id for s in sites.list_sites()] == []
        assert [s.id for s in sites.list_sites(include_inactive=True)] == [site.id]

        with pytest.raises(AuthorizationPolicyError, match="soft-deleted"):
            scans.enqueue_scan(site_id=site.id, requested_checks=("security_headers",), now=_step(8))

        reactivated = sites.reactivate_site(site.id, now=_step(9))
        assert reactivated.is_active is True
        assert reactivated.deleted_at is None
        assert reactivated.verification_status == "unverified"
        assert reactivated.verification_method == "none"
        assert reactivated.verified_at is None

        # Cannot scan reactivated external site without fresh verification.
        with pytest.raises(AuthorizationPolicyError, match="unverified"):
            scans.enqueue_scan(site_id=site.id, requested_checks=("security_headers",), now=_step(10))

        # Re-registering after soft-delete also keeps verification reset.
        sites.set_verification_status(
            site.id, status="verified", method="file_token", now=_step(11)
        )
        sites.soft_delete_site(site.id, now=_step(12))
        reregistered = sites.register_site(
            name="Prod App v2", target_url="https://example.com/v2", now=_step(13)
        )
        assert reregistered.verification_status == "unverified"
        assert reregistered.target_path == "/v2"
        assert scans.get_scan(scan1.id).status == "completed"

    def test_trusted_local_lab_authorization_rejects_db_flag_spoofing_and_untrusted_origins(
        self,
    ) -> None:
        # ScannerPolicyConfig itself refuses public origins or metadata IPs.
        with pytest.raises(AuthorizationPolicyError):
            ScannerPolicyConfig(trusted_local_lab_origins=("https://example.com",))
        with pytest.raises(AuthorizationPolicyError):
            ScannerPolicyConfig(trusted_local_lab_origins=("http://169.254.169.254",))

        engine, _, sites, scans = _setup_memory(trusted_labs=("http://127.0.0.1:8080",))

        # Reject registering untrusted local-lab origin.
        with pytest.raises(AuthorizationPolicyError, match="trusted_local_lab_origins"):
            sites.register_site(
                name="Evil Lab",
                target_url="http://127.0.0.1:9999",
                request_local_lab=True,
                now=_step(1),
            )
        # Reject local IP when request_local_lab=False.
        with pytest.raises(AuthorizationPolicyError):
            sites.register_site(
                name="Sneaky Local",
                target_url="http://127.0.0.1:8080",
                request_local_lab=False,
                now=_step(1),
            )

        lab = sites.register_site(
            name="Local Lab",
            target_url="http://127.0.0.1:8080/lab",
            request_local_lab=True,
            now=_step(2),
        )
        assert lab.is_local_lab is True
        assert lab.verification_status == "verified"
        assert sites.resolve_scan_target(lab.id).is_local_lab is True

        # If server starts later WITHOUT 127.0.0.1:8080 in trusted policy, DB flag grants ZERO access.
        restricted_policy = ScannerPolicyConfig(trusted_local_lab_origins=())
        restricted_sites = SiteRepository(engine, restricted_policy)
        restricted_scans = ScanRepository(engine, restricted_policy)

        with pytest.raises(AuthorizationPolicyError, match="ScannerPolicyConfig"):
            restricted_sites.resolve_scan_target(lab.id)
        with pytest.raises(AuthorizationPolicyError, match="ScannerPolicyConfig"):
            restricted_scans.enqueue_scan(
                site_id=lab.id, requested_checks=("security_headers",), now=_step(3)
            )

        # Even if a queued scan existed before policy changed, start_scan re-checks policy and blocks it.
        queued_lab_scan = scans.enqueue_scan(
            site_id=lab.id, requested_checks=("security_headers",), now=_step(4)
        )
        with pytest.raises(AuthorizationPolicyError, match="ScannerPolicyConfig"):
            restricted_scans.start_scan(queued_lab_scan.id, now=_step(5))

        # Direct SQL injection of a spoofed local-lab site cannot authorize scan execution.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO sites ("
                    "name, normalized_origin, target_path, scheme, hostname, port, "
                    "is_local_lab, verification_status, verification_method, verified_at, "
                    "is_active, deleted_at, created_at, updated_at"
                    ") VALUES ("
                    "'Tampered', 'http://192.168.1.50', '/', 'http', '192.168.1.50', 80, "
                    "1, 'verified', 'local_lab', '2026-12-01T12:00:00.000000Z', "
                    "1, NULL, '2026-12-01T12:00:00.000000Z', '2026-12-01T12:00:00.000000Z'"
                    ")"
                )
            )
            tampered_id = int(
                conn.execute(
                    text("SELECT id FROM sites WHERE normalized_origin = 'http://192.168.1.50'")
                ).scalar_one()
            )
        with pytest.raises(AuthorizationPolicyError, match="ScannerPolicyConfig"):
            sites.resolve_scan_target(tampered_id)
        with pytest.raises(AuthorizationPolicyError, match="ScannerPolicyConfig"):
            scans.enqueue_scan(
                site_id=tampered_id, requested_checks=("security_headers",), now=_step(6)
            )


class TestScanStateMachineAbortMatrixAndCatalogDeactivation:
    """Tests for catalog deactivation boundaries, abort_reason matrix, and scan guards."""

    def test_deactivation_before_and_after_start(self) -> None:
        engine, _, sites, scans = _setup_memory()
        site = sites.register_site(name="Site", target_url="https://example.com", now=_step(1))
        sites.set_verification_status(
            site.id, status="verified", method="dns_txt", now=_step(2)
        )

        # Two queued scans requesting tls + security_headers.
        started_scan = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(3)
        )
        still_queued = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(4)
        )
        scans.start_scan(started_scan.id, now=_step(5))

        # Deactivate 'tls' in catalog while started_scan is running and still_queued is queued.
        with engine.begin() as conn:
            conn.execute(text("UPDATE check_catalog SET is_active = 0 WHERE check_id = 'tls'"))

        # 1. New scan creation with deactivated check is rejected.
        with pytest.raises(InvalidStateTransitionError, match="inactive"):
            scans.enqueue_scan(site_id=site.id, requested_checks=("tls",), now=_step(6))

        # 2. Queued scan containing deactivated check transitions to aborted(policy_disabled) on start.
        aborted_view, target = scans.start_scan(still_queued.id, now=_step(7))
        assert target is None
        assert aborted_view.status == "aborted"
        assert aborted_view.abort_reason == "policy_disabled"
        assert aborted_view.started_at is None
        assert aborted_view.finished_at == _step(7)

        # Direct SQL attempt to force deactivated queued scan to running also fails.
        with engine.begin() as conn:
            conn.execute(text("UPDATE check_catalog SET is_active = 1 WHERE check_id = 'tls'"))
        s3 = scans.enqueue_scan(site_id=site.id, requested_checks=("tls",), now=_step(8))
        with engine.begin() as conn:
            conn.execute(text("UPDATE check_catalog SET is_active = 0 WHERE check_id = 'tls'"))
        with pytest.raises(IntegrityError, match="inactive check_id"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'running', "
                        "started_at = '2026-12-01T12:00:09.000000Z' WHERE id = :id"
                    ),
                    {"id": s3.id},
                )

        # 3. Already-running scan retains its snapshot and completes cleanly with 'tls' result.
        completed = scans.finalize_scan(
            started_scan.id,
            [_hdr_pass(), _tls_pass()],
            posture_score=100,
            now=_step(9),
        )
        assert completed.status == "completed"
        assert completed.completed_checks_count == 2
        assert [cr.check_id for cr in scans.list_check_results(started_scan.id)] == [
            "security_headers",
            "tls",
        ]

    def test_all_five_abort_reasons_and_fail_paths(self) -> None:
        _, _, sites, scans = _setup_memory()
        site1 = sites.register_site(name="S1", target_url="https://one.example", now=_step(1))
        site2 = sites.register_site(name="S2", target_url="https://two.example", now=_step(1))
        sites.set_verification_status(site1.id, status="verified", method="dns_txt", now=_step(2))
        sites.set_verification_status(site2.id, status="verified", method="dns_txt", now=_step(2))

        # 1. user_cancelled (queued and running with partial check result preserved)
        q_cancel = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("security_headers", "tls"), now=_step(3)
        )
        assert scans.cancel_scan(q_cancel.id, now=_step(4)).abort_reason == "user_cancelled"

        r_cancel = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("security_headers", "tls"), now=_step(5)
        )
        scans.start_scan(r_cancel.id, now=_step(6))
        scans.record_check_result(r_cancel.id, _hdr_pass("https://one.example"), executed_at=_step(7))
        cancelled = scans.cancel_scan(r_cancel.id, now=_step(8))
        assert cancelled.status == "aborted"
        assert cancelled.abort_reason == "user_cancelled"
        assert cancelled.completed_checks_count == 1
        assert cancelled.error_code is None

        # 2. all_checks_skipped
        all_skip = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("security_headers", "tls"), now=_step(9)
        )
        scans.start_scan(all_skip.id, now=_step(10))
        aborted_skip = scans.finalize_scan(
            all_skip.id,
            [_hdr_skipped("https://one.example"), _tls_skipped("https://one.example")],
            now=_step(11),
        )
        assert aborted_skip.status == "aborted"
        assert aborted_skip.abort_reason == "all_checks_skipped"
        assert aborted_skip.skipped_checks_count == 2
        assert aborted_skip.error_code is None
        assert aborted_skip.posture_score is None

        # 3. superseded (cross-site isolation verified too)
        old_queued = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("tls",), now=_step(12)
        )
        old_running = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("security_headers", "tls"), now=_step(13)
        )
        scans.start_scan(old_running.id, now=_step(14))
        other_active = scans.enqueue_scan(
            site_id=site2.id, requested_checks=("tls",), now=_step(15)
        )
        # Even with a newer scan on site2, site1's latest scan cannot be superseded yet.
        with pytest.raises(InvalidStateTransitionError, match="newer scan"):
            scans.abort_scan(old_running.id, abort_reason="superseded", now=_step(15))

        replacement = scans.enqueue_scan(
            site_id=site1.id,
            requested_checks=("tls",),
            supersede_pending=True,
            now=_step(16),
        )
        assert replacement.status == "queued"
        assert scans.get_scan(old_queued.id).abort_reason == "superseded"
        assert scans.get_scan(old_running.id).abort_reason == "superseded"
        assert scans.get_scan(other_active.id).status == "queued"

        # 4. shutdown_interrupted
        scans.start_scan(replacement.id, now=_step(17))
        recovered = scans.abort_interrupted_scans(include_queued=False, now=_step(18))
        assert [s.id for s in recovered] == [replacement.id]
        assert recovered[0].abort_reason == "shutdown_interrupted"
        assert scans.get_scan(other_active.id).status == "queued"
        recovered_queued = scans.abort_interrupted_scans(include_queued=True, now=_step(19))
        assert [s.id for s in recovered_queued] == [other_active.id]
        assert recovered_queued[0].abort_reason == "shutdown_interrupted"

        # 5. Queued & running explicit fail_scan validations.
        q_fail = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("tls",), now=_step(20)
        )
        failed_q = scans.fail_scan(
            q_fail.id,
            error_code="target_unreachable",
            error_message="Connection failed before check start.",
            now=_step(21),
        )
        assert failed_q.status == "failed"
        assert failed_q.abort_reason is None
        assert failed_q.started_at is None
        assert failed_q.error_code == "target_unreachable"

        # Reject invalid running -> failed with completed check.
        r_bad_fail = scans.enqueue_scan(
            site_id=site1.id, requested_checks=("tls",), now=_step(22)
        )
        scans.start_scan(r_bad_fail.id, now=_step(23))
        with pytest.raises(InvalidStateTransitionError):
            scans.fail_scan(
                r_bad_fail.id,
                error_code="err",
                error_message="bad",
                check_results=[_tls_pass("https://one.example")],
                now=_step(24),
            )
        # Missing check coverage in finalize_scan rejected.
        with pytest.raises(InvalidStateTransitionError, match="1-to-1 coverage"):
            scans.finalize_scan(r_bad_fail.id, [], now=_step(24))


class TestFindingLifecycleAndNonResolutionRules:
    """Tests for new/persistent/resolved/reappeared states and FR-15 non-resolution guarantees."""

    def test_finding_lifecycle_full_cycle_and_non_resolution_on_incomplete_failed_or_aborted_scans(
        self,
    ) -> None:
        engine, _, sites, scans = _setup_memory()
        site = sites.register_site(
            name="Lifecycle Site", target_url="https://example.com", now=_step(1)
        )
        sites.set_verification_status(
            site.id, status="verified", method="dns_txt", now=_step(2)
        )
        hsts = _hsts_finding("https://example.com")
        csp = _csp_finding("https://example.com")

        # Scan 1 (completed): security_headers emits hsts + csp; tls passes.
        s1 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(3)
        )
        scans.start_scan(s1.id, now=_step(4))
        s1_done = scans.finalize_scan(
            s1.id,
            [_hdr_finding(hsts, csp), _tls_pass()],
            posture_score=65,
            now=_step(5),
        )
        assert s1_done.status == "completed"
        findings_1 = scans.list_findings_for_site(site.id)
        assert len(findings_1) == 2
        assert all(f.lifecycle_state == "new" and f.occurrence_count == 1 for f in findings_1)
        obs_1 = scans.list_observations_for_scan(s1.id)
        assert len(obs_1) == 2
        assert all(o.is_vulnerability is False and o.cvss_v4_score is None for o in obs_1)

        # Scan 2 (partial): security_headers keeps hsts only and IS COMPLETE; tls errors -> csp resolves!
        s2 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(6)
        )
        scans.start_scan(s2.id, now=_step(7))
        s2_done = scans.finalize_scan(
            s2.id,
            [_hdr_finding(hsts, is_complete=True), _tls_error()],
            posture_score=75,
            now=_step(8),
        )
        assert s2_done.status == "partial"
        assert s2_done.completed_checks_count == 1
        assert s2_done.failed_checks_count == 1
        by_rule = {f.rule_id: f for f in scans.list_findings_for_site(site.id)}
        assert by_rule["headers.hsts.missing"].lifecycle_state == "persistent"
        assert by_rule["headers.hsts.missing"].occurrence_count == 2
        assert by_rule["headers.csp.missing"].lifecycle_state == "resolved"
        assert by_rule["headers.csp.missing"].last_resolved_scan_id == s2.id

        # Now prove NO ineligible scan or incomplete check can resolve open 'hsts':
        # (A) security_headers ERROR while tls PASSED -> partial scan must NOT resolve hsts.
        sa = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(9)
        )
        scans.start_scan(sa.id, now=_step(10))
        assert scans.finalize_scan(sa.id, [_hdr_error(), _tls_pass()], now=_step(11)).status == "partial"
        assert scans.list_findings_for_site(site.id, lifecycle_state="resolved") == [
            by_rule["headers.csp.missing"]
        ]

        # (B) security_headers SKIPPED while tls PASSED -> partial scan must NOT resolve hsts.
        sb = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(12)
        )
        scans.start_scan(sb.id, now=_step(13))
        assert scans.finalize_scan(sb.id, [_hdr_skipped(), _tls_pass()], now=_step(14)).status == "partial"
        hsts_after_b = {f.rule_id: f for f in scans.list_findings_for_site(site.id)}["headers.hsts.missing"]
        assert hsts_after_b.lifecycle_state == "persistent"
        assert hsts_after_b.last_resolved_scan_id is None

        # (C) security_headers FINDING with is_complete=False omitting hsts -> MUST NOT resolve hsts.
        sc = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(15)
        )
        scans.start_scan(sc.id, now=_step(16))
        sc_done = scans.finalize_scan(
            sc.id,
            [_hdr_finding(csp, is_complete=False), _tls_pass()],
            now=_step(17),
        )
        assert sc_done.status == "partial"
        by_rule = {f.rule_id: f for f in scans.list_findings_for_site(site.id)}
        assert by_rule["headers.hsts.missing"].lifecycle_state == "persistent"
        assert by_rule["headers.hsts.missing"].last_resolved_scan_id is None
        # Note csp also legitimately reappeared because it was newly observed again!
        assert by_rule["headers.csp.missing"].lifecycle_state == "reappeared"
        assert by_rule["headers.csp.missing"].reappearance_count == 1

        # (D) failed scan (all error) never resolves findings.
        sd = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(18)
        )
        scans.start_scan(sd.id, now=_step(19))
        sd_done = scans.finalize_scan(sd.id, [_hdr_error(), _tls_error()], now=_step(20))
        assert sd_done.status == "failed"

        # (E) aborted scan (all skipped) never resolves findings.
        se = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(21)
        )
        scans.start_scan(se.id, now=_step(22))
        se_done = scans.finalize_scan(
            se.id, [_hdr_skipped(), _tls_skipped()], now=_step(23)
        )
        assert se_done.status == "aborted"
        assert se_done.abort_reason == "all_checks_skipped"
        assert all(
            f.lifecycle_state != "resolved"
            for f in scans.list_findings_for_site(site.id)
        )

        # (F) Omitting security_headers from requested checks leaves its findings untouched.
        sf = scans.enqueue_scan(site_id=site.id, requested_checks=("tls",), now=_step(24))
        scans.start_scan(sf.id, now=_step(25))
        assert scans.finalize_scan(sf.id, [_tls_pass()], posture_score=100, now=_step(26)).status == "completed"
        assert all(
            f.lifecycle_state != "resolved"
            for f in scans.list_findings_for_site(site.id)
        )

        # Scan 3 (completed): security_headers PASSED + complete -> resolves BOTH hsts & csp.
        s3 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(27)
        )
        scans.start_scan(s3.id, now=_step(28))
        scans.finalize_scan(s3.id, [_hdr_pass(), _tls_pass()], posture_score=100, now=_step(29))
        resolved_all = scans.list_findings_for_site(site.id, lifecycle_state="resolved")
        assert len(resolved_all) == 2

        # Direct SQL attempt to insert forged 'resolved' event against aborted scan se fails trigger guard.
        se_hdr_cr_id = int(
            scans.list_check_results(se.id)[0].id
        )
        hsts_anchor = {f.rule_id: f for f in resolved_all}["headers.hsts.missing"]
        with pytest.raises(IntegrityError, match="resolved lifecycle event"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO finding_lifecycle_events ("
                        "site_id, scan_id, check_result_id, finding_record_id, check_id, "
                        "fingerprint_key, previous_state, new_state, created_at"
                        ") VALUES (:site, :scan, :cr, :fr, 'security_headers', :fp, 'persistent', 'resolved', :ts)"
                    ),
                    {
                        "site": site.id,
                        "scan": se.id,
                        "cr": se_hdr_cr_id,
                        "fr": hsts_anchor.id,
                        "fp": hsts_anchor.fingerprint_key,
                        "ts": "2026-12-01T12:00:30.000000Z",
                    },
                )

        # Scan 4 (completed): hsts returns -> 'reappeared'. Check full event history order.
        s4 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers",), now=_step(30)
        )
        scans.start_scan(s4.id, now=_step(31))
        scans.finalize_scan(s4.id, [_hdr_finding(hsts)], posture_score=80, now=_step(32))

        final_hsts = {
            f.rule_id: f for f in scans.list_findings_for_site(site.id)
        }["headers.hsts.missing"]
        assert final_hsts.lifecycle_state == "reappeared"
        assert final_hsts.occurrence_count == 3
        assert final_hsts.reappearance_count == 1
        history = scans.list_lifecycle_events_for_finding(final_hsts.id)
        assert [(e.previous_state, e.new_state) for e in history] == [
            (None, "new"),
            ("new", "persistent"),
            ("persistent", "resolved"),
            ("resolved", "reappeared"),
        ]
        assert len(scans.list_lifecycle_events_for_scan(s4.id)) == 1


class TestConcurrencyRollbackRetryAndZeroNetworkIsolation:
    """Tests for WAL concurrency, rollback isolation, BUSY retries, and zero network calls."""

    def test_concurrent_file_wal_finalizations_serialize_cleanly(
        self, tmp_path: pathlib.Path
    ) -> None:
        db_path = tmp_path / "lifecycle.db"
        engine = create_sqlite_engine(f"sqlite:///{db_path}")
        init_db(engine)
        policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
        sites = SiteRepository(engine, policy)
        scans = ScanRepository(engine, policy)

        site = sites.register_site(
            name="Concurrent Lab",
            target_url="http://127.0.0.1:8080",
            request_local_lab=True,
            now=_step(1),
        )
        hsts = _hsts_finding("http://127.0.0.1:8080")
        worker_count = 8
        scan_ids: list[int] = []
        for idx in range(worker_count):
            queued = scans.enqueue_scan(
                site_id=site.id,
                requested_checks=("security_headers",),
                now=_step(2 + idx),
            )
            scans.start_scan(queued.id, now=_step(20 + idx))
            scan_ids.append(queued.id)

        def _worker(args: tuple[int, int]) -> str:
            idx, scan_id = args
            done = scans.finalize_scan(
                scan_id,
                [_hdr_finding(hsts, origin="http://127.0.0.1:8080")],
                posture_score=70,
                now=_step(40 + idx),
            )
            return done.status

        with ThreadPoolExecutor(max_workers=4) as pool:
            statuses = list(pool.map(_worker, enumerate(scan_ids)))

        assert statuses == ["completed"] * worker_count
        findings = scans.list_findings_for_site(site.id)
        assert len(findings) == 1
        anchor = findings[0]
        assert anchor.occurrence_count == worker_count
        assert anchor.reappearance_count == 0
        assert anchor.lifecycle_state == "persistent"
        events = scans.list_lifecycle_events_for_finding(anchor.id)
        assert [e.new_state for e in events] == ["new"] + ["persistent"] * (worker_count - 1)

    def test_rollback_atomicity_busy_retry_and_no_network_inside_transactions(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine, _, sites, scans = _setup_memory()

        # Verify zero network sockets are opened by repository operations.
        def _forbid_connect(*args, **kwargs):
            raise AssertionError("Repository performed unexpected network connection!")

        monkeypatch.setattr(socket.socket, "connect", _forbid_connect)

        site = sites.register_site(name="Net Guarded", target_url="https://example.com", now=_step(1))
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_step(2))
        scan = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(3)
        )
        scans.start_scan(scan.id, now=_step(4))

        # Validation failure during finalize_scan rolls back cleanly (zero partial DB rows).
        bad_err_check = CheckResult(
            check_id="tls",
            status=CheckStatus.ERROR,
            target_origin="https://example.com",
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="timeout_error",
            error_message="Traceback (most recent call last): token=SECRET",
        )
        with pytest.raises(PersistenceValidationError):
            scans.finalize_scan(
                scan.id,
                [_hdr_finding(_hsts_finding()), bad_err_check],
                now=_step(5),
            )
        assert scans.get_scan(scan.id).status == "running"
        assert scans.list_check_results(scan.id) == []
        assert scans.list_findings_for_site(site.id) == []
        assert scans.list_observations_for_scan(scan.id) == []
        assert scans.list_lifecycle_events_for_scan(scan.id) == []

        # Repository write retries cleanly on transient SQLITE_BUSY OperationalError.
        from website_security_posture_scanner.storage import db as db_mod

        monkeypatch.setattr(db_mod.time, "sleep", lambda _: None)
        real_run_write_tx = db_mod.run_write_tx
        busy_injected = {"count": 0}

        def _busy_once_run_write_tx(eng, fn, **kwargs):
            def _wrapped(session):
                if busy_injected["count"] == 0:
                    busy_injected["count"] += 1
                    orig = sqlite3.OperationalError("database is locked")
                    orig.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    raise OperationalError("BEGIN IMMEDIATE", {}, orig)
                return fn(session)

            return real_run_write_tx(eng, _wrapped, **kwargs)

        monkeypatch.setattr("website_security_posture_scanner.storage.repository.run_write_tx", _busy_once_run_write_tx)
        finalized = scans.finalize_scan(
            scan.id, [_hdr_pass(), _tls_pass()], posture_score=100, now=_step(6)
        )
        assert busy_injected["count"] == 1
        assert finalized.status == "completed"
        assert scans.list_check_results(scan.id) != []

        with pytest.raises(EntityNotFoundError):
            scans.get_scan(999_999)
        with pytest.raises(EntityNotFoundError):
            sites.get_site(999_999)


class TestGroup3AuditRemediationRegressions:
    """Targeted regression tests for audit findings 1-6 and informational fixes."""

    def test_empty_query_fragment_rejected_and_local_lab_verification_metadata_consistent(
        self,
    ) -> None:
        _, _, sites, _ = _setup_memory(trusted_labs=("http://127.0.0.1:8080",))
        for bad_url in ("https://example.com?", "https://example.com#", "http://127.0.0.1:8080?"):
            with pytest.raises(AuthorizationPolicyError, match="query string or fragment"):
                sites.register_site(name="Bad Delim", target_url=bad_url, now=_step(1))

        lab = sites.register_site(
            name="Lab",
            target_url="http://127.0.0.1:8080",
            request_local_lab=True,
            now=_step(1),
        )
        with pytest.raises(InvalidStateTransitionError, match="ScannerPolicyConfig"):
            sites.set_verification_status(
                lab.id, status="failed", method="local_lab", now=_step(2)
            )
        assert sites.set_verification_status(
            lab.id, status="verified", method="local_lab", now=_step(2)
        ).verification_status == "verified"

    def test_start_scan_blocks_target_snapshot_drift_and_direct_sql_path_tampering(
        self,
    ) -> None:
        engine, _, sites, scans = _setup_memory(trusted_labs=("http://127.0.0.1:8080",))
        lab = sites.register_site(
            name="Lab",
            target_url="http://127.0.0.1:8080/v1",
            request_local_lab=True,
            now=_step(1),
        )
        queued_lab = scans.enqueue_scan(
            site_id=lab.id, requested_checks=("security_headers",), now=_step(2)
        )
        sites.soft_delete_site(lab.id, now=_step(3))
        sites.register_site(
            name="Lab",
            target_url="http://127.0.0.1:8080/admin",
            request_local_lab=True,
            now=_step(4),
        )
        with pytest.raises(AuthorizationPolicyError, match="drifted snapshot"):
            scans.start_scan(queued_lab.id, now=_step(5))
        assert scans.get_scan(queued_lab.id).status == "queued"

        ext = sites.register_site(name="Ext", target_url="https://example.com/ok", now=_step(6))
        sites.set_verification_status(ext.id, status="verified", method="dns_txt", now=_step(7))
        queued_ext = scans.enqueue_scan(
            site_id=ext.id, requested_checks=("security_headers",), now=_step(8)
        )

        # Direct SQL query-token tampering on target_path blocks start_scan/resolve/enqueue.
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE sites SET target_path = '/ok?token=SECRET' WHERE id = :id"),
                {"id": ext.id},
            )
        with pytest.raises(AuthorizationPolicyError, match="query strings"):
            sites.resolve_scan_target(ext.id)
        with pytest.raises(AuthorizationPolicyError, match="query strings"):
            scans.enqueue_scan(site_id=ext.id, requested_checks=("tls",), now=_step(9))
        with pytest.raises(AuthorizationPolicyError, match="query strings"):
            scans.start_scan(queued_ext.id, now=_step(9))

        # Restoring safe path lets queued scan start, while mismatched local-lab DB flag fails.
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE sites SET is_local_lab = 0 WHERE id = :id"),
                {"id": lab.id},
            )
        with pytest.raises(AuthorizationPolicyError, match="explicit local-lab registration"):
            sites.resolve_scan_target(lab.id)

    def test_incremental_record_check_result_reconciles_with_finalize_and_cancel(self) -> None:
        _, _, sites, scans = _setup_memory()
        site = sites.register_site(name="Incr Site", target_url="https://example.com", now=_step(1))
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_step(2))
        hsts = _hsts_finding("https://example.com")
        csp = _csp_finding("https://example.com")

        # Scan 1 creates hsts + csp.
        s1 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(3)
        )
        scans.start_scan(s1.id, now=_step(4))
        scans.finalize_scan(s1.id, [_hdr_finding(hsts, csp), _tls_pass()], now=_step(5))

        # Scan 2 records security_headers (only hsts) incrementally, then finalizes with tls.
        s2 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(6)
        )
        scans.start_scan(s2.id, now=_step(7))
        scans.record_check_result(s2.id, _hdr_finding(hsts), executed_at=_step(8))

        # Before finalization: hsts updated to persistent, csp still NOT resolved yet!
        mid_by_rule = {f.rule_id: f for f in scans.list_findings_for_site(site.id)}
        assert mid_by_rule["headers.hsts.missing"].lifecycle_state == "persistent"
        assert mid_by_rule["headers.csp.missing"].lifecycle_state == "new"
        assert len(scans.list_observations_for_scan(s2.id)) == 1

        # Re-submitting security_headers in finalize_scan is rejected; submitting remaining tls succeeds.
        with pytest.raises(InvalidStateTransitionError, match="already persisted"):
            scans.finalize_scan(s2.id, [_hdr_finding(hsts), _tls_pass()], now=_step(9))

        s2_done = scans.finalize_scan(s2.id, [_tls_pass()], posture_score=80, now=_step(9))
        assert s2_done.status == "completed"
        assert s2_done.completed_checks_count == 2
        done_by_rule = {f.rule_id: f for f in scans.list_findings_for_site(site.id)}
        assert done_by_rule["headers.csp.missing"].lifecycle_state == "resolved"
        assert done_by_rule["headers.csp.missing"].last_resolved_scan_id == s2.id

        # Scan 3 records ALL checks incrementally and finalizes with check_results=().
        s3 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers",), now=_step(10)
        )
        scans.start_scan(s3.id, now=_step(11))
        scans.record_check_result(s3.id, _hdr_pass(), executed_at=_step(12))
        s3_done = scans.finalize_scan(s3.id, posture_score=100, now=_step(13))
        assert s3_done.status == "completed"
        assert {f.rule_id: f.lifecycle_state for f in scans.list_findings_for_site(site.id)} == {
            "headers.hsts.missing": "resolved",
            "headers.csp.missing": "resolved",
        }

        # Scan 4 re-opens hsts incrementally via record_check_result, then is cancelled: observation stays,
        # and PASSED tls check recorded before cancel must NOT resolve any findings.
        s4 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(14)
        )
        scans.start_scan(s4.id, now=_step(15))
        scans.record_check_result(s4.id, _hdr_finding(hsts), executed_at=_step(16))
        s4_abort = scans.cancel_scan(s4.id, now=_step(17))
        assert s4_abort.status == "aborted"
        assert s4_abort.completed_checks_count == 1
        assert len(scans.list_observations_for_scan(s4.id)) == 1
        assert {
            f.rule_id: f.lifecycle_state for f in scans.list_findings_for_site(site.id)
        }["headers.hsts.missing"] == "reappeared"

    def test_all_skipped_supersession_and_check_result_consistency_guards(self) -> None:
        _, _, sites, scans = _setup_memory()
        site = sites.register_site(name="Guards", target_url="https://example.com", now=_step(1))
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_step(2))
        hsts = _hsts_finding("https://example.com")

        # Seed open finding so we prove invalid results never resolve it.
        s0 = scans.enqueue_scan(site_id=site.id, requested_checks=("security_headers",), now=_step(3))
        scans.start_scan(s0.id, now=_step(4))
        scans.finalize_scan(s0.id, [_hdr_finding(hsts)], now=_step(5))

        # Running scan with all checks skipped uses abort_reason='all_checks_skipped' on supersede.
        s_skip = scans.enqueue_scan(site_id=site.id, requested_checks=("tls",), now=_step(6))
        scans.start_scan(s_skip.id, now=_step(7))
        scans.record_check_result(s_skip.id, _tls_skipped(), executed_at=_step(8))
        s_queued = scans.enqueue_scan(site_id=site.id, requested_checks=("tls",), now=_step(9))
        replacement = scans.enqueue_scan(
            site_id=site.id,
            requested_checks=("security_headers",),
            supersede_pending=True,
            now=_step(10),
        )
        assert scans.get_scan(s_skip.id).abort_reason == "all_checks_skipped"
        assert scans.get_scan(s_queued.id).abort_reason == "superseded"

        scans.start_scan(replacement.id, now=_step(11))
        bad_results = [
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.PASSED,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=True,
                findings=(hsts,),
            ),
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.ERROR,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=False,
                findings=(hsts,),
                error_code="err",
                error_message="Err",
            ),
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.SKIPPED,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=False,
                findings=(hsts,),
            ),
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.FINDING,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=True,
                findings=(),
            ),
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.PASSED,
                target_origin="https://wrong.example",
                assessed_controls={},
                is_complete=True,
                findings=(),
            ),
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.PASSED,
                target_origin=None,
                assessed_controls={},
                is_complete=True,
                findings=(),
            ),
        ]
        for bad_res in bad_results:
            with pytest.raises(PersistenceValidationError):
                scans.finalize_scan(replacement.id, [bad_res], now=_step(12))

        assert scans.get_scan(replacement.id).status == "running"
        assert scans.list_findings_for_site(site.id)[0].lifecycle_state == "new"

    def test_timestamp_resolved_inside_transaction_per_retry_and_same_scan_concurrency(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_path = tmp_path / "races.db"
        engine = create_sqlite_engine(f"sqlite:///{db_path}")
        init_db(engine)
        policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
        sites = SiteRepository(engine, policy)
        scans = ScanRepository(engine, policy)

        lab = sites.register_site(
            name="Race Lab",
            target_url="http://127.0.0.1:8080",
            request_local_lab=True,
        )

        # 1. Default now=None re-samples timestamp inside BEGIN IMMEDIATE on retry.
        from website_security_posture_scanner.storage import db as db_mod

        ticks = iter(
            [
                _step(1),  # attempt 1 before failing BUSY
                _step(5),  # attempt 2 succeeding
            ]
        )
        monkeypatch.setattr(db_mod.time, "sleep", lambda _: None)
        monkeypatch.setattr(
            "website_security_posture_scanner.storage.repository.datetime",
            type(
                "_FakeDT",
                (),
                {"now": staticmethod(lambda tz=None: next(ticks))},
            ),
        )
        real_run_write_tx = db_mod.run_write_tx
        retried = {"done": False}

        def _busy_retry_once(eng, fn, **kwargs):
            def _wrapped(session):
                res = fn(session)
                if not retried["done"]:
                    retried["done"] = True
                    orig = sqlite3.OperationalError("database is locked")
                    orig.sqlite_errorcode = sqlite3.SQLITE_BUSY
                    raise OperationalError("BEGIN IMMEDIATE", {}, orig)
                return res

            return real_run_write_tx(eng, _wrapped, **kwargs)

        monkeypatch.setattr("website_security_posture_scanner.storage.repository.run_write_tx", _busy_retry_once)
        scan_retry = scans.enqueue_scan(site_id=lab.id, requested_checks=("security_headers",))
        assert scan_retry.queued_at == _step(5)
        monkeypatch.undo()

        # Backward explicit now rejected cleanly.
        with pytest.raises(InvalidStateTransitionError, match="queued_at"):
            scans.start_scan(scan_retry.id, now=_step(4))

        # 2. Same-scan concurrent start_scan race (now=None): exactly 1 wins.
        def _race_start(_: int) -> str:
            try:
                view, _ = scans.start_scan(scan_retry.id)
                return view.status
            except InvalidStateTransitionError:
                return "lost"

        with ThreadPoolExecutor(max_workers=4) as pool:
            start_outcomes = list(pool.map(_race_start, range(4)))
        assert start_outcomes.count("running") == 1
        assert start_outcomes.count("lost") == 3

        # 3. Same-scan concurrent finalize_scan race (now=None): exactly 1 wins.
        pass_res = _hdr_pass("http://127.0.0.1:8080")

        def _race_finalize(_: int) -> str:
            try:
                return scans.finalize_scan(scan_retry.id, [pass_res], posture_score=100).status
            except InvalidStateTransitionError:
                return "lost"

        with ThreadPoolExecutor(max_workers=4) as pool:
            fin_outcomes = list(pool.map(_race_finalize, range(4)))
        assert fin_outcomes.count("completed") == 1
        assert fin_outcomes.count("lost") == 3
        assert len(scans.list_check_results(scan_retry.id)) == 1

        # 4. Concurrent supersession with now=None across threads hits zero clock inversions.
        def _race_supersede(_: int) -> int:
            return scans.enqueue_scan(
                site_id=lab.id,
                requested_checks=("security_headers",),
                supersede_pending=True,
            ).id

        with ThreadPoolExecutor(max_workers=4) as pool:
            sup_ids = list(pool.map(_race_supersede, range(8)))

        all_site_scans = scans.list_scans_for_site(lab.id)
        queued_now = [s for s in all_site_scans if s.status == "queued"]
        assert len(queued_now) == 1
        assert queued_now[0].id == max(sup_ids)
        for s in all_site_scans:
            if s.id in sup_ids and s.id != queued_now[0].id:
                assert s.status == "aborted"
                assert s.abort_reason == "superseded"
                assert s.finished_at is not None and s.finished_at >= s.queued_at

    def test_incremental_check_result_followed_by_fail_scan_bounds_finished_at(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, _, sites, scans = _setup_memory()
        site = sites.register_site(
            name="Fail Bound", target_url="https://example.com", now=_step(1)
        )
        sites.set_verification_status(
            site.id, status="verified", method="dns_txt", now=_step(2)
        )

        # Explicit now earlier than persisted executed_at must raise InvalidStateTransitionError.
        s1 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(3)
        )
        scans.start_scan(s1.id, now=_step(5))
        scans.record_check_result(s1.id, _tls_error(), executed_at=_step(20))
        with pytest.raises(InvalidStateTransitionError, match="executed_at|check execution"):
            scans.fail_scan(
                s1.id,
                error_code="scan_checks_failed",
                error_message="All checks failed cleanly.",
                check_results=[_hdr_skipped()],
                now=_step(15),
            )

        # Automatic now=None when clock lags behind persisted executed_at clamps monotonically to executed_at.
        monkeypatch.setattr(
            "website_security_posture_scanner.storage.repository.datetime",
            type(
                "_LaggingDT",
                (),
                {"now": staticmethod(lambda tz=None: _step(15))},
            ),
        )
        failed = scans.fail_scan(
            s1.id,
            error_code="scan_checks_failed",
            error_message="All checks failed cleanly.",
            check_results=[_hdr_skipped()],
        )
        monkeypatch.undo()
        assert failed.status == "failed"
        assert failed.failed_checks_count == 1
        assert failed.skipped_checks_count == 1
        assert failed.finished_at == _step(20)

        # Explicit now >= persisted executed_at preserves caller timestamp.
        s2 = scans.enqueue_scan(
            site_id=site.id, requested_checks=("security_headers", "tls"), now=_step(21)
        )
        scans.start_scan(s2.id, now=_step(22))
        scans.record_check_result(s2.id, _tls_error(), executed_at=_step(25))
        failed_explicit = scans.fail_scan(
            s2.id,
            error_code="scan_checks_failed",
            error_message="All checks failed cleanly.",
            check_results=[_hdr_skipped()],
            now=_step(30),
        )
        assert failed_explicit.status == "failed"
        assert failed_explicit.finished_at == _step(30)
