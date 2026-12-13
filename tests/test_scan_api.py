"""Focused API integration tests for Group 6A scan execution, coverage, history, and findings."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
import httpx
import pytest

from website_security_posture_scanner.checks import (
    CERTIFICATE_CHECK_ID,
    COOKIES_CHECK_ID,
    EXPOSED_PATHS_CHECK_ID,
    HTTPS_REDIRECT_CHECK_ID,
    MIXED_CONTENT_CHECK_ID,
    SECURITY_HEADERS_CHECK_ID,
    TLS_CHECK_ID,
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
    evaluate_certificate,
    evaluate_security_headers,
    evaluate_tls_posture,
)
from website_security_posture_scanner.checks.exposed_paths import evaluate_exposed_path_probe
from website_security_posture_scanner.main import create_app
from website_security_posture_scanner.safe_transport import (
    CertificateVerificationStatus,
    PrimaryHandshakeStatus,
    ProtocolSupportStatus,
    SafeResponse,
    TLSCertificateDetails,
    TLSEndpointInspection,
    TLSProtocolProbe,
    TLSTransportErrorCategory,
)
from website_security_posture_scanner.scan_engine import CheckExecutionContext, CheckRunner
from website_security_posture_scanner.storage import create_sqlite_engine
from website_security_posture_scanner.storage.repository import ScannerPolicyConfig, SiteRepository

_T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


class _MutableClock:
    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current


def _db_url(tmp_path: Path, name: str = "scan_api.db") -> str:
    return f"sqlite:///{tmp_path / name}"


def _local_client(fastapi_app) -> TestClient:
    return TestClient(
        fastapi_app,
        base_url="http://127.0.0.1:8000",
        client=("127.0.0.1", 50000),
    )


def _pass_runner(check_id: str) -> CheckRunner:
    def _runner(context: CheckExecutionContext) -> CheckResult:
        return CheckResult(
            check_id=check_id,
            status=CheckStatus.PASSED,
            target_origin=context.validated_target.origin,
            assessed_controls={},
            is_complete=True,
            findings=(),
        )

    return _runner


def _error_runner(check_id: str, error_code: str = "timeout_error") -> CheckRunner:
    def _runner(context: CheckExecutionContext) -> CheckResult:
        return CheckResult(
            check_id=check_id,
            status=CheckStatus.ERROR,
            target_origin=context.validated_target.origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code=error_code,
            error_message="Network request timed out.",
        )

    return _runner


def _skipped_runner(check_id: str) -> CheckRunner:
    def _runner(context: CheckExecutionContext) -> CheckResult:
        return CheckResult(
            check_id=check_id,
            status=CheckStatus.SKIPPED,
            target_origin=context.validated_target.origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="check_skipped",
            error_message="Check skipped by policy.",
        )

    return _runner


def _build_tls_inspection(
    *,
    origin: str = "https://app.example.com",
    hostname: str = "app.example.com",
    expired: bool = False,
) -> TLSEndpointInspection:
    not_after = _T0 - timedelta(days=2) if expired else _T0 + timedelta(days=90)
    cert_status = (
        CertificateVerificationStatus.EXPIRED
        if expired
        else CertificateVerificationStatus.VALID
    )
    return TLSEndpointInspection(
        target_origin=origin,
        scheme="https",
        is_local_lab=False,
        pinned_ip="93.184.216.34",
        sni_hostname=hostname,
        primary_status=PrimaryHandshakeStatus.SUCCEEDED,
        primary_failure_reason=None,
        negotiated_protocol="TLSv1.3",
        negotiated_cipher="TLS_AES_256_GCM_SHA384",
        negotiated_cipher_bits=256,
        certificate_status=cert_status,
        certificate_verify_code=10 if expired else None,
        certificate=TLSCertificateDetails(
            subject_common_name=hostname,
            issuer_common_name="Example CA",
            issuer_organization="Example",
            not_before_epoch=int((_T0 - timedelta(days=30)).timestamp()),
            not_after_epoch=int(not_after.timestamp()),
            subject_alt_names=(hostname,),
            serial_number="01",
            verified_chain_length=2,
        ),
        protocol_probes=(
            TLSProtocolProbe(
                "TLSv1.3",
                ProtocolSupportStatus.SUPPORTED,
                "TLS_AES_256_GCM_SHA384",
                256,
            ),
            TLSProtocolProbe(
                "TLSv1.2",
                ProtocolSupportStatus.SUPPORTED,
                "ECDHE-RSA-AES128-GCM-SHA256",
                128,
            ),
            TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED),
            TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED),
        ),
        is_complete=True,
        error_category=TLSTransportErrorCategory.NONE,
        error_message=None,
    )


def _hardened_header_pairs() -> list[tuple[str, str]]:
    return [
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ]


def _register_and_verify_external_site(
    client: TestClient,
    txt_store: dict[str, list[str]],
    clock: _MutableClock,
    *,
    name: str = "External App",
    target_url: str = "https://app.example.com/",
) -> dict:
    created = client.post(
        "/api/sites",
        json={"name": name, "target_url": target_url, "request_local_lab": False},
    )
    assert created.status_code == 201, created.text
    site = created.json()

    # Unverified external site must be blocked from scanning.
    blocked = client.post(f"/api/sites/{site['id']}/scans", json={})
    assert blocked.status_code == 403

    clock.advance(1)
    issued = client.post(
        f"/api/sites/{site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert issued.status_code == 201, issued.text
    challenge = issued.json()["challenge"]
    txt_store[challenge["expected_location"]] = [issued.json()["raw_token"]]

    clock.advance(1)
    verified = client.post(f"/api/verification/challenges/{challenge['id']}/verify")
    assert verified.status_code == 200
    assert verified.json()["verified"] is True
    return verified.json()["site"]


def test_site_soft_delete_reactivation_and_authorization_gates(tmp_path: Path) -> None:
    db_url = _db_url(tmp_path)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    clock = _MutableClock(_T0)
    txt_store: dict[str, list[str]] = {}
    runners: dict[str, CheckRunner] = {
        SECURITY_HEADERS_CHECK_ID: _pass_runner(SECURITY_HEADERS_CHECK_ID),
        TLS_CHECK_ID: _pass_runner(TLS_CHECK_ID),
        CERTIFICATE_CHECK_ID: _pass_runner(CERTIFICATE_CHECK_ID),
        COOKIES_CHECK_ID: _pass_runner(COOKIES_CHECK_ID),
        HTTPS_REDIRECT_CHECK_ID: _pass_runner(HTTPS_REDIRECT_CHECK_ID),
        MIXED_CONTENT_CHECK_ID: _pass_runner(MIXED_CONTENT_CHECK_ID),
        EXPOSED_PATHS_CHECK_ID: _pass_runner(EXPOSED_PATHS_CHECK_ID),
    }
    test_app = create_app(
        database_url=db_url,
        policy=policy,
        txt_resolver=lambda host: txt_store.get(host, []),
        check_runners=runners,
        now_fn=clock.now,
    )
    client = _local_client(test_app)

    site = _register_and_verify_external_site(client, txt_store, clock)
    site_id = site["id"]

    # Verified external site scan completes cleanly.
    clock.advance(1)
    scan_resp = client.post(f"/api/sites/{site_id}/scans")
    assert scan_resp.status_code == 201, scan_resp.text
    assert scan_resp.json()["scan"]["status"] == "completed"
    assert scan_resp.json()["scan"]["posture_score"] == 100
    assert scan_resp.json()["scan"]["posture_status"] == "Strong"

    # Invalid profile / requested_checks rejected cleanly with 422.
    assert (
        client.post(f"/api/sites/{site_id}/scans", json={"profile": "deep"}).status_code == 422
    )
    assert (
        client.post(f"/api/sites/{site_id}/scans", json={"requested_checks": []}).status_code == 422
    )
    assert (
        client.post(
            f"/api/sites/{site_id}/scans",
            json={"requested_checks": ["nonexistent_check"]},
        ).status_code
        == 422
    )

    # Soft-delete clears external verification and preserves historical scans.
    clock.advance(1)
    deleted = client.delete(f"/api/sites/{site_id}")
    assert deleted.status_code == 200
    assert deleted.json()["is_active"] is False
    assert deleted.json()["deleted_at"] is not None
    assert deleted.json()["verification_status"] == "unverified"

    # Idempotent repeat delete succeeds; scanning deleted site fails with 403.
    assert client.delete(f"/api/sites/{site_id}").status_code == 200
    assert client.post(f"/api/sites/{site_id}/scans").status_code == 403
    assert len(client.get(f"/api/sites/{site_id}/scans").json()["scans"]) == 1

    # Reactivating external site restores active flag but forces re-verification before scanning.
    clock.advance(1)
    reactivated = client.post(f"/api/sites/{site_id}/reactivate")
    assert reactivated.status_code == 200
    assert reactivated.json()["is_active"] is True
    assert reactivated.json()["deleted_at"] is None
    assert reactivated.json()["verification_status"] == "unverified"
    assert client.post(f"/api/sites/{site_id}/scans").status_code == 403

    # Approved local-lab site can scan directly; removed-from-policy local-lab reactivate is forbidden.
    clock.advance(1)
    lab = client.post(
        "/api/sites",
        json={
            "name": "Local Lab",
            "target_url": "http://127.0.0.1:8080/",
            "request_local_lab": True,
        },
    ).json()
    clock.advance(1)
    lab_scan = client.post(f"/api/sites/{lab['id']}/scans")
    assert lab_scan.status_code == 201
    assert lab_scan.json()["scan"]["is_local_lab_snapshot"] is True

    # Missing site IDs return 404.
    assert client.delete("/api/sites/99999").status_code == 404
    assert client.post("/api/sites/99999/reactivate").status_code == 404
    assert client.post("/api/sites/99999/scans").status_code == 404

    # Policy revocation blocks reactivation of formerly trusted local-lab sites.
    clock.advance(1)
    client.delete(f"/api/sites/{lab['id']}")
    strict_app = create_app(database_url=db_url, policy=ScannerPolicyConfig(), now_fn=clock.now)
    strict_client = _local_client(strict_app)
    assert strict_client.post(f"/api/sites/{lab['id']}/reactivate").status_code == 403


def test_incomplete_failed_and_skipped_scans_expose_coverage_and_return_unscored(
    tmp_path: Path,
) -> None:
    clock = _MutableClock(_T0)
    txt_store: dict[str, list[str]] = {}
    mode = {"state": "partial_error_and_skip"}

    def header_runner(context: CheckExecutionContext) -> CheckResult:
        if mode["state"] == "all_error":
            return _error_runner(SECURITY_HEADERS_CHECK_ID, "connection_error")(context)
        if mode["state"] == "all_skipped":
            return _skipped_runner(SECURITY_HEADERS_CHECK_ID)(context)
        if mode["state"] == "incomplete_finding":
            return CheckResult(
                check_id=SECURITY_HEADERS_CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=context.validated_target.origin,
                assessed_controls={"csp": ObservationStatus.MISSING},
                is_complete=False,
                findings=(
                    FindingObservation(
                        check_id=SECURITY_HEADERS_CHECK_ID,
                        rule_id="headers.csp.missing",
                        fingerprint_key=f"security_headers:headers.csp.missing:{context.validated_target.origin}",
                        title="Missing Content-Security-Policy",
                        severity=Severity.HIGH,
                        condition=ObservationStatus.MISSING,
                        affected_resource=context.validated_target.origin,
                        summary="CSP header is absent.",
                        evidence={
                            "header": "Content-Security-Policy",
                            "report_only_present": False,
                        },
                        remediation=RemediationGuidance(summary="Add CSP header."),
                    ),
                ),
                error_code="timeout_error",
                error_message="Header inspection finished with partial transport error.",
            )
        return _pass_runner(SECURITY_HEADERS_CHECK_ID)(context)

    def tls_runner(context: CheckExecutionContext) -> CheckResult:
        if mode["state"] in ("partial_error_and_skip", "all_error"):
            return _error_runner(TLS_CHECK_ID, "timeout_error")(context)
        if mode["state"] == "all_skipped":
            return _skipped_runner(TLS_CHECK_ID)(context)
        return _pass_runner(TLS_CHECK_ID)(context)

    def cert_runner(context: CheckExecutionContext) -> CheckResult:
        if mode["state"] in ("partial_error_and_skip", "all_skipped"):
            return _skipped_runner(CERTIFICATE_CHECK_ID)(context)
        if mode["state"] == "all_error":
            return _error_runner(CERTIFICATE_CHECK_ID, "timeout_error")(context)
        return _pass_runner(CERTIFICATE_CHECK_ID)(context)

    def adaptive_runner(check_id: str) -> CheckRunner:
        def _runner(context: CheckExecutionContext) -> CheckResult:
            if mode["state"] == "all_error":
                return _error_runner(check_id)(context)
            if mode["state"] == "all_skipped":
                return _skipped_runner(check_id)(context)
            return _pass_runner(check_id)(context)

        return _runner

    runners: dict[str, CheckRunner] = {
        SECURITY_HEADERS_CHECK_ID: header_runner,
        TLS_CHECK_ID: tls_runner,
        CERTIFICATE_CHECK_ID: cert_runner,
        COOKIES_CHECK_ID: adaptive_runner(COOKIES_CHECK_ID),
        HTTPS_REDIRECT_CHECK_ID: adaptive_runner(HTTPS_REDIRECT_CHECK_ID),
        MIXED_CONTENT_CHECK_ID: adaptive_runner(MIXED_CONTENT_CHECK_ID),
        EXPOSED_PATHS_CHECK_ID: adaptive_runner(EXPOSED_PATHS_CHECK_ID),
    }

    test_app = create_app(
        database_url=_db_url(tmp_path),
        txt_resolver=lambda host: txt_store.get(host, []),
        check_runners=runners,
        now_fn=clock.now,
    )
    client = _local_client(test_app)
    site = _register_and_verify_external_site(client, txt_store, clock)
    site_id = site["id"]

    # 1. Partial scan (1 ERROR, 1 SKIPPED, 5 PASSED) -> Unscored & coverage visible.
    clock.advance(1)
    partial_resp = client.post(f"/api/sites/{site_id}/scans")
    assert partial_resp.status_code == 201, partial_resp.text
    partial_scan = partial_resp.json()["scan"]
    assert partial_scan["status"] == "partial"
    assert partial_scan["posture_score"] is None
    assert partial_scan["posture_status"] == "Unscored"
    assert partial_scan["is_complete_coverage"] is False
    assert partial_scan["failed_checks_count"] == 1
    assert partial_scan["skipped_checks_count"] == 1
    assert partial_scan["coverage"]["failed_check_ids"] == [TLS_CHECK_ID]
    assert partial_scan["coverage"]["skipped_check_ids"] == [CERTIFICATE_CHECK_ID]
    assert partial_scan["coverage"]["incomplete_check_ids"] == [TLS_CHECK_ID, CERTIFICATE_CHECK_ID]

    checks_resp = client.get(f"/api/scans/{partial_scan['id']}/checks")
    assert checks_resp.status_code == 200
    assert checks_resp.json()["posture_score"] is None
    assert checks_resp.json()["posture_status"] == "Unscored"
    by_id = {row["check_id"]: row for row in checks_resp.json()["checks"]}
    assert by_id[TLS_CHECK_ID]["status"] == "error"
    assert by_id[TLS_CHECK_ID]["error_code"] == "timeout_error"
    assert by_id[CERTIFICATE_CHECK_ID]["status"] == "skipped"

    # 2. Incomplete finding check (is_complete=False) -> Unscored, non-complete check visible.
    mode["state"] = "incomplete_finding"
    clock.advance(1)
    inc_resp = client.post(f"/api/sites/{site_id}/scans")
    assert inc_resp.status_code == 201
    inc_scan = inc_resp.json()["scan"]
    assert inc_scan["status"] == "partial"
    assert inc_scan["posture_score"] is None
    assert inc_scan["posture_status"] == "Unscored"
    assert inc_scan["coverage"]["incomplete_check_ids"] == [SECURITY_HEADERS_CHECK_ID]

    # 3. All checks errored -> failed scan, Unscored.
    mode["state"] = "all_error"
    clock.advance(1)
    err_resp = client.post(f"/api/sites/{site_id}/scans")
    assert err_resp.status_code == 201
    assert err_resp.json()["scan"]["status"] == "failed"
    assert err_resp.json()["scan"]["posture_score"] is None
    assert err_resp.json()["scan"]["posture_status"] == "Unscored"

    # 4. All checks skipped -> aborted scan, Unscored.
    mode["state"] = "all_skipped"
    clock.advance(1)
    skip_resp = client.post(f"/api/sites/{site_id}/scans")
    assert skip_resp.status_code == 201
    assert skip_resp.json()["scan"]["status"] == "aborted"
    assert skip_resp.json()["scan"]["abort_reason"] == "all_checks_skipped"
    assert skip_resp.json()["scan"]["posture_score"] is None
    assert skip_resp.json()["scan"]["posture_status"] == "Unscored"


def test_finding_lifecycle_critical_highlighting_remediation_and_history_endpoints(
    tmp_path: Path,
) -> None:
    clock = _MutableClock(_T0)
    txt_store: dict[str, list[str]] = {}
    scenario = {"headers": [], "exposed_env": True, "header_error": False}

    def header_runner(context: CheckExecutionContext) -> CheckResult:
        if scenario["header_error"]:
            return _error_runner(SECURITY_HEADERS_CHECK_ID)(context)
        resp = SafeResponse(
            url=context.validated_target.url,
            origin=context.validated_target.origin,
            status_code=200,
            headers=httpx.Headers(scenario["headers"]),
            body=b"<html></html>",
            pinned_ip="93.184.216.34",
            hops=(),
            is_local_lab=False,
        )
        return evaluate_security_headers(resp)

    def tls_runner(context: CheckExecutionContext) -> CheckResult:
        return evaluate_tls_posture(context.get_tls_inspection())  # type: ignore[arg-type]

    def cert_runner(context: CheckExecutionContext) -> CheckResult:
        return evaluate_certificate(
            context.get_tls_inspection(),  # type: ignore[arg-type]
            now=clock.now(),
        )

    def exposed_runner(context: CheckExecutionContext) -> CheckResult:
        if not scenario["exposed_env"]:
            return _pass_runner(EXPOSED_PATHS_CHECK_ID)(context)
        origin = context.validated_target.origin
        obs = evaluate_exposed_path_probe(
            "/.env",
            target_origin=origin,
            status_code=200,
            content_type="text/plain",
            snippet=b"APP_ENV=production\nAPP_KEY=redacted\n",
        )
        assert obs is not None
        return CheckResult(
            check_id=EXPOSED_PATHS_CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=origin,
            assessed_controls={"exposed_paths": ObservationStatus.WEAK},
            is_complete=True,
            findings=(obs,),
        )

    runners: dict[str, CheckRunner] = {
        SECURITY_HEADERS_CHECK_ID: header_runner,
        TLS_CHECK_ID: tls_runner,
        CERTIFICATE_CHECK_ID: cert_runner,
        COOKIES_CHECK_ID: _pass_runner(COOKIES_CHECK_ID),
        HTTPS_REDIRECT_CHECK_ID: _pass_runner(HTTPS_REDIRECT_CHECK_ID),
        MIXED_CONTENT_CHECK_ID: _pass_runner(MIXED_CONTENT_CHECK_ID),
        EXPOSED_PATHS_CHECK_ID: exposed_runner,
    }

    def fake_tls_inspect(raw_url: str, **kwargs) -> TLSEndpointInspection:
        return _build_tls_inspection(expired=False)

    test_app = create_app(
        database_url=_db_url(tmp_path),
        txt_resolver=lambda host: txt_store.get(host, []),
        check_runners=runners,
        tls_inspector=fake_tls_inspect,
        now_fn=clock.now,
    )
    client = _local_client(test_app)
    site = _register_and_verify_external_site(client, txt_store, clock)
    site_id = site["id"]

    # Scan 1: Missing headers + Critical exposed .env -> new findings & critical count == 1.
    clock.advance(1)
    scan1 = client.post(f"/api/sites/{site_id}/scans").json()["scan"]
    assert scan1["status"] == "completed"
    assert scan1["is_complete_coverage"] is True
    assert scan1["posture_score"] is not None
    assert scan1["critical_finding_count"] == 1
    assert scan1["has_critical_findings"] is True

    crit_findings = client.get(
        f"/api/sites/{site_id}/findings",
        params={"severity": "critical"},
    ).json()["findings"]
    assert len(crit_findings) == 1
    assert crit_findings[0]["latest_severity"] == "critical"

    obs1 = client.get(f"/api/scans/{scan1['id']}/observations").json()["observations"]
    assert obs1
    csp_obs = next(o for o in obs1 if o["check_id"] == SECURITY_HEADERS_CHECK_ID and "csp" in o["rule_id"])
    assert csp_obs["remediation"]["nginx"]
    assert csp_obs["remediation"]["apache"]
    assert csp_obs["is_vulnerability"] is False
    assert csp_obs["cvss_v4_vector"] is None
    assert csp_obs["cvss_v4_score"] is None

    events1 = client.get(f"/api/scans/{scan1['id']}/lifecycle-events").json()["events"]
    assert events1 and all(e["previous_state"] is None and e["new_state"] == "new" for e in events1)

    # Scan 2: Fix exposed .env, keep headers missing -> CSP becomes persistent, critical_finding_count == 0.
    scenario["exposed_env"] = False
    clock.advance(1)
    scan2 = client.post(f"/api/sites/{site_id}/scans").json()["scan"]
    assert scan2["critical_finding_count"] == 0
    assert scan2["has_critical_findings"] is False
    events2 = client.get(f"/api/scans/{scan2['id']}/lifecycle-events").json()["events"]
    csp_ev2 = next(e for e in events2 if e["finding_record_id"] == csp_obs["finding_record_id"])
    assert csp_ev2["previous_state"] == "new"
    assert csp_ev2["new_state"] == "persistent"

    # Scan 3: Failed security_headers check must NEVER resolve prior header findings and returns Unscored.
    scenario["header_error"] = True
    clock.advance(1)
    scan3 = client.post(f"/api/sites/{site_id}/scans").json()["scan"]
    assert scan3["status"] == "partial"
    assert scan3["posture_score"] is None
    assert scan3["posture_status"] == "Unscored"

    # Scan 4: Harden all headers -> findings resolve cleanly & posture reaches 100 Strong.
    scenario["header_error"] = False
    scenario["headers"] = _hardened_header_pairs()
    clock.advance(1)
    scan4 = client.post(f"/api/sites/{site_id}/scans").json()["scan"]
    assert scan4["status"] == "completed"
    assert scan4["posture_score"] == 100
    assert scan4["posture_status"] == "Strong"

    # Scan 5: Remove CSP header again -> triggers reappeared (regression).
    scenario["headers"] = [h for h in _hardened_header_pairs() if h[0] != "Content-Security-Policy"]
    clock.advance(1)
    scan5 = client.post(f"/api/sites/{site_id}/scans").json()["scan"]
    assert scan5["posture_score"] < 100

    # Verify site findings filtering & full lifecycle history for CSP finding.
    reappeared_findings = client.get(
        f"/api/sites/{site_id}/findings",
        params={"lifecycle_state": "reappeared"},
    ).json()["findings"]
    assert any(f["id"] == csp_obs["finding_record_id"] and f["reappearance_count"] == 1 for f in reappeared_findings)

    assert (
        client.get(f"/api/sites/{site_id}/findings", params={"lifecycle_state": "invalid"}).status_code
        == 422
    )
    assert (
        client.get(f"/api/sites/{site_id}/findings", params={"severity": "bogus"}).status_code
        == 422
    )

    finding_history = client.get(f"/api/findings/{csp_obs['finding_record_id']}/events")
    assert finding_history.status_code == 200
    history_payload = finding_history.json()
    assert history_payload["finding"]["id"] == csp_obs["finding_record_id"]
    transitions = [(e["previous_state"], e["new_state"]) for e in history_payload["events"]]
    assert transitions == [
        (None, "new"),
        ("new", "persistent"),
        ("persistent", "resolved"),
        ("resolved", "reappeared"),
    ]

    # Site scans are newest-first and single scan lookup matches.
    scans_list = client.get(f"/api/sites/{site_id}/scans").json()["scans"]
    assert [s["id"] for s in scans_list] == [scan5["id"], scan4["id"], scan3["id"], scan2["id"], scan1["id"]]
    assert client.get(f"/api/scans/{scan5['id']}").json()["id"] == scan5["id"]

    # Missing IDs return 404 across all endpoints.
    for path in (
        "/api/sites/99999/scans",
        "/api/scans/99999",
        "/api/scans/99999/checks",
        "/api/scans/99999/observations",
        "/api/scans/99999/lifecycle-events",
        "/api/sites/99999/findings",
        "/api/findings/99999/events",
    ):
        assert client.get(path).status_code == 404


def test_group_6a_routes_enforce_local_operator_guard_and_scope(tmp_path: Path) -> None:
    clock = _MutableClock(_T0)
    txt_store: dict[str, list[str]] = {}
    runners: dict[str, CheckRunner] = {
        SECURITY_HEADERS_CHECK_ID: _pass_runner(SECURITY_HEADERS_CHECK_ID),
        TLS_CHECK_ID: _pass_runner(TLS_CHECK_ID),
        CERTIFICATE_CHECK_ID: _pass_runner(CERTIFICATE_CHECK_ID),
        COOKIES_CHECK_ID: _pass_runner(COOKIES_CHECK_ID),
        HTTPS_REDIRECT_CHECK_ID: _pass_runner(HTTPS_REDIRECT_CHECK_ID),
        MIXED_CONTENT_CHECK_ID: _pass_runner(MIXED_CONTENT_CHECK_ID),
        EXPOSED_PATHS_CHECK_ID: _pass_runner(EXPOSED_PATHS_CHECK_ID),
    }
    test_app = create_app(
        database_url=_db_url(tmp_path),
        txt_resolver=lambda host: txt_store.get(host, []),
        check_runners=runners,
        now_fn=clock.now,
    )
    local = _local_client(test_app)
    site = _register_and_verify_external_site(local, txt_store, clock)
    clock.advance(1)
    scan_res = local.post(f"/api/sites/{site['id']}/scans").json()
    scan_id = scan_res["scan"]["id"]

    rebind = TestClient(
        test_app,
        base_url="http://rebind.attacker.example:8000",
        client=("127.0.0.1", 50000),
    )
    remote = TestClient(
        test_app,
        base_url="http://127.0.0.1:8000",
        client=("203.0.113.10", 50000),
    )

    for attacker in (rebind, remote):
        assert attacker.delete(f"/api/sites/{site['id']}").status_code == 403
        assert attacker.post(f"/api/sites/{site['id']}/reactivate").status_code == 403
        assert attacker.post(f"/api/sites/{site['id']}/scans").status_code == 403
        assert attacker.get(f"/api/sites/{site['id']}/scans").status_code == 403
        assert attacker.get(f"/api/scans/{scan_id}").status_code == 403
        assert attacker.get(f"/api/scans/{scan_id}/checks").status_code == 403
        assert attacker.get(f"/api/scans/{scan_id}/observations").status_code == 403
        assert attacker.get(f"/api/scans/{scan_id}/lifecycle-events").status_code == 403
        assert attacker.get(f"/api/sites/{site['id']}/findings").status_code == 403
        assert attacker.get("/api/findings/1/events").status_code == 403

    # Proxy header spoof blocked too.
    assert (
        local.post(
            f"/api/sites/{site['id']}/scans",
            headers={"X-Forwarded-For": "127.0.0.1"},
        ).status_code
        == 403
    )

    # Confirm no verification override bypass routes exist.
    paths = set(test_app.openapi()["paths"].keys())
    assert all("set_verification" not in path and "override" not in path for path in paths)
