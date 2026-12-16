"""Focused tests for Group 6B-4: printable client security posture reports (FR-18)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
import httpx

from website_security_posture_scanner.checks import evaluate_security_headers
from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.main import create_app
from website_security_posture_scanner.reports import (
    build_printable_report_data,
    redact_report_text,
    render_printable_scan_report_html,
)
from website_security_posture_scanner.safe_transport import SafeResponse
from website_security_posture_scanner.scheduler import SMTPNotificationConfig
from website_security_posture_scanner.storage import create_sqlite_engine, init_db
from website_security_posture_scanner.storage.repository import (
    CheckResultView,
    FindingObservationView,
    ScanRepository,
    ScanView,
    ScannerPolicyConfig,
    SiteRepository,
)


def _ts(hour: int = 10, minute: int = 0, day: int = 8) -> datetime:
    return datetime(2026, 12, day, hour, minute, 0, tzinfo=UTC)


class _MutableClock:
    def __init__(self, initial: datetime) -> None:
        self.now = initial

    def __call__(self) -> datetime:
        return self.now


def _local_client(app) -> TestClient:
    return TestClient(
        app,
        base_url="http://127.0.0.1:8000",
        client=("127.0.0.1", 50000),
    )


def _make_check_runners(state: dict[str, object]):
    def _headers_runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        mode = state.get("security_headers", "clean")
        if mode == "vulnerable":
            hdrs = httpx.Headers(
                {
                    "X-Frame-Options": "DENY",
                    "Permissions-Policy": "geolocation=()",
                }
            )
            resp = SafeResponse(
                url=f"{origin}/",
                origin=origin,
                status_code=200,
                headers=hdrs,
                body=None,
                pinned_ip="127.0.0.1",
                hops=(),
                is_local_lab=True,
            )
            return evaluate_security_headers(resp)
        if mode == "multi_severity":
            return CheckResult(
                check_id="security_headers",
                status=CheckStatus.FINDING,
                assessed_controls={"csp": ObservationStatus.MISSING},
                is_complete=True,
                findings=(
                    FindingObservation(
                        check_id="security_headers",
                        rule_id="headers.csp.missing",
                        fingerprint_key=f"security_headers:headers.csp.missing:{origin}",
                        title="Critical Missing Content-Security-Policy",
                        severity=Severity.CRITICAL,
                        condition=ObservationStatus.MISSING,
                        affected_resource=origin,
                        summary="CSP is completely missing.",
                        evidence={
                            "header": "Content-Security-Policy",
                            "report_only_present": False,
                        },
                        remediation=RemediationGuidance(
                            summary="Enforce a strict CSP.",
                            nginx="add_header Content-Security-Policy \"default-src 'self'\" always;",
                            apache="Header always set Content-Security-Policy \"default-src 'self'\"",
                        ),
                    ),
                    FindingObservation(
                        check_id="security_headers",
                        rule_id="headers.referrer_policy.missing",
                        fingerprint_key=f"security_headers:headers.referrer_policy.missing:{origin}",
                        title="Low Missing Referrer-Policy",
                        severity=Severity.LOW,
                        condition=ObservationStatus.MISSING,
                        affected_resource=origin,
                        summary="Referrer-Policy header is missing.",
                        evidence={"header": "Referrer-Policy"},
                        remediation=RemediationGuidance(
                            summary="Set Referrer-Policy.",
                            nginx="add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
                            apache="Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
                        ),
                    ),
                ),
                target_origin=origin,
            )
        if mode == "error":
            return CheckResult(
                check_id="security_headers",
                status=CheckStatus.ERROR,
                assessed_controls={},
                is_complete=False,
                error_code="transport_timeout",
                error_message="Header check failed cleanly on simulated timeout.",
                target_origin=origin,
            )
        return evaluate_security_headers(
            SafeResponse(
                url=f"{origin}/",
                origin=origin,
                status_code=200,
                headers=httpx.Headers(
                    {
                        "Content-Security-Policy": "default-src 'self'; object-src 'none'",
                        "X-Frame-Options": "DENY",
                        "Referrer-Policy": "strict-origin-when-cross-origin",
                        "Permissions-Policy": "geolocation=()",
                    }
                ),
                body=None,
                pinned_ip="127.0.0.1",
                hops=(),
                is_local_lab=True,
            )
        )

    def _cookies_runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        mode = state.get("cookies", "clean")
        if mode == "skipped":
            return CheckResult(
                check_id="cookies",
                status=CheckStatus.SKIPPED,
                assessed_controls={},
                is_complete=False,
                error_code="policy_skipped",
                error_message="Cookie inspection skipped due to earlier probe error.",
                target_origin=origin,
            )
        if mode == "error":
            return CheckResult(
                check_id="cookies",
                status=CheckStatus.ERROR,
                assessed_controls={},
                is_complete=False,
                error_code="cookie_timeout",
                error_message="Cookie inspection timed out.",
                target_origin=origin,
            )
        return CheckResult(
            check_id="cookies",
            status=CheckStatus.PASSED,
            assessed_controls={"cookies": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            target_origin=origin,
        )

    def _tls_runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        return CheckResult(
            check_id="tls",
            status=CheckStatus.PASSED,
            assessed_controls={"tls": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            target_origin=origin,
        )

    return {
        "security_headers": _headers_runner,
        "cookies": _cookies_runner,
        "tls": _tls_runner,
    }


def test_clean_and_vulnerable_printable_scan_reports(tmp_path) -> None:
    db_path = tmp_path / "reports_clean_vuln.db"
    clock = _MutableClock(_ts(10, 0))
    state: dict[str, object] = {"security_headers": "clean", "cookies": "clean"}
    app = create_app(
        database_url=f"sqlite:///{db_path}",
        policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
        check_runners=_make_check_runners(state),
        smtp_config=SMTPNotificationConfig(enabled=False),
        now_fn=clock,
    )
    client = _local_client(app)

    site_id = client.post(
        "/api/sites",
        json={
            "name": "Example Client Portal",
            "target_url": "http://localhost:8081/",
            "request_local_lab": True,
        },
    ).json()["id"]

    # 1. Clean scan report
    clean_scan_id = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["security_headers", "cookies"]},
    ).json()["scan"]["id"]

    clean_resp = client.get(f"/api/scans/{clean_scan_id}/report")
    assert clean_resp.status_code == 200
    assert "text/html" in clean_resp.headers["content-type"]
    assert "default-src 'none'" in clean_resp.headers["content-security-policy"]
    assert clean_resp.headers["x-content-type-options"] == "nosniff"
    clean_html = clean_resp.text

    assert "<!DOCTYPE html>" in clean_html
    assert "@media print" in clean_html
    assert "@page" in clean_html
    assert "Save as PDF" in clean_html
    assert "Example Client Portal" in clean_html
    assert f"#{clean_scan_id}" in clean_html
    assert "2026-12-08 10:00:00 UTC" in clean_html
    assert "100/100" in clean_html
    assert "Strong" in clean_html
    assert "2 / 2" in clean_html
    assert "No security configuration findings were observed" in clean_html

    # 2. Vulnerable multi-severity scan report
    clock.now = _ts(11, 0)
    state["security_headers"] = "multi_severity"
    vuln_scan_id = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["security_headers", "cookies"]},
    ).json()["scan"]["id"]

    vuln_resp = client.get(f"/api/scans/{vuln_scan_id}/report")
    assert vuln_resp.status_code == 200
    vuln_html = vuln_resp.text
    assert "Critical Missing Content-Security-Policy" in vuln_html
    assert "Low Missing Referrer-Policy" in vuln_html
    assert "Critical" in vuln_html and "Low" in vuln_html
    assert "Immediate Attention Required" in vuln_html
    assert "Nginx Remediation" in vuln_html
    assert "Apache Remediation" in vuln_html
    assert "Content-Security-Policy" in vuln_html
    assert "Configuration posture observation (separate from CVSS v4.0 vulnerability scoring)" in vuln_html
    # Lifecycle and regression details present
    assert "Reappeared" in vuln_html or "New: 2" in vuln_html
    assert "new_finding" in vuln_html
    assert "Comparison vs prior Scan #" in vuln_html


def test_incomplete_failed_and_skipped_checks_render_unscored_and_never_passing(tmp_path) -> None:
    db_path = tmp_path / "reports_incomplete.db"
    clock = _MutableClock(_ts(12, 0))
    state: dict[str, object] = {"security_headers": "error", "cookies": "skipped"}
    app = create_app(
        database_url=f"sqlite:///{db_path}",
        policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
        check_runners=_make_check_runners(state),
        smtp_config=SMTPNotificationConfig(enabled=False),
        now_fn=clock,
    )
    client = _local_client(app)

    site_id = client.post(
        "/api/sites",
        json={
            "name": "Partial Coverage Lab",
            "target_url": "http://localhost:8081/",
            "request_local_lab": True,
        },
    ).json()["id"]

    # Partial scan: tls passed cleanly, security_headers errored, cookies skipped
    scan_id = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["tls", "security_headers", "cookies"]},
    ).json()["scan"]["id"]

    resp = client.get(f"/api/scans/{scan_id}/report")
    assert resp.status_code == 200
    body = resp.text
    assert "Unscored" in body
    assert "100/100" not in body
    assert "Unscored / Incomplete Scan Coverage" in body
    assert "1 failed, 1 skipped" in body
    assert "Failed (Error)" in body
    assert "Skipped" in body
    assert "Passed" in body
    assert "transport_timeout" in body
    assert "policy_skipped" in body
    assert "Unassessed checks remain inconclusive" in body


def test_html_injection_and_secret_path_redaction_in_report(tmp_path) -> None:
    db_path = tmp_path / "reports_xss_secrets.db"
    clock = _MutableClock(_ts(13, 0))

    def _malicious_error_runner(ctx) -> CheckResult:
        return CheckResult(
            check_id="security_headers",
            status=CheckStatus.ERROR,
            assessed_controls={},
            is_complete=False,
            error_code="probe_error",
            error_message=(
                "<script>alert('xss')</script> <svg onload=alert(1)> "
                "password=supersecretpw Bearer deadbeef123 wsps-verify=toksecret "
                "sqlite:///home/example-user/app.db "
                "/home/example-user/Projects/secret.txt cookie=session123"
            ),
            target_origin=ctx.validated_target.origin,
        )

    app = create_app(
        database_url=f"sqlite:///{db_path}",
        policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
        check_runners={
            "security_headers": _malicious_error_runner,
            "cookies": _make_check_runners({})["cookies"],
        },
        smtp_config=SMTPNotificationConfig(enabled=False),
        now_fn=clock,
    )
    client = _local_client(app)

    site_id = client.post(
        "/api/sites",
        json={
            "name": "<script>alert(1)</script>Client\"&Site",
            "target_url": "http://localhost:8081/",
            "request_local_lab": True,
        },
    ).json()["id"]

    scan_id = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["security_headers", "cookies"]},
    ).json()["scan"]["id"]

    resp = client.get(f"/api/scans/{scan_id}/report")
    assert resp.status_code == 200
    body = resp.text

    # Unescaped HTML injection payloads must never exist
    assert "<script>" not in body
    assert "<svg " not in body
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in body

    # Credentials, bearer tokens, verification tokens, cookies, sqlite paths, disk paths redacted
    for secret_fragment in (
        "supersecretpw",
        "deadbeef123",
        "toksecret",
        "/home/example-user/Projects/secret.txt",
        "/home/example-user/app.db",
        "session123",
    ):
        assert secret_fragment not in body

    # Defense-in-depth: direct report rendering also redacts evidence keys and URL credentials.
    synthetic_scan = ScanView(
        id=99,
        site_id=1,
        trigger_source="manual",
        status="completed",
        abort_reason=None,
        site_name_snapshot="<img src=x onerror=alert(1)>",
        target_origin_snapshot="https://target.local",
        target_path_snapshot="/",
        target_url_snapshot="https://target.local/",
        is_local_lab_snapshot=False,
        verification_status_snapshot="verified",
        requested_checks=("security_headers",),
        completed_checks_count=1,
        failed_checks_count=0,
        skipped_checks_count=0,
        posture_score=85,
        error_code=None,
        error_message=None,
        queued_at=_ts(13, 0),
        started_at=_ts(13, 0),
        finished_at=_ts(13, 0),
    )
    synthetic_obs = FindingObservationView(
        id=1,
        site_id=1,
        scan_id=99,
        check_result_id=1,
        finding_record_id=1,
        fingerprint_key="abcdef1234567890",
        check_id="security_headers",
        rule_id="headers.csp.missing",
        title="<b>CSP</b>",
        severity="high",
        condition="missing",
        lifecycle_status="new",
        affected_resource="https://admin:pw999@target.local/",
        summary="<script>bad</script>",
        evidence={"cookie": "raw-cookie-val", "raw_body": "RAW_FILE_BODY", "header": "CSP"},
        remediation={"summary": "Fix header", "nginx": "add_header <bad>;"},
        is_vulnerability=False,
        cvss_v4_vector=None,
        cvss_v4_score=None,
        observed_at=_ts(13, 0),
    )
    direct_html = render_printable_scan_report_html(
        build_printable_report_data(
            scan=synthetic_scan,
            checks=[
                CheckResultView(
                    id=1,
                    site_id=1,
                    scan_id=99,
                    check_id="security_headers",
                    status="finding",
                    is_complete=True,
                    target_origin="https://target.local",
                    assessed_controls={},
                    error_code=None,
                    error_message=None,
                    executed_at=_ts(13, 0),
                )
            ],
            observations=[synthetic_obs],
            lifecycle_events=(),
            regression_events=(),
            site_scans=[synthetic_scan],
            generated_at=_ts(13, 5),
        )
    )
    assert "<img " not in direct_html
    assert "<script>" not in direct_html
    assert "pw999" not in direct_html
    assert "raw-cookie-val" not in direct_html
    assert "RAW_FILE_BODY" not in direct_html
    assert "<b>CSP</b>" not in direct_html

    # Also test direct redaction helper preserves safe target URL path while scrubbing disk path
    redacted = redact_report_text(
        "URL https://u:p@example.com/.env failed at /var/log/scanner.log"
    )
    assert "https://[REDACTED]@example.com/.env" in redacted
    assert "/var/log/scanner.log" not in redacted
    assert "p@" not in redacted


def test_report_redacts_auth_headers_json_secrets_tokens_and_cookies_while_preserving_safe_content() -> None:
    malicious_error = (
        "Failed request | Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ= | "
        "Authorization: Bearer jwt.payload.sig999 | "
        "Basic b3RoZXI6c2VjcmV0 | "
        "token=unquoted_tok_111 authorization=auth_assign_222 "
        '{"password": "json_pw_333", "secret": "json_sec_444", '
        '"token": "json_tok_555", "api_key": "sk_live_666", '
        '"credentials": "user:json_cred_777"} | '
        "Cookie: JSESSIONID=java_sess_888; PHPSESSID=php_sess_999 | "
        "Set-Cookie: sid=set_cookie_000; HttpOnly | "
        "session_id=explicit_sess_121 sqlite:///var/lib/wsps/scanner.db "
        "/home/operator/.ssh/id_rsa <b>escaped</b>"
    )
    synthetic_scan = ScanView(
        id=42,
        site_id=1,
        trigger_source="manual",
        status="partial",
        abort_reason=None,
        site_name_snapshot="Client Target",
        target_origin_snapshot="https://app.example.com",
        target_path_snapshot="/portal",
        target_url_snapshot="https://app.example.com/portal",
        is_local_lab_snapshot=False,
        verification_status_snapshot="verified",
        requested_checks=("security_headers", "cookies"),
        completed_checks_count=1,
        failed_checks_count=1,
        skipped_checks_count=0,
        posture_score=None,
        error_code="probe_error",
        error_message=malicious_error,
        queued_at=_ts(15, 0),
        started_at=_ts(15, 0),
        finished_at=_ts(15, 1),
    )
    synthetic_obs = FindingObservationView(
        id=10,
        site_id=1,
        scan_id=42,
        check_result_id=2,
        finding_record_id=10,
        fingerprint_key="1234567890abcdef",
        check_id="cookies",
        rule_id="cookies.secure.missing",
        title="Missing Secure Flag on Session Cookie",
        severity="medium",
        condition="weak",
        lifecycle_status="new",
        affected_resource="https://app.example.com/portal",
        summary="Sensitive session cookie lacked Secure attribute during Basic Scan.",
        evidence={
            "cookie_names": ["sessionid", "csrftoken"],
            "cookie_count": 2,
            "has_high_sensitivity_cookie": True,
            "scheme": "https",
            "detail_note": (
                '{"api_key": "ev_api_key_secret", "token": "ev_tok_secret"} '
                "Authorization: Bearer ev_bearer_secret Cookie: sid=ev_cookie_secret"
            ),
        },
        remediation={
            "summary": "Mark cookies Secure.",
            "nginx": "proxy_cookie_flags ~ secure;",
        },
        is_vulnerability=False,
        cvss_v4_vector=None,
        cvss_v4_score=None,
        observed_at=_ts(15, 1),
    )

    rendered = render_printable_scan_report_html(
        build_printable_report_data(
            scan=synthetic_scan,
            checks=[
                CheckResultView(
                    id=1,
                    site_id=1,
                    scan_id=42,
                    check_id="security_headers",
                    status="error",
                    is_complete=False,
                    target_origin="https://app.example.com",
                    assessed_controls={},
                    error_code="upstream_error",
                    error_message=malicious_error,
                    executed_at=_ts(15, 0),
                ),
                CheckResultView(
                    id=2,
                    site_id=1,
                    scan_id=42,
                    check_id="cookies",
                    status="finding",
                    is_complete=True,
                    target_origin="https://app.example.com",
                    assessed_controls={"cookies": "weak"},
                    error_code=None,
                    error_message=None,
                    executed_at=_ts(15, 1),
                ),
            ],
            observations=[synthetic_obs],
            lifecycle_events=(),
            regression_events=(),
            site_scans=[synthetic_scan],
            generated_at=_ts(15, 2),
        )
    )

    forbidden_secrets = (
        "YWRtaW46c3VwZXJzZWNyZXQ=",
        "jwt.payload.sig999",
        "b3RoZXI6c2VjcmV0",
        "unquoted_tok_111",
        "auth_assign_222",
        "json_pw_333",
        "json_sec_444",
        "json_tok_555",
        "sk_live_666",
        "json_cred_777",
        "java_sess_888",
        "php_sess_999",
        "set_cookie_000",
        "explicit_sess_121",
        "ev_api_key_secret",
        "ev_tok_secret",
        "ev_bearer_secret",
        "ev_cookie_secret",
        "/var/lib/wsps/scanner.db",
        "/home/operator/.ssh/id_rsa",
    )
    for secret in forbidden_secrets:
        assert secret not in rendered

    # HTML escaping and path/SQLite URL redaction continue working.
    assert "<b>escaped</b>" not in rendered
    assert "&lt;b&gt;escaped&lt;/b&gt;" in rendered
    assert "sqlite:///[REDACTED]" in rendered
    assert "[REDACTED_PATH]" in rendered

    # Safe target URLs, prose, and useful non-secret security evidence are preserved.
    assert "https://app.example.com/portal" in rendered
    assert "Basic Scan" in rendered
    assert "sessionid, csrftoken" in rendered
    assert "cookie_names" in rendered
    assert "cookie_count" in rendered
    assert "has_high_sensitivity_cookie" in rendered


def test_basic_auth_redaction_preserves_prose_and_redacts_credentials() -> None:
    # 1. Ordinary prose and camelCase identifiers starting with "Basic " remain unchanged.
    for prose in (
        "Basic Scan results show good posture",
        "Basic Authentication Setup check passed",
        "Basic scanResults",
        "Basic securityHeaders",
    ):
        assert redact_report_text(prose) == prose

    # 2. Valid standalone Basic base64 credentials are redacted.
    standalone_padded = redact_report_text("Header Basic dXNlcjpwYXNzd29yZA== rejected")
    assert "dXNlcjpwYXNzd29yZA==" not in standalone_padded
    assert "Basic [REDACTED]" in standalone_padded

    standalone_unpadded = redact_report_text("Sent Basic dXNlcjpwYXNz to upstream")
    assert "dXNlcjpwYXNz" not in standalone_unpadded
    assert "Basic [REDACTED]" in standalone_unpadded

    standalone_short = redact_report_text("Token Basic YTpi leaked")
    assert "YTpi" not in standalone_short
    assert "Basic [REDACTED]" in standalone_short

    # 3. Explicit Authorization: Basic credentials remain unconditionally redacted, including short values.
    auth_header_b64 = redact_report_text("Failed: Authorization: Basic YTpi")
    assert "YTpi" not in auth_header_b64
    assert "[REDACTED]" in auth_header_b64

    auth_header_short = redact_report_text("Failed: Authorization: Basic xyz")
    assert "xyz" not in auth_header_short
    assert "[REDACTED]" in auth_header_short


def test_report_redacts_private_key_and_access_key_evidence_while_preserving_safe_metadata() -> None:
    scan = ScanView(
        id=99,
        site_id=1,
        trigger_source="manual",
        status="completed",
        abort_reason=None,
        site_name_snapshot="Client Target",
        target_origin_snapshot="https://app.example.com",
        target_path_snapshot="/portal",
        target_url_snapshot="https://app.example.com/portal",
        is_local_lab_snapshot=False,
        verification_status_snapshot="verified",
        requested_checks=("cookies",),
        completed_checks_count=1,
        failed_checks_count=0,
        skipped_checks_count=0,
        posture_score=75,
        error_code=None,
        error_message=None,
        queued_at=_ts(16, 0),
        started_at=_ts(16, 0),
        finished_at=_ts(16, 1),
    )
    obs = FindingObservationView(
        id=11,
        site_id=1,
        scan_id=99,
        check_result_id=1,
        finding_record_id=11,
        fingerprint_key="abcdef1234567890",
        check_id="cookies",
        rule_id="cookies.secure.missing",
        title="Sensitive Key Material Exposure Check",
        severity="high",
        condition="weak",
        lifecycle_status="new",
        affected_resource="https://app.example.com/portal",
        summary="Check captured evidence fields alongside safe metadata.",
        evidence={
            "private_key": "pem_priv_material_secret_value_111",
            "private-key": "pem_hyphen_priv_material_secret_value_222",
            "access_key": "AKIA_ACCESS_KEY_SECRET_333",
            "access-key": "AKIA_HYPHEN_ACCESS_KEY_SECRET_444",
            "cookie_names": ["sessionid", "csrftoken"],
            "cookie_count": 2,
            "has_high_sensitivity_cookie": True,
            "scheme": "https",
        },
        remediation={"summary": "Remove exposed key material."},
        is_vulnerability=False,
        cvss_v4_vector=None,
        cvss_v4_score=None,
        observed_at=_ts(16, 1),
    )

    rendered = render_printable_scan_report_html(
        build_printable_report_data(
            scan=scan,
            checks=[
                CheckResultView(
                    id=1,
                    site_id=1,
                    scan_id=99,
                    check_id="cookies",
                    status="finding",
                    is_complete=True,
                    target_origin="https://app.example.com",
                    assessed_controls={"cookies": "weak"},
                    error_code=None,
                    error_message=None,
                    executed_at=_ts(16, 1),
                ),
            ],
            observations=[obs],
            lifecycle_events=(),
            regression_events=(),
            site_scans=[scan],
            generated_at=_ts(16, 2),
        )
    )

    for key in ("private_key", "private-key", "access_key", "access-key"):
        assert f"<dt>{key}</dt><dd class='mono'>[REDACTED]</dd>" in rendered

    for secret in (
        "pem_priv_material_secret_value_111",
        "pem_hyphen_priv_material_secret_value_222",
        "AKIA_ACCESS_KEY_SECRET_333",
        "AKIA_HYPHEN_ACCESS_KEY_SECRET_444",
    ):
        assert secret not in rendered

    assert "sessionid, csrftoken" in rendered
    assert "cookie_names" in rendered
    assert "cookie_count" in rendered
    assert "has_high_sensitivity_cookie" in rendered
    assert "<dt>scheme</dt><dd class='mono'>https</dd>" in rendered


def test_report_invalid_missing_queued_and_local_boundary_errors(tmp_path) -> None:
    db_path = tmp_path / "reports_errors.db"
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",))
    engine = create_sqlite_engine(f"sqlite:///{db_path}")
    init_db(engine)
    site_repo = SiteRepository(engine, policy)
    scan_repo = ScanRepository(engine, policy)
    site = site_repo.register_site(
        name="Queued Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(9, 0),
    )
    queued_scan = scan_repo.enqueue_scan(
        site_id=site.id,
        requested_checks=("security_headers",),
        trigger_source="manual",
        now=_ts(9, 5),
    )

    app = create_app(
        database_url=f"sqlite:///{db_path}",
        policy=policy,
        smtp_config=SMTPNotificationConfig(enabled=False),
    )
    client = _local_client(app)

    assert client.get("/api/scans/0/report").status_code == 422
    assert client.get("/api/scans/-5/report").status_code == 422
    assert client.get("/api/scans/not-an-int/report").status_code == 422
    assert client.get("/api/scans/999999/report").status_code == 404
    assert client.get(f"/api/scans/{queued_scan.id}/report").status_code == 409
    assert (
        client.get(
            f"/api/scans/{queued_scan.id}/report",
            headers={"X-Forwarded-For": "198.51.100.10"},
        ).status_code
        == 403
    )


def test_historical_scan_report_remains_immutable_after_newer_scans_and_site_changes(
    tmp_path,
) -> None:
    db_path = tmp_path / "reports_history.db"
    clock = _MutableClock(_ts(8, 0))
    state: dict[str, object] = {"security_headers": "clean", "cookies": "clean"}
    app = create_app(
        database_url=f"sqlite:///{db_path}",
        policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
        check_runners=_make_check_runners(state),
        smtp_config=SMTPNotificationConfig(enabled=False),
        now_fn=clock,
    )
    client = _local_client(app)

    site_id = client.post(
        "/api/sites",
        json={
            "name": "Historical Snapshot Target",
            "target_url": "http://localhost:8081/",
            "request_local_lab": True,
        },
    ).json()["id"]

    # Scan 1: Clean (100/100)
    s1 = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["security_headers", "cookies"]},
    ).json()["scan"]
    assert s1["posture_score"] == 100

    # Scan 2: Vulnerable (CSP -8 and Referrer-Policy -3 removed -> 89/100)
    clock.now = _ts(9, 0)
    state["security_headers"] = "vulnerable"
    s2 = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["security_headers", "cookies"]},
    ).json()["scan"]
    scan2_id = s2["id"]
    assert s2["posture_score"] == 89

    report_before = client.get(f"/api/scans/{scan2_id}/report").text
    assert "89/100" in report_before
    assert "Missing Content-Security-Policy" in report_before

    # Now execute Scan 3 (restores CSP -> 100/100) AND soft-delete site!
    clock.now = _ts(10, 0)
    state["security_headers"] = "clean"
    s3 = client.post(
        f"/api/sites/{site_id}/scans",
        json={"requested_checks": ["security_headers", "cookies"]},
    ).json()["scan"]
    assert s3["posture_score"] == 100
    assert client.delete(f"/api/sites/{site_id}").status_code == 200

    # Re-fetch Scan 2's historical report using same timestamp check via clock reset:
    # Must remain byte-for-byte identical, never include Scan #3, never flip to 100/100!
    clock.now = _ts(9, 0)
    report_after = client.get(f"/api/scans/{scan2_id}/report").text
    assert report_after == report_before
    assert f"#{s3['id']}" not in report_after
    assert "Historical Snapshot Target" in report_after

    # Also verify pure report builder directly strips future scans
    engine = create_sqlite_engine(f"sqlite:///{db_path}")
    scan_repo = ScanRepository(
        engine,
        ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
    )
    data = build_printable_report_data(
        scan=scan_repo.get_scan(scan2_id),
        checks=scan_repo.list_check_results(scan2_id),
        observations=scan_repo.list_observations_for_scan(scan2_id),
        lifecycle_events=scan_repo.list_lifecycle_events_for_scan(scan2_id),
        regression_events=(),
        site_scans=scan_repo.list_scans_for_site(site_id),
        generated_at=_ts(9, 0) + timedelta(hours=5),
    )
    assert [s.id for s in data.historical_scans] == [scan2_id, s1["id"]]
    assert "2026-12-08 14:00:00 UTC" in render_printable_scan_report_html(data)
