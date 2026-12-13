"""End-to-end Basic Scan orchestration, local-lab integration, and security tests."""

from __future__ import annotations

from collections.abc import Iterator
import contextlib
from datetime import UTC, datetime, timedelta
import http.server
import pathlib
import socket
import ssl
import subprocess
import threading

import pytest
from sqlalchemy import event, text
from sqlalchemy.engine import Engine

from website_security_posture_scanner.checks import (
    CERTIFICATE_CHECK_ID,
    COOKIES_CHECK_ID,
    EXPOSED_PATHS_CHECK_ID,
    HTTPS_REDIRECT_CHECK_ID,
    MIXED_CONTENT_CHECK_ID,
    REGISTERED_CHECK_SPECS,
    SECURITY_HEADERS_CHECK_ID,
    TLS_CHECK_ID,
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.safe_transport import (
    CertificateVerificationStatus,
    PrimaryHandshakeStatus,
    ProtocolSupportStatus,
    TLSCertificateDetails,
    TLSEndpointInspection,
    TLSProtocolProbe,
    TLSTransportErrorCategory,
    TransportConfig,
    inspect_tls_endpoint,
)
from website_security_posture_scanner.scan_engine import (
    BASIC_SCAN_CHECKS,
    DEFAULT_BASIC_RUNNERS,
    ScanExecutionConfig,
    ScanExecutionService,
    ScanProfile,
    UnsupportedScanProfileError,
)
import website_security_posture_scanner.scan_engine as scan_engine_module
from website_security_posture_scanner.scoring import PostureLabel
from website_security_posture_scanner.storage import create_sqlite_engine, init_db
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    PersistenceValidationError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)

_T0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=UTC)

_HARDENED_HEADERS: list[tuple[str, str]] = [
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]


def _create_ca(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    ca_key = tmp_path / "ca.key"
    ca_cert = tmp_path / "ca.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_cert),
            "-days",
            "120",
            "-subj",
            "/CN=Lab Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, ca_key


def _issue_cert(
    tmp_path: pathlib.Path,
    *,
    name: str,
    ca_cert: pathlib.Path,
    ca_key: pathlib.Path,
    san: str,
    days: int = 60,
) -> tuple[pathlib.Path, pathlib.Path]:
    key = tmp_path / f"{name}.key"
    csr = tmp_path / f"{name}.csr"
    cert = tmp_path / f"{name}.pem"
    ext = tmp_path / f"{name}.ext"
    ext.write_text(
        f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(csr),
            "-subj",
            f"/CN={name}",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(cert),
            "-days",
            str(days),
            "-extfile",
            str(ext),
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


@contextlib.contextmanager
def _run_https_lab_server(
    cert_file: pathlib.Path,
    key_file: pathlib.Path,
    headers_provider: list[tuple[str, str]],
    *,
    status_code: int = 200,
) -> Iterator[int]:
    """Run a local HTTPS server serving dynamic response headers and handling TLS probes cleanly."""

    class _LabHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(status_code)
            for k, v in list(headers_provider):
                self.send_header(k, v)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


@contextlib.contextmanager
def _run_http_redirect_server(location: str) -> Iterator[int]:
    class _RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _setup_memory(
    *,
    trusted_labs: tuple[str, ...] = ("http://127.0.0.1:8080",),
) -> tuple[Engine, ScannerPolicyConfig, SiteRepository, ScanRepository]:
    engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=trusted_labs)
    return engine, policy, SiteRepository(engine, policy), ScanRepository(engine, policy)


def _make_finding(check_id: str, rule_id: str, severity: Severity, origin: str = "https://example.com") -> FindingObservation:
    evidence = (
        {"header": "Content-Security-Policy", "report_only_present": False}
        if check_id == SECURITY_HEADERS_CHECK_ID
        else {
            "supported_protocols": ("TLSv1.2", "TLSv1.0"),
            "deprecated_protocols": ("TLSv1.0",),
            "inconclusive_protocols": (),
            "probe_complete": True,
            "pfs_tls13_status": "unassessed",
        }
    )
    return FindingObservation(
        check_id=check_id,
        rule_id=rule_id,
        fingerprint_key=f"{check_id}:{rule_id}:{origin}",
        title=f"Title {rule_id}",
        severity=severity,
        condition=ObservationStatus.WEAK,
        affected_resource=origin,
        summary="Controlled configuration posture issue.",
        evidence=evidence,
        remediation=RemediationGuidance(summary="Apply secure server hardening."),
    )


def _pass_result(check_id: str, origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.PASSED,
        target_origin=origin,
        assessed_controls={},
        is_complete=True,
        findings=(),
    )


def _error_result(check_id: str, origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.ERROR,
        target_origin=origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="timeout_error",
        error_message="Network request timed out.",
    )


def _skipped_result(check_id: str, origin: str = "https://example.com") -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.SKIPPED,
        target_origin=origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code="check_skipped",
        error_message="Check was skipped.",
    )


class TestLocalLabEndToEndAndLifecycle:
    """Real HTTPS local-lab end-to-end tests covering good, bad, and multi-scan lifecycle."""

    def test_hardened_and_misconfigured_local_labs_and_shared_tls_inspection(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, ca_key = _create_ca(tmp_path)
        good_cert, good_key = _issue_cert(
            tmp_path, name="good", ca_cert=ca_cert, ca_key=ca_key, san="IP:127.0.0.1", days=60
        )
        # Deliberately short expiry cert (5 days -> certificate.expiring_critical) + bad headers.
        bad_cert, bad_key = _issue_cert(
            tmp_path, name="bad", ca_cert=ca_cert, ca_key=ca_key, san="IP:127.0.0.1", days=5
        )
        good_headers = list(_HARDENED_HEADERS)
        bad_headers: list[tuple[str, str]] = [
            ("Set-Cookie", "session=SUPER_SECRET_COOKIE; Path=/"),
            ("Strict-Transport-Security", "max-age=60?token=LEAK_HDR"),
        ]

        with (
            _run_https_lab_server(good_cert, good_key, good_headers) as good_port,
            _run_https_lab_server(bad_cert, bad_key, bad_headers) as bad_port,
        ):
            good_origin = f"https://127.0.0.1:{good_port}"
            bad_origin = f"https://127.0.0.1:{bad_port}"
            db_path = tmp_path / "lab.db"
            engine = create_sqlite_engine(f"sqlite:///{db_path}")
            init_db(engine)

            # Track active SQLite transaction state to verify ZERO socket connects occur inside transactions.
            tx_state = {"depth": 0}

            @event.listens_for(engine, "begin")
            def _on_begin(_conn) -> None:
                tx_state["depth"] += 1

            @event.listens_for(engine, "commit")
            def _on_commit(_conn) -> None:
                tx_state["depth"] = max(0, tx_state["depth"] - 1)

            @event.listens_for(engine, "rollback")
            def _on_rollback(_conn) -> None:
                tx_state["depth"] = max(0, tx_state["depth"] - 1)

            real_connect = socket.socket.connect

            def _guarded_connect(sock, addr):
                assert tx_state["depth"] == 0, "Network I/O attempted inside DB transaction!"
                return real_connect(sock, addr)

            monkeypatch.setattr(socket.socket, "connect", _guarded_connect)

            inspection_calls: list[str] = []

            def _counting_tls_inspector(raw_url: str, **kwargs):
                inspection_calls.append(raw_url)
                return inspect_tls_endpoint(raw_url, **kwargs)

            policy = ScannerPolicyConfig(trusted_local_lab_origins=(good_origin, bad_origin))
            sites = SiteRepository(engine, policy)
            scans = ScanRepository(engine, policy)
            service = ScanExecutionService(
                scans,
                policy=policy,
                config=ScanExecutionConfig(
                    transport_config=TransportConfig(ca_file=str(ca_cert)),
                    max_concurrency=1,
                ),
                tls_inspector=_counting_tls_inspector,
            )

            good_site = sites.register_site(name="Good Lab", target_url=good_origin, request_local_lab=True)
            bad_site = sites.register_site(name="Bad Lab", target_url=bad_origin, request_local_lab=True)

            # 1. Hardened site receives score 100 ("Strong") and uses ONE TLS inspection for tls + certificate.
            good_out = service.trigger_and_run_scan(site_id=good_site.id)
            assert good_out.scan.status == "completed"
            assert good_out.scan.completed_checks_count == len(BASIC_SCAN_CHECKS) == 7
            assert good_out.scan.posture_score == 100
            assert good_out.score_summary is not None
            assert good_out.score_summary.score == 100
            assert good_out.score_summary.label == PostureLabel.STRONG
            assert len(inspection_calls) == 1
            assert scans.list_findings_for_site(good_site.id) == []

            # 2. Bad site produces expected security_headers, cookies, and certificate findings without leaking Set-Cookie/query tokens.
            bad_out_1 = service.trigger_and_run_scan(site_id=bad_site.id)
            assert bad_out_1.scan.status == "completed"
            assert bad_out_1.scan.completed_checks_count == len(BASIC_SCAN_CHECKS) == 7
            assert bad_out_1.scan.posture_score is not None and bad_out_1.scan.posture_score < 100
            assert len(inspection_calls) == 2
            bad_crs = {cr.check_id: cr for cr in scans.list_check_results(bad_out_1.scan.id)}
            assert bad_crs[TLS_CHECK_ID].status == "passed"
            assert bad_crs[HTTPS_REDIRECT_CHECK_ID].status == "passed"
            assert bad_crs[MIXED_CONTENT_CHECK_ID].status == "passed"
            assert bad_crs[EXPOSED_PATHS_CHECK_ID].status == "passed"
            assert bad_crs[SECURITY_HEADERS_CHECK_ID].status == "finding"
            assert bad_crs[CERTIFICATE_CHECK_ID].status == "finding"
            assert bad_crs[COOKIES_CHECK_ID].status == "finding"
            obs_1 = scans.list_observations_for_scan(bad_out_1.scan.id)
            assert {(o.check_id, o.rule_id) for o in obs_1} == {
                (SECURITY_HEADERS_CHECK_ID, "headers.csp.missing"),
                (SECURITY_HEADERS_CHECK_ID, "headers.hsts.malformed"),
                (SECURITY_HEADERS_CHECK_ID, "headers.frame_protection.missing"),
                (SECURITY_HEADERS_CHECK_ID, "headers.referrer_policy.missing"),
                (SECURITY_HEADERS_CHECK_ID, "headers.permissions_policy.missing"),
                (CERTIFICATE_CHECK_ID, "certificate.expiring_critical"),
                (COOKIES_CHECK_ID, "cookies.missing_secure"),
                (COOKIES_CHECK_ID, "cookies.missing_httponly"),
                (COOKIES_CHECK_ID, "cookies.missing_samesite"),
            }
            assert all(o.is_vulnerability is False and o.cvss_v4_score is None for o in obs_1)
            serialized_obs = repr(obs_1)
            assert "SUPER_SECRET_COOKIE" not in serialized_obs
            assert "LEAK_HDR" not in serialized_obs

            # 3. Multi-scan lifecycle on good_site: remove CSP/HSTS -> new -> persistent -> restore -> resolved -> remove -> reappeared.
            good_headers.clear()
            bad1 = service.trigger_and_run_scan(site_id=good_site.id)
            assert bad1.scan.posture_score is not None and bad1.scan.posture_score < 100
            assert {f.lifecycle_state for f in scans.list_findings_for_site(good_site.id)} == {"new"}

            bad2 = service.trigger_and_run_scan(site_id=good_site.id)
            assert {f.lifecycle_state for f in scans.list_findings_for_site(good_site.id)} == {"persistent"}
            assert all(f.occurrence_count == 2 for f in scans.list_findings_for_site(good_site.id))

            good_headers.extend(_HARDENED_HEADERS)
            restored = service.trigger_and_run_scan(site_id=good_site.id)
            assert restored.scan.posture_score == 100
            assert {f.lifecycle_state for f in scans.list_findings_for_site(good_site.id)} == {"resolved"}

            good_headers.clear()
            regressed = service.trigger_and_run_scan(site_id=good_site.id)
            assert regressed.scan.posture_score is not None and regressed.scan.posture_score < 100
            assert {f.lifecycle_state for f in scans.list_findings_for_site(good_site.id)} == {"reappeared"}
            assert all(f.reappearance_count == 1 for f in scans.list_findings_for_site(good_site.id))


class TestFailureIsolationCancellationAndRaces:
    """Tests for check failures, cancellation hooks, concurrent races, and fallback error paths."""

    def test_partial_failure_isolates_checks_withholds_persisted_score_and_preserves_open_findings(
        self,
    ) -> None:
        _, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="Site", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        hdr_finding = _make_finding(SECURITY_HEADERS_CHECK_ID, "headers.csp.missing", Severity.HIGH)
        tls_finding = _make_finding(TLS_CHECK_ID, "tls.protocol.deprecated_version_supported", Severity.HIGH)

        # Scan 1 seeds findings for BOTH security_headers and tls.
        seed_service = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: CheckResult(
                    check_id=SECURITY_HEADERS_CHECK_ID,
                    status=CheckStatus.FINDING,
                    target_origin=ctx.validated_target.origin,
                    assessed_controls={},
                    is_complete=True,
                    findings=(hdr_finding,),
                ),
                TLS_CHECK_ID: lambda ctx: CheckResult(
                    check_id=TLS_CHECK_ID,
                    status=CheckStatus.FINDING,
                    target_origin=ctx.validated_target.origin,
                    assessed_controls={},
                    is_complete=True,
                    findings=(tls_finding,),
                ),
                CERTIFICATE_CHECK_ID: lambda ctx: _pass_result(CERTIFICATE_CHECK_ID),
            },
        )
        seed_out = seed_service.trigger_and_run_scan(
            site_id=site.id,
            requested_checks=(SECURITY_HEADERS_CHECK_ID, TLS_CHECK_ID, CERTIFICATE_CHECK_ID),
        )
        assert seed_out.scan.status == "completed"
        assert seed_out.scan.posture_score == 70  # 100 - 15 - 15

        # Scan 2: headers + cert pass, tls raises unexpected exception leaking secrets/URLs -> sanitized static error.
        def _boom_tls(ctx):
            raise RuntimeError("Cookie: secret=ABC https://example.com/?token=SECRET -----BEGIN CERTIFICATE-----")

        partial_service = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: _pass_result(SECURITY_HEADERS_CHECK_ID),
                TLS_CHECK_ID: _boom_tls,
                CERTIFICATE_CHECK_ID: lambda ctx: _pass_result(CERTIFICATE_CHECK_ID),
            },
        )
        partial_out = partial_service.trigger_and_run_scan(
            site_id=site.id,
            requested_checks=(SECURITY_HEADERS_CHECK_ID, TLS_CHECK_ID, CERTIFICATE_CHECK_ID),
        )
        assert partial_out.scan.status == "partial"
        assert partial_out.scan.completed_checks_count == 2
        assert partial_out.scan.failed_checks_count == 1
        assert partial_out.scan.posture_score is None
        assert partial_out.score_summary is not None
        assert partial_out.score_summary.score is None
        assert partial_out.score_summary.provisional_eligible_score == 100
        assert partial_out.score_summary.label == PostureLabel.UNSCORED
        assert partial_out.scan.error_code == "check_execution_error"
        assert partial_out.scan.error_message == "Check execution failed cleanly due to an internal error."
        assert "SECRET" not in (partial_out.scan.error_message or "")

        by_check = {f.check_id: f for f in scans.list_findings_for_site(site.id)}
        # Complete security_headers resolved its finding; failed tls left its finding open!
        assert by_check[SECURITY_HEADERS_CHECK_ID].lifecycle_state == "resolved"
        assert by_check[TLS_CHECK_ID].lifecycle_state == "new"

    def test_total_failure_all_skipped_and_missing_runner_outcomes(self) -> None:
        engine, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="Fail Site", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        # Total failure -> failed, posture_score=None.
        fail_svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                cid: (lambda ctx, c=cid: _error_result(c))
                for cid in BASIC_SCAN_CHECKS
            },
        )
        fail_out = fail_svc.trigger_and_run_scan(site_id=site.id)
        assert fail_out.scan.status == "failed"
        assert fail_out.scan.posture_score is None
        assert fail_out.score_summary is None

        # All skipped -> aborted(all_checks_skipped), posture_score=None.
        skip_svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                cid: (lambda ctx, c=cid: _skipped_result(c))
                for cid in BASIC_SCAN_CHECKS
            },
        )
        skip_out = skip_svc.trigger_and_run_scan(site_id=site.id)
        assert skip_out.scan.status == "aborted"
        assert skip_out.scan.abort_reason == "all_checks_skipped"
        assert skip_out.scan.posture_score is None

        # Missing runner in registry produces explicit ERROR check_result, never silent success.
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO check_catalog VALUES ('future_check', 'Future', 1, 1)"))
        queued_missing = scans.enqueue_scan(site_id=site.id, requested_checks=("future_check",))
        partial_missing_svc = ScanExecutionService(scans, policy=policy)
        missing_out = partial_missing_svc.run_queued_scan(queued_missing.id)
        assert missing_out.scan.status == "failed"
        assert missing_out.scan.posture_score is None
        crs = scans.list_check_results(queued_missing.id)
        assert len(crs) == 1
        assert crs[0].status == "error"
        assert crs[0].is_complete is False
        assert crs[0].error_code == "check_runner_unavailable"

    def test_cancellation_hooks_and_external_cancel_race_never_overwrite_terminal_state(
        self,
    ) -> None:
        _, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="Cancel Site", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        # Seed open finding to ensure cancellation NEVER resolves findings.
        seed_svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: CheckResult(
                    check_id=SECURITY_HEADERS_CHECK_ID,
                    status=CheckStatus.FINDING,
                    target_origin=ctx.validated_target.origin,
                    assessed_controls={},
                    is_complete=True,
                    findings=(_make_finding(SECURITY_HEADERS_CHECK_ID, "headers.csp.missing", Severity.HIGH),),
                )
            },
        )
        seed_svc.trigger_and_run_scan(site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,))

        # 1. Cancel before check 2 starts -> check 1 preserved, aborted(user_cancelled), finding stays open.
        calls = {"n": 0}

        def _cancel_after_first() -> bool:
            calls["n"] += 1
            return calls["n"] >= 2

        svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: _pass_result(SECURITY_HEADERS_CHECK_ID),
                TLS_CHECK_ID: lambda ctx: _pass_result(TLS_CHECK_ID),
            },
        )
        mid_cancel = svc.trigger_and_run_scan(
            site_id=site.id,
            requested_checks=(SECURITY_HEADERS_CHECK_ID, TLS_CHECK_ID),
            cancel_check=_cancel_after_first,
        )
        assert mid_cancel.scan.status == "aborted"
        assert mid_cancel.scan.abort_reason == "user_cancelled"
        assert mid_cancel.scan.posture_score is None
        assert len(scans.list_check_results(mid_cancel.scan.id)) == 1
        assert scans.list_findings_for_site(site.id)[0].lifecycle_state == "new"

        # 2. Cancel right before finalization (after all checks ran) -> aborted(user_cancelled), finding stays open.
        pre_fin_calls = {"n": 0}

        def _cancel_before_finalize() -> bool:
            pre_fin_calls["n"] += 1
            return pre_fin_calls["n"] >= 2

        pre_fin_cancel = svc.trigger_and_run_scan(
            site_id=site.id,
            requested_checks=(SECURITY_HEADERS_CHECK_ID,),
            cancel_check=_cancel_before_finalize,
        )
        assert pre_fin_cancel.scan.status == "aborted"
        assert pre_fin_cancel.scan.abort_reason == "user_cancelled"
        assert pre_fin_cancel.scan.posture_score is None
        assert scans.list_findings_for_site(site.id)[0].lifecycle_state == "new"

        # 3. External concurrent cancellation right before finalize_scan -> preserves external terminal state.
        raced_queued = scans.enqueue_scan(
            site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,)
        )

        def _externally_cancel_during_check(ctx):
            scans.cancel_scan(ctx.scan_id)
            return _pass_result(SECURITY_HEADERS_CHECK_ID)

        race_svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={SECURITY_HEADERS_CHECK_ID: _externally_cancel_during_check},
        )
        race_out = race_svc.run_queued_scan(raced_queued.id)
        assert race_out.scan.status == "aborted"
        assert race_out.scan.abort_reason == "user_cancelled"
        assert race_out.scan.posture_score is None
        assert scans.get_scan(raced_queued.id).status == "aborted"

    def test_finalize_error_preserves_original_exception_and_defensively_fails_only_if_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="Fin Fail", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: _pass_result(SECURITY_HEADERS_CHECK_ID),
            },
        )
        queued = scans.enqueue_scan(site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,))

        def _boom_finalize(*args, **kwargs):
            raise RuntimeError("Simulated persistence failure")

        monkeypatch.setattr(scans, "finalize_scan", _boom_finalize)
        with pytest.raises(RuntimeError, match="Simulated persistence failure"):
            svc.run_queued_scan(queued.id)

        failed = scans.get_scan(queued.id)
        assert failed.status == "failed"
        assert failed.error_code == "persistence_error"
        assert failed.posture_score is None

        # If already terminal (e.g. externally cancelled) when finalize_scan raises a non-transition error,
        # original error is preserved and terminal 'aborted' state is NEVER overwritten.
        queued2 = scans.enqueue_scan(site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,))

        def _boom_after_external_cancel(*args, **kwargs):
            scans.cancel_scan(queued2.id)
            raise RuntimeError("Simulated secondary failure after external cancel")

        monkeypatch.setattr(scans, "finalize_scan", _boom_after_external_cancel)
        with pytest.raises(RuntimeError, match="Simulated secondary failure"):
            svc.run_queued_scan(queued2.id)
        assert scans.get_scan(queued2.id).status == "aborted"
        assert scans.get_scan(queued2.id).abort_reason == "user_cancelled"

    def test_all_skipped_pre_finalization_cancellation_uses_all_checks_skipped(
        self,
    ) -> None:
        _, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="All Skip Cancel", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        # Seed open finding to ensure all-skipped pre-finalization cancellation NEVER resolves it.
        seed_svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: CheckResult(
                    check_id=SECURITY_HEADERS_CHECK_ID,
                    status=CheckStatus.FINDING,
                    target_origin=ctx.validated_target.origin,
                    assessed_controls={},
                    is_complete=True,
                    findings=(_make_finding(SECURITY_HEADERS_CHECK_ID, "headers.csp.missing", Severity.HIGH),),
                )
            },
        )
        seed_svc.trigger_and_run_scan(site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,))

        cancelled = {"flag": False}

        def _skipped_result(check_id: str) -> CheckResult:
            return CheckResult(
                check_id=check_id,
                status=CheckStatus.SKIPPED,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=False,
                findings=(),
            )

        def _skip_last_and_cancel(ctx) -> CheckResult:
            cancelled["flag"] = True
            return _skipped_result(BASIC_SCAN_CHECKS[-1])

        skip_all_runners = {
            cid: (lambda ctx, c=cid: _skipped_result(c))
            for cid in BASIC_SCAN_CHECKS[:-1]
        }
        skip_all_runners[BASIC_SCAN_CHECKS[-1]] = _skip_last_and_cancel
        svc = ScanExecutionService(
            scans,
            policy=policy,
            runners=skip_all_runners,
        )
        outcome = svc.trigger_and_run_scan(
            site_id=site.id,
            requested_checks=BASIC_SCAN_CHECKS,
            cancel_check=lambda: cancelled["flag"],
        )
        assert outcome.scan.status == "aborted"
        assert outcome.scan.abort_reason == "all_checks_skipped"
        assert outcome.scan.posture_score is None
        assert outcome.score_summary is None
        assert outcome.scan.completed_checks_count == 0
        assert outcome.scan.failed_checks_count == 0
        assert outcome.scan.skipped_checks_count == len(BASIC_SCAN_CHECKS)

        persisted_crs = scans.list_check_results(outcome.scan.id)
        assert len(persisted_crs) == len(BASIC_SCAN_CHECKS)
        assert all(cr.status == "skipped" for cr in persisted_crs)
        assert scans.list_findings_for_site(site.id)[0].lifecycle_state == "new"

    def test_partial_cancellation_with_invalid_result_is_atomic_and_defensively_aborts(
        self,
    ) -> None:
        _, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="Invalid Cancel", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        # Seed open finding to ensure failed cancellation persistence NEVER resolves it.
        seed_svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: CheckResult(
                    check_id=SECURITY_HEADERS_CHECK_ID,
                    status=CheckStatus.FINDING,
                    target_origin=ctx.validated_target.origin,
                    assessed_controls={},
                    is_complete=True,
                    findings=(_make_finding(SECURITY_HEADERS_CHECK_ID, "headers.csp.missing", Severity.HIGH),),
                )
            },
        )
        seed_svc.trigger_and_run_scan(site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,))

        cancelled = {"flag": False}

        def _invalid_tls_and_cancel(ctx) -> CheckResult:
            cancelled["flag"] = True
            invalid_finding = FindingObservation(
                check_id=TLS_CHECK_ID,
                rule_id="tls.protocol.deprecated_version_supported",
                fingerprint_key=f"{TLS_CHECK_ID}:bad:{ctx.validated_target.origin}",
                title="Invalid unallowlisted evidence",
                severity=Severity.HIGH,
                condition=ObservationStatus.WEAK,
                affected_resource=ctx.validated_target.origin,
                summary="Should be rejected by sanitization.",
                evidence={"raw_cookie": "Set-Cookie: session=DO_NOT_PERSIST"},
                remediation=RemediationGuidance(summary="Disable deprecated TLS."),
            )
            return CheckResult(
                check_id=TLS_CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=ctx.validated_target.origin,
                assessed_controls={},
                is_complete=True,
                findings=(invalid_finding,),
            )

        svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={
                SECURITY_HEADERS_CHECK_ID: lambda ctx: _pass_result(
                    SECURITY_HEADERS_CHECK_ID, ctx.validated_target.origin
                ),
                TLS_CHECK_ID: _invalid_tls_and_cancel,
                CERTIFICATE_CHECK_ID: lambda ctx: _pass_result(
                    CERTIFICATE_CHECK_ID, ctx.validated_target.origin
                ),
            },
        )
        queued = scans.enqueue_scan(site_id=site.id, requested_checks=BASIC_SCAN_CHECKS)

        with pytest.raises(PersistenceValidationError):
            svc.run_queued_scan(queued.id, cancel_check=lambda: cancelled["flag"])

        aborted = scans.get_scan(queued.id)
        assert aborted.status == "aborted"
        assert aborted.abort_reason == "user_cancelled"
        assert aborted.posture_score is None
        assert aborted.completed_checks_count == 0
        assert aborted.failed_checks_count == 0
        assert aborted.skipped_checks_count == 0
        # Atomic rollback ensures neither the valid first result nor invalid second result persisted.
        assert scans.list_check_results(queued.id) == []
        assert scans.list_observations_for_scan(queued.id) == []
        assert scans.list_findings_for_site(site.id)[0].lifecycle_state == "new"


class TestSecurityBoundariesCatalogDeactivationAndProfiles:
    """Negative security tests for SSRF, redirects, authorization, catalog deactivation, and profiles."""

    def test_profile_and_config_constraints_and_prestart_catalog_deactivation(
        self,
    ) -> None:
        engine, policy, sites, scans = _setup_memory()
        site = sites.register_site(name="Auth Site", target_url="https://example.com")
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T0)

        with pytest.raises(ValueError, match="max_concurrency=1"):
            ScanExecutionConfig(max_concurrency=2)
        with pytest.raises(ValueError, match="request_delay_seconds"):
            ScanExecutionConfig(request_delay_seconds=-0.1)

        network_called = {"flag": False}

        def _forbid_runner(ctx):
            network_called["flag"] = True
            return _pass_result(SECURITY_HEADERS_CHECK_ID)

        svc = ScanExecutionService(
            scans,
            policy=policy,
            runners={SECURITY_HEADERS_CHECK_ID: _forbid_runner},
        )

        # Deep Scan fails explicitly before touching DB.
        with pytest.raises(UnsupportedScanProfileError, match="Deep Scan"):
            svc.trigger_and_run_scan(site_id=site.id, profile=ScanProfile.DEEP)
        with pytest.raises(UnsupportedScanProfileError, match="outside the Basic Scan"):
            svc.trigger_and_run_scan(site_id=site.id, requested_checks=("deep_crawl",))

        # Policy mismatch rejected.
        with pytest.raises(AuthorizationPolicyError):
            ScanExecutionService(
                scans,
                policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:9000",)),
            )

        # Deactivated check before start aborts with zero network activity.
        queued = scans.enqueue_scan(site_id=site.id, requested_checks=(SECURITY_HEADERS_CHECK_ID,))
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE check_catalog SET is_active = 0 WHERE check_id = 'security_headers'")
            )
        aborted_out = svc.run_queued_scan(queued.id)
        assert aborted_out.scan.status == "aborted"
        assert aborted_out.scan.abort_reason == "policy_disabled"
        assert network_called["flag"] is False

    def test_unverified_site_ssrf_redirect_blocking_and_single_scan_tls_scope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, _, sites, scans = _setup_memory(trusted_labs=())
        ext_unverified = sites.register_site(name="Unver", target_url="https://example.com")

        # Unverified external site cannot start or trigger any network socket.
        def _forbid_socket(*args, **kwargs):
            raise AssertionError("Socket opened for unauthorized target!")

        monkeypatch.setattr(socket.socket, "connect", _forbid_socket)
        svc = ScanExecutionService(scans, policy=sites.policy)
        with pytest.raises(AuthorizationPolicyError, match="verified"):
            svc.trigger_and_run_scan(site_id=ext_unverified.id)
        monkeypatch.undo()

        # Unapproved redirect to metadata IP inside HTTP target is blocked by safe_transport without connecting.
        connect_attempts: list[object] = []
        orig_connect = socket.socket.connect

        def _tracking_connect(sock, addr):
            connect_attempts.append(addr)
            return orig_connect(sock, addr)

        monkeypatch.setattr(socket.socket, "connect", _tracking_connect)
        with _run_http_redirect_server("http://169.254.169.254/latest/meta-data/") as port:
            lab_origin = f"http://127.0.0.1:{port}"
            engine, policy, sites_lab, scans_lab = _setup_memory(trusted_labs=(lab_origin,))
            lab_site = sites_lab.register_site(
                name="Redirect SSRF Lab", target_url=lab_origin, request_local_lab=True
            )
            lab_svc = ScanExecutionService(scans_lab, policy=policy)
            out = lab_svc.trigger_and_run_scan(
                site_id=lab_site.id, requested_checks=BASIC_SCAN_CHECKS
            )
            # security_headers & cookies error on unsafe redirect; https_redirect records unapproved_redirect_target;
            # mixed_content/tls/cert are PASSED (not_applicable for http); exposed_paths does not follow redirects.
            assert out.scan.status == "partial"
            assert out.scan.posture_score is None
            assert all(
                not (isinstance(addr, tuple) and addr and addr[0] == "169.254.169.254")
                for addr in connect_attempts
            )
            by_check = {cr.check_id: cr for cr in scans_lab.list_check_results(out.scan.id)}
            assert by_check[SECURITY_HEADERS_CHECK_ID].status == "error"
            assert by_check[SECURITY_HEADERS_CHECK_ID].error_code == "redirect_validation_error"
            assert "169.254.169.254" not in (by_check[SECURITY_HEADERS_CHECK_ID].error_message or "")
            assert by_check[COOKIES_CHECK_ID].status == "error"
            assert by_check[COOKIES_CHECK_ID].error_code == "redirect_validation_error"
            assert by_check[HTTPS_REDIRECT_CHECK_ID].status == "finding"
            obs_rules = {(o.check_id, o.rule_id) for o in scans_lab.list_observations_for_scan(out.scan.id)}
            assert (HTTPS_REDIRECT_CHECK_ID, "https_redirect.unapproved_redirect_target") in obs_rules
        monkeypatch.undo()

        # Verify shared TLS inspection is NOT cached across distinct scans/targets.
        _, policy2, sites2, scans2 = _setup_memory(
            trusted_labs=("http://127.0.0.1:8081", "http://127.0.0.1:8082")
        )
        s1 = sites2.register_site(name="L1", target_url="http://127.0.0.1:8081", request_local_lab=True)
        s2 = sites2.register_site(name="L2", target_url="http://127.0.0.1:8082", request_local_lab=True)
        inspected_urls: list[str] = []

        def _fake_tls_inspect(raw_url: str, **kwargs):
            inspected_urls.append(raw_url)
            return TLSEndpointInspection(
                target_origin=raw_url.rstrip("/"),
                scheme="http",
                is_local_lab=True,
                pinned_ip=None,
                sni_hostname=None,
                primary_status=PrimaryHandshakeStatus.NOT_APPLICABLE,
                primary_failure_reason=None,
                negotiated_protocol=None,
                negotiated_cipher=None,
                negotiated_cipher_bits=None,
                certificate_status=CertificateVerificationStatus.UNAVAILABLE,
                certificate_verify_code=None,
                certificate=None,
                protocol_probes=(),
                is_complete=True,
                error_category=TLSTransportErrorCategory.NONE,
                error_message=None,
            )

        svc2 = ScanExecutionService(scans2, policy=policy2, tls_inspector=_fake_tls_inspect)
        svc2.trigger_and_run_scan(site_id=s1.id, requested_checks=(TLS_CHECK_ID, CERTIFICATE_CHECK_ID))
        svc2.trigger_and_run_scan(site_id=s2.id, requested_checks=(TLS_CHECK_ID, CERTIFICATE_CHECK_ID))
        assert inspected_urls == ["http://127.0.0.1:8081/", "http://127.0.0.1:8082/"]


class TestGroup5BSevenCheckIntegration:
    """Group 5B registration, authorization scope, local-lab findings, and partial persistence tests."""

    def test_all_seven_checks_agree_across_registration_basic_scan_runners_and_catalog(
        self,
    ) -> None:
        expected_order = (
            SECURITY_HEADERS_CHECK_ID,
            TLS_CHECK_ID,
            CERTIFICATE_CHECK_ID,
            COOKIES_CHECK_ID,
            HTTPS_REDIRECT_CHECK_ID,
            MIXED_CONTENT_CHECK_ID,
            EXPOSED_PATHS_CHECK_ID,
        )
        assert expected_order == (
            "security_headers",
            "tls",
            "certificate",
            "cookies",
            "https_redirect",
            "mixed_content",
            "exposed_paths",
        )
        assert BASIC_SCAN_CHECKS == expected_order
        assert tuple(spec.check_id for spec in REGISTERED_CHECK_SPECS) == expected_order
        assert set(DEFAULT_BASIC_RUNNERS) == set(expected_order)

        engine, _, _, _ = _setup_memory()
        with engine.connect() as conn:
            rows = conn.execute(
                text("SELECT check_id, is_active FROM check_catalog ORDER BY check_id")
            ).fetchall()
        assert len(rows) == 7
        assert all(active == 1 for _, active in rows)
        assert {cid for cid, _ in rows} == set(expected_order)

    def test_misconfigured_https_and_http_local_labs_exercise_all_group_5a_checks_safely(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, ca_key = _create_ca(tmp_path)
        srv_cert, srv_key = _issue_cert(
            tmp_path, name="full5b", ca_cert=ca_cert, ca_key=ca_key, san="IP:127.0.0.1", days=60
        )

        class MisconfiguredFullHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.env":
                    body = b"DB_PASS=SUPER_SECRET_ENV_VALUE\nAPP_ENV=production\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/":
                    body = (
                        b"<html><body>"
                        b'<script src="http://cdn.insecure.example/app.js?tok=MIXED_SECRET"></script>'
                        b'<img src="http://img.insecure.example/pic.png">'
                        b"</body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Set-Cookie", "auth_sid=COOKIE_SECRET_XYZ; Path=/")
                    for k, v in _HARDENED_HEADERS:
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        class PlainHttpNoRedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/":
                    body = b"<html><body>Plaintext landing</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    for k, v in _HARDENED_HEADERS:
                        if k != "Strict-Transport-Security":
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        https_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MisconfiguredFullHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
        https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
        https_port = https_srv.server_address[1]
        https_thread = threading.Thread(
            target=https_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )
        https_thread.start()

        http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PlainHttpNoRedirectHandler)
        http_port = http_srv.server_address[1]
        http_thread = threading.Thread(
            target=http_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True
        )
        http_thread.start()

        try:
            https_origin = f"https://127.0.0.1:{https_port}"
            http_origin = f"http://127.0.0.1:{http_port}"
            engine, policy, sites, scans = _setup_memory(
                trusted_labs=(https_origin, http_origin)
            )
            service = ScanExecutionService(
                scans,
                policy=policy,
                config=ScanExecutionConfig(
                    transport_config=TransportConfig(ca_file=str(ca_cert)),
                    max_concurrency=1,
                ),
            )

            https_site = sites.register_site(
                name="Misconfigured HTTPS", target_url=https_origin, request_local_lab=True
            )
            out_https = service.trigger_and_run_scan(site_id=https_site.id)
            assert out_https.scan.status == "completed"
            assert out_https.scan.completed_checks_count == 7
            assert out_https.scan.posture_score is not None and out_https.scan.posture_score < 100
            obs_https = scans.list_observations_for_scan(out_https.scan.id)
            assert {(o.check_id, o.rule_id) for o in obs_https} == {
                (COOKIES_CHECK_ID, "cookies.missing_secure"),
                (COOKIES_CHECK_ID, "cookies.missing_httponly"),
                (COOKIES_CHECK_ID, "cookies.missing_samesite"),
                (MIXED_CONTENT_CHECK_ID, "mixed_content.active_resource"),
                (MIXED_CONTENT_CHECK_ID, "mixed_content.passive_resource"),
                (EXPOSED_PATHS_CHECK_ID, "exposed_paths.sensitive_file_exposed"),
            }
            dumped = repr(obs_https)
            for secret in ("SUPER_SECRET_ENV_VALUE", "MIXED_SECRET", "COOKIE_SECRET_XYZ"):
                assert secret not in dumped

            http_site = sites.register_site(
                name="No Redirect HTTP", target_url=http_origin, request_local_lab=True
            )
            out_http = service.trigger_and_run_scan(site_id=http_site.id)
            assert out_http.scan.status == "completed"
            assert out_http.scan.completed_checks_count == 7
            obs_http = scans.list_observations_for_scan(out_http.scan.id)
            assert (HTTPS_REDIRECT_CHECK_ID, "https_redirect.no_https_redirect") in {
                (o.check_id, o.rule_id) for o in obs_http
            }
        finally:
            https_srv.shutdown()
            https_srv.server_close()
            https_thread.join(timeout=2.0)
            http_srv.shutdown()
            http_srv.server_close()
            http_thread.join(timeout=2.0)

    def test_verified_external_target_passes_exact_origin_scope_and_never_uses_local_lab_scope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, policy, sites, scans = _setup_memory(trusted_labs=("http://127.0.0.1:8080",))
        ext_site = sites.register_site(
            name="Verified External",
            target_url="https://example.com/portal",
        )
        sites.set_verification_status(ext_site.id, status="verified", method="dns_txt", now=_T0)

        captured_calls: list[tuple[str, str, tuple[str, ...], tuple[str, ...], TransportConfig | None]] = []

        def _make_stub(check_id: str, fn_name: str):
            def _stub(
                raw_url: str,
                *,
                allowed_origins,
                local_lab_origins=(),
                config=None,
            ) -> CheckResult:
                captured_calls.append(
                    (check_id, raw_url, tuple(allowed_origins), tuple(local_lab_origins), config)
                )
                return _pass_result(check_id, "https://example.com")

            return _stub

        for cid, attr in (
            (SECURITY_HEADERS_CHECK_ID, "check_security_headers"),
            (COOKIES_CHECK_ID, "check_cookies"),
            (HTTPS_REDIRECT_CHECK_ID, "check_https_redirect"),
            (MIXED_CONTENT_CHECK_ID, "check_mixed_content"),
            (EXPOSED_PATHS_CHECK_ID, "check_exposed_paths"),
        ):
            monkeypatch.setattr(scan_engine_module, attr, _make_stub(cid, attr))

        def _fake_tls_inspect(
            raw_url: str,
            *,
            allowed_origins,
            local_lab_origins=(),
            config=None,
        ) -> TLSEndpointInspection:
            captured_calls.append(
                ("tls_shared", raw_url, tuple(allowed_origins), tuple(local_lab_origins), config)
            )
            return TLSEndpointInspection(
                target_origin="https://example.com",
                scheme="https",
                is_local_lab=False,
                pinned_ip="93.184.216.34",
                sni_hostname="example.com",
                primary_status=PrimaryHandshakeStatus.SUCCEEDED,
                primary_failure_reason=None,
                negotiated_protocol="TLSv1.3",
                negotiated_cipher="TLS_AES_256_GCM_SHA384",
                negotiated_cipher_bits=256,
                certificate_status=CertificateVerificationStatus.VALID,
                certificate_verify_code=None,
                certificate=TLSCertificateDetails(
                    subject_common_name="example.com",
                    issuer_common_name="Example CA",
                    issuer_organization="Example",
                    not_before_epoch=int((_T0 - timedelta(days=30)).timestamp()),
                    not_after_epoch=int((_T0 + timedelta(days=90)).timestamp()),
                    subject_alt_names=("example.com",),
                    serial_number="01",
                    verified_chain_length=2,
                ),
                protocol_probes=(
                    TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, "TLS_AES_256_GCM_SHA384", 256),
                    TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                    TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED),
                    TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED),
                ),
                is_complete=True,
                error_category=TLSTransportErrorCategory.NONE,
                error_message=None,
            )

        custom_cfg = TransportConfig(max_redirects=2, read_timeout=3.0)
        svc = ScanExecutionService(
            scans,
            policy=policy,
            config=ScanExecutionConfig(transport_config=custom_cfg),
            tls_inspector=_fake_tls_inspect,
        )
        out = svc.trigger_and_run_scan(site_id=ext_site.id)
        assert out.scan.status == "completed"
        assert out.scan.completed_checks_count == 7
        assert out.scan.posture_score == 100
        assert [c[0] for c in captured_calls] == [
            SECURITY_HEADERS_CHECK_ID,
            "tls_shared",
            COOKIES_CHECK_ID,
            HTTPS_REDIRECT_CHECK_ID,
            MIXED_CONTENT_CHECK_ID,
            EXPOSED_PATHS_CHECK_ID,
        ]
        for _, url, allowed, local_labs, cfg in captured_calls:
            assert url == "https://example.com/portal"
            assert allowed == ("https://example.com",)
            assert local_labs == ()
            assert cfg == custom_cfg

    def test_https_redirect_rejects_unapproved_external_host_without_connecting(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        connect_hosts: list[object] = []
        real_connect = socket.socket.connect

        def _tracking_connect(sock, addr):
            connect_hosts.append(addr)
            return real_connect(sock, addr)

        monkeypatch.setattr(socket.socket, "connect", _tracking_connect)
        with _run_http_redirect_server("https://evil.example.org/login") as port:
            lab_origin = f"http://127.0.0.1:{port}"
            _, policy, sites, scans = _setup_memory(trusted_labs=(lab_origin,))
            site = sites.register_site(
                name="External Redir Lab", target_url=lab_origin, request_local_lab=True
            )
            svc = ScanExecutionService(scans, policy=policy)
            out = svc.trigger_and_run_scan(
                site_id=site.id,
                requested_checks=(HTTPS_REDIRECT_CHECK_ID,),
            )
        monkeypatch.undo()
        assert out.scan.status == "completed"
        obs = scans.list_observations_for_scan(out.scan.id)
        assert [(o.check_id, o.rule_id) for o in obs] == [
            (HTTPS_REDIRECT_CHECK_ID, "https_redirect.unapproved_redirect_target")
        ]
        # Connected strictly to 127.0.0.1:<port>, never to evil.example.org.
        assert all(isinstance(a, tuple) and a and a[0] == "127.0.0.1" for a in connect_hosts)

    def test_incomplete_group_5a_finding_preserves_findings_withholds_score_and_does_not_resolve_prior_finding(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, ca_key = _create_ca(tmp_path)
        srv_cert, srv_key = _issue_cert(
            tmp_path, name="partial5b", ca_cert=ca_cert, ca_key=ca_key, san="IP:127.0.0.1", days=60
        )
        release = threading.Event()
        mode = {"stall_backup_sql": False}

        class PartialExposedHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.env":
                    body = b"APP_KEY=EXPOSED_ENV_SECRET\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/backup.sql":
                    if mode["stall_backup_sql"]:
                        release.wait(timeout=1.5)
                        return
                    body = b"-- MySQL dump\nCREATE TABLE users (id INT);\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/sql")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(200)
                for k, v in _HARDENED_HEADERS:
                    self.send_header(k, v)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        with _run_https_lab_server_custom(PartialExposedHandler, srv_cert, srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            _, policy, sites, scans = _setup_memory(trusted_labs=(origin,))
            site = sites.register_site(
                name="Partial Exposed", target_url=origin, request_local_lab=True
            )
            svc = ScanExecutionService(
                scans,
                policy=policy,
                config=ScanExecutionConfig(
                    transport_config=TransportConfig(
                        ca_file=str(ca_cert), read_timeout=0.1, connect_timeout=1.0
                    )
                ),
            )

            # Scan 1 (complete): exposes both /.env and /backup.sql.
            full_out = svc.trigger_and_run_scan(site_id=site.id)
            assert full_out.scan.status == "completed"
            assert full_out.scan.posture_score is not None and full_out.scan.posture_score < 100
            initial_findings = {f.affected_resource: f for f in scans.list_findings_for_site(site.id)}
            assert set(initial_findings) == {f"{origin}/.env", f"{origin}/backup.sql"}

            # Scan 2: /.env still exposed, /backup.sql times out -> exposed_paths returns FINDING(is_complete=False).
            mode["stall_backup_sql"] = True
            try:
                partial_out = svc.trigger_and_run_scan(site_id=site.id)
            finally:
                release.set()

            assert partial_out.scan.status == "partial"
            assert partial_out.scan.posture_score is None
            assert partial_out.score_summary is not None
            assert partial_out.score_summary.score is None
            crs = {cr.check_id: cr for cr in scans.list_check_results(partial_out.scan.id)}
            assert crs[EXPOSED_PATHS_CHECK_ID].status == "finding"
            assert crs[EXPOSED_PATHS_CHECK_ID].is_complete is False
            assert crs[EXPOSED_PATHS_CHECK_ID].error_code == "timeout_error"

            after_findings = {f.affected_resource: f for f in scans.list_findings_for_site(site.id)}
            assert after_findings[f"{origin}/.env"].lifecycle_state == "persistent"
            # Incomplete exposed_paths must NOT resolve previously seen /backup.sql finding!
            assert after_findings[f"{origin}/backup.sql"].lifecycle_state != "resolved"
            assert "EXPOSED_ENV_SECRET" not in repr(scans.list_observations_for_scan(partial_out.scan.id))


@contextlib.contextmanager
def _run_https_lab_server_custom(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    cert_file: pathlib.Path,
    key_file: pathlib.Path,
) -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
