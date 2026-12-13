"""Unit and local-lab integration tests for FR-07 (TLS certificate check)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
from datetime import UTC, datetime, timedelta, timezone, tzinfo
import ipaddress
import json
import pathlib
import socket
import ssl
import subprocess
import threading

import pytest

from website_security_posture_scanner.checks import (
    CheckStatus,
    ObservationStatus,
    Severity,
    check_certificate,
    evaluate_certificate,
    evaluate_tls_posture,
)
from website_security_posture_scanner.safe_transport import (
    CertificateVerificationStatus,
    PrimaryHandshakeStatus,
    ProtocolSupportStatus,
    TLSCertificateDetails,
    TLSEndpointInspection,
    TLSFailureReason,
    TLSProtocolProbe,
    TLSTransportErrorCategory,
    TransportConfig,
    inspect_tls_endpoint,
)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _make_mock_getaddrinfo(
    resolver: Callable[[str, int], list[tuple[int, int, int, str, tuple[object, ...]]]],
) -> Callable[..., list[tuple[int, int, int, str, tuple[object, ...]]]]:
    real_getaddrinfo = socket.getaddrinfo

    def _wrapped(
        host: str,
        port: int | str | None,
        family: int = 0,
        type: int = 0,
        proto: int = 0,
        flags: int = 0,
    ) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
        if isinstance(host, str) and _is_ip_literal(host):
            return real_getaddrinfo(host, port, family, type, proto, flags)
        assert isinstance(host, str)
        port_int = int(port) if port is not None else 0
        return resolver(host, port_int)

    return _wrapped


@contextlib.contextmanager
def _run_tls_server(ssl_context: ssl.SSLContext) -> Iterator[int]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    stop_event = threading.Event()

    def _serve() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with ssl_context.wrap_socket(conn, server_side=True) as tls_conn:
                    tls_conn.settimeout(0.5)
                    with contextlib.suppress(OSError, ssl.SSLError, TimeoutError):
                        tls_conn.recv(1)
            except (OSError, ssl.SSLError):
                with contextlib.suppress(OSError):
                    conn.close()

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop_event.set()
        with contextlib.suppress(OSError):
            listener.close()
        thread.join(timeout=2.0)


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
            "/CN=Cert Test CA",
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
    days: int | None = None,
    not_before: str | None = None,
    not_after: str | None = None,
) -> tuple[pathlib.Path, pathlib.Path]:
    key = tmp_path / f"{name}.key"
    csr = tmp_path / f"{name}.csr"
    cert = tmp_path / f"{name}.pem"
    ext = tmp_path / f"{name}.ext"
    ext.write_text(
        f"subjectAltName={san}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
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
    cmd = [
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
        "-extfile",
        str(ext),
    ]
    if days is not None:
        cmd.extend(["-days", str(days)])
    elif not_before is not None and not_after is not None:
        cmd.extend(["-not_before", not_before, "-not_after", not_after])
    subprocess.run(cmd, check=True, capture_output=True)
    return cert, key


class TestCertificateEvaluationUnit:
    """Pure unit tests for FR-07 thresholds, verification failures, and sanitization."""

    def test_http_target_returns_passed_with_not_applicable(self) -> None:
        inspection = TLSEndpointInspection(
            target_origin="http://example.com",
            scheme="http",
            is_local_lab=False,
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
        res = evaluate_certificate(inspection)
        assert res.status == CheckStatus.PASSED
        assert res.is_complete is True
        assert dict(res.assessed_controls) == {"certificate": ObservationStatus.NOT_APPLICABLE}
        assert res.findings == ()

    @pytest.mark.parametrize(
        ("days_offset", "expected_status", "expected_rule", "expected_severity"),
        [
            (31, CheckStatus.PASSED, None, None),
            (30, CheckStatus.FINDING, "certificate.expiring_soon", Severity.LOW),
            (8, CheckStatus.FINDING, "certificate.expiring_soon", Severity.LOW),
            (7, CheckStatus.FINDING, "certificate.expiring_critical", Severity.MEDIUM),
            (1, CheckStatus.FINDING, "certificate.expiring_critical", Severity.MEDIUM),
            (0, CheckStatus.FINDING, "certificate.expired", Severity.HIGH),
            (-2, CheckStatus.FINDING, "certificate.expired", Severity.HIGH),
        ],
    )
    def test_expiry_window_boundaries(
        self,
        days_offset: int,
        expected_status: CheckStatus,
        expected_rule: str | None,
        expected_severity: Severity | None,
    ) -> None:
        now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        not_before = int((now - timedelta(days=30)).timestamp())
        not_after = int((now + timedelta(days=days_offset)).timestamp())

        inspection = TLSEndpointInspection(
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
                not_before_epoch=not_before,
                not_after_epoch=not_after,
                subject_alt_names=("DNS:example.com",),
                serial_number="01",
                verified_chain_length=2,
            ),
            protocol_probes=(),
            is_complete=True,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )
        res = evaluate_certificate(inspection, now=now)
        assert res.status == expected_status
        if expected_status == CheckStatus.PASSED:
            assert res.assessed_controls["certificate"] == ObservationStatus.PASS
            assert res.findings == ()
        else:
            assert res.assessed_controls["certificate"] == ObservationStatus.WEAK
            assert res.findings[0].rule_id == expected_rule
            assert res.findings[0].severity == expected_severity
            assert res.findings[0].is_vulnerability is False
            assert res.findings[0].cvss_v4_score is None

    @pytest.mark.parametrize(
        ("cert_status", "verify_code", "expected_rule"),
        [
            (CertificateVerificationStatus.EXPIRED, 10, "certificate.expired"),
            (CertificateVerificationStatus.NOT_YET_VALID, 9, "certificate.not_yet_valid"),
            (CertificateVerificationStatus.HOSTNAME_MISMATCH, 62, "certificate.hostname_mismatch"),
            (CertificateVerificationStatus.UNTRUSTED_OR_INVALID_CHAIN, 20, "certificate.untrusted_chain"),
            (CertificateVerificationStatus.OTHER_VERIFICATION_FAILURE, 99, "certificate.verification_failed"),
        ],
    )
    def test_failed_verification_emits_finding_without_invented_cert_details(
        self,
        cert_status: CertificateVerificationStatus,
        verify_code: int,
        expected_rule: str,
    ) -> None:
        inspection = TLSEndpointInspection(
            target_origin="https://example.com",
            scheme="https",
            is_local_lab=False,
            pinned_ip="93.184.216.34",
            sni_hostname="example.com",
            primary_status=PrimaryHandshakeStatus.CERTIFICATE_VERIFICATION_FAILED,
            primary_failure_reason=TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=cert_status,
            certificate_verify_code=verify_code,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )
        res = evaluate_certificate(inspection)
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is True
        assert res.assessed_controls["certificate"] == ObservationStatus.WEAK
        finding = res.findings[0]
        assert finding.rule_id == expected_rule
        assert finding.severity == Severity.HIGH
        assert finding.is_vulnerability is False
        assert finding.cvss_v4_vector is None
        assert finding.cvss_v4_score is None
        assert finding.evidence["certificate_details_available"] is False
        assert finding.evidence["verify_code"] == verify_code
        assert "not_after_utc" not in finding.evidence
        assert "san_count" not in finding.evidence

    def test_missing_san_and_transport_error_paths(self) -> None:
        now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        no_san = TLSEndpointInspection(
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
                not_before_epoch=int((now - timedelta(days=10)).timestamp()),
                not_after_epoch=int((now + timedelta(days=60)).timestamp()),
                subject_alt_names=(),
                serial_number="01",
                verified_chain_length=2,
            ),
            protocol_probes=(),
            is_complete=True,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )
        san_res = evaluate_certificate(no_san, now=now)
        assert san_res.status == CheckStatus.FINDING
        assert san_res.findings[0].rule_id == "certificate.missing_san"

        transport_err = TLSEndpointInspection(
            target_origin="https://example.com",
            scheme="https",
            is_local_lab=False,
            pinned_ip=None,
            sni_hostname=None,
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=TLSFailureReason.TIMEOUT,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.TIMEOUT_ERROR,
            error_message="TLS connection timed out.",
        )
        err_res = evaluate_certificate(transport_err, now=now)
        assert err_res.status == CheckStatus.ERROR
        assert err_res.error_code == "timeout_error"

        cfg_err = TLSEndpointInspection(
            target_origin="https://example.com",
            scheme="https",
            is_local_lab=False,
            pinned_ip="93.184.216.34",
            sni_hostname="example.com",
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=TLSFailureReason.CLIENT_CONFIGURATION_ERROR,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
            error_message="Local TLS client configuration failed.",
        )
        cfg_res = evaluate_certificate(cfg_err, now=now)
        assert cfg_res.status == CheckStatus.ERROR
        assert cfg_res.is_complete is False
        assert cfg_res.error_code == "tls_configuration_error"

    def test_naive_now_rejected_before_early_returns_and_aware_offset_normalized(self) -> None:
        class _NullOffsetTz(tzinfo):
            def utcoffset(self, dt: datetime | None) -> None:
                return None

            def dst(self, dt: datetime | None) -> None:
                return None

            def tzname(self, dt: datetime | None) -> str:
                return "NULL"

        naive_now = datetime(2026, 6, 1, 12, 0, 0)
        ambiguous_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=_NullOffsetTz())

        # Early-return paths (HTTP NOT_APPLICABLE and transport ERROR) must still reject naive now.
        http_inspection = TLSEndpointInspection(
            target_origin="http://example.com",
            scheme="http",
            is_local_lab=False,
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
        error_inspection = TLSEndpointInspection(
            target_origin="https://example.com",
            scheme="https",
            is_local_lab=False,
            pinned_ip=None,
            sni_hostname=None,
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=TLSFailureReason.TIMEOUT,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.TIMEOUT_ERROR,
            error_message="TLS connection timed out.",
        )
        for bad_now in (naive_now, ambiguous_now):
            for insp in (http_inspection, error_inspection):
                with pytest.raises(ValueError, match="timezone-aware"):
                    evaluate_certificate(insp, now=bad_now)

        # Timezone-aware non-UTC datetime normalizes cleanly to UTC for boundary checks.
        utc_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
        ist_now = utc_now.astimezone(timezone(timedelta(hours=5, minutes=30)))
        valid_inspection = TLSEndpointInspection(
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
                not_before_epoch=int((utc_now - timedelta(days=10)).timestamp()),
                not_after_epoch=int((utc_now + timedelta(days=7)).timestamp()),
                subject_alt_names=("DNS:example.com",),
                serial_number="01",
                verified_chain_length=2,
            ),
            protocol_probes=(),
            is_complete=True,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )
        assert evaluate_certificate(valid_inspection, now=ist_now) == evaluate_certificate(
            valid_inspection, now=utc_now
        )


class TestCertificateCheckLocalIntegration:
    """End-to-end local TLS server tests for FR-07 and shared inspection reuse."""

    def test_valid_expiring_expired_mismatched_and_untrusted_certificates(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, ca_key = _create_ca(tmp_path)
        valid_cert, valid_key = _issue_cert(
            tmp_path,
            name="valid",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            days=60,
        )
        soon_cert, soon_key = _issue_cert(
            tmp_path,
            name="soon",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            days=20,
        )
        crit_cert, crit_key = _issue_cert(
            tmp_path,
            name="crit",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            days=5,
        )
        exp_cert, exp_key = _issue_cert(
            tmp_path,
            name="exp",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            not_before="20200101000000Z",
            not_after="20200102000000Z",
        )
        wrong_cert, wrong_key = _issue_cert(
            tmp_path,
            name="wrong",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:wrong.test",
            days=60,
        )

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # 1. Valid (>30d) + shared inspection reuse across FR-06 and FR-07.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(valid_cert), keyfile=str(valid_key))
        with _run_tls_server(ctx) as port:
            inspection = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/?secret=SECRET_QUERY",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            cert_res = evaluate_certificate(inspection)
            tls_res = evaluate_tls_posture(inspection)
            assert cert_res.status == CheckStatus.PASSED
            assert tls_res.status == CheckStatus.PASSED

        # 2. Expiring within 30d (LOW) & within 7d (MEDIUM).
        for cert_p, key_p, expected_rule, expected_sev in (
            (soon_cert, soon_key, "certificate.expiring_soon", Severity.LOW),
            (crit_cert, crit_key, "certificate.expiring_critical", Severity.MEDIUM),
        ):
            s_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            s_ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            with _run_tls_server(s_ctx) as port:
                res = check_certificate(
                    f"https://nginx-good.test:{port}/",
                    allowed_origins=[],
                    local_lab_origins=[f"https://nginx-good.test:{port}"],
                    config=TransportConfig(ca_file=str(ca_cert)),
                )
                assert res.status == CheckStatus.FINDING
                assert res.findings[0].rule_id == expected_rule
                assert res.findings[0].severity == expected_sev

        # 3. Expired, hostname mismatch, and untrusted CA -> FR-07 FINDING; FR-06 ERROR.
        for cert_p, key_p, ca_arg, expected_rule in (
            (exp_cert, exp_key, str(ca_cert), "certificate.expired"),
            (wrong_cert, wrong_key, str(ca_cert), "certificate.hostname_mismatch"),
            (valid_cert, valid_key, None, "certificate.untrusted_chain"),
        ):
            bad_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            bad_ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            with _run_tls_server(bad_ctx) as port:
                shared = inspect_tls_endpoint(
                    f"https://nginx-good.test:{port}/?token=SECRET_TOKEN",
                    allowed_origins=[],
                    local_lab_origins=[f"https://nginx-good.test:{port}"],
                    config=TransportConfig(ca_file=ca_arg),
                )
                cert_res = evaluate_certificate(shared)
                tls_res = evaluate_tls_posture(shared)
                assert cert_res.status == CheckStatus.FINDING
                assert cert_res.findings[0].rule_id == expected_rule
                assert cert_res.findings[0].evidence["certificate_details_available"] is False
                assert "SECRET_TOKEN" not in json.dumps(cert_res.to_dict())
                assert tls_res.status == CheckStatus.ERROR
                assert tls_res.error_code == "tls_certificate_unverified"
                assert "SECRET_TOKEN" not in json.dumps(tls_res.to_dict())

        # 4. IP-literal target with IP SAN -> PASSED with sni_used=False.
        ip_cert, ip_key = _issue_cert(
            tmp_path,
            name="ip-literal",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="IP:127.0.0.1",
            days=60,
        )
        ip_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ip_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ip_ctx.load_cert_chain(certfile=str(ip_cert), keyfile=str(ip_key))
        with _run_tls_server(ip_ctx) as port:
            ip_inspection = inspect_tls_endpoint(
                f"https://127.0.0.1:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://127.0.0.1:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            ip_cert_res = evaluate_certificate(ip_inspection)
            ip_tls_res = evaluate_tls_posture(ip_inspection)
            assert ip_inspection.sni_hostname is None
            assert ip_cert_res.status == CheckStatus.PASSED
            assert ip_tls_res.status == CheckStatus.PASSED
