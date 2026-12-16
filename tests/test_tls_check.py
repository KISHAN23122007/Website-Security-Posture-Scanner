"""Unit and local-lab integration tests for FR-06 (TLS protocol/cipher check)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import ipaddress
import json
import pathlib
import socket
import ssl
import subprocess
import threading
import warnings

import pytest

from website_security_posture_scanner.checks import (
    CheckStatus,
    ObservationStatus,
    Severity,
    check_tls_posture,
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


def _generate_valid_cert(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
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
            "60",
            "-subj",
            "/CN=TLS Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    leaf_key = tmp_path / "leaf.key"
    leaf_csr = tmp_path / "leaf.csr"
    leaf_cert = tmp_path / "leaf.pem"
    ext = tmp_path / "leaf.ext"
    ext.write_text(
        "subjectAltName=DNS:nginx-good.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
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
            str(leaf_key),
            "-out",
            str(leaf_csr),
            "-subj",
            "/CN=nginx-good.test",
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
            str(leaf_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(leaf_cert),
            "-days",
            "60",
            "-extfile",
            str(ext),
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, leaf_cert, leaf_key


def _make_inspection(
    *,
    scheme: str = "https",
    primary_status: PrimaryHandshakeStatus = PrimaryHandshakeStatus.SUCCEEDED,
    primary_failure_reason: TLSFailureReason | None = None,
    negotiated_protocol: str | None = "TLSv1.3",
    negotiated_cipher: str | None = "TLS_AES_256_GCM_SHA384",
    negotiated_cipher_bits: int | None = 256,
    certificate_status: CertificateVerificationStatus = CertificateVerificationStatus.VALID,
    protocol_probes: tuple[TLSProtocolProbe, ...] = (),
    is_complete: bool = True,
    error_category: TLSTransportErrorCategory = TLSTransportErrorCategory.NONE,
    error_message: str | None = None,
) -> TLSEndpointInspection:
    cert = (
        TLSCertificateDetails(
            subject_common_name="example.com",
            issuer_common_name="Example CA",
            issuer_organization="Example",
            not_before_epoch=1_700_000_000,
            not_after_epoch=1_900_000_000,
            subject_alt_names=("DNS:example.com",),
            serial_number="01",
            verified_chain_length=2,
        )
        if certificate_status == CertificateVerificationStatus.VALID
        else None
    )
    return TLSEndpointInspection(
        target_origin=f"{scheme}://example.com",
        scheme=scheme,
        is_local_lab=False,
        pinned_ip="93.184.216.34" if scheme == "https" else None,
        sni_hostname="example.com" if scheme == "https" else None,
        primary_status=primary_status,
        primary_failure_reason=primary_failure_reason,
        negotiated_protocol=negotiated_protocol,
        negotiated_cipher=negotiated_cipher,
        negotiated_cipher_bits=negotiated_cipher_bits,
        certificate_status=certificate_status,
        certificate_verify_code=None,
        certificate=cert,
        protocol_probes=protocol_probes,
        is_complete=is_complete,
        error_category=error_category,
        error_message=error_message,
    )


class TestTLSPostureEvaluation:
    """Unit tests covering protocol, cipher, incomplete, and error classification."""

    def test_http_target_returns_passed_with_not_applicable(self) -> None:
        inspection = _make_inspection(
            scheme="http",
            primary_status=PrimaryHandshakeStatus.NOT_APPLICABLE,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.PASSED
        assert res.is_complete is True
        assert dict(res.assessed_controls) == {
            "tls_protocols": ObservationStatus.NOT_APPLICABLE,
            "tls_ciphers": ObservationStatus.NOT_APPLICABLE,
        }
        assert res.findings == ()

    def test_modern_tls12_and_tls13_strong_ciphers_pass(self) -> None:
        inspection = _make_inspection(
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, "TLS_AES_256_GCM_SHA384", 256),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=True,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.PASSED
        assert res.is_complete is True
        assert dict(res.assessed_controls) == {
            "tls_protocols": ObservationStatus.PASS,
            "tls_ciphers": ObservationStatus.PASS,
        }

    def test_certificate_verification_failure_returns_error_tls_certificate_unverified(self) -> None:
        inspection = _make_inspection(
            primary_status=PrimaryHandshakeStatus.CERTIFICATE_VERIFICATION_FAILED,
            primary_failure_reason=TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.EXPIRED,
            is_complete=False,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.ERROR
        assert res.error_code == "tls_certificate_unverified"
        assert res.assessed_controls == {}
        assert res.findings == ()

    def test_inconclusive_probes_without_weakness_return_error_not_pass(self) -> None:
        inspection = _make_inspection(
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, "TLS_AES_256_GCM_SHA384", 256),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.INCONCLUSIVE, failure_reason=TLSFailureReason.HANDSHAKE_FAILURE_ALERT),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=False,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.ERROR
        assert res.is_complete is False
        assert res.error_code == "tls_probe_inconclusive"
        assert res.assessed_controls == {}
        assert res.findings == ()

    def test_confirmed_weakness_with_inconclusive_probe_preserves_finding_and_partial_code(self) -> None:
        inspection = _make_inspection(
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.INCONCLUSIVE, failure_reason=TLSFailureReason.TIMEOUT),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES256-SHA", 256),
            ),
            is_complete=False,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.error_code == "tls_probe_partial"
        assert res.error_message is not None
        assert res.assessed_controls["tls_protocols"] == ObservationStatus.WEAK
        assert res.assessed_controls["tls_ciphers"] == ObservationStatus.WEAK
        assert len(res.findings) == 2
        for finding in res.findings:
            assert finding.is_vulnerability is False
            assert finding.cvss_v4_vector is None
            assert finding.cvss_v4_score is None
            assert finding.evidence["probe_complete"] is False
            assert finding.evidence["inconclusive_protocols"] == ("TLSv1.3",)
            assert finding.evidence["pfs_tls13_status"] == "unassessed"

    def test_partial_protocol_weakness_does_not_mark_inconclusive_ciphers_as_pass(self) -> None:
        inspection = _make_inspection(
            negotiated_protocol="TLSv1.2",
            negotiated_cipher="ECDHE-RSA-AES128-GCM-SHA256",
            negotiated_cipher_bits=128,
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.INCONCLUSIVE, failure_reason=TLSFailureReason.TIMEOUT),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=False,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.error_code == "tls_probe_partial"
        assert dict(res.assessed_controls) == {"tls_protocols": ObservationStatus.WEAK}

    @pytest.mark.parametrize(
        ("protocol", "cipher_name", "bits", "expected_severity"),
        [
            ("TLSv1.2", "RC4-SHA", 128, Severity.HIGH),
            ("TLSv1.2", "DES-CBC3-SHA", 112, Severity.HIGH),
            ("TLSv1.2", "NULL-SHA256", 0, Severity.HIGH),
            ("TLSv1.2", "EXP-RC4-MD5", 40, Severity.HIGH),
            ("TLSv1.2", "ADH-AES256-GCM-SHA384", 256, Severity.HIGH),
            ("TLSv1.2", "AES128-SHA", 128, Severity.MEDIUM),
            ("TLSv1.2", "AES256-GCM-SHA384", 256, Severity.MEDIUM),
            ("TLSv1.2", "AES128-SHA256", 128, Severity.MEDIUM),
            ("TLSv1.2", "PSK-AES128-CBC-SHA", 128, Severity.MEDIUM),
            ("TLSv1.2", "ECDHE-RSA-AES128-SHA", 128, Severity.MEDIUM),
            ("TLSv1.2", "DHE-RSA-AES128-SHA", 128, Severity.MEDIUM),
            ("TLSv1.3", "TLS_NULL_WITH_NULL_NULL", 0, Severity.HIGH),
        ],
    )
    def test_weak_cipher_classification_and_tls13_pfs_unassessed(
        self,
        protocol: str,
        cipher_name: str,
        bits: int,
        expected_severity: Severity,
    ) -> None:
        inspection = _make_inspection(
            negotiated_protocol=protocol,
            negotiated_cipher=cipher_name,
            negotiated_cipher_bits=bits,
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT)
                if protocol != "TLSv1.3"
                else TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, cipher_name, bits),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, cipher_name, bits)
                if protocol == "TLSv1.2"
                else TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=True,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.FINDING
        assert res.assessed_controls["tls_ciphers"] == ObservationStatus.WEAK
        cipher_findings = [f for f in res.findings if f.rule_id == "tls.cipher.weak_or_non_pfs"]
        assert len(cipher_findings) == 1
        assert cipher_findings[0].severity == expected_severity
        assert cipher_findings[0].evidence["cipher_scope"] == "negotiated_only_not_exhaustive"
        assert cipher_findings[0].evidence["pfs_tls13_status"] == "unassessed"

    @pytest.mark.parametrize(
        ("protocol", "cipher_name", "bits"),
        [
            ("TLSv1.3", "TLS_EXPERIMENTAL_MYSTERY_SUITE", 256),
            ("TLSv1.3", "TLS_AES_128_CCM_8_SHA256", 128),
            ("TLSv1.2", "UNKNOWN-CUSTOM", 256),
            ("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 128),
            ("TLSv1.2", "TLS_RSA_WITH_AES_128_GCM_SHA256", 128),
            ("TLSv1.2", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 256),
            ("TLSv1.2", "ECDHE-RSA-MYSTERY-GCM", 256),
            ("TLSv1.2", "ECDHE-RSA-AES128-SHA256", 128),
            ("TLSv1.3", None, None),
            ("TLSv1.3", "", None),
        ],
    )
    def test_unknown_or_missing_negotiated_cipher_never_returns_pass(
        self,
        protocol: str,
        cipher_name: str | None,
        bits: int | None,
    ) -> None:
        inspection = _make_inspection(
            negotiated_protocol=protocol,
            negotiated_cipher=cipher_name,
            negotiated_cipher_bits=bits,
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, cipher_name, bits)
                if protocol == "TLSv1.3"
                else TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, cipher_name, bits)
                if protocol == "TLSv1.2"
                else TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=True,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.ERROR
        assert res.is_complete is False
        assert res.error_code == "tls_cipher_unassessed"
        assert res.assessed_controls == {}
        assert res.findings == ()

    def test_unknown_cipher_with_deprecated_protocol_keeps_finding_without_passing_ciphers(self) -> None:
        inspection = _make_inspection(
            negotiated_protocol="TLSv1.3",
            negotiated_cipher="TLS_UNKNOWN_SUITE",
            negotiated_cipher_bits=256,
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, "TLS_UNKNOWN_SUITE", 256),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=True,
        )
        res = evaluate_tls_posture(inspection)
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.error_code == "tls_probe_partial"
        assert dict(res.assessed_controls) == {"tls_protocols": ObservationStatus.WEAK}

    def test_tls_configuration_error_and_client_unavailable_never_pass(self) -> None:
        config_err = _make_inspection(
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=TLSFailureReason.CLIENT_CONFIGURATION_ERROR,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            is_complete=False,
            error_category=TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
            error_message="Local TLS client configuration failed.",
        )
        cfg_res = evaluate_tls_posture(config_err)
        assert cfg_res.status == CheckStatus.ERROR
        assert cfg_res.error_code == "tls_configuration_error"
        assert cfg_res.assessed_controls == {}

        unavail = _make_inspection(
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.SUPPORTED, "TLS_AES_256_GCM_SHA384", 256),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.SUPPORTED, "ECDHE-RSA-AES128-GCM-SHA256", 128),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.INCONCLUSIVE, failure_reason=TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
            ),
            is_complete=False,
        )
        unavail_res = evaluate_tls_posture(unavail)
        assert unavail_res.status == CheckStatus.ERROR
        assert unavail_res.error_code == "tls_probe_inconclusive"


class TestTLSCheckLocalIntegration:
    """End-to-end local TLS server tests using check_tls_posture."""

    def test_hardened_and_legacy_and_weak_cipher_local_servers(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, leaf_cert, leaf_key = _generate_valid_cert(tmp_path)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # 1. Hardened TLS 1.2 + TLS 1.3 server -> PASSED.
        good_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        good_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        good_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        good_ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))
        with _run_tls_server(good_ctx) as good_port:
            good_res = check_tls_posture(
                f"https://nginx-good.test:{good_port}/?secret=DO_NOT_LEAK",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{good_port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert good_res.status == CheckStatus.PASSED
            assert good_res.is_complete is True
            assert dict(good_res.assessed_controls) == {
                "tls_protocols": ObservationStatus.PASS,
                "tls_ciphers": ObservationStatus.PASS,
            }

        # 2. Legacy TLS 1.0/1.1-only server -> FINDING (deprecated protocol).
        legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            legacy_ctx.minimum_version = ssl.TLSVersion.TLSv1
            legacy_ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        legacy_ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))
        with _run_tls_server(legacy_ctx) as legacy_port:
            legacy_res = check_tls_posture(
                f"https://nginx-good.test:{legacy_port}/?secret=DO_NOT_LEAK",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{legacy_port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert legacy_res.status == CheckStatus.FINDING
            assert legacy_res.is_complete is True
            assert legacy_res.error_code is None
            assert legacy_res.assessed_controls["tls_protocols"] == ObservationStatus.WEAK
            assert legacy_res.assessed_controls["tls_ciphers"] == ObservationStatus.WEAK
            assert legacy_res.findings[0].evidence["probe_complete"] is True
            assert "DO_NOT_LEAK" not in json.dumps(legacy_res.to_dict())

        # 3. TLS 1.2 static RSA + CBC-SHA1 cipher -> FINDING (weak cipher).
        weak_cipher_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        weak_cipher_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        weak_cipher_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        weak_cipher_ctx.set_ciphers("AES128-SHA")
        weak_cipher_ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))
        with _run_tls_server(weak_cipher_ctx) as weak_port:
            weak_res = check_tls_posture(
                f"https://nginx-good.test:{weak_port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{weak_port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert weak_res.status == CheckStatus.FINDING
            assert weak_res.assessed_controls["tls_ciphers"] == ObservationStatus.WEAK
            assert weak_res.findings[0].rule_id == "tls.cipher.weak_or_non_pfs"

        # 4. Unapproved origin -> ERROR without secret leakage.
        err_res = check_tls_posture(
            "https://unapproved.example/path?token=SECRET_TOKEN",
            allowed_origins=["https://example.com"],
        )
        assert err_res.status == CheckStatus.ERROR
        assert err_res.error_code == "target_validation_error"
        assert "SECRET_TOKEN" not in json.dumps(err_res.to_dict())
