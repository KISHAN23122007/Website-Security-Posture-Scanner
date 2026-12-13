"""Unit and local-lab integration tests for the security-header check."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import http.server
import ipaddress
import json
import pathlib
import socket
import ssl
import subprocess
import threading

import httpx
import pytest

from website_security_posture_scanner.checks import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    HSTS_MIN_MAX_AGE_SECONDS,
    ObservationStatus,
    REGISTERED_CHECK_SPECS,
    RemediationGuidance,
    Severity,
    check_security_headers,
    evaluate_security_headers,
)
from website_security_posture_scanner.safe_transport import SafeResponse, TransportConfig


def _make_response(
    *,
    origin: str = "https://example.com",
    path: str = "/",
    headers: list[tuple[str, str]] | dict[str, str] | None = None,
    status_code: int = 200,
) -> SafeResponse:
    """Build a synthetic SafeResponse for pure evaluator unit tests."""
    return SafeResponse(
        url=f"{origin}{path}",
        origin=origin,
        status_code=status_code,
        headers=httpx.Headers(headers or []),
        body=None,
        pinned_ip="93.184.216.34",
        hops=(),
        is_local_lab=False,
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
def _run_local_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _generate_lab_certs(
    tmp_path: pathlib.Path,
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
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
            "1",
            "-subj",
            "/CN=Cehpoint Header Test CA",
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
    ext_file = tmp_path / "leaf.ext"
    ext_file.write_text(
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
            "1",
            "-extfile",
            str(ext_file),
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, leaf_cert, leaf_key


class TestResultModelsAndImmutability:
    """Canonical statuses, deep immutability, and safe serialization."""

    def test_canonical_check_status_values(self) -> None:
        assert {status.value for status in CheckStatus} == {
            "passed",
            "finding",
            "error",
            "skipped",
        }

    def test_result_and_evidence_mappings_are_deeply_immutable(self) -> None:
        caller_evidence = {"weak_reasons": ["unsafe_eval"]}
        finding = FindingObservation(
            check_id="security_headers",
            rule_id="headers.csp.weak_script_policy",
            fingerprint_key="security_headers:headers.csp.weak_script_policy:https://example.com",
            title="Weak CSP",
            severity=Severity.MEDIUM,
            condition=ObservationStatus.WEAK,
            affected_resource="https://example.com",
            summary="Weak CSP",
            evidence=caller_evidence,
            remediation=RemediationGuidance(summary="Fix CSP"),
        )
        # Mutating caller dict/list afterwards must not affect finding evidence.
        caller_evidence["weak_reasons"].append("tampered")
        assert finding.evidence["weak_reasons"] == ("unsafe_eval",)

        with pytest.raises(TypeError):
            finding.evidence["injected"] = "x"  # type: ignore[index]

        result = CheckResult(
            check_id="security_headers",
            status=CheckStatus.FINDING,
            target_origin="https://example.com",
            assessed_controls={"csp": ObservationStatus.WEAK},
            is_complete=True,
            findings=(finding,),
        )
        assert result.to_dict()["is_complete"] is True
        with pytest.raises(TypeError):
            result.assessed_controls["csp"] = ObservationStatus.PASS  # type: ignore[index]

        serialized = result.to_dict()
        assert json.loads(json.dumps(serialized)) == serialized
        assert serialized["status"] == "finding"
        assert serialized["findings"][0]["is_vulnerability"] is False
        assert serialized["findings"][0]["cvss_v4_vector"] is None
        assert serialized["findings"][0]["cvss_v4_score"] is None

        # Mutating to_dict() output must not mutate the original result/finding.
        serialized["assessed_controls"]["csp"] = "pass"
        serialized["findings"][0]["evidence"]["weak_reasons"].append("mutated")
        serialized["findings"].clear()
        assert result.assessed_controls["csp"] == ObservationStatus.WEAK
        assert len(result.findings) == 1
        assert finding.evidence["weak_reasons"] == ("unsafe_eval",)

    @pytest.mark.parametrize(
        "bad_evidence",
        [
            {"raw": b"bytes-value"},
            {"raw": bytearray(b"bytearray-value")},
            {"nested": {"inner": "dict"}},
            {"score": 1.5},
        ],
    )
    def test_rejects_unsupported_evidence_value_types(
        self, bad_evidence: dict[str, object]
    ) -> None:
        with pytest.raises(TypeError):
            FindingObservation(
                check_id="security_headers",
                rule_id="headers.csp.weak_script_policy",
                fingerprint_key="security_headers:headers.csp.weak_script_policy:https://example.com",
                title="Weak CSP",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.WEAK,
                affected_resource="https://example.com",
                summary="Weak CSP",
                evidence=bad_evidence,  # type: ignore[arg-type]
                remediation=RemediationGuidance(summary="Fix CSP"),
            )


class TestHardenedAndMissingHeaders:
    """Positive hardened configs, HTTP HSTS non-applicability, and missing headers."""

    def test_hardened_https_response_passes_with_zero_findings(self) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy": (
                    "default-src 'self'; script-src 'self'; object-src 'none'; "
                    "frame-ancestors 'none'"
                ),
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
                "Referrer-Policy": "strict-origin-when-cross-origin",
                "Permissions-Policy": "geolocation=(), camera=(self), microphone=()",
            }
        )

        result = evaluate_security_headers(resp)
        assert result.status == CheckStatus.PASSED
        assert result.target_origin == "https://example.com"
        assert result.findings == ()
        assert dict(result.assessed_controls) == {
            "csp": ObservationStatus.PASS,
            "hsts": ObservationStatus.PASS,
            "frame_protection": ObservationStatus.PASS,
            "referrer_policy": ObservationStatus.PASS,
            "permissions_policy": ObservationStatus.PASS,
        }

    def test_bare_https_response_reports_all_five_missing_headers_without_cvss(self) -> None:
        resp = _make_response(
            origin="https://example.com",
            path="/login?token=secret-query-value",
            headers=[],
        )

        result = evaluate_security_headers(resp)
        assert result.status == CheckStatus.FINDING
        assert result.target_origin == "https://example.com"
        assert len(result.findings) == 5

        by_rule = {f.rule_id: f for f in result.findings}
        assert set(by_rule) == {
            "headers.csp.missing",
            "headers.hsts.missing",
            "headers.frame_protection.missing",
            "headers.referrer_policy.missing",
            "headers.permissions_policy.missing",
        }
        assert by_rule["headers.csp.missing"].severity == Severity.MEDIUM
        assert by_rule["headers.hsts.missing"].severity == Severity.MEDIUM
        assert by_rule["headers.frame_protection.missing"].severity == Severity.MEDIUM
        assert by_rule["headers.referrer_policy.missing"].severity == Severity.LOW
        assert by_rule["headers.permissions_policy.missing"].severity == Severity.INFORMATIONAL

        for finding in result.findings:
            assert finding.condition == ObservationStatus.MISSING
            assert finding.is_vulnerability is False
            assert finding.cvss_v4_vector is None
            assert finding.cvss_v4_score is None
            assert finding.remediation.nginx
            assert finding.remediation.apache
            assert "secret-query-value" not in json.dumps(finding.to_dict())

    def test_http_response_marks_hsts_not_applicable(self) -> None:
        resp = _make_response(
            origin="http://example.com",
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "SAMEORIGIN",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            },
        )

        result = evaluate_security_headers(resp)
        assert result.status == CheckStatus.PASSED
        assert result.assessed_controls["hsts"] == ObservationStatus.NOT_APPLICABLE
        assert result.findings == ()


class TestCSPValidation:
    """CSP multi-policy intersection, duplicate directives, nonces/hashes, and Report-Only."""

    def test_report_only_csp_is_not_counted_as_enforced(self) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy-Report-Only": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        result = evaluate_security_headers(resp)
        assert result.status == CheckStatus.FINDING
        assert result.assessed_controls["csp"] == ObservationStatus.MISSING
        assert result.findings[0].evidence["report_only_present"] is True

    @pytest.mark.parametrize(
        "csp_value",
        [
            "default-src 'self'; script-src 'self' 'unsafe-inline' 'nonce-abc123'",
            "default-src 'self'; script-src 'unsafe-inline' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='",
            "default-src 'self'; style-src 'unsafe-inline'",
            "default-src 'self'; script-src 'self'; script-src 'unsafe-inline'",
            "script-src 'none'",
        ],
    )
    def test_valid_csp_variants_do_not_trigger_false_positives(
        self, csp_value: str
    ) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy": csp_value,
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        result = evaluate_security_headers(resp)
        assert result.assessed_controls["csp"] == ObservationStatus.PASS
        assert result.status == CheckStatus.PASSED

    def test_duplicate_directive_first_wins_when_first_is_weak(self) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy": "script-src 'unsafe-inline'; script-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        result = evaluate_security_headers(resp)
        assert result.assessed_controls["csp"] == ObservationStatus.WEAK
        assert result.findings[0].rule_id == "headers.csp.weak_script_policy"

    def test_multi_policy_intersection_and_non_constraining_policy_safeguard(self) -> None:
        # Policy 1 constrains scripts; Policy 2 only constrains img-src -> combined PASS.
        pass_resp = _make_response(
            headers=[
                ("Content-Security-Policy", "script-src 'self'"),
                ("Content-Security-Policy", "img-src *"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert evaluate_security_headers(pass_resp).assessed_controls["csp"] == ObservationStatus.PASS

        # Policy 1 blocks eval, Policy 2 blocks inline -> intersection blocks both -> PASS.
        intersect_pass = _make_response(
            headers=[
                ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
                ("Content-Security-Policy", "script-src 'self' 'unsafe-eval'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(intersect_pass).assessed_controls["csp"]
            == ObservationStatus.PASS
        )

        # Policy 1 does NOT constrain scripts (img-src *); Policy 2 is weak -> MUST be WEAK!
        weak_combo = _make_response(
            headers=[
                ("Content-Security-Policy", "img-src 'self'"),
                ("Content-Security-Policy", "script-src 'unsafe-inline'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(weak_combo).assessed_controls["csp"]
            == ObservationStatus.WEAK
        )

        # Neither policy defines script-src or default-src -> WEAK.
        no_script_constraint = _make_response(
            headers=[
                ("Content-Security-Policy", "img-src 'self'"),
                ("Content-Security-Policy", "object-src 'none'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        res = evaluate_security_headers(no_script_constraint)
        assert res.assessed_controls["csp"] == ObservationStatus.WEAK
        assert res.findings[0].rule_id == "headers.csp.missing_script_directive"

        # Non-constraining img-src combined with weak default-src * -> WEAK.
        weak_default_combo = _make_response(
            headers=[
                ("Content-Security-Policy", "img-src 'self'"),
                ("Content-Security-Policy", "default-src *"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(weak_default_combo).assessed_controls["csp"]
            == ObservationStatus.WEAK
        )

    @pytest.mark.parametrize(
        ("weak_csp", "expected_reason"),
        [
            ("script-src 'self' 'unsafe-eval'", "unsafe_eval"),
            ("script-src *", "wildcard_or_insecure_script_source"),
            ("script-src http://cdn.example", "wildcard_or_insecure_script_source"),
            ("script-src data:", "wildcard_or_insecure_script_source"),
            ("script-src https:", "wildcard_or_insecure_script_source"),
            ("default-src https:", "wildcard_or_insecure_script_source"),
            ("script-src https://*", "wildcard_or_insecure_script_source"),
            ("script-src *:8080", "wildcard_or_insecure_script_source"),
            ("script-src https://*.com", "wildcard_or_insecure_script_source"),
            ("script-src *.com", "wildcard_or_insecure_script_source"),
            ("script-src ws:", "wildcard_or_insecure_script_source"),
            ("script-src wss:", "wildcard_or_insecure_script_source"),
            ("script-src ftp:", "wildcard_or_insecure_script_source"),
            ("script-src ftp://cdn.example", "wildcard_or_insecure_script_source"),
            ("script-src ws://cdn.example", "wildcard_or_insecure_script_source"),
            ("script-src 'nonce-abc123' https:", "wildcard_or_insecure_script_source"),
            ("script-src 'strict-dynamic'", "strict_dynamic_without_nonce_or_hash"),
            ("script-src 'strict-dynamic' https:", "wildcard_or_insecure_script_source"),
            ("script-src 'strict-dynamic' 'unsafe-inline'", "unmitigated_unsafe_inline"),
            ("script-src 'nonce-abc123' 'strict-dynamic' https:", "wildcard_or_insecure_script_source"),
            ("script-src 'nonce-abc123' 'strict-dynamic' https: 'unsafe-inline'", "wildcard_or_insecure_script_source"),
            ("script-src 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'strict-dynamic' https:", "wildcard_or_insecure_script_source"),
            ("script-src 'nonce-abc123' 'strict-dynamic' https://*", "wildcard_or_insecure_script_source"),
            ("script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-eval'", "unsafe_eval"),
            ("script-src 'nonce-abc123' 'strict-dynamic' http:", "wildcard_or_insecure_script_source"),
            ("script-src 'nonce-abc123' 'strict-dynamic' http://cdn.example", "wildcard_or_insecure_script_source"),
            ("script-src 'self'; script-src-elem *", "wildcard_or_insecure_script_source"),
            ("default-src 'self'; script-src-elem *", "wildcard_or_insecure_script_source"),
            ("default-src 'self'; script-src-elem https://*", "wildcard_or_insecure_script_source"),
            ("script-src 'self'; script-src-attr 'unsafe-inline'", "unmitigated_unsafe_inline"),
            ("script-src 'self'; script-src-attr 'nonce-abc' 'unsafe-inline'", "unmitigated_unsafe_inline"),
            ("script-src 'self'; script-src-attr 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'unsafe-inline'", "unmitigated_unsafe_inline"),
            ("script-src-attr 'unsafe-inline'", "unmitigated_unsafe_inline"),
        ],
    )
    def test_standalone_weak_csp_sources_flagged(
        self, weak_csp: str, expected_reason: str
    ) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy": weak_csp,
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        res = evaluate_security_headers(resp)
        assert res.assessed_controls["csp"] == ObservationStatus.WEAK
        assert expected_reason in res.findings[0].evidence["weak_reasons"]

    @pytest.mark.parametrize(
        "csp_value",
        [
            "script-src 'nonce-abc123' 'strict-dynamic'",
            "script-src 'nonce-abc123' 'strict-dynamic' 'unsafe-inline'",
            "script-src 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=' 'strict-dynamic'",
            "script-src 'nonce-abc123' 'strict-dynamic' https://cdn.example.com",
            "default-src https://cdn.example.com",
            "default-src 'none'; script-src 'self' https://cdn.example.com:8443/app.js https://192.0.2.1 https://*.example.com https://[::1]:8443",
            "script-src 'self'; script-src-elem 'self'; script-src-attr 'none'",
            "script-src 'self'; script-src-attr 'unsafe-hashes' 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU='",
            "script-src 'self' 'unsafe-inline' 'nonce-abc123'; script-src-elem 'nonce-abc123'; script-src-attr 'none'",
        ],
    )
    def test_strict_dynamic_with_nonce_or_hash_and_scoped_https_pass(
        self, csp_value: str
    ) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy": csp_value,
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        res = evaluate_security_headers(resp)
        assert res.assessed_controls["csp"] == ObservationStatus.PASS
        assert res.status == CheckStatus.PASSED

    def test_script_src_elem_attr_and_multi_policy_csp3_intersection(self) -> None:
        # Policy 1 has weak script-src-elem *; Policy 2 constrains script-src 'self' -> PASS.
        elem_intersect_pass = _make_response(
            headers=[
                ("Content-Security-Policy", "script-src 'self'; script-src-elem *"),
                ("Content-Security-Policy", "script-src 'self'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(elem_intersect_pass).assessed_controls["csp"]
            == ObservationStatus.PASS
        )

        # Both policies permit broad script-src-elem -> WEAK.
        elem_intersect_weak = _make_response(
            headers=[
                ("Content-Security-Policy", "script-src 'self'; script-src-elem *"),
                ("Content-Security-Policy", "default-src 'self'; script-src-elem https://*"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(elem_intersect_weak).assessed_controls["csp"]
            == ObservationStatus.WEAK
        )

        # script-src-elem alone leaves inline attributes and eval() unconstrained -> WEAK.
        elem_only = _make_response(
            headers={
                "Content-Security-Policy": "script-src-elem 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(elem_only).assessed_controls["csp"]
            == ObservationStatus.WEAK
        )

    def test_comma_separated_multiple_csp_policies_in_single_header(self) -> None:
        pass_resp = _make_response(
            headers={
                "Content-Security-Policy": "script-src 'self', img-src *",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert evaluate_security_headers(pass_resp).assessed_controls["csp"] == ObservationStatus.PASS

        weak_resp = _make_response(
            headers={
                "Content-Security-Policy": "img-src *, script-src 'unsafe-inline'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert evaluate_security_headers(weak_resp).assessed_controls["csp"] == ObservationStatus.WEAK

    @pytest.mark.parametrize(
        "bad_csp",
        [
            "",
            "   ",
            ";;;",
            "bad$directive 'self'",
            "script-src *:bad",
            "script-src *:0",
            "script-src https://*:0",
            "script-src https://*.com:0",
            "script-src https://example.com:",
            "script-src https://example.com:65536",
            "script-src https://[::1]:",
            "script-src https://[::1]:0",
            "script-src https://[::1]:65536",
            "script-src https://[::1",
            "script-src https://[]",
            "script-src https://[::1]extra",
            "script-src https://::1",
            "script-src https://[fe80::1%eth0]",
            "script-src https://[fe80::1%25eth0]",
            "script-src https://bad!host",
            "script-src https://999.999.999.999",
            "script-src https://foo.999",
            "script-src https://*.1.2.3.4",
            "script-src 'invalid'",
            "script-src 'unsafe-inline",
            "script-src unsafe-inline'",
            "script-src 'nonce-'",
            "script-src 'nonce-bad!'",
            "script-src 'sha1-abc'",
            "script-src 'none' 'self'",
            "script-src https://*.*.example.com",
            "script-src https://*foo.example.com",
            "script-src https://foo.*.example.com",
            "script-src https://*.",
            "script-src https://*.[::1]",
            "script-src example.com:",
            "script-src localhost:",
            "script-src about:blank",
            "script-src data:text/javascript,alert(1)",
            "script-src gopher://example.com",
            "script-src https://cdn.example/bad'path",
            "script-src https://cdn.example/bad*path",
            "script-src https://cdn.example?q=1",
            "script-src https://user@cdn.example",
            "script-src 'self'; script-src-elem *:0",
            "default-src https://bad!host",
            "script-src http:*",
            "script-src https:*",
            "script-src data:*",
            "script-src ftp:*",
            "script-src ws:*",
            "script-src https:443",
            "default-src http:*",
            "script-src 'self'; script-src-elem https:*",
        ],
    )
    def test_malformed_csp_flagged_as_malformed(self, bad_csp: str) -> None:
        resp = _make_response(
            headers={
                "Content-Security-Policy": bad_csp,
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        result = evaluate_security_headers(resp)
        assert result.assessed_controls["csp"] == ObservationStatus.MALFORMED


class TestHSTSValidation:
    """HSTS thresholds, malformed syntax, and duplicate headers."""

    def test_hsts_threshold_boundary_and_quoted_value(self) -> None:
        exact_boundary = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": f'max-age="{HSTS_MIN_MAX_AGE_SECONDS}"',
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert evaluate_security_headers(exact_boundary).assessed_controls["hsts"] == ObservationStatus.PASS

        below_boundary = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": f"max-age={HSTS_MIN_MAX_AGE_SECONDS - 1}",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        res = evaluate_security_headers(below_boundary)
        assert res.assessed_controls["hsts"] == ObservationStatus.WEAK
        assert res.findings[0].severity == Severity.LOW

        disabled = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=0",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        disabled_res = evaluate_security_headers(disabled)
        assert disabled_res.assessed_controls["hsts"] == ObservationStatus.WEAK
        assert disabled_res.findings[0].severity == Severity.MEDIUM

    @pytest.mark.parametrize(
        "bad_hsts_headers",
        [
            [("Strict-Transport-Security", "")],
            [("Strict-Transport-Security", "includeSubDomains")],
            [("Strict-Transport-Security", "max-age=abc")],
            [("Strict-Transport-Security", "max-age=-10")],
            [("Strict-Transport-Security", "max-age=31536000; max-age=100")],
            [
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Strict-Transport-Security", "max-age=31536000"),
            ],
        ],
    )
    def test_malformed_hsts_variants(
        self, bad_hsts_headers: list[tuple[str, str]]
    ) -> None:
        resp = _make_response(
            headers=[
                ("Content-Security-Policy", "default-src 'self'"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
                *bad_hsts_headers,
            ]
        )
        assert evaluate_security_headers(resp).assessed_controls["hsts"] == ObservationStatus.MALFORMED


class TestFrameProtectionReferrerAndPermissions:
    """Unified frame protection, Referrer-Policy fallback, and Permissions-Policy."""

    def test_frame_protection_no_duplicate_reporting_and_safeguards(self) -> None:
        # frame-ancestors 'none' alone passes without X-Frame-Options.
        fa_only = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert evaluate_security_headers(fa_only).status == CheckStatus.PASSED

        # Valid frame-ancestors + conflicting X-Frame-Options MUST NOT accidentally pass.
        conflicting_xfo = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
                "X-Frame-Options": "DENY, SAMEORIGIN",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(conflicting_xfo).assessed_controls["frame_protection"]
            == ObservationStatus.MALFORMED
        )

        # Empty frame-ancestors source list is restrictive under W3C CSP Level 3 (blocks all framing).
        empty_fa = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors ",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(empty_fa).assessed_controls["frame_protection"]
            == ObservationStatus.PASS
        )

        # Malformed frame-ancestors + valid X-Frame-Options MUST NOT accidentally pass.
        malformed_fa = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors 'invalid'",
                "X-Frame-Options": "DENY",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(malformed_fa).assessed_controls["frame_protection"]
            == ObservationStatus.MALFORMED
        )

        # Wildcard frame-ancestors + X-Frame-Options: DENY is still WEAK in modern browsers.
        weak_fa = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'; frame-ancestors *",
                "X-Frame-Options": "DENY",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(weak_fa).assessed_controls["frame_protection"]
            == ObservationStatus.WEAK
        )

        # Deprecated ALLOW-FROM -> WEAK (Low).
        allow_from = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "ALLOW-FROM https://partner.example",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        res = evaluate_security_headers(allow_from)
        assert res.assessed_controls["frame_protection"] == ObservationStatus.WEAK
        assert res.findings[0].severity == Severity.LOW

        # Valid explicit HTTPS host sources (including port, IPv4, IPv6, paths, and uppercase) -> PASS.
        for valid_fa in (
            "frame-ancestors https://partner.example",
            "frame-ancestors https://partner.example:1",
            "frame-ancestors https://partner.example:8443",
            "frame-ancestors https://partner.example:65535",
            "frame-ancestors https://*.example.com",
            "frame-ancestors https://192.0.2.1",
            "frame-ancestors https://[::1]",
            "frame-ancestors [::1]",
            "frame-ancestors https://[::1]:8443",
            "frame-ancestors https://[::1]:65535",
            "frame-ancestors https://partner.example/embed/v1",
            "frame-ancestors https://partner.example/good%20path",
            "FRAME-ANCESTORS 'SELF'",
            "frame-ancestors HTTPS://PARTNER.EXAMPLE",
            "frame-ancestors 'NONE'",
        ):
            valid_resp = _make_response(
                headers={
                    "Content-Security-Policy": f"default-src 'self'; {valid_fa}",
                    "Strict-Transport-Security": "max-age=31536000",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=()",
                }
            )
            assert (
                evaluate_security_headers(valid_resp).assessed_controls["frame_protection"]
                == ObservationStatus.PASS
            )

        # Broad sources, explicit HTTP sources, and mixed restrictive+weak -> WEAK (never PASS).
        for broad_or_http_fa in (
            "frame-ancestors https://*",
            "frame-ancestors *:8080",
            "frame-ancestors https:",
            "frame-ancestors http:",
            "frame-ancestors http://partner.example",
            "frame-ancestors http://partner.example:8080",
            "frame-ancestors http://192.0.2.1",
            "frame-ancestors http://[::1]",
            "frame-ancestors https://*.com",
            "frame-ancestors HTTP://PARTNER.EXAMPLE",
            "frame-ancestors 'self' http://partner.example",
            "frame-ancestors 'self' https:",
        ):
            weak_resp = _make_response(
                headers={
                    "Content-Security-Policy": f"default-src 'self'; {broad_or_http_fa}",
                    "Strict-Transport-Security": "max-age=31536000",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=()",
                }
            )
            assert (
                evaluate_security_headers(weak_resp).assessed_controls["frame_protection"]
                == ObservationStatus.WEAK
            )

        # Malformed or unsupported frame-ancestors sources (even with valid XFO) -> MALFORMED.
        for bad_fa in (
            "frame-ancestors 'invalid'",
            "frame-ancestors 'none' 'self'",
            "frame-ancestors 'self' 'none'",
            "frame-ancestors https://",
            "frame-ancestors ftp://example.com",
            "frame-ancestors https://bad!host",
            "frame-ancestors https://999.999.999.999",
            "frame-ancestors example.com:",
            "frame-ancestors localhost:",
            "frame-ancestors https://example.com:",
            "frame-ancestors https://example.com:0",
            "frame-ancestors https://example.com:65536",
            "frame-ancestors https://[::1]:",
            "frame-ancestors https://[::1]:0",
            "frame-ancestors https://[::1]:65536",
            "frame-ancestors https://[fe80::1%eth0]",
            "frame-ancestors https://[fe80::1%25eth0]",
            "frame-ancestors https://[::1",
            "frame-ancestors https://[]",
            "frame-ancestors https://[::1]extra",
            "frame-ancestors https://::1",
            "frame-ancestors https://*.1.2.3.4",
            "frame-ancestors https://*.127.0.0.1",
            "frame-ancestors https://foo.999",
            "frame-ancestors https://example.123",
            "frame-ancestors https://partner.example/bad'path",
            "frame-ancestors https://partner.example/bad*path",
            "frame-ancestors https://partner.example/bad\\path",
            "frame-ancestors https://partner.example/bad%zz",
            "frame-ancestors https://partner.example/bad[1]",
            "frame-ancestors https://partner.example?q=1",
            "frame-ancestors https://partner.example#frag",
            "frame-ancestors https://user@partner.example",
            "frame-ancestors https://*.*.example.com",
            "frame-ancestors https://*foo.example.com",
            "frame-ancestors https://foo.*.example.com",
            "frame-ancestors https://*.",
            "frame-ancestors https://*.[::1]",
            "frame-ancestors http:*",
            "frame-ancestors https:*",
            "frame-ancestors data:*",
            "frame-ancestors https:443",
        ):
            bad_fa_resp = _make_response(
                headers={
                    "Content-Security-Policy": f"default-src 'self'; {bad_fa}",
                    "X-Frame-Options": "DENY",
                    "Strict-Transport-Security": "max-age=31536000",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=()",
                }
            )
            assert (
                evaluate_security_headers(bad_fa_resp).assessed_controls["frame_protection"]
                == ObservationStatus.MALFORMED
            )

        # Multiple CSP policies with frame-ancestors.
        multi_fa_pass = _make_response(
            headers=[
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("Content-Security-Policy", "frame-ancestors *"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(multi_fa_pass).assessed_controls["frame_protection"]
            == ObservationStatus.PASS
        )

        multi_fa_weak = _make_response(
            headers=[
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors https://*"),
                ("Content-Security-Policy", "frame-ancestors http:"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
            ]
        )
        assert (
            evaluate_security_headers(multi_fa_weak).assessed_controls["frame_protection"]
            == ObservationStatus.WEAK
        )

        # X-Frame-Options: SAMEORIGIN -> PASS; ALLOWALL and empty value -> MALFORMED.
        xfo_sameorigin = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "X-Frame-Options": "SAMEORIGIN",
                "Strict-Transport-Security": "max-age=31536000",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(xfo_sameorigin).assessed_controls["frame_protection"]
            == ObservationStatus.PASS
        )

        for bad_xfo in ("ALLOWALL", ""):
            bad_xfo_resp = _make_response(
                headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Frame-Options": bad_xfo,
                    "Strict-Transport-Security": "max-age=31536000",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": "camera=()",
                }
            )
            assert (
                evaluate_security_headers(bad_xfo_resp).assessed_controls["frame_protection"]
                == ObservationStatus.MALFORMED
            )

    def test_referrer_policy_fallback_weak_and_malformed(self) -> None:
        fallback_good = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer-when-downgrade, strict-origin-when-cross-origin",
                "Permissions-Policy": "camera=()",
            }
        )
        assert evaluate_security_headers(fallback_good).status == CheckStatus.PASSED

        for weak_val in ("unsafe-url", "no-referrer-when-downgrade"):
            weak_resp = _make_response(
                headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": weak_val,
                    "Permissions-Policy": "camera=()",
                }
            )
            assert (
                evaluate_security_headers(weak_resp).assessed_controls["referrer_policy"]
                == ObservationStatus.WEAK
            )

        bad_resp = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "not-a-policy",
                "Permissions-Policy": "camera=()",
            }
        )
        assert (
            evaluate_security_headers(bad_resp).assessed_controls["referrer_policy"]
            == ObservationStatus.MALFORMED
        )

    def test_permissions_policy_conservative_parsing_and_wildcards(self) -> None:
        # Unknown future directives and quoted origins are accepted.
        future_valid = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": (
                    'browsing-topics=(), future-feature=(self "https://trusted.example"), '
                    "interest-cohort=()"
                ),
            }
        )
        assert evaluate_security_headers(future_valid).status == CheckStatus.PASSED

        # camera=* -> WEAK (unrestricted sensitive feature).
        wildcard_resp = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "camera=*, geolocation=()",
            }
        )
        wildcard_res = evaluate_security_headers(wildcard_resp)
        assert wildcard_res.assessed_controls["permissions_policy"] == ObservationStatus.WEAK
        assert wildcard_res.findings[0].evidence["unrestricted_features"] == ("camera",)

        # camera=(*) -> MALFORMED (invalid inner-list syntax).
        for malformed_pp in (
            "camera=(*)",
            "camera=(",
            "camera=self",
            "camera=(), ",
            "",
            'camera=("https://unclosed)',
            "BAD_KEY=()",
        ):
            bad_resp = _make_response(
                headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "Strict-Transport-Security": "max-age=31536000",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "no-referrer",
                    "Permissions-Policy": malformed_pp,
                }
            )
            assert (
                evaluate_security_headers(bad_resp).assessed_controls["permissions_policy"]
                == ObservationStatus.MALFORMED
            )

        # Multiple Permissions-Policy header instances.
        multi_pp_pass = _make_response(
            headers=[
                ("Content-Security-Policy", "default-src 'self'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
                ("Permissions-Policy", "geolocation=(self)"),
            ]
        )
        assert (
            evaluate_security_headers(multi_pp_pass).assessed_controls["permissions_policy"]
            == ObservationStatus.PASS
        )

        multi_pp_weak = _make_response(
            headers=[
                ("Content-Security-Policy", "default-src 'self'"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("X-Frame-Options", "DENY"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
                ("Permissions-Policy", "microphone=*"),
            ]
        )
        multi_pp_res = evaluate_security_headers(multi_pp_weak)
        assert multi_pp_res.assessed_controls["permissions_policy"] == ObservationStatus.WEAK
        assert multi_pp_res.findings[0].evidence["unrestricted_features"] == ("microphone",)

        # Legacy Feature-Policy alone still reports Permissions-Policy as MISSING (Informational).
        legacy_fp = _make_response(
            headers={
                "Content-Security-Policy": "default-src 'self'",
                "Strict-Transport-Security": "max-age=31536000",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Feature-Policy": "camera 'none'",
            }
        )
        legacy_res = evaluate_security_headers(legacy_fp)
        assert legacy_res.status == CheckStatus.FINDING
        assert legacy_res.assessed_controls["permissions_policy"] == ObservationStatus.MISSING
        assert legacy_res.findings[0].severity == Severity.INFORMATIONAL
        assert legacy_res.findings[0].evidence["legacy_feature_policy_present"] is True


class TestLocalLabTransportIntegration:
    """End-to-end check_security_headers integration using local servers only."""

    def test_local_https_hardened_and_http_to_https_redirect_and_sanitized_errors(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, leaf_cert, leaf_key = _generate_lab_certs(tmp_path)

        class HardenedHttpsHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                body = b"SENSITIVE_HTML_BODY_DO_NOT_STORE"
                self.send_response(200)
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
                )
                self.send_header(
                    "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
                )
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Permissions-Policy", "geolocation=(), camera=()")
                self.send_header("Set-Cookie", "session=SUPER_SECRET_COOKIE; HttpOnly")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        class MisconfiguredHttpsHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                body = b"SENSITIVE_BODY_MARKER"
                self.send_response(200)
                self.send_header("Set-Cookie", "sid=SECRET_COOKIE_MARKER; HttpOnly")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))

        with _run_local_server(HardenedHttpsHandler, ssl_context=tls_ctx) as https_port:
            class HttpRedirectHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def do_GET(self) -> None:
                    self.send_response(301)
                    self.send_header(
                        "Location", f"https://nginx-good.test:{https_port}/landing"
                    )
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args: object) -> None:
                    return

            with _run_local_server(HttpRedirectHandler) as http_port:
                # Redirect HTTP -> HTTPS evaluates HSTS on final HTTPS origin and passes.
                result = check_security_headers(
                    f"http://nginx-good.test:{http_port}/?token=SECRET_QUERY_TOKEN",
                    allowed_origins=[],
                    local_lab_origins=[
                        f"http://nginx-good.test:{http_port}",
                        f"https://nginx-good.test:{https_port}",
                    ],
                    config=TransportConfig(ca_file=str(ca_cert)),
                )
                assert result.status == CheckStatus.PASSED
                assert result.target_origin == f"https://nginx-good.test:{https_port}"
                assert result.assessed_controls["hsts"] == ObservationStatus.PASS
                assert "SECRET_QUERY_TOKEN" not in json.dumps(result.to_dict())

        # Misconfigured server: findings must never leak query tokens, cookies, or body.
        with _run_local_server(MisconfiguredHttpsHandler, ssl_context=tls_ctx) as bad_port:
            bad_res = check_security_headers(
                f"https://nginx-good.test:{bad_port}/secret-path?api_key=SECRET_QUERY_TOKEN",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{bad_port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert bad_res.status == CheckStatus.FINDING
            assert bad_res.target_origin == f"https://nginx-good.test:{bad_port}"
            dumped = json.dumps(bad_res.to_dict())
            assert "SECRET_QUERY_TOKEN" not in dumped
            assert "secret-path" not in dumped
            assert "SECRET_COOKIE_MARKER" not in dumped
            assert "SENSITIVE_BODY_MARKER" not in dumped

        # Pre-flight validation failure returns CheckStatus.ERROR with sanitized details.
        err_res = check_security_headers(
            "https://unapproved.example/path?secret=DO_NOT_LEAK",
            allowed_origins=["https://example.com"],
        )
        assert err_res.status == CheckStatus.ERROR
        assert err_res.target_origin is None
        assert err_res.error_code == "target_validation_error"
        assert err_res.error_message == "Target URL failed safety validation."
        assert "DO_NOT_LEAK" not in json.dumps(err_res.to_dict())

    def test_sanitized_error_paths_for_dns_redirect_timeout_and_connect_errors(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, leaf_cert, leaf_key = _generate_lab_certs(tmp_path)
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))

        # 1. DNSValidationError (gaierror with raw internal message + prohibited IP).
        def _raise_secret_gaierror(
            _h: str, _p: int
        ) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
            raise socket.gaierror("RAW_INTERNAL_DNS_ERROR_DO_NOT_LEAK")

        monkeypatch.setattr(
            socket, "getaddrinfo", _make_mock_getaddrinfo(_raise_secret_gaierror)
        )
        dns_err = check_security_headers(
            "https://nginx-good.test:8443/path?token=SECRET_QUERY",
            allowed_origins=[],
            local_lab_origins=["https://nginx-good.test:8443"],
        )
        assert dns_err.status == CheckStatus.ERROR
        assert dns_err.target_origin == "https://nginx-good.test:8443"
        assert dns_err.error_code == "dns_validation_error"
        assert dns_err.error_message == "DNS resolution failed target-safety validation."
        dumped_dns = json.dumps(dns_err.to_dict())
        assert "RAW_INTERNAL_DNS_ERROR_DO_NOT_LEAK" not in dumped_dns
        assert "SECRET_QUERY" not in dumped_dns

        # Point nginx-good.test to 127.0.0.1 for local server transport error tests.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # 2. RedirectValidationError (HTTPS -> HTTP downgrade redirect).
        class DowngradeRedirectHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header(
                    "Location", "http://nginx-good.test:8080/SENSITIVE_REDIRECT_PATH"
                )
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_local_server(DowngradeRedirectHandler, ssl_context=tls_ctx) as https_port:
            redir_err = check_security_headers(
                f"https://nginx-good.test:{https_port}/?secret=SECRET_QUERY",
                allowed_origins=[],
                local_lab_origins=[
                    f"https://nginx-good.test:{https_port}",
                    "http://nginx-good.test:8080",
                ],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert redir_err.status == CheckStatus.ERROR
            assert redir_err.target_origin == f"https://nginx-good.test:{https_port}"
            assert redir_err.error_code == "redirect_validation_error"
            assert redir_err.error_message == "Redirect hop failed target-safety validation."
            dumped_redir = json.dumps(redir_err.to_dict())
            assert "SENSITIVE_REDIRECT_PATH" not in dumped_redir
            assert "SECRET_QUERY" not in dumped_redir

            # 3. httpx.ConnectError (default trust store rejects test CA cert).
            conn_err = check_security_headers(
                f"https://nginx-good.test:{https_port}/?secret=SECRET_QUERY",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{https_port}"],
            )
            assert conn_err.status == CheckStatus.ERROR
            assert conn_err.target_origin == f"https://nginx-good.test:{https_port}"
            assert conn_err.error_code == "connection_error"
            assert (
                conn_err.error_message
                == "Failed to establish a verified network connection."
            )
            dumped_conn = json.dumps(conn_err.to_dict())
            assert "CERTIFICATE_VERIFY_FAILED" not in dumped_conn
            assert "SECRET_QUERY" not in dumped_conn

        # 4. httpx.TimeoutException (slow local server).
        release_slow = threading.Event()

        class SlowHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                release_slow.wait(timeout=1.5)

            def log_message(self, *args: object) -> None:
                return

        with _run_local_server(SlowHandler) as slow_port:
            try:
                timeout_err = check_security_headers(
                    f"http://127.0.0.1:{slow_port}/?secret=SECRET_QUERY",
                    allowed_origins=[],
                    local_lab_origins=[f"http://127.0.0.1:{slow_port}"],
                    config=TransportConfig(read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release_slow.set()
            assert timeout_err.status == CheckStatus.ERROR
            assert timeout_err.is_complete is False
            assert timeout_err.target_origin == f"http://127.0.0.1:{slow_port}"
            assert timeout_err.error_code == "timeout_error"
            assert timeout_err.error_message == "Network request timed out."
            assert "SECRET_QUERY" not in json.dumps(timeout_err.to_dict())

    def test_check_result_completeness_matrix_and_v1_cvss_invariants(self) -> None:
        assert {spec.check_id for spec in REGISTERED_CHECK_SPECS} == {
            "security_headers",
            "tls",
            "certificate",
            "cookies",
            "https_redirect",
            "mixed_content",
            "exposed_paths",
        }

        # Missing required is_complete or non-bool is_complete fails.
        with pytest.raises(TypeError):
            CheckResult(  # type: ignore[call-arg]
                check_id="security_headers",
                status=CheckStatus.PASSED,
                target_origin="https://example.com",
                assessed_controls={},
            )
        with pytest.raises(TypeError):
            CheckResult(
                check_id="security_headers",
                status=CheckStatus.PASSED,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=1,  # type: ignore[arg-type]
            )

        # Complete matrix across CheckStatus values.
        passed_ok = CheckResult(
            check_id="security_headers",
            status=CheckStatus.PASSED,
            target_origin="https://example.com",
            assessed_controls={"hsts": ObservationStatus.PASS},
            is_complete=True,
        )
        assert passed_ok.is_complete is True

        finding_complete = CheckResult(
            check_id="security_headers",
            status=CheckStatus.FINDING,
            target_origin="https://example.com",
            assessed_controls={"hsts": ObservationStatus.MISSING},
            is_complete=True,
        )
        finding_incomplete_no_code = CheckResult(
            check_id="tls",
            status=CheckStatus.FINDING,
            target_origin="https://example.com",
            assessed_controls={"tls_protocols": ObservationStatus.WEAK},
            is_complete=False,
        )
        finding_incomplete_with_code = CheckResult(
            check_id="tls",
            status=CheckStatus.FINDING,
            target_origin="https://example.com",
            assessed_controls={"tls_protocols": ObservationStatus.WEAK},
            is_complete=False,
            error_code="tls_probe_partial",
            error_message="Partial TLS coverage.",
        )
        error_incomplete = CheckResult(
            check_id="tls",
            status=CheckStatus.ERROR,
            target_origin="https://example.com",
            assessed_controls={},
            is_complete=False,
            error_code="timeout_error",
            error_message="Timed out.",
        )
        skipped_incomplete = CheckResult(
            check_id="certificate",
            status=CheckStatus.SKIPPED,
            target_origin="https://example.com",
            assessed_controls={},
            is_complete=False,
        )
        assert finding_complete.is_complete is True
        assert finding_incomplete_no_code.is_complete is False
        assert finding_incomplete_with_code.is_complete is False
        assert error_incomplete.is_complete is False
        assert skipped_incomplete.is_complete is False

        # Forbidden CheckResult status/completeness combinations fail closed.
        for bad_kwargs in (
            {"status": CheckStatus.PASSED, "is_complete": False},
            {"status": CheckStatus.PASSED, "is_complete": True, "error_message": "unexpected"},
            {"status": CheckStatus.FINDING, "is_complete": True, "error_code": "tls_probe_partial"},
            {"status": CheckStatus.ERROR, "is_complete": True, "error_code": "err"},
            {"status": CheckStatus.SKIPPED, "is_complete": True},
        ):
            with pytest.raises(ValueError):
                CheckResult(
                    check_id="tls",
                    target_origin="https://example.com",
                    assessed_controls={},
                    **bad_kwargs,  # type: ignore[arg-type]
                )

        # FindingObservation enforces v1 non-vulnerability & NULL CVSS fields.
        with pytest.raises(TypeError):
            FindingObservation(
                check_id="tls",
                rule_id="tls.test",
                fingerprint_key="tls:tls.test:https://example.com",
                title="Test",
                severity=Severity.LOW,
                condition=ObservationStatus.WEAK,
                affected_resource="https://example.com",
                summary="Test",
                evidence={},
                remediation=RemediationGuidance(summary="Fix"),
                is_vulnerability=1,  # type: ignore[arg-type]
            )
        for vuln_kwargs in (
            {"is_vulnerability": True, "cvss_v4_vector": None, "cvss_v4_score": None},
            {"is_vulnerability": False, "cvss_v4_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "cvss_v4_score": None},
            {"is_vulnerability": False, "cvss_v4_vector": None, "cvss_v4_score": 7.5},
        ):
            with pytest.raises(ValueError):
                FindingObservation(
                    check_id="tls",
                    rule_id="tls.test",
                    fingerprint_key="tls:tls.test:https://example.com",
                    title="Test",
                    severity=Severity.LOW,
                    condition=ObservationStatus.WEAK,
                    affected_resource="https://example.com",
                    summary="Test",
                    evidence={},
                    remediation=RemediationGuidance(summary="Fix"),
                    **vuln_kwargs,  # type: ignore[arg-type]
                )

    @pytest.mark.parametrize(
        ("headers", "expected_rules"),
        [
            (
                [
                    ("Content-Security-Policy", "script-src 'nonce-SECRET_NONCE_123' 'unsafe-eval'; x-secret-dup-dir a; x-secret-dup-dir b; frame-ancestors 'self'"),
                    ("Strict-Transport-Security", "max-age=SECRET_HSTS_TOKEN"),
                    ("X-Frame-Options", "ALLOW-FROM https://evil.test/?token=SECRET_XFO_URL"),
                    ("Referrer-Policy", "SECRET_REFERRER_TOKEN"),
                    ("Permissions-Policy", "x-secret-feature=(https://evil.test/?token=SECRET_PP_UNBALANCED"),
                ],
                {"headers.csp.weak_script_policy", "headers.hsts.malformed", "headers.referrer_policy.malformed", "headers.permissions_policy.malformed"},
            ),
            (
                [
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("X-Frame-Options", "ALLOW-FROM https://evil.test/?token=SECRET_ALLOW_FROM"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "SECRET_BAD_DIRECTIVE"),
                ],
                {"headers.frame_protection.deprecated_allow_from", "headers.permissions_policy.malformed"},
            ),
            (
                [
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("X-Frame-Options", "INVALID_SECRET_XFO"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", ""),
                ],
                {"headers.frame_protection.malformed", "headers.permissions_policy.malformed"},
            ),
            (
                [
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "x_bad_SECRET_FEAT=()"),
                ],
                {"headers.permissions_policy.malformed"},
            ),
            (
                [
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("Strict-Transport-Security", "max-age=31536000"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "x-secret-custom-feature=(SECRET_INVALID_ALLOWLIST)"),
                ],
                {"headers.permissions_policy.malformed"},
            ),
        ],
    )
    def test_malformed_header_reflections_and_secrets_never_leak(
        self,
        headers: list[tuple[str, str]],
        expected_rules: set[str],
    ) -> None:
        resp = _make_response(headers=headers)
        result = evaluate_security_headers(resp)
        assert result.is_complete is True
        emitted_rules = {f.rule_id for f in result.findings}
        assert expected_rules.issubset(emitted_rules)

        serialized = json.dumps(result.to_dict())
        assert "SECRET_" not in serialized
        assert "x-secret-" not in serialized
        assert "evil.test" not in serialized
        for finding in result.findings:
            assert "observed_value" not in finding.evidence
            assert "observed_directive" not in finding.evidence
            assert "observed_tokens" not in finding.evidence
            assert "x_frame_options_values" not in finding.evidence
            assert "feature" not in finding.evidence
            if finding.rule_id == "headers.csp.weak_script_policy":
                assert finding.evidence["ignored_duplicate_directives"] == ()
