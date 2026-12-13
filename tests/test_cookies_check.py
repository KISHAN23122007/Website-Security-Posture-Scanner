"""Unit and local-lab integration tests for FR-05 (cookie security posture check)."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Iterator
import http.server
import ipaddress
import json
import pathlib
import socket
import ssl
import subprocess
import threading

import pytest

from website_security_posture_scanner.checks.cookies import (
    CHECK_ID,
    MAX_COOKIE_EVIDENCE_COUNT,
    MAX_FETCHED_COOKIES,
    ParsedSetCookie,
    ParsedSetCookie2,
    _fetch_cookie_metadata_safely,
    check_cookies,
    evaluate_cookies,
)
from website_security_posture_scanner.checks.models import (
    CheckStatus,
    ObservationStatus,
    Severity,
)
from website_security_posture_scanner.safe_transport import TransportConfig
from website_security_posture_scanner.storage.sanitization import (
    validate_check_result_for_persistence,
    validate_sanitized_finding,
)


def _create_cert_pair(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    ca_key = tmp_path / "ca.key"
    ca_cert = tmp_path / "ca.pem"
    srv_key = tmp_path / "srv.key"
    srv_csr = tmp_path / "srv.csr"
    srv_cert = tmp_path / "srv.pem"
    ext = tmp_path / "srv.ext"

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
            "30",
            "-subj",
            "/CN=Cookie Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(srv_key),
            "-out",
            str(srv_csr),
            "-subj",
            "/CN=127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    ext.write_text(
        "subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(srv_csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(srv_cert),
            "-days",
            "30",
            "-extfile",
            str(ext),
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, srv_cert, srv_key


@contextlib.contextmanager
def _run_cookie_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    *,
    cert_file: pathlib.Path | None = None,
    key_file: pathlib.Path | None = None,
) -> Iterator[int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if cert_file is not None and key_file is not None:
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


class TestCookieEvaluationUnit:
    """Pure unit tests for Set-Cookie flag evaluation and secret minimization."""

    def test_no_cookies_emitted_returns_passed_not_applicable(self) -> None:
        result = evaluate_cookies((), target_origin="https://example.com", scheme="https")
        assert result.check_id == CHECK_ID
        assert result.status == CheckStatus.PASSED
        assert result.is_complete is True
        assert result.assessed_controls == {"cookies": ObservationStatus.NOT_APPLICABLE}
        assert result.findings == ()

    def test_hardened_and_samesite_none_paired_cookies_pass_without_values(self) -> None:
        result = evaluate_cookies(
            [
                "__Host-session=TOP_SECRET_VALUE_123; Path=/; Secure; HttpOnly; SameSite=Lax",
                "federated_sso=ANOTHER_SECRET_999; Path=/; Secure; HttpOnly; SameSite=None",
                "csrf_token=CSRF_SECRET_456; Path=/; Secure; SameSite=Strict",
            ],
            target_origin="https://example.com",
            scheme="https",
        )
        assert result.status == CheckStatus.PASSED
        assert result.is_complete is True
        assert result.assessed_controls == {"cookies": ObservationStatus.PASS}
        assert result.findings == ()
        serialized = json.dumps(result.to_dict())
        assert "TOP_SECRET_VALUE_123" not in serialized
        assert "ANOTHER_SECRET_999" not in serialized
        assert "CSRF_SECRET_456" not in serialized

    def test_sensitive_missing_flags_samesite_none_and_sanitization(self) -> None:
        result = evaluate_cookies(
            [
                "session_id=SUPER_SECRET_SESSION_TOKEN; Path=/",
                "prefs=DARK_MODE_SECRET; Path=/; SameSite=None",
                "__Host-auth=SECRET_PREFIX; Domain=example.com; Path=/app; HttpOnly; SameSite=Strict",
                "broken=SECRET_BAD; Secure; HttpOnly; SameSite=Bogus",
                "malformed_no_equals_value",
            ],
            target_origin="https://example.com",
            scheme="https",
            set_cookie2_headers=["legacy_sid=LEGACY_SECRET; Version=1"],
        )
        assert result.status == CheckStatus.FINDING
        assert result.is_complete is True
        by_rule = {f.rule_id: f for f in result.findings}
        assert {
            "cookies.samesite_none_without_secure",
            "cookies.missing_secure",
            "cookies.missing_httponly",
            "cookies.missing_samesite",
            "cookies.prefix_policy_violation",
            "cookies.malformed_attribute",
            "cookies.obsolete_set_cookie2",
        }.issubset(by_rule)

        assert by_rule["cookies.missing_secure"].severity == Severity.HIGH
        assert by_rule["cookies.missing_httponly"].severity == Severity.HIGH
        assert by_rule["cookies.samesite_none_without_secure"].severity == Severity.HIGH
        assert by_rule["cookies.missing_samesite"].severity == Severity.MEDIUM
        assert by_rule["cookies.obsolete_set_cookie2"].severity == Severity.LOW

        serialized = json.dumps(result.to_dict())
        for secret in (
            "SUPER_SECRET_SESSION_TOKEN",
            "DARK_MODE_SECRET",
            "SECRET_PREFIX",
            "SECRET_BAD",
            "LEGACY_SECRET",
            "malformed_no_equals_value",
        ):
            assert secret not in serialized

        for finding in result.findings:
            validate_sanitized_finding(finding)

    def test_exact_256_cookies_is_complete_without_truncation(self) -> None:
        assert MAX_COOKIE_EVIDENCE_COUNT == 256
        headers = [f"c_{i}=COOKIE_SECRET_{i}; Path=/; Secure" for i in range(256)]
        result = evaluate_cookies(
            headers,
            target_origin="https://example.com",
            scheme="https",
        )
        assert result.status == CheckStatus.FINDING
        assert result.is_complete is True
        assert result.error_code is None
        assert result.error_message is None
        by_rule = {f.rule_id: f for f in result.findings}
        assert set(by_rule) == {"cookies.missing_httponly", "cookies.missing_samesite"}
        for finding in result.findings:
            assert finding.evidence["cookie_count"] == 256
            assert "count_truncated" not in finding.evidence
            assert len(finding.evidence["cookie_names"]) == 32
        assert "COOKIE_SECRET_" not in json.dumps(result.to_dict())
        validate_check_result_for_persistence(result)

    def test_over_256_set_cookie2_headers_caps_evidence_and_marks_incomplete(self) -> None:
        sc2_headers = [f"legacy_{i}=LEGACY_VAL_{i}; Version=1" for i in range(260)]
        result = evaluate_cookies(
            (),
            target_origin="https://example.com",
            scheme="https",
            set_cookie2_headers=sc2_headers,
        )
        assert result.status == CheckStatus.FINDING
        assert result.is_complete is False
        assert result.error_code == "cookie_evidence_limit_exceeded"
        assert len(result.findings) == 1
        finding = result.findings[0]
        assert finding.rule_id == "cookies.obsolete_set_cookie2"
        assert finding.evidence["cookie_count"] == 256
        assert finding.evidence["count_truncated"] is True
        assert "LEGACY_VAL_" not in json.dumps(result.to_dict())
        validate_check_result_for_persistence(result)


class TestCookieLocalLabIntegration:
    """Local HTTPS/HTTP lab tests verifying SafeHTTPTransport usage, redirects, and errors."""

    def test_good_bad_and_redirect_cookie_capture_never_leaks_values(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)

        class GoodHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header(
                    "Set-Cookie",
                    "__Host-sid=GOOD_SECRET_999; Path=/; Secure; HttpOnly; SameSite=Strict",
                )
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        class BadRedirectCookieHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/app")
                    self.send_header("Set-Cookie", "auth_session=HOP_SECRET_TOKEN; Path=/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header(
                    "Set-Cookie",
                    "tracking=FINAL_SECRET_XYZ; Path=/; HttpOnly; SameSite=None",
                )
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        cfg = TransportConfig(ca_file=str(ca_cert))
        with _run_cookie_server(GoodHandler, cert_file=srv_cert, key_file=srv_key) as good_port:
            origin = f"https://127.0.0.1:{good_port}"
            good_res = check_cookies(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=cfg,
            )
            assert good_res.status == CheckStatus.PASSED
            assert good_res.is_complete is True
            assert good_res.assessed_controls == {"cookies": ObservationStatus.PASS}

        with _run_cookie_server(
            BadRedirectCookieHandler, cert_file=srv_cert, key_file=srv_key
        ) as bad_port:
            origin = f"https://127.0.0.1:{bad_port}"
            bad_res = check_cookies(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=cfg,
            )
            assert bad_res.status == CheckStatus.FINDING
            assert bad_res.is_complete is True
            rules = {f.rule_id for f in bad_res.findings}
            assert "cookies.missing_secure" in rules
            assert "cookies.missing_httponly" in rules
            assert "cookies.samesite_none_without_secure" in rules
            dumped = json.dumps(bad_res.to_dict())
            assert "HOP_SECRET_TOKEN" not in dumped
            assert "FINAL_SECRET_XYZ" not in dumped
            for finding in bad_res.findings:
                validate_sanitized_finding(finding)

    def test_timeout_unapproved_redirect_and_invalid_target_return_incomplete_error(
        self,
    ) -> None:
        release = threading.Event()

        class SlowAndUnsafeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path.startswith("/slow"):
                    release.wait(timeout=1.5)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_cookie_server(SlowAndUnsafeHandler) as port:
            origin = f"http://127.0.0.1:{port}"
            try:
                timeout_res = check_cookies(
                    f"{origin}/slow?secret=QUERY_SECRET",
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()

            assert timeout_res.status == CheckStatus.ERROR
            assert timeout_res.is_complete is False
            assert timeout_res.error_code == "timeout_error"
            assert "QUERY_SECRET" not in json.dumps(timeout_res.to_dict())

            redir_err = check_cookies(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
            )
            assert redir_err.status == CheckStatus.ERROR
            assert redir_err.is_complete is False
            assert redir_err.error_code == "redirect_validation_error"
            assert "169.254.169.254" not in (redir_err.error_message or "")

        invalid = check_cookies("http://127.0.0.1:8080", allowed_origins=())
        assert invalid.status == CheckStatus.ERROR
        assert invalid.is_complete is False
        assert invalid.error_code == "target_validation_error"

    def test_cross_origin_redirect_attributes_cookies_to_issuing_origin_without_retaining_values(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)

        # Issue leaf cert matching hostname lab-cookie.test as well as 127.0.0.1.
        srv_key = tmp_path / "host.key"
        srv_csr = tmp_path / "host.csr"
        srv_cert = tmp_path / "host.pem"
        ext = tmp_path / "host.ext"
        ca_key = tmp_path / "ca.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(srv_key),
                "-out",
                str(srv_csr),
                "-subj",
                "/CN=lab-cookie.test",
            ],
            check=True,
            capture_output=True,
        )
        ext.write_text(
            "subjectAltName=DNS:lab-cookie.test\nbasicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(srv_csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(srv_cert),
                "-days",
                "30",
                "-extfile",
                str(ext),
            ],
            check=True,
            capture_output=True,
        )

        real_getaddrinfo = socket.getaddrinfo

        def _mock_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            if isinstance(host, bytes):
                host = host.decode("ascii")
            if host == "lab-cookie.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port or 0)))]
            return real_getaddrinfo(host, port, family, type, proto, flags)

        monkeypatch.setattr(socket, "getaddrinfo", _mock_getaddrinfo)

        class HttpsFinalHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Set-Cookie", "app_sess=HTTPS_SECRET_VALUE; Path=/; Secure")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        cfg = TransportConfig(ca_file=str(ca_cert))
        with _run_cookie_server(HttpsFinalHandler, cert_file=srv_cert, key_file=srv_key) as https_port:
            class HttpRedirectHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    self.send_response(302)
                    self.send_header("Location", f"https://lab-cookie.test:{https_port}/app")
                    self.send_header("Set-Cookie", "hop_sess=HTTP_SECRET_VALUE; Path=/")
                    self.send_header("Set-Cookie2", "legacy_hop=LEGACY_HOP_SECRET; Version=1")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args: object) -> None:
                    return

            with _run_cookie_server(HttpRedirectHandler) as http_port:
                http_origin = f"http://lab-cookie.test:{http_port}"
                https_origin = f"https://lab-cookie.test:{https_port}"

                # Verify _fetch_cookie_metadata_safely immediately returns metadata objects only (no raw headers).
                initial_origin, parsed_sc, parsed_sc2 = _fetch_cookie_metadata_safely(
                    http_origin,
                    allowed_origins=(),
                    local_lab_origins=(http_origin, https_origin),
                    config=cfg,
                )
                assert initial_origin == http_origin
                assert all(isinstance(item, ParsedSetCookie) for item in parsed_sc)
                assert all(isinstance(item, ParsedSetCookie2) for item in parsed_sc2)
                assert "HTTP_SECRET_VALUE" not in repr(parsed_sc)
                assert "HTTPS_SECRET_VALUE" not in repr(parsed_sc)
                assert "LEGACY_HOP_SECRET" not in repr(parsed_sc2)

                res = check_cookies(
                    http_origin,
                    allowed_origins=(),
                    local_lab_origins=(http_origin, https_origin),
                    config=cfg,
                )
                assert res.status == CheckStatus.FINDING
                assert res.is_complete is True
                by_rule_origin = {(f.rule_id, f.affected_resource): f for f in res.findings}

                # HTTP hop cookies stay attributed strictly to http_origin with scheme='http'.
                hop_httponly = by_rule_origin[("cookies.missing_httponly", http_origin)]
                assert hop_httponly.evidence["cookie_names"] == ("hop_sess",)
                assert hop_httponly.evidence["scheme"] == "http"
                assert hop_httponly.fingerprint_key == f"cookies:cookies.missing_httponly:{http_origin}"

                assert ("cookies.missing_secure", http_origin) in by_rule_origin
                assert ("cookies.obsolete_set_cookie2", http_origin) in by_rule_origin

                # HTTPS destination cookie stays attributed strictly to https_origin with scheme='https'.
                app_httponly = by_rule_origin[("cookies.missing_httponly", https_origin)]
                assert app_httponly.evidence["cookie_names"] == ("app_sess",)
                assert app_httponly.evidence["scheme"] == "https"
                assert app_httponly.fingerprint_key == f"cookies:cookies.missing_httponly:{https_origin}"
                assert ("cookies.missing_secure", https_origin) not in by_rule_origin

                dumped = json.dumps(res.to_dict())
                for secret in ("HTTP_SECRET_VALUE", "HTTPS_SECRET_VALUE", "LEGACY_HOP_SECRET"):
                    assert secret not in dumped
                for finding in res.findings:
                    validate_sanitized_finding(finding)

    def test_over_256_cookies_across_same_origin_redirects_caps_evidence_and_marks_incomplete(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)

        class MultiHopCookieOverflowHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/hop2")
                    for i in range(100):
                        self.send_header(
                            "Set-Cookie",
                            f"h1_{i}=HOP1_SECRET_{i}; Path=/; Secure",
                        )
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/hop2":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    for i in range(100):
                        self.send_header(
                            "Set-Cookie",
                            f"h2_{i}=HOP2_SECRET_{i}; Path=/; Secure",
                        )
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                for i in range(100):
                    self.send_header(
                        "Set-Cookie",
                        f"h3_{i}=HOP3_SECRET_{i}; Path=/; Secure",
                    )
                self.send_header(
                    "Set-Cookie",
                    "session_final=HOP3_SAMESITE_SECRET; Path=/; HttpOnly; SameSite=None",
                )
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        cfg = TransportConfig(ca_file=str(ca_cert))
        with _run_cookie_server(
            MultiHopCookieOverflowHandler, cert_file=srv_cert, key_file=srv_key
        ) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_cookies(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=cfg,
            )

        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.error_code == "cookie_evidence_limit_exceeded"
        assert res.error_message is not None
        by_rule = {f.rule_id: f for f in res.findings}
        assert {
            "cookies.missing_httponly",
            "cookies.missing_samesite",
            "cookies.samesite_none_without_secure",
            "cookies.missing_secure",
        }.issubset(by_rule)
        assert by_rule["cookies.missing_httponly"].evidence["cookie_count"] == 256
        assert by_rule["cookies.missing_httponly"].evidence["count_truncated"] is True
        assert by_rule["cookies.missing_samesite"].evidence["cookie_count"] == 256
        assert by_rule["cookies.missing_samesite"].evidence["count_truncated"] is True
        assert by_rule["cookies.samesite_none_without_secure"].evidence["cookie_count"] == 1
        assert "count_truncated" not in by_rule["cookies.samesite_none_without_secure"].evidence
        dumped = json.dumps(res.to_dict())
        for secret in ("HOP1_SECRET_", "HOP2_SECRET_", "HOP3_SECRET_", "HOP3_SAMESITE_SECRET"):
            assert secret not in dumped
        validate_check_result_for_persistence(res)

    def test_multi_origin_redirects_within_per_origin_cap_remain_complete(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        srv_key = tmp_path / "multi_host.key"
        srv_csr = tmp_path / "multi_host.csr"
        srv_cert = tmp_path / "multi_host.pem"
        ext = tmp_path / "multi_host.ext"
        ca_key = tmp_path / "ca.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(srv_key),
                "-out",
                str(srv_csr),
                "-subj",
                "/CN=lab-cookie.test",
            ],
            check=True,
            capture_output=True,
        )
        ext.write_text(
            "subjectAltName=DNS:lab-cookie.test\nbasicConstraints=CA:FALSE\n"
            "keyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(srv_csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(srv_cert),
                "-days",
                "30",
                "-extfile",
                str(ext),
            ],
            check=True,
            capture_output=True,
        )

        real_getaddrinfo = socket.getaddrinfo

        def _mock_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            if isinstance(host, bytes):
                host = host.decode("ascii")
            if host == "lab-cookie.test":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", int(port or 0)))]
            return real_getaddrinfo(host, port, family, type, proto, flags)

        monkeypatch.setattr(socket, "getaddrinfo", _mock_getaddrinfo)

        class HttpsDestHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                for i in range(150):
                    self.send_header(
                        "Set-Cookie",
                        f"https_c_{i}=DEST_SECRET_{i}; Path=/; Secure",
                    )
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        class HttpOriginHandler(http.server.BaseHTTPRequestHandler):
            https_port_ref: int = 0

            def do_GET(self) -> None:
                self.send_response(302)
                self.send_header(
                    "Location",
                    f"https://lab-cookie.test:{self.https_port_ref}/dest",
                )
                for i in range(150):
                    self.send_header(
                        "Set-Cookie",
                        f"http_c_{i}=ORIGIN_SECRET_{i}; Path=/",
                    )
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        cfg = TransportConfig(ca_file=str(ca_cert))
        with _run_cookie_server(HttpsDestHandler, cert_file=srv_cert, key_file=srv_key) as https_port:
            HttpOriginHandler.https_port_ref = https_port
            with _run_cookie_server(HttpOriginHandler) as http_port:
                http_origin = f"http://lab-cookie.test:{http_port}"
                https_origin = f"https://lab-cookie.test:{https_port}"
                res = check_cookies(
                    http_origin,
                    allowed_origins=(),
                    local_lab_origins=(http_origin, https_origin),
                    config=cfg,
                )

        assert res.status == CheckStatus.FINDING
        assert res.is_complete is True
        assert res.error_code is None
        by_rule_origin = {(f.rule_id, f.affected_resource): f for f in res.findings}
        assert by_rule_origin[("cookies.missing_httponly", http_origin)].evidence["cookie_count"] == 150
        assert "count_truncated" not in by_rule_origin[("cookies.missing_httponly", http_origin)].evidence
        assert by_rule_origin[("cookies.missing_httponly", https_origin)].evidence["cookie_count"] == 150
        assert "count_truncated" not in by_rule_origin[("cookies.missing_httponly", https_origin)].evidence
        dumped = json.dumps(res.to_dict())
        assert "DEST_SECRET_" not in dumped
        assert "ORIGIN_SECRET_" not in dumped
        validate_check_result_for_persistence(res)

    def test_over_global_fetch_limit_all_hardened_cookies_returns_error_never_pass(
        self, tmp_path: pathlib.Path
    ) -> None:
        assert MAX_FETCHED_COOKIES == 1_024
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        hops_hit: list[str] = []

        class HardenedFloodHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                hops_hit.append(self.path)
                hop_index = 0 if self.path == "/" else int(self.path.lstrip("/hop"))
                if hop_index < 5:
                    self.send_response(302)
                    self.send_header("Location", f"/hop{hop_index + 1}")
                else:
                    self.send_response(200)
                for i in range(220):
                    self.send_header(
                        "Set-Cookie",
                        f"__Host-h{hop_index}_{i}=HARDENED_SECRET_{hop_index}_{i}; Path=/; Secure; HttpOnly; SameSite=Strict",
                    )
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        cfg = TransportConfig(ca_file=str(ca_cert), max_redirects=6)
        with _run_cookie_server(HardenedFloodHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_cookies(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=cfg,
            )

        assert res.status == CheckStatus.ERROR
        assert res.is_complete is False
        assert res.findings == ()
        assert res.assessed_controls == {}
        assert res.error_code == "cookie_evidence_limit_exceeded"
        assert res.error_message is not None
        assert len(hops_hit) == 5  # 5 hops * 220 = 1,100 > 1,024; stops before /hop5
        assert "HARDENED_SECRET_" not in json.dumps(res.to_dict())
        validate_check_result_for_persistence(res)
