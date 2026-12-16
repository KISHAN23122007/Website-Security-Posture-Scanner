"""Unit and local-lab integration tests for FR-08 (HTTP-to-HTTPS redirect check)."""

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

import website_security_posture_scanner.checks.https_redirect as https_redirect_mod
from website_security_posture_scanner.checks.https_redirect import (
    CHECK_ID,
    RedirectTerminationReason,
    RedirectTrace,
    check_https_redirect,
    evaluate_https_redirect,
)
from website_security_posture_scanner.checks.models import (
    CheckStatus,
    ObservationStatus,
    Severity,
)
from website_security_posture_scanner.safe_transport import TransportConfig
from website_security_posture_scanner.storage.sanitization import validate_sanitized_finding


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
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if host and not _is_ip_literal(host):
            port_num = int(port) if port is not None else 0
            return resolver(host, port_num)
        return real_getaddrinfo(host, port, family, type, proto, flags)

    return _wrapped


def _create_cert_pair(tmp_path: pathlib.Path, *, cn: str = "127.0.0.1", san: str = "IP:127.0.0.1") -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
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
            "/CN=Redirect Test CA",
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
            f"/CN={cn}",
        ],
        check=True,
        capture_output=True,
    )
    ext.write_text(
        f"subjectAltName={san}\nbasicConstraints=CA:FALSE\n"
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
def _run_server(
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


class TestHTTPSRedirectEvaluationUnit:
    """Pure unit tests across RedirectTrace outcomes and schema persistence."""

    def test_upgraded_and_not_applicable_traces_pass(self) -> None:
        upgraded = evaluate_https_redirect(
            RedirectTrace(
                initial_scheme="http",
                final_origin="https://example.com",
                final_scheme="https",
                hop_count=1,
                status_codes=("301", "200"),
                termination=RedirectTerminationReason.UPGRADED_TO_HTTPS,
            ),
            target_origin="http://example.com",
        )
        assert upgraded.check_id == CHECK_ID
        assert upgraded.status == CheckStatus.PASSED
        assert upgraded.is_complete is True
        assert upgraded.assessed_controls == {"https_redirect": ObservationStatus.PASS}

        na = evaluate_https_redirect(
            RedirectTrace(
                initial_scheme="https",
                final_origin="https://127.0.0.1:8443",
                final_scheme="https",
                hop_count=0,
                status_codes=("200",),
                termination=RedirectTerminationReason.NOT_APPLICABLE,
            ),
            target_origin="https://127.0.0.1:8443",
        )
        assert na.status == CheckStatus.PASSED
        assert na.assessed_controls == {"https_redirect": ObservationStatus.NOT_APPLICABLE}

    @pytest.mark.parametrize(
        ("reason", "expected_rule", "expected_severity"),
        [
            (RedirectTerminationReason.NO_HTTPS_REDIRECT, "https_redirect.no_https_redirect", Severity.HIGH),
            (RedirectTerminationReason.DOWNGRADE, "https_redirect.downgrade", Severity.HIGH),
            (RedirectTerminationReason.LOOP, "https_redirect.redirect_loop", Severity.HIGH),
            (RedirectTerminationReason.UNAPPROVED_TARGET, "https_redirect.unapproved_redirect_target", Severity.HIGH),
            (RedirectTerminationReason.EXCESSIVE_REDIRECTS, "https_redirect.excessive_redirects", Severity.MEDIUM),
            (RedirectTerminationReason.MALFORMED_LOCATION, "https_redirect.malformed_redirect", Severity.MEDIUM),
        ],
    )
    def test_redirect_failure_findings_pass_sanitization(
        self,
        reason: RedirectTerminationReason,
        expected_rule: str,
        expected_severity: Severity,
    ) -> None:
        res = evaluate_https_redirect(
            RedirectTrace(
                initial_scheme="http",
                final_origin="http://example.com",
                final_scheme="http",
                hop_count=1,
                status_codes=("302",),
                termination=reason,
                blocked_scheme="http" if reason in (RedirectTerminationReason.DOWNGRADE, RedirectTerminationReason.UNAPPROVED_TARGET) else "none",
            ),
            target_origin="http://example.com",
        )
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is True
        assert len(res.findings) == 1
        finding = res.findings[0]
        assert finding.rule_id == expected_rule
        assert finding.severity == expected_severity
        validate_sanitized_finding(finding)


class TestHTTPSRedirectLocalLabIntegration:
    """Local HTTP/HTTPS lab tests for upgrades, loops, downgrades, SSRF blocks, and errors."""

    def test_valid_upgrade_downgrade_and_https_custom_port_na(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(
            tmp_path, cn="lab-redirect.test", san="DNS:lab-redirect.test"
        )
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        class HttpsHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/downgrade":
                    self.send_response(302)
                    self.send_header("Location", f"http://lab-redirect.test:{http_port_ref[0]}/plain")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        http_port_ref = [0]
        cfg = TransportConfig(ca_file=str(ca_cert))

        with _run_server(HttpsHandler, cert_file=srv_cert, key_file=srv_key) as https_port:
            class HttpUpgradeAndDowngradeHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    if self.path == "/start-downgrade":
                        self.send_response(301)
                        self.send_header("Location", f"https://lab-redirect.test:{https_port}/downgrade")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(301)
                    self.send_header("Location", f"https://lab-redirect.test:{https_port}/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args: object) -> None:
                    return

            with _run_server(HttpUpgradeAndDowngradeHandler) as http_port:
                http_port_ref[0] = http_port
                http_origin = f"http://lab-redirect.test:{http_port}"
                https_origin = f"https://lab-redirect.test:{https_port}"

                # 1. Clean HTTP->HTTPS upgrade when local-lab HTTPS origin is explicitly configured.
                good = check_https_redirect(
                    http_origin,
                    allowed_origins=(),
                    local_lab_origins=(http_origin, https_origin),
                    config=cfg,
                )
                assert good.status == CheckStatus.PASSED
                assert good.assessed_controls == {"https_redirect": ObservationStatus.PASS}

                # 2. HTTPS target with matching local-lab HTTP origin configured also verifies cleanly.
                good_from_https = check_https_redirect(
                    https_origin,
                    allowed_origins=(),
                    local_lab_origins=(http_origin, https_origin),
                    config=cfg,
                )
                assert good_from_https.status == CheckStatus.PASSED
                assert good_from_https.assessed_controls == {"https_redirect": ObservationStatus.PASS}

                # 3. Local-lab HTTPS target WITHOUT explicit local-lab HTTP origin does NOT probe unconfigured HTTP.
                na_without_http = check_https_redirect(
                    https_origin,
                    allowed_origins=(),
                    local_lab_origins=(https_origin,),
                    config=cfg,
                )
                assert na_without_http.status == CheckStatus.PASSED
                assert na_without_http.assessed_controls == {
                    "https_redirect": ObservationStatus.NOT_APPLICABLE
                }

                # 4. HTTP -> HTTPS -> HTTP downgrade triggers finding without connecting back to HTTP.
                downgrade = check_https_redirect(
                    f"{http_origin}/start-downgrade",
                    allowed_origins=(),
                    local_lab_origins=(http_origin, https_origin),
                    config=cfg,
                )
                assert downgrade.status == CheckStatus.FINDING
                assert downgrade.findings[0].rule_id == "https_redirect.downgrade"
                validate_sanitized_finding(downgrade.findings[0])

    def test_no_redirect_loop_excessive_and_ssrf_unapproved_host(
        self,
    ) -> None:
        class EdgeRedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/plain":
                    self.send_response(200)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")
                elif self.path == "/loop-a":
                    self.send_response(302)
                    self.send_header("Location", "/loop-b")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/loop-b":
                    self.send_response(302)
                    self.send_header("Location", "/loop-a")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/hop1":
                    self.send_response(302)
                    self.send_header("Location", "/hop2")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path == "/hop2":
                    self.send_response(302)
                    self.send_header("Location", "/hop3")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send_response(302)
                    self.send_header("Location", "http://169.254.169.254/latest/meta-data/?token=SSRF_SECRET")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(EdgeRedirectHandler) as port:
            origin = f"http://127.0.0.1:{port}"

            no_redir = check_https_redirect(
                f"{origin}/plain", allowed_origins=(), local_lab_origins=(origin,)
            )
            assert no_redir.status == CheckStatus.FINDING
            assert no_redir.findings[0].rule_id == "https_redirect.no_https_redirect"
            validate_sanitized_finding(no_redir.findings[0])

            loop_res = check_https_redirect(
                f"{origin}/loop-a", allowed_origins=(), local_lab_origins=(origin,)
            )
            assert loop_res.status == CheckStatus.FINDING
            assert loop_res.findings[0].rule_id == "https_redirect.redirect_loop"
            validate_sanitized_finding(loop_res.findings[0])

            excess_res = check_https_redirect(
                f"{origin}/hop1",
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(max_redirects=1),
            )
            assert excess_res.status == CheckStatus.FINDING
            assert excess_res.findings[0].rule_id == "https_redirect.excessive_redirects"
            validate_sanitized_finding(excess_res.findings[0])

            ssrf_res = check_https_redirect(
                f"{origin}/ssrf", allowed_origins=(), local_lab_origins=(origin,)
            )
            assert ssrf_res.status == CheckStatus.FINDING
            assert ssrf_res.findings[0].rule_id == "https_redirect.unapproved_redirect_target"
            serialized = json.dumps(ssrf_res.to_dict())
            assert "169.254.169.254" not in serialized
            assert "SSRF_SECRET" not in serialized
            validate_sanitized_finding(ssrf_res.findings[0])

    def test_timeout_and_external_unreachable_port80_handling(self) -> None:
        release = threading.Event()

        class SlowHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                release.wait(timeout=1.5)
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(SlowHandler) as port:
            origin = f"http://127.0.0.1:{port}"
            try:
                timeout_res = check_https_redirect(
                    origin,
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()

            assert timeout_res.status == CheckStatus.ERROR
            assert timeout_res.is_complete is False
            assert timeout_res.error_code == "timeout_error"

        invalid = check_https_redirect("http://127.0.0.1:8080", allowed_origins=())
        assert invalid.status == CheckStatus.ERROR
        assert invalid.is_complete is False
        assert invalid.error_code == "target_validation_error"

    def test_malformed_redirect_without_location_and_blank_location(self) -> None:
        class MissingLocationHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/missing-loc":
                    self.send_response(302)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(301)
                self.send_header("Location", "   ")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(MissingLocationHandler) as port:
            origin = f"http://127.0.0.1:{port}"
            for path in ("/missing-loc", "/blank-loc"):
                res = check_https_redirect(
                    f"{origin}{path}",
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                )
                assert res.status == CheckStatus.FINDING
                assert res.is_complete is True
                assert res.findings[0].rule_id == "https_redirect.malformed_redirect"
                validate_sanitized_finding(res.findings[0])

    def test_failed_https_destination_after_redirect_returns_error_not_na(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Allocate an unused local TCP port guaranteed to refuse connections.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
            probe_sock.bind(("127.0.0.1", 0))
            closed_port = probe_sock.getsockname()[1]

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # 1. Initial HTTP probe connection failure on an https:// target -> NOT_APPLICABLE.
        closed_http_origin = f"http://lab-down.test:{closed_port}"
        live_https_origin = "https://lab-down.test:8443"
        na_res = check_https_redirect(
            live_https_origin,
            allowed_origins=(),
            local_lab_origins=(closed_http_origin, live_https_origin),
        )
        assert na_res.status == CheckStatus.PASSED
        assert na_res.is_complete is True
        assert na_res.assessed_controls == {"https_redirect": ObservationStatus.NOT_APPLICABLE}

        # 2. HTTP -> HTTPS redirect succeeds on hop 0, then HTTPS destination refuses connection -> ERROR.
        class RedirectToClosedHttpsHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(301)
                self.send_header("Location", f"https://lab-down.test:{closed_port}/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(RedirectToClosedHttpsHandler) as http_port:
            http_origin = f"http://lab-down.test:{http_port}"
            closed_https_origin = f"https://lab-down.test:{closed_port}"
            err_res = check_https_redirect(
                closed_https_origin,
                allowed_origins=(),
                local_lab_origins=(http_origin, closed_https_origin),
            )
            assert err_res.status == CheckStatus.ERROR
            assert err_res.is_complete is False
            assert err_res.error_code == "connection_error"

    def test_multi_origin_allowlist_does_not_expand_redirect_scope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Local-lab multi-origin allowlist: lab-a redirecting to lab-b must be rejected as unapproved.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        class CrossHostRedirectHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(301)
                self.send_header("Location", "https://lab-b.test:8443/")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(CrossHostRedirectHandler) as http_port:
            lab_a = f"http://lab-a.test:{http_port}"
            lab_b = "https://lab-b.test:8443"
            res = check_https_redirect(
                lab_a,
                allowed_origins=(),
                local_lab_origins=(lab_a, lab_b),
            )
            assert res.status == CheckStatus.FINDING
            assert res.findings[0].rule_id == "https_redirect.unapproved_redirect_target"
            validate_sanitized_finding(res.findings[0])

        # Verify external _derive_redirect_probe_scope strictly ignores unrelated external origins.
        ext_target = https_redirect_mod.validate_target_url(
            "https://primary.example",
            allowed_origins=("https://primary.example", "https://other.example"),
        )
        probe_url, probe_allowed, probe_labs = https_redirect_mod._derive_redirect_probe_scope(
            ext_target,
            local_lab_origins=(),
        )
        assert probe_url == "http://primary.example/"
        assert probe_allowed == ("http://primary.example", "https://primary.example")
        assert "https://other.example" not in probe_allowed
        assert probe_labs == ()
