"""Unit and local-lab integration tests for FR-10 (fixed exposed-paths check)."""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
import gzip
import http.server
import json
import pathlib
import socket
import ssl
import subprocess
import threading

import httpx
import pytest

from website_security_posture_scanner.checks.exposed_paths import (
    CHECK_ID,
    EXPOSED_PATHS,
    _is_identity_content_encoding,
    check_exposed_paths,
    evaluate_exposed_path_probe,
)
from website_security_posture_scanner.checks.models import (
    CheckStatus,
    ObservationStatus,
    Severity,
)
from website_security_posture_scanner.safe_transport import TransportConfig
from website_security_posture_scanner.storage.sanitization import validate_sanitized_finding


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
            "/CN=Exposed Paths CA",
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


class TestExposedPathsEvaluationUnit:
    """Pure unit tests for fixed-path allowlist, soft-200 rejection, and non-retention."""

    def test_rejects_unlisted_paths(self) -> None:
        assert EXPOSED_PATHS == (
            "/.env",
            "/.git/HEAD",
            "/backup.zip",
            "/backup.sql",
            "/config.php.bak",
        )
        with pytest.raises(ValueError, match="outside the fixed exposed-paths allowlist"):
            evaluate_exposed_path_probe(
                "/admin.zip",
                target_origin="https://example.com",
                status_code=200,
                content_type="application/zip",
                snippet=b"PK\x03\x04",
            )

    @pytest.mark.parametrize(
        ("path", "content_type", "snippet"),
        [
            ("/.env", "text/html; charset=utf-8", b"APP_KEY=SHOULD_IGNORE_HTML"),
            ("/.env", "text/plain", b"<!doctype html><html><body>Not found</body></html>"),
            ("/.env", "text/plain", b"Not Found"),
            ("/.git/HEAD", "text/plain", b"<html>SPA fallback</html>"),
            ("/backup.zip", "text/plain", b"Not a zip archive"),
            ("/backup.sql", "application/json", b'{"error": "missing"}'),
            ("/config.php.bak", "text/plain", b"Generic placeholder response"),
        ],
    )
    def test_http_200_alone_or_html_soft404_never_creates_finding(
        self, path: str, content_type: str, snippet: bytes
    ) -> None:
        finding = evaluate_exposed_path_probe(
            path,
            target_origin="https://example.com",
            status_code=200,
            content_type=content_type,
            snippet=snippet,
        )
        assert finding is None

    def test_valid_indicators_emit_sanitized_findings_without_content(self) -> None:
        cases = [
            ("/.env", "text/plain", b"A=1\n", Severity.CRITICAL),
            ("/.env", "text/plain", b"DB_PASSWORD=TOP_SECRET_ENV_VALUE\nAPP_ENV=prod\n", Severity.CRITICAL),
            ("/.git/HEAD", "text/plain", b"ref: refs/heads/main\n", Severity.HIGH),
            ("/backup.zip", "application/zip", b"PK\x03\x04SECRET_ARCHIVE_PAYLOAD", Severity.CRITICAL),
            ("/backup.sql", "application/sql", b"-- MySQL dump 10.13\nCREATE TABLE users (pw TEXT);\nINSERT INTO users VALUES ('SECRET_SQL_ROW');", Severity.CRITICAL),
            ("/config.php.bak", "application/octet-stream", b"<?php\n$db_pass = 'SECRET_PHP_PW';\n", Severity.CRITICAL),
        ]
        for path, ctype, snippet, expected_sev in cases:
            finding = evaluate_exposed_path_probe(
                path,
                target_origin="https://example.com",
                status_code=200,
                content_type=ctype,
                snippet=snippet,
            )
            assert finding is not None
            assert finding.check_id == CHECK_ID
            assert finding.severity == expected_sev
            assert finding.affected_resource == f"https://example.com{path}"
            assert finding.evidence["content_retained"] is False
            dumped = json.dumps(finding.to_dict())
            for secret in ("TOP_SECRET_ENV_VALUE", "SECRET_ARCHIVE_PAYLOAD", "SECRET_SQL_ROW", "SECRET_PHP_PW", "DB_PASSWORD"):
                assert secret not in dumped
            validate_sanitized_finding(finding)

    @pytest.mark.parametrize(
        ("header_pairs", "expected"),
        [
            ([], True),
            ([("Content-Encoding", "identity")], True),
            ([("Content-Encoding", "  IDENTITY  ")], True),
            ([("Content-Encoding", "")], False),
            ([("Content-Encoding", "   ")], False),
            ([("Content-Encoding", "gzip")], False),
            ([("Content-Encoding", "br")], False),
            ([("Content-Encoding", "deflate")], False),
            ([("Content-Encoding", "identity, gzip")], False),
            ([("Content-Encoding", "identity, identity")], False),
            ([("Content-Encoding", "identity; q=1")], False),
            ([("Content-Encoding", "identity"), ("Content-Encoding", "gzip")], False),
            ([("Content-Encoding", "identity"), ("Content-Encoding", "identity")], False),
        ],
    )
    def test_is_identity_content_encoding_strict_allowlist(
        self, header_pairs: list[tuple[str, str]], expected: bool
    ) -> None:
        headers = httpx.Headers(header_pairs)
        assert _is_identity_content_encoding(headers) is expected


class TestExposedPathsLocalLabIntegration:
    """Local HTTPS lab tests for clean, soft-404, exposed bounded probes, and timeouts."""

    def test_clean_spa_soft200_and_redirects_pass(self, tmp_path: pathlib.Path) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        probed_paths: list[str] = []

        class CleanSpaHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                if self.path == "/.env":
                    body = b"<!doctype html><html><body>SPA Index</body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/.git/HEAD":
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(CleanSpaHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_exposed_paths(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert res.status == CheckStatus.PASSED
            assert res.is_complete is True
            assert res.assessed_controls == {"exposed_paths": ObservationStatus.PASS}
            assert tuple(probed_paths) == EXPOSED_PATHS

    def test_detects_exposed_files_and_bounds_large_backup_without_retaining_contents(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)

        class VulnerableHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.env":
                    body = b"API_SECRET=ULTRA_SECRET_DOTENV_TOKEN\nDEBUG=false\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/backup.zip":
                    # Stream >2 MiB ZIP archive to verify bounded prefix read does not OOM or fail size limits.
                    total_len = 2 * 1024 * 1024
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(total_len))
                    self.end_headers()
                    chunk = b"PK\x03\x04ZIP_SECRET_BLOB" + (b"Z" * 16_365)
                    try:
                        for _ in range(total_len // len(chunk)):
                            self.wfile.write(chunk)
                    except OSError:
                        pass
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(VulnerableHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_exposed_paths(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert res.status == CheckStatus.FINDING
            assert res.is_complete is True
            assert {f.affected_resource for f in res.findings} == {
                f"{origin}/.env",
                f"{origin}/backup.zip",
            }
            dumped = json.dumps(res.to_dict())
            assert "ULTRA_SECRET_DOTENV_TOKEN" not in dumped
            assert "API_SECRET" not in dumped
            assert "ZIP_SECRET_BLOB" not in dumped
            for finding in res.findings:
                validate_sanitized_finding(finding)

    def test_timeout_mid_probe_returns_incomplete_error_instead_of_partial_pass(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        release = threading.Event()

        class SlowPathHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.git/HEAD":
                    release.wait(timeout=1.5)
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(SlowPathHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            try:
                err_res = check_exposed_paths(
                    origin,
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(ca_file=str(ca_cert), read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()

            assert err_res.status == CheckStatus.ERROR
            assert err_res.is_complete is False
            assert err_res.error_code == "timeout_error"
            assert err_res.findings == ()

        invalid = check_exposed_paths("https://127.0.0.1:8443", allowed_origins=())
        assert invalid.status == CheckStatus.ERROR
        assert invalid.is_complete is False
        assert invalid.error_code == "target_validation_error"

    def test_one_finding_followed_by_probe_failure_preserves_finding_and_marks_incomplete(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        probed_paths: list[str] = []
        release = threading.Event()

        class PartialHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                if self.path == "/.env":
                    body = b"A=1\nSECRET_TOKEN=SHOULD_NOT_LEAK\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/.git/HEAD":
                    release.wait(timeout=1.5)
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(PartialHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            try:
                res = check_exposed_paths(
                    origin,
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(ca_file=str(ca_cert), read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()

            assert tuple(probed_paths) == EXPOSED_PATHS
            assert res.status == CheckStatus.FINDING
            assert res.is_complete is False
            assert res.error_code == "timeout_error"
            assert res.error_message is not None
            assert [f.affected_resource for f in res.findings] == [f"{origin}/.env"]
            assert "SHOULD_NOT_LEAK" not in json.dumps(res.to_dict())
            validate_sanitized_finding(res.findings[0])

    def test_multiple_findings_followed_by_probe_failure_preserves_all_findings(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        release = threading.Event()

        class MultiFindingPartialHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.env":
                    body = b"APP_KEY=MULTI_SECRET_1\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/backup.zip":
                    body = b"PK\x03\x04ZIP_SECRET_MULTI"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/backup.sql":
                    release.wait(timeout=1.5)
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(MultiFindingPartialHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            try:
                res = check_exposed_paths(
                    origin,
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(ca_file=str(ca_cert), read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()

            assert res.status == CheckStatus.FINDING
            assert res.is_complete is False
            assert res.error_code == "timeout_error"
            assert {f.affected_resource for f in res.findings} == {
                f"{origin}/.env",
                f"{origin}/backup.zip",
            }
            dumped = json.dumps(res.to_dict())
            assert "MULTI_SECRET_1" not in dumped
            assert "ZIP_SECRET_MULTI" not in dumped
            for finding in res.findings:
                validate_sanitized_finding(finding)

    def test_failure_followed_by_successful_probe_continues_and_preserves_later_finding(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        probed_paths: list[str] = []
        release = threading.Event()

        class EarlyFailLaterFindingHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                if self.path == "/.env":
                    release.wait(timeout=1.5)
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/backup.sql":
                    body = b"-- MySQL dump 10.13\nCREATE TABLE users (id INT);\nINSERT INTO users VALUES (1);\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/sql")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(EarlyFailLaterFindingHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            try:
                res = check_exposed_paths(
                    origin,
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(ca_file=str(ca_cert), read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()

            assert tuple(probed_paths) == EXPOSED_PATHS
            assert res.status == CheckStatus.FINDING
            assert res.is_complete is False
            assert res.error_code == "timeout_error"
            assert [f.affected_resource for f in res.findings] == [f"{origin}/backup.sql"]
            validate_sanitized_finding(res.findings[0])

    def test_all_probes_failing_returns_incomplete_error_with_no_findings(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_sock:
            probe_sock.bind(("127.0.0.1", 0))
            closed_port = probe_sock.getsockname()[1]

        origin = f"https://127.0.0.1:{closed_port}"
        res = check_exposed_paths(
            origin,
            allowed_origins=(),
            local_lab_origins=(origin,),
            config=TransportConfig(connect_timeout=0.2, read_timeout=0.2),
        )
        assert res.status == CheckStatus.ERROR
        assert res.is_complete is False
        assert res.findings == ()
        assert res.assessed_controls == {}
        assert res.error_code == "connection_error"

    def test_unexpected_gzip_response_with_no_findings_continues_and_errors(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        probed_paths: list[str] = []

        class GzipOnlyHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                if self.path == "/.env":
                    body = gzip.compress(b"SECRET_GZIP_ENV=DO_NOT_PASS_CLEAN\n")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(GzipOnlyHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_exposed_paths(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert tuple(probed_paths) == EXPOSED_PATHS
            assert res.status == CheckStatus.ERROR
            assert res.is_complete is False
            assert res.findings == ()
            assert res.assessed_controls == {}
            assert res.error_code == "safe_transport_error"
            assert "DO_NOT_PASS_CLEAN" not in json.dumps(res.to_dict())

    def test_gzip_response_after_earlier_confirmed_finding_preserves_finding_and_continues(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        probed_paths: list[str] = []

        class FindingThenGzipHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                if self.path == "/.env":
                    body = b"API_KEY=SECRET_UNCOMPRESSED_ENV\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/backup.zip":
                    body = gzip.compress(b"PK\x03\x04GZIP_WRAPPED_ZIP")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Encoding", "br")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(FindingThenGzipHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_exposed_paths(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert tuple(probed_paths) == EXPOSED_PATHS
            assert res.status == CheckStatus.FINDING
            assert res.is_complete is False
            assert res.error_code == "safe_transport_error"
            assert [f.affected_resource for f in res.findings] == [f"{origin}/.env"]
            dumped = json.dumps(res.to_dict())
            assert "SECRET_UNCOMPRESSED_ENV" not in dumped
            assert "GZIP_WRAPPED_ZIP" not in dumped
            validate_sanitized_finding(res.findings[0])

    def test_earlier_gzip_response_continues_probes_and_preserves_later_finding(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        probed_paths: list[str] = []

        class GzipThenFindingHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                probed_paths.append(self.path)
                if self.path == "/.env":
                    body = gzip.compress(b"GZIP_ENV=SECRET_GZIP_EARLY\n")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Encoding", "gzip")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/backup.sql":
                    body = b"-- MySQL dump 10.13\nCREATE TABLE creds (pw TEXT);\nINSERT INTO creds VALUES ('LATER_SQL_SECRET');\n"
                    self.send_response(200)
                    self.send_header("Content-Type", "application/sql")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(GzipThenFindingHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_exposed_paths(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert tuple(probed_paths) == EXPOSED_PATHS
            assert res.status == CheckStatus.FINDING
            assert res.is_complete is False
            assert res.error_code == "safe_transport_error"
            assert [f.affected_resource for f in res.findings] == [f"{origin}/backup.sql"]
            dumped = json.dumps(res.to_dict())
            assert "SECRET_GZIP_EARLY" not in dumped
            assert "LATER_SQL_SECRET" not in dumped
            validate_sanitized_finding(res.findings[0])
