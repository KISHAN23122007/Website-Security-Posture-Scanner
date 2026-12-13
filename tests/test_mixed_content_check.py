"""Unit and local-lab integration tests for FR-09 (landing-page mixed-content check)."""

from __future__ import annotations

import contextlib
from collections.abc import Iterator
import http.server
import json
import pathlib
import ssl
import subprocess
import threading

from website_security_posture_scanner.checks.mixed_content import (
    CHECK_ID,
    MAX_MIXED_CONTENT_OCCURRENCE_COUNT,
    _MAX_CSS_SCAN_CHARS,
    _MixedContentHTMLParser,
    check_mixed_content,
    evaluate_mixed_content,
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
            "/CN=Mixed Content CA",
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


class TestMixedContentEvaluationUnit:
    """Pure HTML parsing tests for active/passive mixed content and false-positive rules."""

    def test_clean_https_links_protocol_relative_and_anchors_pass(self) -> None:
        html = """
        <!doctype html>
        <html>
          <head>
            <link rel="canonical" href="http://example.com/">
            <link rel="stylesheet" href="https://cdn.example.com/app.css">
            <script src="//cdn.example.com/app.js"></script>
          </head>
          <body>
            <a href="http://external.example.org/docs?token=NOT_MIXED">Docs</a>
            <img src="/static/logo.png">
          </body>
        </html>
        """
        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html; charset=utf-8"
        )
        assert res.check_id == CHECK_ID
        assert res.status == CheckStatus.PASSED
        assert res.is_complete is True
        assert res.assessed_controls == {"mixed_content": ObservationStatus.PASS}

    def test_http_page_and_non_html_content_type_are_not_applicable(self) -> None:
        http_res = evaluate_mixed_content(
            '<script src="http://cdn.example/x.js"></script>',
            page_origin="http://example.com",
            content_type="text/html",
        )
        assert http_res.status == CheckStatus.PASSED
        assert http_res.assessed_controls == {"mixed_content": ObservationStatus.NOT_APPLICABLE}

        json_res = evaluate_mixed_content(
            '{"html": "<script src=http://bad.example/x.js>"}',
            page_origin="https://example.com",
            content_type="application/json",
        )
        assert json_res.status == CheckStatus.PASSED
        assert json_res.assessed_controls == {"mixed_content": ObservationStatus.NOT_APPLICABLE}

    def test_detects_active_form_and_passive_references_without_query_leakage(self) -> None:
        html = """
        <html>
          <head>
            <script src="http://cdn.example.net/js/app.js?api_key=SECRET_JS_TOKEN"></script>
            <link rel="stylesheet" href="http://fonts.example.org/style.css?key=SECRET_CSS">
          </head>
          <body>
            <form action="http://auth.example.com/login?next=SECRET_NEXT" method="post"></form>
            <img src="http://media.example.com/banner.jpg?sig=SECRET_IMG" srcset="http://media.example.com/2x.jpg 2x">
            <broken-tag attr=1>
          </body>
        </html>
        """
        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is True
        by_rule = {f.rule_id: f for f in res.findings}
        assert set(by_rule) == {
            "mixed_content.active_resource",
            "mixed_content.insecure_form_action",
            "mixed_content.passive_resource",
        }
        assert by_rule["mixed_content.active_resource"].severity == Severity.HIGH
        assert by_rule["mixed_content.insecure_form_action"].severity == Severity.HIGH
        assert by_rule["mixed_content.passive_resource"].severity == Severity.MEDIUM

        dumped = json.dumps(res.to_dict())
        for secret in ("SECRET_JS_TOKEN", "SECRET_CSS", "SECRET_NEXT", "SECRET_IMG"):
            assert secret not in dumped
        for finding in res.findings:
            validate_sanitized_finding(finding)

    def test_detects_css_url_and_at_import_in_inline_style_and_style_blocks(self) -> None:
        html = """
        <html>
          <head>
            <style>
              @import url("http://fonts.example.org/theme.css?k=SECRET_IMPORT");
              /* background: url("http://commented.example.org/ignored.png"); */
              body { background-image: url(http://bg.example.net/wall.jpg?sig=SECRET_BG); }
              .icon { mask-image: url("//cdn.example.com/ok.svg"); }
            </style>
          </head>
          <body>
            <div style="background: url('http://inline.example.org/banner.png?tok=SECRET_INLINE')"></div>
          </body>
        </html>
        """
        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is True
        by_rule = {f.rule_id: f for f in res.findings}
        assert set(by_rule) == {
            "mixed_content.active_resource",
            "mixed_content.passive_resource",
        }
        assert by_rule["mixed_content.active_resource"].evidence["resource_origins"] == (
            "http://fonts.example.org",
        )
        assert by_rule["mixed_content.active_resource"].evidence["tag_names"] == ("style",)

        passive_ev = by_rule["mixed_content.passive_resource"].evidence
        assert passive_ev["resource_origins"] == (
            "http://bg.example.net",
            "http://inline.example.org",
        )
        assert passive_ev["tag_names"] == ("style", "style_attr")
        assert passive_ev["occurrence_count"] == 2

        dumped = json.dumps(res.to_dict())
        for secret in ("SECRET_IMPORT", "SECRET_BG", "SECRET_INLINE", "commented.example.org"):
            assert secret not in dumped
        for finding in res.findings:
            validate_sanitized_finding(finding)

    def test_exact_occurrence_limit_is_complete_without_truncation(self) -> None:
        assert MAX_MIXED_CONTENT_OCCURRENCE_COUNT == 10_000
        tags = "".join(
            f'<img src="http://cdn.example.net/img{i % 40}.png?tok=SECRET_{i}">'
            for i in range(10_000)
        )
        html = f"<html><body>{tags}</body></html>"

        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is True
        assert res.error_code is None
        assert res.error_message is None
        assert len(res.findings) == 1
        finding = res.findings[0]
        assert finding.rule_id == "mixed_content.passive_resource"
        assert finding.evidence["occurrence_count"] == 10_000
        assert "count_truncated" not in finding.evidence
        assert len(finding.evidence["resource_origins"]) == 1
        assert "SECRET_" not in json.dumps(res.to_dict())
        validate_check_result_for_persistence(res)

    def test_exceeding_occurrence_limit_marks_incomplete_and_preserves_later_active_finding(
        self,
    ) -> None:
        passive_tags = "".join(
            f'<img src="http://img{i % 40}.example.net/p.png?secret=PASSIVE_SECRET_{i}">'
            for i in range(10_005)
        )
        html = (
            f"<html><body>{passive_tags}"
            '<script src="http://active.example.org/app.js?k=ACTIVE_SECRET"></script>'
            "</body></html>"
        )

        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.assessed_controls == {"mixed_content": ObservationStatus.WEAK}
        assert res.error_code == "mixed_content_evidence_limit_exceeded"
        assert res.error_message is not None

        by_rule = {f.rule_id: f for f in res.findings}
        assert set(by_rule) == {
            "mixed_content.passive_resource",
            "mixed_content.active_resource",
        }
        passive_ev = by_rule["mixed_content.passive_resource"].evidence
        assert passive_ev["occurrence_count"] == 10_000
        assert passive_ev["count_truncated"] is True
        assert len(passive_ev["resource_origins"]) == 32

        active_ev = by_rule["mixed_content.active_resource"].evidence
        assert active_ev["occurrence_count"] == 1
        assert "count_truncated" not in active_ev
        assert active_ev["resource_origins"] == ("http://active.example.org",)

        dumped = json.dumps(res.to_dict())
        assert "PASSIVE_SECRET" not in dumped
        assert "ACTIVE_SECRET" not in dumped
        validate_check_result_for_persistence(res)

    def test_exact_css_scan_limit_remains_complete_without_truncation(self) -> None:
        assert _MAX_CSS_SCAN_CHARS == 262_144
        exact_css = " " * _MAX_CSS_SCAN_CHARS
        html = (
            f'<html><head><style>{exact_css}</style></head>'
            f'<body><div style="{exact_css}">ok</div></body></html>'
        )
        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.PASSED
        assert res.is_complete is True
        assert res.assessed_controls == {"mixed_content": ObservationStatus.PASS}
        assert res.findings == ()
        assert res.error_code is None
        validate_check_result_for_persistence(res)

    def test_oversized_inline_style_with_http_beyond_limit_returns_incomplete_error(
        self,
    ) -> None:
        padding = " " * _MAX_CSS_SCAN_CHARS
        inline_css = f"{padding}background: url('http://hidden.inline.example/bg.png?tok=SECRET');"
        html = f'<html><body><div style="{inline_css}">ok</div></body></html>'

        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.ERROR
        assert res.is_complete is False
        assert res.assessed_controls == {}
        assert res.findings == ()
        assert res.error_code == "mixed_content_css_scan_limit_exceeded"
        assert res.error_message is not None
        assert "SECRET" not in json.dumps(res.to_dict())
        validate_check_result_for_persistence(res)

    def test_oversized_style_block_single_and_multi_chunk_with_http_beyond_limit_returns_incomplete_error(
        self,
    ) -> None:
        # Single-chunk <style> exceeding 262,144 characters
        single_css = (" " * _MAX_CSS_SCAN_CHARS) + '@import url("http://late.style.example/a.css");'
        single_res = evaluate_mixed_content(
            f"<html><head><style>{single_css}</style></head><body></body></html>",
            page_origin="https://example.com",
            content_type="text/html",
        )
        assert single_res.status == CheckStatus.ERROR
        assert single_res.is_complete is False
        assert single_res.assessed_controls == {}
        assert single_res.findings == ()
        assert single_res.error_code == "mixed_content_css_scan_limit_exceeded"
        validate_check_result_for_persistence(single_res)

        # Multi-chunk <style> crossing 262,144 boundary and continuing afterward
        # HTMLParser splits CDATA chunks at '<' inside <style>, exercising multiple handle_data() calls.
        half = _MAX_CSS_SCAN_CHARS // 2
        multi_css = (
            (" " * half)
            + "/* < split */"
            + (" " * half)
            + 'body { background: url("http://multi.style.example/late.png"); }'
        )
        multi_res = evaluate_mixed_content(
            f"<html><head><style>{multi_css}</style></head><body></body></html>",
            page_origin="https://example.com",
            content_type="text/html",
        )
        assert multi_res.status == CheckStatus.ERROR
        assert multi_res.is_complete is False
        assert multi_res.assessed_controls == {}
        assert multi_res.findings == ()
        assert multi_res.error_code == "mixed_content_css_scan_limit_exceeded"
        validate_check_result_for_persistence(multi_res)

        # Also directly verify streamed feed() across exact boundary chunks
        parser = _MixedContentHTMLParser()
        parser.feed("<html><head><style>")
        parser.feed(" " * _MAX_CSS_SCAN_CHARS)
        assert parser.css_truncated is False
        parser.feed('body { background: url("http://stream.style.example/x.png"); }')
        parser.feed("</style></head></html>")
        parser.close()
        assert parser.css_truncated is True
        assert parser.passive.count == 0

    def test_truncated_css_preserves_confirmed_css_and_later_html_findings_with_incomplete(
        self,
    ) -> None:
        padding = " " * _MAX_CSS_SCAN_CHARS
        style_block = (
            'body { background: url("http://early-css.example.org/bg.png?k=EARLY_CSS"); }'
            f'{padding}@import "http://missed-css.example.org/late.css";'
        )
        inline_style = f"color: red; {padding}background: url('http://missed-inline.example.org/x.png');"
        html = (
            f"<html><head><style>{style_block}</style></head>"
            "<body>"
            f'<div style="{inline_style}"></div>'
            '<script src="http://later-script.example.org/app.js?s=SCRIPT_SECRET"></script>'
            '<form action="http://later-form.example.org/submit?f=FORM_SECRET"></form>'
            "</body></html>"
        )

        res = evaluate_mixed_content(
            html, page_origin="https://example.com", content_type="text/html"
        )
        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.assessed_controls == {"mixed_content": ObservationStatus.WEAK}
        assert res.error_code == "mixed_content_css_scan_limit_exceeded"
        assert res.error_message is not None

        by_rule = {f.rule_id: f for f in res.findings}
        assert set(by_rule) == {
            "mixed_content.passive_resource",
            "mixed_content.active_resource",
            "mixed_content.insecure_form_action",
        }
        assert by_rule["mixed_content.passive_resource"].evidence["resource_origins"] == (
            "http://early-css.example.org",
        )
        assert by_rule["mixed_content.active_resource"].evidence["resource_origins"] == (
            "http://later-script.example.org",
        )
        assert by_rule["mixed_content.insecure_form_action"].evidence["resource_origins"] == (
            "http://later-form.example.org",
        )
        dumped = json.dumps(res.to_dict())
        for secret in ("EARLY_CSS", "SCRIPT_SECRET", "FORM_SECRET"):
            assert secret not in dumped
        validate_check_result_for_persistence(res)


class TestMixedContentLocalLabIntegration:
    """Local HTTPS lab tests confirming landing-page-only scope, no crawling, and error bounds."""

    def test_fetches_only_landing_page_and_reports_mixed_references_without_crawling(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        paths_requested: list[str] = []

        class ExternalStubHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                paths_requested.append(f"EXTERNAL:{self.path}")
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        with _run_server(ExternalStubHandler) as ext_port:
            class LandingHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self) -> None:
                    paths_requested.append(f"LANDING:{self.path}")
                    body = (
                        f"<html><body>"
                        f'<a href="https://127.0.0.1/other-page">Other</a>'
                        f'<script src="http://cdn.example.net:{ext_port}/evil.js?t=SECRET_TOKEN"></script>'
                        f'<img src="http://img.example.net:{ext_port}/pic.png?p=SECRET_PIC">'
                        f"</body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args: object) -> None:
                    return

            with _run_server(LandingHandler, cert_file=srv_cert, key_file=srv_key) as https_port:
                origin = f"https://127.0.0.1:{https_port}"
                res = check_mixed_content(
                    origin,
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(ca_file=str(ca_cert)),
                )
                assert res.status == CheckStatus.FINDING
                assert res.is_complete is True
                # Confirmed zero crawling of linked pages and zero fetching of referenced resources.
                assert paths_requested == ["LANDING:/"]
                dumped = json.dumps(res.to_dict())
                assert "SECRET_TOKEN" not in dumped
                assert "SECRET_PIC" not in dumped
                for finding in res.findings:
                    validate_sanitized_finding(finding)

    def test_oversized_response_timeout_and_invalid_target_return_incomplete_error(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)
        release = threading.Event()

        class BoundedErrorHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/slow":
                    release.wait(timeout=1.5)
                    self.send_response(200)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                payload = b"<html>" + (b"a" * 4096) + b"</html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args: object) -> None:
                return

        with _run_server(BoundedErrorHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            oversized = check_mixed_content(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert), max_raw_bytes=512, max_decoded_bytes=512),
            )
            assert oversized.status == CheckStatus.ERROR
            assert oversized.is_complete is False
            assert oversized.error_code == "response_size_limit_error"

            try:
                timed_out = check_mixed_content(
                    f"{origin}/slow",
                    allowed_origins=(),
                    local_lab_origins=(origin,),
                    config=TransportConfig(ca_file=str(ca_cert), read_timeout=0.1, connect_timeout=1.0),
                )
            finally:
                release.set()
            assert timed_out.status == CheckStatus.ERROR
            assert timed_out.is_complete is False
            assert timed_out.error_code == "timeout_error"

        invalid = check_mixed_content("https://127.0.0.1:8443", allowed_origins=())
        assert invalid.status == CheckStatus.ERROR
        assert invalid.is_complete is False
        assert invalid.error_code == "target_validation_error"

    def test_local_lab_over_10000_occurrences_caps_evidence_marks_incomplete_and_preserves_active_finding(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)

        class DenseMixedHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                passive_html = '<img src="http://img.example.test/x.png">' * 10_005
                body = (
                    "<html><body>"
                    f"{passive_html}"
                    '<script src="http://js.example.test/later.js?t=LATER_SCRIPT_SECRET"></script>'
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        with _run_server(DenseMixedHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_mixed_content(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )

        assert res.status == CheckStatus.FINDING
        assert res.is_complete is False
        assert res.assessed_controls == {"mixed_content": ObservationStatus.WEAK}
        assert res.error_code == "mixed_content_evidence_limit_exceeded"
        assert res.error_message is not None

        by_rule = {f.rule_id: f for f in res.findings}
        assert set(by_rule) == {
            "mixed_content.passive_resource",
            "mixed_content.active_resource",
        }
        assert by_rule["mixed_content.passive_resource"].evidence["occurrence_count"] == 10_000
        assert by_rule["mixed_content.passive_resource"].evidence["count_truncated"] is True
        assert by_rule["mixed_content.active_resource"].evidence["occurrence_count"] == 1
        assert "count_truncated" not in by_rule["mixed_content.active_resource"].evidence
        assert "LATER_SCRIPT_SECRET" not in json.dumps(res.to_dict())
        validate_check_result_for_persistence(res)

    def test_local_lab_oversized_css_with_http_beyond_limit_returns_incomplete_error(
        self, tmp_path: pathlib.Path
    ) -> None:
        ca_cert, srv_cert, srv_key = _create_cert_pair(tmp_path)

        class OversizedCssHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                padding = " " * (_MAX_CSS_SCAN_CHARS + 16)
                body = (
                    "<html><head><style>"
                    f'{padding}@import url("http://hidden-css.example.test/late.css?tok=CSS_SECRET");'
                    "</style></head><body>"
                    f'<div style="{padding}background: url(http://hidden-inline.example.test/bg.png);">ok</div>'
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        with _run_server(OversizedCssHandler, cert_file=srv_cert, key_file=srv_key) as port:
            origin = f"https://127.0.0.1:{port}"
            res = check_mixed_content(
                origin,
                allowed_origins=(),
                local_lab_origins=(origin,),
                config=TransportConfig(ca_file=str(ca_cert)),
            )

        assert res.status == CheckStatus.ERROR
        assert res.is_complete is False
        assert res.assessed_controls == {}
        assert res.findings == ()
        assert res.error_code == "mixed_content_css_scan_limit_exceeded"
        assert res.error_message is not None
        assert "CSS_SECRET" not in json.dumps(res.to_dict())
        validate_check_result_for_persistence(res)
