"""Focused adversarial and local-lab tests for safe_transport."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import contextlib
import http.server
import ipaddress
import pathlib
import socket
import ssl
import subprocess
import threading
import time
import zlib

import httpcore
import httpx
import pytest

from website_security_posture_scanner.safe_transport import (
    CertificateVerificationStatus,
    DNSValidationError,
    PinnedNetworkBackend,
    PrimaryHandshakeStatus,
    ProtocolSupportStatus,
    RedirectValidationError,
    ResponseSizeLimitError,
    SafeHTTPTransport,
    SafeTransportError,
    TLSFailureReason,
    TLSTransportErrorCategory,
    TransportConfig,
    _build_ssl_context,
    _classify_tls_exception,
    _extract_server_ip,
    _sanitize_outbound_headers,
    inspect_tls_endpoint,
    resolve_and_validate_target,
    safe_request,
)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


@contextlib.contextmanager
def _run_local_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    *,
    ssl_context: ssl.SSLContext | None = None,
) -> Iterator[tuple[int, http.server.ThreadingHTTPServer]]:
    """Run an ephemeral ThreadingHTTPServer bound strictly to 127.0.0.1."""
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    if ssl_context is not None:
        server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port, server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def _generate_test_certs(tmp_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
    """Generate an ephemeral test CA and leaf certs for nginx-good.test and wrong.test."""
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
            "/CN=Cehpoint Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
        capture_output=True,
    )

    def _issue_leaf(name: str, san_dns: str) -> tuple[pathlib.Path, pathlib.Path]:
        key = tmp_path / f"{name}.key"
        csr = tmp_path / f"{name}.csr"
        cert = tmp_path / f"{name}.pem"
        ext = tmp_path / f"{name}.ext"
        ext.write_text(
            f"subjectAltName=DNS:{san_dns}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n",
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
                f"/CN={san_dns}",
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
                "1",
                "-extfile",
                str(ext),
            ],
            check=True,
            capture_output=True,
        )
        return cert, key

    good_cert, good_key = _issue_leaf("good", "nginx-good.test")
    wrong_cert, wrong_key = _issue_leaf("wrong", "wrong.test")
    return ca_cert, good_cert, good_key, wrong_cert, wrong_key


def _make_mock_getaddrinfo(
    resolver: Callable[[str, int], list[tuple[int, int, int, str, tuple[object, ...]]]],
) -> Callable[..., list[tuple[int, int, int, str, tuple[object, ...]]]]:
    """Intercept hostname lookups while letting numeric-IP calls pass through."""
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


class TestAuthorizationAndDNSPinning:
    """Allowlist-derived local-lab mode, deterministic IP pinning, and DNS checks."""

    def test_no_caller_controlled_is_local_lab_parameter(self) -> None:
        with pytest.raises(TypeError):
            resolve_and_validate_target(  # type: ignore[call-arg]
                "http://127.0.0.1:8080/",
                allowed_origins=["https://example.com"],
                is_local_lab=True,
            )

        with pytest.raises(TypeError):
            safe_request(  # type: ignore[call-arg]
                "http://127.0.0.1:8080/",
                allowed_origins=["https://example.com"],
                is_local_lab=True,
            )

    def test_deterministic_pinned_ip_selection_ignores_getaddrinfo_order(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        orders = [
            [
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 8080, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080)),
            ],
            [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8080)),
                (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 8080, 0, 0)),
            ],
        ]

        for entries in orders:
            monkeypatch.setattr(
                socket,
                "getaddrinfo",
                _make_mock_getaddrinfo(lambda _h, _p, _e=entries: _e),
            )
            resolved = resolve_and_validate_target(
                "http://localhost:8080/health",
                allowed_origins=[],
                local_lab_origins=["http://localhost:8080"],
            )
            assert str(resolved.pinned_ip) == "127.0.0.1"
            assert [str(ip) for ip in resolved.validated_ips] == ["127.0.0.1", "::1"]
            assert resolved.target.is_local_lab is True

    @pytest.mark.parametrize(
        ("target_url", "allowed", "lab", "ips"),
        [
            (
                "https://example.com/",
                ["https://example.com"],
                [],
                ["93.184.216.34", "127.0.0.1"],
            ),
            (
                "https://example.com/",
                ["https://example.com"],
                [],
                ["93.184.216.34", "169.254.169.254"],
            ),
            (
                "https://example.com/",
                ["https://example.com"],
                [],
                ["93.184.216.34", "100.64.0.1"],
            ),
            (
                "https://example.com/",
                ["https://example.com"],
                [],
                ["93.184.216.34", "::ffff:93.184.216.34"],
            ),
            (
                "http://nginx-good.test:8080/",
                [],
                ["http://nginx-good.test:8080"],
                ["127.0.0.1", "169.254.169.254"],
            ),
            (
                "http://nginx-good.test:8080/",
                [],
                ["http://nginx-good.test:8080"],
                ["127.0.0.1", "93.184.216.34"],
            ),
            (
                "http://nginx-good.test:8080/",
                [],
                ["http://nginx-good.test:8080"],
                ["127.0.0.1", "100.64.0.1"],
            ),
        ],
    )
    def test_rejects_mixed_or_prohibited_dns_answers_without_fallback(
        self,
        monkeypatch: pytest.MonkeyPatch,
        target_url: str,
        allowed: list[str],
        lab: list[str],
        ips: list[str],
    ) -> None:
        sock_called = False

        def _forbid_socket(*args: object, **kwargs: object) -> object:
            nonlocal sock_called
            sock_called = True
            raise AssertionError("No socket connection may occur for mixed/unsafe DNS")

        def _resolve(_host: str, port: int) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
            out = []
            for ip in ips:
                if ":" in ip:
                    out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (ip, port, 0, 0)))
                else:
                    out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port)))
            return out

        monkeypatch.setattr(socket, "getaddrinfo", _make_mock_getaddrinfo(_resolve))
        monkeypatch.setattr(socket, "socket", _forbid_socket)

        with pytest.raises(DNSValidationError):
            safe_request(
                target_url,
                allowed_origins=allowed,
                local_lab_origins=lab,
            )
        assert sock_called is False

    def test_rejects_dns_gaierror_empty_and_scope_id(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def _raise_gaierror(_h: str, _p: int) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
            raise socket.gaierror("resolution failed")

        monkeypatch.setattr(socket, "getaddrinfo", _make_mock_getaddrinfo(_raise_gaierror))
        with pytest.raises(DNSValidationError):
            resolve_and_validate_target("https://example.com", allowed_origins=["https://example.com"])

        monkeypatch.setattr(socket, "getaddrinfo", _make_mock_getaddrinfo(lambda _h, _p: []))
        with pytest.raises(DNSValidationError):
            resolve_and_validate_target("https://example.com", allowed_origins=["https://example.com"])

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, port: [
                    (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", port, 0, 0))
                ]
            ),
        )
        with pytest.raises(DNSValidationError):
            resolve_and_validate_target("https://example.com", allowed_origins=["https://example.com"])

    def test_dns_rebinding_resistance_and_single_lookup_per_hop(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        seen_peers: list[tuple[str, int]] = []
        seen_hosts: list[str] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                seen_peers.append(self.client_address)
                seen_hosts.append(self.headers.get("Host", ""))
                body = b"ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        with _run_local_server(Handler) as (port, _):
            hostname_calls = 0

            def _rebind_resolver(host: str, req_port: int) -> list[tuple[int, int, int, str, tuple[object, ...]]]:
                nonlocal hostname_calls
                assert host == "nginx-good.test"
                hostname_calls += 1
                if hostname_calls == 1:
                    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", req_port))]
                # Subsequent hostname lookups simulate DNS rebinding to metadata IP.
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", req_port))]

            monkeypatch.setattr(socket, "getaddrinfo", _make_mock_getaddrinfo(_rebind_resolver))

            resp = safe_request(
                f"http://nginx-good.test:{port}/check",
                allowed_origins=[],
                local_lab_origins=[f"http://nginx-good.test:{port}"],
                read_body=True,
            )

            assert hostname_calls == 1
            assert resp.status_code == 200
            assert resp.body == b"ok"
            assert resp.pinned_ip == "127.0.0.1"
            assert resp.is_local_lab is True
            assert seen_hosts == [f"nginx-good.test:{port}"]
            assert len(seen_peers) == 1

    def test_pinned_network_backend_rejects_mismatched_target_and_unix_sockets(self) -> None:
        resolved = resolve_and_validate_target(
            "http://127.0.0.1:8080/",
            allowed_origins=[],
            local_lab_origins=["http://127.0.0.1:8080"],
        )
        backend = PinnedNetworkBackend(resolved)

        with pytest.raises(httpcore.ConnectError):
            backend.connect_tcp("evil.example", 8080)
        with pytest.raises(httpcore.ConnectError):
            backend.connect_tcp("127.0.0.1", 9090)
        with pytest.raises(httpcore.ConnectError):
            backend.connect_unix_socket("/tmp/test.sock")


class TestTLSAndEnvironmentIsolation:
    """TLS SNI, certificate hostname verification, and proxy/env isolation."""

    def test_tls_sni_host_header_and_hostname_verification_on_pinned_ip(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, wrong_cert, wrong_key = _generate_test_certs(tmp_path)
        observed_sni: list[str | None] = []
        observed_hosts: list[str] = []

        class TLSHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                observed_hosts.append(self.headers.get("Host", ""))
                body = b"tls-ok"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        def _build_server_ctx(cert: pathlib.Path, key: pathlib.Path) -> ssl.SSLContext:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))

            def _on_sni(_sock: ssl.SSLSocket, server_name: str | None, _ctx: ssl.SSLContext) -> None:
                observed_sni.append(server_name)

            ctx.sni_callback = _on_sni
            return ctx

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )
        # Verify environment proxy / SSL overrides are ignored (trust_env=False).
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("ALL_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("SSL_CERT_FILE", str(tmp_path / "nonexistent-ca.pem"))

        good_ctx = _build_server_ctx(good_cert, good_key)
        with _run_local_server(TLSHandler, ssl_context=good_ctx) as (port, _):
            resp = safe_request(
                f"https://nginx-good.test:{port}/secure",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                read_body=True,
                config=TransportConfig(ca_file=str(ca_cert)),
            )
            assert resp.status_code == 200
            assert resp.body == b"tls-ok"
            assert resp.pinned_ip == "127.0.0.1"
            assert observed_sni == ["nginx-good.test"]
            assert observed_hosts == [f"nginx-good.test:{port}"]

            # Untrusted CA (default certifi trust store) must reject test CA cert.
            with pytest.raises(httpx.ConnectError):
                safe_request(
                    f"https://nginx-good.test:{port}/secure",
                    allowed_origins=[],
                    local_lab_origins=[f"https://nginx-good.test:{port}"],
                )

        # Valid CA signature but wrong SAN (wrong.test != nginx-good.test) must fail.
        wrong_ctx = _build_server_ctx(wrong_cert, wrong_key)
        with _run_local_server(TLSHandler, ssl_context=wrong_ctx) as (wrong_port, _):
            with pytest.raises(httpx.ConnectError):
                safe_request(
                    f"https://nginx-good.test:{wrong_port}/secure",
                    allowed_origins=[],
                    local_lab_origins=[f"https://nginx-good.test:{wrong_port}"],
                    config=TransportConfig(ca_file=str(ca_cert)),
                )


class TestMethodsCookiesAndRedirects:
    """Strict GET/HEAD methods, Set-Cookie stripping, redirect guards, and cleanup."""

    @pytest.mark.parametrize("bad_method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    def test_rejects_non_get_head_methods(self, bad_method: str) -> None:
        with pytest.raises(SafeTransportError):
            safe_request(
                "http://127.0.0.1:8080/",
                allowed_origins=[],
                local_lab_origins=["http://127.0.0.1:8080"],
                method=bad_method,
            )

    @pytest.mark.parametrize(
        "forbidden_header",
        [
            {"Cookie": "session=abc"},
            {"Authorization": "Bearer secret"},
            {"Proxy-Authorization": "Basic abc"},
            {"Connection": "Cookie", "Cookie": "session=abc"},
            {"Connection": "authorization, X-Other", "Authorization": "Bearer secret"},
            {"Connection": "Proxy-Authorization", "Proxy-Authorization": "Basic abc"},
        ],
    )
    def test_rejects_caller_cookie_and_auth_headers(
        self, forbidden_header: dict[str, str]
    ) -> None:
        with pytest.raises(SafeTransportError):
            safe_request(
                "http://127.0.0.1:8080/",
                allowed_origins=[],
                local_lab_origins=["http://127.0.0.1:8080"],
                headers=forbidden_header,
            )

    @pytest.mark.parametrize(
        "bad_connection_value",
        [
            "",
            "   ",
            "X-Valid,",
            ", X-Valid",
            "X-Valid, , X-Other",
            "Bad Token",
            "Bad:Token",
            "Bad/Token",
            "\x0bX-Valid",
            "X-Valid\x0b",
            "\x0cX-Valid",
            "X-Valid\x0c",
            "\u00a0X-Valid",
            "X-Valid\u00a0",
        ],
    )
    def test_rejects_malformed_or_empty_connection_tokens(
        self, bad_connection_value: str
    ) -> None:
        with pytest.raises(SafeTransportError):
            safe_request(
                "http://127.0.0.1:8080/",
                allowed_origins=[],
                local_lab_origins=["http://127.0.0.1:8080"],
                headers={"Connection": bad_connection_value},
            )

    def test_accepts_http_ows_spaces_and_tabs_around_connection_tokens(self) -> None:
        sanitized = _sanitize_outbound_headers(
            {
                "Connection": " \t X-First-Hop \t , \t x-second-hop \t ",
                "x-first-hop": "drop-1",
                "X-Second-Hop": "drop-2",
                "X-Safe": "keep",
            }
        )
        assert sanitized == {
            "X-Safe": "keep",
            "Accept-Encoding": "identity",
        }

    def test_strips_hop_by_hop_and_connection_nominated_headers(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        received_headers: list[dict[str, str]] = []

        class HeaderInspectHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                received_headers.append(
                    {key.lower(): value for key, value in self.headers.items()}
                )
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        caller_headers = {
            "connection": "X-Custom-Hop, accept-encoding",
            "Connection": "X-Second-Hop",
            "Keep-Alive": "timeout=60",
            "Proxy-Connection": "keep-alive",
            "Proxy-Authenticate": "Basic",
            "TE": "trailers",
            "Trailer": "X-Checksum",
            "Transfer-Encoding": "chunked",
            "Upgrade": "websocket",
            "x-custom-hop": "drop-me",
            "X-SECOND-HOP": "drop-me-too",
            "Accept-Encoding": "gzip",
            "X-Safe-Header": "allowed",
        }
        assert _sanitize_outbound_headers(caller_headers) == {
            "X-Safe-Header": "allowed",
            "Accept-Encoding": "identity",
        }

        with _run_local_server(HeaderInspectHandler) as (port, _):
            resp = safe_request(
                f"http://nginx-good.test:{port}/headers",
                allowed_origins=[],
                local_lab_origins=[f"http://nginx-good.test:{port}"],
                headers=caller_headers,
            )
            assert resp.status_code == 200

        assert len(received_headers) == 1
        seen = received_headers[0]
        for stripped_name in (
            "keep-alive",
            "proxy-connection",
            "proxy-authenticate",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "x-custom-hop",
            "x-second-hop",
        ):
            assert stripped_name not in seen
        # httpx adds its own default Connection: keep-alive, never caller tokens.
        assert seen.get("connection") == "keep-alive"
        assert seen["x-safe-header"] == "allowed"
        assert seen["accept-encoding"] == "identity"

    def test_strips_set_cookie_and_never_forwards_cookies_across_redirects_or_reuses_sockets(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        requests_seen: list[tuple[str, str, str | None, tuple[str, int]]] = []

        class HopHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                requests_seen.append(
                    ("GET", self.path, self.headers.get("Cookie"), self.client_address)
                )
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/final")
                    self.send_header("Set-Cookie", "sid=supersecret; HttpOnly")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                body = b"done"
                self.send_response(200)
                self.send_header("Set-Cookie", "final_sid=topsecret; Secure")
                self.send_header("Set-Cookie2", "legacy=secret")
                self.send_header("X-Safe", "visible")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_HEAD(self) -> None:
                requests_seen.append(
                    ("HEAD", self.path, self.headers.get("Cookie"), self.client_address)
                )
                if self.path == "/head-303":
                    self.send_response(303)
                    self.send_header("Location", "/head-end")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Set-Cookie", "head_secret=1")
                self.send_header("Content-Length", "100")
                self.end_headers()

            def log_message(self, *args: object) -> None:
                return

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        with _run_local_server(HopHandler) as (port, _):
            resp = safe_request(
                f"http://nginx-good.test:{port}/start",
                allowed_origins=[],
                local_lab_origins=[f"http://nginx-good.test:{port}"],
                read_body=False,
            )
            assert resp.status_code == 200
            assert resp.body is None
            assert resp.headers.get("x-safe") == "visible"
            assert "set-cookie" not in resp.headers
            assert "set-cookie2" not in resp.headers
            assert len(resp.hops) == 1
            assert resp.hops[0].location == "/final"

            # Verify HEAD remains HEAD across 303 and does not read/decompress body.
            head_resp = safe_request(
                f"http://nginx-good.test:{port}/head-303",
                allowed_origins=[],
                local_lab_origins=[f"http://nginx-good.test:{port}"],
                method="HEAD",
                read_body=True,
            )
            assert head_resp.status_code == 200
            assert head_resp.body is None
            assert "set-cookie" not in head_resp.headers

        assert [r[:3] for r in requests_seen] == [
            ("GET", "/start", None),
            ("GET", "/final", None),
            ("HEAD", "/head-303", None),
            ("HEAD", "/head-end", None),
        ]
        # Every hop/request used a distinct client source port (no socket reuse).
        assert len({r[3][1] for r in requests_seen}) == 4

    def test_allows_approved_http_to_https_upgrade_and_isolates_cookies_across_origins(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        https_seen_cookies: list[str | None] = []

        class HttpsTargetHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                https_seen_cookies.append(self.headers.get("Cookie"))
                body = b"upgraded"
                self.send_response(200)
                self.send_header("Set-Cookie", "https_cookie=secret")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        with _run_local_server(HttpsTargetHandler, ssl_context=tls_ctx) as (https_port, _):
            class HttpUpgradeHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def do_GET(self) -> None:
                    self.send_response(301)
                    self.send_header("Location", f"https://nginx-good.test:{https_port}/landing")
                    self.send_header("Set-Cookie", "http_cookie=secret")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args: object) -> None:
                    return

            with _run_local_server(HttpUpgradeHandler) as (http_port, _):
                resp = safe_request(
                    f"http://nginx-good.test:{http_port}/",
                    allowed_origins=[],
                    local_lab_origins=[
                        f"http://nginx-good.test:{http_port}",
                        f"https://nginx-good.test:{https_port}",
                    ],
                    read_body=True,
                    config=TransportConfig(ca_file=str(ca_cert)),
                )

                assert resp.status_code == 200
                assert resp.body == b"upgraded"
                assert resp.origin == f"https://nginx-good.test:{https_port}"
                assert "set-cookie" not in resp.headers
                assert len(resp.hops) == 1
                assert resp.hops[0].origin == f"http://nginx-good.test:{http_port}"
                assert https_seen_cookies == [None]

    def test_preserves_caller_headers_on_same_origin_redirect_only(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        observed: list[tuple[str, str | None, str | None]] = []

        class SameOriginHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                observed.append(
                    (
                        self.path,
                        self.headers.get("X-API-Key"),
                        self.headers.get("X-Custom"),
                    )
                )
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/end")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        with _run_local_server(SameOriginHandler) as (port, _):
            resp = safe_request(
                f"http://nginx-good.test:{port}/start",
                allowed_origins=[],
                local_lab_origins=[f"http://nginx-good.test:{port}"],
                headers={"X-API-Key": "lab-secret", "X-Custom": "keep-same-origin"},
                read_body=True,
            )

        assert resp.status_code == 200
        assert resp.body == b"ok"
        assert observed == [
            ("/start", "lab-secret", "keep-same-origin"),
            ("/end", "lab-secret", "keep-same-origin"),
        ]

    def test_strips_caller_headers_on_cross_origin_redirect_and_bounce_back(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        https_seen: list[tuple[str | None, str | None]] = []
        origin_a_seen: list[tuple[str, str | None, str | None]] = []
        origin_b_seen: list[tuple[str, str | None, str | None]] = []

        class HttpsHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                https_seen.append(
                    (self.headers.get("X-API-Key"), self.headers.get("X-Custom"))
                )
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # Case 1: HTTP -> HTTPS upgrade changes origin (scheme + port), dropping headers.
        with _run_local_server(HttpsHandler, ssl_context=tls_ctx) as (https_port, _):
            class HttpOriginHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def do_GET(self) -> None:
                    origin_a_seen.append(
                        (
                            self.path,
                            self.headers.get("X-API-Key"),
                            self.headers.get("X-Custom"),
                        )
                    )
                    if self.path == "/to-https":
                        self.send_response(301)
                        self.send_header(
                            "Location", f"https://nginx-good.test:{https_port}/target"
                        )
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", "4")
                    self.end_headers()
                    self.wfile.write(b"back")

                def log_message(self, *args: object) -> None:
                    return

            with _run_local_server(HttpOriginHandler) as (http_port, _):
                upgrade_resp = safe_request(
                    f"http://nginx-good.test:{http_port}/to-https",
                    allowed_origins=[],
                    local_lab_origins=[
                        f"http://nginx-good.test:{http_port}",
                        f"https://nginx-good.test:{https_port}",
                    ],
                    headers={"X-API-Key": "secret-key", "X-Custom": "custom-val"},
                    config=TransportConfig(ca_file=str(ca_cert)),
                )
                assert upgrade_resp.status_code == 200
                assert origin_a_seen == [("/to-https", "secret-key", "custom-val")]
                assert https_seen == [(None, None)]

                # Case 2: Origin A -> Origin B -> Origin A stays stripped on return.
                origin_a_seen.clear()
                port_a_holder = [0]

                class OriginBHandler(http.server.BaseHTTPRequestHandler):
                    protocol_version = "HTTP/1.1"

                    def do_GET(self) -> None:
                        origin_b_seen.append(
                            (
                                self.path,
                                self.headers.get("X-API-Key"),
                                self.headers.get("X-Custom"),
                            )
                        )
                        self.send_response(302)
                        self.send_header(
                            "Location", f"http://a.nginx-good.test:{port_a_holder[0]}/back"
                        )
                        self.send_header("Content-Length", "0")
                        self.end_headers()

                    def log_message(self, *args: object) -> None:
                        return

                with _run_local_server(OriginBHandler) as (port_b, _):
                    class OriginABounceHandler(http.server.BaseHTTPRequestHandler):
                        protocol_version = "HTTP/1.1"

                        def do_GET(self) -> None:
                            origin_a_seen.append(
                                (
                                    self.path,
                                    self.headers.get("X-API-Key"),
                                    self.headers.get("X-Custom"),
                                )
                            )
                            if self.path == "/start":
                                self.send_response(302)
                                self.send_header(
                                    "Location", f"http://b.nginx-good.test:{port_b}/mid"
                                )
                                self.send_header("Content-Length", "0")
                                self.end_headers()
                                return
                            self.send_response(200)
                            self.send_header("Content-Length", "4")
                            self.end_headers()
                            self.wfile.write(b"back")

                        def log_message(self, *args: object) -> None:
                            return

                    with _run_local_server(OriginABounceHandler) as (port_a, _):
                        port_a_holder[0] = port_a
                        bounce_resp = safe_request(
                            f"http://a.nginx-good.test:{port_a}/start",
                            allowed_origins=[],
                            local_lab_origins=[
                                f"http://a.nginx-good.test:{port_a}",
                                f"http://b.nginx-good.test:{port_b}",
                            ],
                            headers={"X-API-Key": "secret-key", "X-Custom": "custom-val"},
                            read_body=True,
                        )
                        assert bounce_resp.status_code == 200
                        assert bounce_resp.body == b"back"
                        assert origin_a_seen == [
                            ("/start", "secret-key", "custom-val"),
                            ("/back", None, None),
                        ]
                        assert origin_b_seen == [("/mid", None, None)]


    def test_rejects_https_to_http_downgrade_and_adversarial_redirects(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        http_downgrade_hits = 0

        class PlainHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                nonlocal http_downgrade_hits
                http_downgrade_hits += 1
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        with _run_local_server(PlainHandler) as (http_port, _):
            class RedirectHandler(http.server.BaseHTTPRequestHandler):
                protocol_version = "HTTP/1.1"

                def do_GET(self) -> None:
                    targets = {
                        "/downgrade": f"http://nginx-good.test:{http_port}/plain",
                        "/metadata": "http://169.254.169.254/latest/meta-data/",
                        "/unapproved-lab": "http://127.0.0.1:9999/",
                        "/evil": "https://evil.example/",
                        "/file": "file:///etc/passwd",
                        "/creds": f"https://user:pass@nginx-good.test:{self.server.server_address[1]}/x",
                        "/frag": "/next#section",
                        "/loop-a": "/loop-b",
                        "/loop-b": "/loop-a",
                    }
                    self.send_response(302)
                    self.send_header("Location", targets[self.path])
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args: object) -> None:
                    return

            monkeypatch.setattr(
                socket,
                "getaddrinfo",
                _make_mock_getaddrinfo(
                    lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
                ),
            )

            with _run_local_server(RedirectHandler, ssl_context=tls_ctx) as (https_port, _):
                lab_origins = [
                    f"https://nginx-good.test:{https_port}",
                    f"http://nginx-good.test:{http_port}",
                ]
                cfg = TransportConfig(ca_file=str(ca_cert), max_redirects=3)

                for path in (
                    "/downgrade",
                    "/metadata",
                    "/unapproved-lab",
                    "/evil",
                    "/file",
                    "/creds",
                    "/frag",
                    "/loop-a",
                ):
                    with pytest.raises(RedirectValidationError):
                        safe_request(
                            f"https://nginx-good.test:{https_port}{path}",
                            allowed_origins=[],
                            local_lab_origins=lab_origins,
                            config=cfg,
                        )

                # Exceeding max_redirects=0 rejects on first 302.
                with pytest.raises(RedirectValidationError):
                    safe_request(
                        f"https://nginx-good.test:{https_port}/loop-a",
                        allowed_origins=[],
                        local_lab_origins=lab_origins,
                        config=TransportConfig(ca_file=str(ca_cert), max_redirects=0),
                    )

        assert http_downgrade_hits == 0


class TestSizeLimitsDecompressionAndTimeouts:
    """Raw + decoded limits, zip bombs, truncated streams, and timeouts."""

    def test_raw_and_decoded_size_limits_and_decompression_safety(self) -> None:
        exact_payload = b"A" * 512
        exact_gzip = zlib.compress(exact_payload, wbits=zlib.MAX_WBITS | 16)
        bomb_payload = b"B" * 10_000
        gzip_bomb = zlib.compress(bomb_payload, wbits=zlib.MAX_WBITS | 16)
        deflate_bomb = zlib.compress(bomb_payload)
        raw_comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw_deflate_bomb = raw_comp.compress(bomb_payload) + raw_comp.flush()

        valid_raw_comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        valid_raw_deflate = valid_raw_comp.compress(b"hello-raw") + valid_raw_comp.flush()

        valid_zlib_deflate = zlib.compress(b"hello-zlib")

        class BodyHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                if self.path == "/exact-gzip":
                    self._send(200, exact_gzip, encoding="gzip")
                elif self.path == "/gzip-bomb":
                    self._send(200, gzip_bomb, encoding="gzip")
                elif self.path == "/deflate-bomb":
                    self._send(200, deflate_bomb, encoding="deflate")
                elif self.path == "/raw-deflate-bomb":
                    self._send(200, raw_deflate_bomb, encoding="deflate")
                elif self.path == "/valid-raw-deflate":
                    # Send byte-by-byte chunked to test 1-byte initial deflate split.
                    self.send_response(200)
                    self.send_header("Content-Encoding", "deflate")
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for idx in range(len(valid_raw_deflate)):
                        b = valid_raw_deflate[idx : idx + 1]
                        self.wfile.write(f"{len(b):x}\r\n".encode("ascii") + b + b"\r\n")
                        self.wfile.flush()
                    self.wfile.write(b"0\r\n\r\n")
                elif self.path == "/truncated-gzip":
                    self._send(200, exact_gzip[:-4], encoding="gzip")
                elif self.path == "/truncated-deflate":
                    self._send(200, valid_zlib_deflate[:-4], encoding="deflate")
                elif self.path == "/truncated-raw-deflate":
                    self._send(200, valid_raw_deflate[:-2], encoding="deflate")
                elif self.path == "/empty-gzip":
                    self._send(200, b"", encoding="gzip")
                elif self.path == "/trailing-gzip":
                    self._send(200, exact_gzip + b"EXTRA", encoding="gzip")
                elif self.path == "/unsupported-br":
                    self._send(200, b"data", encoding="br")
                elif self.path == "/raw-declared-too-big":
                    self._send(200, b"x" * 600, encoding=None)
                elif self.path == "/raw-chunked-too-big":
                    self.send_response(200)
                    self.send_header("Transfer-Encoding", "chunked")
                    self.end_headers()
                    for chunk in (b"x" * 300, b"y" * 300):
                        self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                    self.wfile.write(b"0\r\n\r\n")

            def _send(self, code: int, data: bytes, *, encoding: str | None) -> None:
                self.send_response(code)
                if encoding is not None:
                    self.send_header("Content-Encoding", encoding)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: object) -> None:
                return

        with _run_local_server(BodyHandler) as (port, _):
            origin = f"http://127.0.0.1:{port}"
            cfg = TransportConfig(max_raw_bytes=550, max_decoded_bytes=512)

            # Exact decoded limit succeeds.
            ok_gz = safe_request(
                f"{origin}/exact-gzip",
                allowed_origins=[],
                local_lab_origins=[origin],
                read_body=True,
                config=cfg,
            )
            assert ok_gz.body == exact_payload

            # Byte-by-byte raw deflate succeeds.
            ok_raw_df = safe_request(
                f"{origin}/valid-raw-deflate",
                allowed_origins=[],
                local_lab_origins=[origin],
                read_body=True,
                config=cfg,
            )
            assert ok_raw_df.body == b"hello-raw"

            # Bombs and oversized raw bodies fail with ResponseSizeLimitError.
            for limit_path in (
                "/gzip-bomb",
                "/deflate-bomb",
                "/raw-deflate-bomb",
                "/raw-declared-too-big",
                "/raw-chunked-too-big",
            ):
                with pytest.raises(ResponseSizeLimitError):
                    safe_request(
                        f"{origin}{limit_path}",
                        allowed_origins=[],
                        local_lab_origins=[origin],
                        read_body=True,
                        config=cfg,
                    )

            # Truncated, trailing, and unsupported streams fail closed.
            for bad_stream_path in (
                "/truncated-gzip",
                "/truncated-deflate",
                "/truncated-raw-deflate",
                "/empty-gzip",
                "/trailing-gzip",
                "/unsupported-br",
            ):
                with pytest.raises(SafeTransportError):
                    safe_request(
                        f"{origin}{bad_stream_path}",
                        allowed_origins=[],
                        local_lab_origins=[origin],
                        read_body=True,
                        config=cfg,
                    )

    def test_enforces_read_timeout(self) -> None:
        release_server = threading.Event()

        class SlowHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                release_server.wait(timeout=1.5)

            def log_message(self, *args: object) -> None:
                return

        with _run_local_server(SlowHandler) as (port, _):
            origin = f"http://127.0.0.1:{port}"
            try:
                with pytest.raises(httpx.ReadTimeout):
                    safe_request(
                        f"{origin}/slow",
                        allowed_origins=[],
                        local_lab_origins=[origin],
                        config=TransportConfig(read_timeout=0.15, connect_timeout=1.0),
                    )
            finally:
                release_server.set()


class TestPeerAddressVerification:
    """Fail-closed _extract_server_ip and real HTTP/HTTPS stream extensions."""

    def test_extract_server_ip_fails_closed_on_missing_malformed_or_mismatched_peer(
        self,
    ) -> None:
        class _FakeStream:
            def __init__(self, server_addr: object) -> None:
                self._server_addr = server_addr

            def get_extra_info(self, key: str) -> object:
                if key == "server_addr":
                    return self._server_addr
                return None

        expected = ipaddress.ip_address("127.0.0.1")

        # Missing network_stream extension.
        with pytest.raises(SafeTransportError):
            _extract_server_ip(httpx.Response(200), expected_ip=expected)

        # Invalid or missing server_addr values.
        for bad_addr in (None, (), (123, 80), "127.0.0.1", ("not-an-ip", 80), ("fe80::1%eth0", 80), ("::ffff:127.0.0.1", 80), ("127.0.0.2", 80), ("169.254.169.254", 80)):
            resp = httpx.Response(200, extensions={"network_stream": _FakeStream(bad_addr)})
            with pytest.raises(SafeTransportError):
                _extract_server_ip(resp, expected_ip=expected)

        # Canonical IPv6 normalization matches expected IPv6Address.
        ipv6_resp = httpx.Response(
            200,
            extensions={"network_stream": _FakeStream(("0:0:0:0:0:0:0:1", 8080, 0, 0))},
        )
        assert _extract_server_ip(ipv6_resp, expected_ip=ipaddress.ip_address("::1")) == "::1"

    def test_safe_request_fails_closed_when_transport_omits_or_mismatches_server_addr(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class _BadStream:
            def __init__(self, server_addr: object) -> None:
                self._server_addr = server_addr

            def get_extra_info(self, key: str) -> object:
                return self._server_addr if key == "server_addr" else None

        monkeypatch.setattr(
            SafeHTTPTransport,
            "handle_request",
            lambda _self, _req: httpx.Response(200),
        )
        with pytest.raises(SafeTransportError):
            safe_request(
                "http://127.0.0.1:8080/",
                allowed_origins=[],
                local_lab_origins=["http://127.0.0.1:8080"],
            )

        monkeypatch.setattr(
            SafeHTTPTransport,
            "handle_request",
            lambda _self, _req: httpx.Response(
                200, extensions={"network_stream": _BadStream(("127.0.0.9", 8080))}
            ),
        )
        with pytest.raises(SafeTransportError):
            safe_request(
                "http://127.0.0.1:8080/",
                allowed_origins=[],
                local_lab_origins=["http://127.0.0.1:8080"],
            )

    def test_real_local_http_and_https_requests_expose_network_stream_and_server_addr(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)

        class OkHandler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # Real HTTP request via SafeHTTPTransport.
        with _run_local_server(OkHandler) as (http_port, _):
            resolved_http = resolve_and_validate_target(
                f"http://nginx-good.test:{http_port}/",
                allowed_origins=[],
                local_lab_origins=[f"http://nginx-good.test:{http_port}"],
            )
            with SafeHTTPTransport(resolved_http, config=TransportConfig()) as transport:
                with httpx.Client(
                    transport=transport,
                    follow_redirects=False,
                    trust_env=False,
                ) as client:
                    with client.stream("GET", resolved_http.target.url) as http_resp:
                        http_stream = http_resp.extensions.get("network_stream")
                        assert http_stream is not None
                        assert http_stream.get_extra_info("server_addr") == ("127.0.0.1", http_port)
                        assert http_resp.read() == b"ok"

        # Real HTTPS request via SafeHTTPTransport.
        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))
        with _run_local_server(OkHandler, ssl_context=tls_ctx) as (https_port, _):
            resolved_https = resolve_and_validate_target(
                f"https://nginx-good.test:{https_port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{https_port}"],
            )
            with SafeHTTPTransport(
                resolved_https,
                config=TransportConfig(ca_file=str(ca_cert)),
            ) as transport:
                with httpx.Client(
                    transport=transport,
                    follow_redirects=False,
                    trust_env=False,
                ) as client:
                    with client.stream("GET", resolved_https.target.url) as https_resp:
                        https_stream = https_resp.extensions.get("network_stream")
                        assert https_stream is not None
                        assert https_stream.get_extra_info("server_addr") == ("127.0.0.1", https_port)
                        assert https_stream.get_extra_info("ssl_object") is not None
                        assert https_resp.read() == b"ok"


@contextlib.contextmanager
def _run_raw_tls_server(ssl_context: ssl.SSLContext) -> Iterator[int]:
    """Run an ephemeral raw TLS socket server (accepts handshakes without HTTP)."""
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


def _issue_dated_cert(
    tmp_path: pathlib.Path,
    *,
    name: str,
    ca_cert: pathlib.Path,
    ca_key: pathlib.Path,
    san: str,
    not_before: str,
    not_after: str,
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
            "-extfile",
            str(ext),
            "-not_before",
            not_before,
            "-not_after",
            not_after,
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


class TestTLSInspection:
    """Additive pinned-IP TLS inspection tests for FR-06 and FR-07."""

    def test_valid_tls_inspection_preserves_sni_sends_no_http_and_extracts_cert(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        observed_sni: list[str | None] = []
        received_http_bytes: list[bytes] = []

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        stop_event = threading.Event()

        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))
        srv_ctx.sni_callback = lambda _s, name, _c: observed_sni.append(name)

        def _serve() -> None:
            while not stop_event.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        tls_conn.settimeout(0.1)
                        with contextlib.suppress(TimeoutError, OSError, ssl.SSLError):
                            data = tls_conn.recv(64)
                            if data:
                                received_http_bytes.append(data)
                except (OSError, ssl.SSLError):
                    with contextlib.suppress(OSError):
                        conn.close()

        thread = threading.Thread(target=_serve, daemon=True)
        thread.start()
        try:
            monkeypatch.setattr(
                socket,
                "getaddrinfo",
                _make_mock_getaddrinfo(
                    lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
                ),
            )
            inspection = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/ignored?token=SECRET_TOKEN",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
        finally:
            stop_event.set()
            with contextlib.suppress(OSError):
                listener.close()
            thread.join(timeout=2.0)

        assert inspection.target_origin == f"https://nginx-good.test:{port}"
        assert inspection.scheme == "https"
        assert inspection.pinned_ip == "127.0.0.1"
        assert inspection.sni_hostname == "nginx-good.test"
        assert inspection.primary_status == PrimaryHandshakeStatus.SUCCEEDED
        assert inspection.certificate_status == CertificateVerificationStatus.VALID
        assert inspection.certificate is not None
        assert inspection.certificate.verified_chain_length >= 2
        assert "DNS:nginx-good.test" in inspection.certificate.subject_alt_names
        assert inspection.is_complete is True
        assert inspection.error_category == TLSTransportErrorCategory.NONE
        assert observed_sni and all(name == "nginx-good.test" for name in observed_sni)
        assert received_http_bytes == []

    def test_certificate_verification_failures_classified_without_disabling_verify(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert = tmp_path / "ca.pem"
        ca_key = tmp_path / "ca.key"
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
                "10",
                "-subj",
                "/CN=TestCA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
            check=True,
            capture_output=True,
        )

        exp_cert, exp_key = _issue_dated_cert(
            tmp_path,
            name="expired",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            not_before="20200101000000Z",
            not_after="20200102000000Z",
        )
        fut_cert, fut_key = _issue_dated_cert(
            tmp_path,
            name="future",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            not_before="20990101000000Z",
            not_after="20990110000000Z",
        )
        (tmp_path / "wrong").mkdir(exist_ok=True)
        _, _, _, wrong_cert, wrong_key = _generate_test_certs(tmp_path / "wrong")
        # Re-issue wrongSAN cert under ca_cert.
        wrong_san_cert, wrong_san_key = _issue_dated_cert(
            tmp_path,
            name="wrongsan",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:wrong.test",
            not_before="20260101000000Z",
            not_after="20270101000000Z",
        )

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        for cert_path, key_path, ca_arg, expected_status in (
            (exp_cert, exp_key, str(ca_cert), CertificateVerificationStatus.EXPIRED),
            (fut_cert, fut_key, str(ca_cert), CertificateVerificationStatus.NOT_YET_VALID),
            (wrong_san_cert, wrong_san_key, str(ca_cert), CertificateVerificationStatus.HOSTNAME_MISMATCH),
            (wrong_cert, wrong_key, None, CertificateVerificationStatus.UNTRUSTED_OR_INVALID_CHAIN),
        ):
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            srv_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
            with _run_raw_tls_server(srv_ctx) as port:
                res = inspect_tls_endpoint(
                    f"https://nginx-good.test:{port}/",
                    allowed_origins=[],
                    local_lab_origins=[f"https://nginx-good.test:{port}"],
                    config=TransportConfig(ca_file=ca_arg),
                )
            assert res.primary_status == PrimaryHandshakeStatus.CERTIFICATE_VERIFICATION_FAILED
            assert res.certificate_status == expected_status
            assert res.certificate is None
            assert res.is_complete is False
            assert all(
                p.status == ProtocolSupportStatus.INCONCLUSIVE
                and p.failure_reason == TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED
                for p in res.protocol_probes
            )

    def test_legacy_only_server_continues_strict_probes_after_primary_protocol_failure(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import warnings

        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            srv_ctx.minimum_version = ssl.TLSVersion.TLSv1
            srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        srv_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        with _run_raw_tls_server(srv_ctx) as port:
            res = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )

        assert res.primary_status == PrimaryHandshakeStatus.TLS_HANDSHAKE_FAILED
        assert res.primary_failure_reason == TLSFailureReason.PROTOCOL_VERSION_ALERT
        assert res.certificate_status == CertificateVerificationStatus.VALID
        assert res.certificate is not None
        by_proto = {p.protocol: p for p in res.protocol_probes}
        assert by_proto["TLSv1.3"].status == ProtocolSupportStatus.UNSUPPORTED
        assert by_proto["TLSv1.2"].status == ProtocolSupportStatus.UNSUPPORTED
        assert by_proto["TLSv1.2"].failure_reason == TLSFailureReason.SERVER_UNSUPPORTED_PROTOCOL
        assert by_proto["TLSv1.1"].status == ProtocolSupportStatus.SUPPORTED
        assert by_proto["TLSv1.0"].status == ProtocolSupportStatus.SUPPORTED
        assert res.is_complete is True

    def test_http_target_and_ssrf_safety_and_peer_ip_mismatch_guards(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # HTTP target opens zero sockets/DNS lookups.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("no DNS for HTTP")),
        )
        http_res = inspect_tls_endpoint(
            "http://example.com/",
            allowed_origins=["http://example.com"],
        )
        assert http_res.primary_status == PrimaryHandshakeStatus.NOT_APPLICABLE
        assert http_res.scheme == "http"
        assert http_res.is_complete is True

        # Unapproved origin blocked without leaks.
        bad_origin = inspect_tls_endpoint(
            "https://unapproved.example/path?token=SECRET_QUERY",
            allowed_origins=["https://example.com"],
        )
        assert bad_origin.error_category == TLSTransportErrorCategory.TARGET_VALIDATION_ERROR
        assert "SECRET_QUERY" not in (bad_origin.error_message or "")

        # Mixed / prohibited DNS rejected.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", p)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p)),
                ]
            ),
        )
        bad_dns = inspect_tls_endpoint(
            "https://example.com/",
            allowed_origins=["https://example.com"],
        )
        assert bad_dns.error_category == TLSTransportErrorCategory.DNS_VALIDATION_ERROR

        # Peer-IP mismatch fails closed.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )
        class _MismatchStream:
            def get_extra_info(self, key: str) -> object:
                return ("127.0.0.9", 443) if key == "server_addr" else None

            def start_tls(self, *_a: object, **_kw: object) -> object:
                return self

            def close(self) -> None:
                return

        monkeypatch.setattr(
            PinnedNetworkBackend,
            "connect_tcp",
            lambda _self, **_kw: _MismatchStream(),
        )
        mismatch_res = inspect_tls_endpoint(
            "https://nginx-good.test:8443/",
            allowed_origins=[],
            local_lab_origins=["https://nginx-good.test:8443"],
        )
        assert mismatch_res.error_category == TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR
        assert mismatch_res.primary_failure_reason == TLSFailureReason.SAFETY_ERROR

    def test_tls12_cipher_mismatch_produces_handshake_failure_alert(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        # RSA leaf certificate + ECDSA-only cipher list guarantees no shared cipher.
        srv_ctx.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
        srv_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        with _run_raw_tls_server(srv_ctx) as port:
            res = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )

        assert res.primary_status == PrimaryHandshakeStatus.TLS_HANDSHAKE_FAILED
        assert res.primary_failure_reason == TLSFailureReason.HANDSHAKE_FAILURE_ALERT
        by_proto = {p.protocol: p for p in res.protocol_probes}
        assert by_proto["TLSv1.2"].status == ProtocolSupportStatus.INCONCLUSIVE
        assert by_proto["TLSv1.2"].failure_reason == TLSFailureReason.HANDSHAKE_FAILURE_ALERT
        assert res.is_complete is False

    def test_legacy_only_server_with_expired_and_untrusted_certificate(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import warnings

        ca_cert = tmp_path / "ca.pem"
        ca_key = tmp_path / "ca.key"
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
                "10",
                "-subj",
                "/CN=LegacyTestCA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
            check=True,
            capture_output=True,
        )
        exp_cert, exp_key = _issue_dated_cert(
            tmp_path,
            name="legacy-expired",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            not_before="20200101000000Z",
            not_after="20200102000000Z",
        )
        valid_cert, valid_key = _issue_dated_cert(
            tmp_path,
            name="legacy-valid",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="DNS:nginx-good.test",
            not_before="20260101000000Z",
            not_after="20280101000000Z",
        )

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        for cert_p, key_p, ca_arg, expected_cert_status in (
            (exp_cert, exp_key, str(ca_cert), CertificateVerificationStatus.EXPIRED),
            (valid_cert, valid_key, None, CertificateVerificationStatus.UNTRUSTED_OR_INVALID_CHAIN),
        ):
            srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                srv_ctx.minimum_version = ssl.TLSVersion.TLSv1
                srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_1
            srv_ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
            with _run_raw_tls_server(srv_ctx) as port:
                res = inspect_tls_endpoint(
                    f"https://nginx-good.test:{port}/",
                    allowed_origins=[],
                    local_lab_origins=[f"https://nginx-good.test:{port}"],
                    config=TransportConfig(ca_file=ca_arg),
                )

            assert res.primary_status == PrimaryHandshakeStatus.TLS_HANDSHAKE_FAILED
            assert res.primary_failure_reason == TLSFailureReason.PROTOCOL_VERSION_ALERT
            assert res.certificate_status == expected_cert_status
            assert res.certificate is None
            assert res.is_complete is False
            by_proto = {p.protocol: p for p in res.protocol_probes}
            assert by_proto["TLSv1.3"].status == ProtocolSupportStatus.UNSUPPORTED
            assert by_proto["TLSv1.2"].status == ProtocolSupportStatus.UNSUPPORTED
            assert by_proto["TLSv1.1"].status == ProtocolSupportStatus.INCONCLUSIVE
            assert by_proto["TLSv1.1"].failure_reason == TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED
            assert by_proto["TLSv1.0"].status == ProtocolSupportStatus.INCONCLUSIVE
            assert by_proto["TLSv1.0"].failure_reason == TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED

    def test_no_protocols_available_and_unverified_unsupported_protocol(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # Verify ambiguous UNSUPPORTED_PROTOCOL without local capability stays inconclusive.
        unsupported_err = ssl.SSLError("[SSL: UNSUPPORTED_PROTOCOL] unsupported protocol")
        unsupported_err.reason = "UNSUPPORTED_PROTOCOL"  # type: ignore[attr-defined]
        assert (
            _classify_tls_exception(
                unsupported_err, local_version_capable=False
            ).failure_reason
            == TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE
        )
        assert (
            _classify_tls_exception(
                unsupported_err, local_version_capable=True
            ).failure_reason
            == TLSFailureReason.SERVER_UNSUPPORTED_PROTOCOL
        )
        no_proto_err = ssl.SSLError("[SSL: NO_PROTOCOLS_AVAILABLE] no protocols available")
        no_proto_err.reason = "NO_PROTOCOLS_AVAILABLE"  # type: ignore[attr-defined]
        assert (
            _classify_tls_exception(
                no_proto_err, local_version_capable=True
            ).failure_reason
            == TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE
        )

        # Force local TLSv1.1 unavailability via OP_NO_TLSv1_1 (MemoryBIO catches before TCP).
        orig_build = _build_ssl_context

        def _wrapped_build(
            config: TransportConfig,
            *,
            tls_version: ssl.TLSVersion | None = None,
            minimum_version: ssl.TLSVersion | None = None,
        ) -> ssl.SSLContext:
            import warnings

            ctx = orig_build(config, tls_version=tls_version, minimum_version=minimum_version)
            if tls_version == ssl.TLSVersion.TLSv1_1:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", DeprecationWarning)
                    ctx.options |= ssl.OP_NO_TLSv1_1
            return ctx

        monkeypatch.setattr("website_security_posture_scanner.safe_transport._build_ssl_context", _wrapped_build)

        with _run_raw_tls_server(srv_ctx) as port:
            res = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )

        by_proto = {p.protocol: p for p in res.protocol_probes}
        assert by_proto["TLSv1.3"].status == ProtocolSupportStatus.SUPPORTED
        assert by_proto["TLSv1.2"].status == ProtocolSupportStatus.SUPPORTED
        assert by_proto["TLSv1.1"].status == ProtocolSupportStatus.INCONCLUSIVE
        assert by_proto["TLSv1.1"].failure_reason == TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE
        assert res.is_complete is False

    def test_ssl_context_value_error_not_mislabeled_as_safety_or_connection_error(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        # Direct _classify_tls_exception(ValueError) uses local configuration category.
        direct_outcome = _classify_tls_exception(ValueError("bad context"))
        assert direct_outcome.failure_reason == TLSFailureReason.CLIENT_CONFIGURATION_ERROR
        assert direct_outcome.error_category == TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR

        orig_build = _build_ssl_context

        # Primary ValueError -> TLS_CONFIGURATION_ERROR (not SAFETY_ERROR or CONNECTION_ERROR).
        def _fail_primary_build(
            config: TransportConfig,
            *,
            tls_version: ssl.TLSVersion | None = None,
            minimum_version: ssl.TLSVersion | None = None,
        ) -> ssl.SSLContext:
            if tls_version is None:
                raise ValueError("Simulated local SSLContext configuration error")
            return orig_build(config, tls_version=tls_version, minimum_version=minimum_version)

        monkeypatch.setattr("website_security_posture_scanner.safe_transport._build_ssl_context", _fail_primary_build)
        primary_err = inspect_tls_endpoint(
            "https://nginx-good.test:8443/",
            allowed_origins=[],
            local_lab_origins=["https://nginx-good.test:8443"],
        )
        assert primary_err.primary_status == PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR
        assert primary_err.primary_failure_reason == TLSFailureReason.CLIENT_CONFIGURATION_ERROR
        assert primary_err.error_category == TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR

        # Probe ValueError -> CLIENT_PROTOCOL_UNAVAILABLE / INCONCLUSIVE.
        def _fail_probe_build(
            config: TransportConfig,
            *,
            tls_version: ssl.TLSVersion | None = None,
            minimum_version: ssl.TLSVersion | None = None,
        ) -> ssl.SSLContext:
            if tls_version == ssl.TLSVersion.TLSv1:
                raise ValueError("Unsupported local TLSVersion")
            return orig_build(config, tls_version=tls_version, minimum_version=minimum_version)

        monkeypatch.setattr("website_security_posture_scanner.safe_transport._build_ssl_context", _fail_probe_build)
        with _run_raw_tls_server(srv_ctx) as port:
            probe_res = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
        by_proto = {p.protocol: p for p in probe_res.protocol_probes}
        assert by_proto["TLSv1.0"].status == ProtocolSupportStatus.INCONCLUSIVE
        assert by_proto["TLSv1.0"].failure_reason == TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE
        assert probe_res.error_category == TLSTransportErrorCategory.NONE

    def test_stalled_tls_handshake_timeout_bounded_by_config(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.settimeout(0.2)
        port = listener.getsockname()[1]

        handshake_stalled = threading.Event()
        release_server = threading.Event()
        stop_event = threading.Event()
        held_conns: list[socket.socket] = []

        def _stalling_serve() -> None:
            while not stop_event.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                held_conns.append(conn)
                conn.settimeout(0.5)
                # Read ClientHello so TCP connect succeeded and handshake actually stalls on ServerHello.
                with contextlib.suppress(OSError, TimeoutError):
                    if conn.recv(1024):
                        handshake_stalled.set()
                release_server.wait(timeout=5.0)
                with contextlib.suppress(OSError):
                    conn.close()

        thread = threading.Thread(target=_stalling_serve, daemon=True)
        thread.start()
        try:
            monkeypatch.setattr(
                socket,
                "getaddrinfo",
                _make_mock_getaddrinfo(
                    lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
                ),
            )
            started = time.monotonic()
            res = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(connect_timeout=0.08),
            )
            elapsed = time.monotonic() - started
        finally:
            release_server.set()
            stop_event.set()
            for conn in held_conns:
                with contextlib.suppress(OSError):
                    conn.close()
            with contextlib.suppress(OSError):
                listener.close()
            thread.join(timeout=2.0)

        assert handshake_stalled.is_set()
        assert 0.05 <= elapsed < 1.5
        assert res.primary_status == PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR
        assert res.primary_failure_reason == TLSFailureReason.TIMEOUT
        assert res.error_category == TLSTransportErrorCategory.TIMEOUT_ERROR
        assert res.protocol_probes == ()
        assert res.is_complete is False

    def test_secondary_probe_peer_ip_mismatch_aborts_and_discards_partial_results(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert, good_cert, good_key, _, _ = _generate_test_certs(tmp_path)
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        srv_ctx.load_cert_chain(certfile=str(good_cert), keyfile=str(good_key))

        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        class _MismatchStream:
            def get_extra_info(self, key: str) -> object:
                return ("127.0.0.9", 443) if key == "server_addr" else None

            def start_tls(self, *_a: object, **_kw: object) -> object:
                return self

            def close(self) -> None:
                return

        orig_connect_tcp = PinnedNetworkBackend.connect_tcp
        call_count = 0

        def _connect_primary_only(
            self: PinnedNetworkBackend,
            *,
            host: str,
            port: int,
            timeout: float | None = None,
            socket_options: object = None,
        ) -> httpcore.NetworkStream:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return orig_connect_tcp(
                    self,
                    host=host,
                    port=port,
                    timeout=timeout,
                    socket_options=socket_options,  # type: ignore[arg-type]
                )
            return _MismatchStream()  # type: ignore[return-value]

        monkeypatch.setattr(PinnedNetworkBackend, "connect_tcp", _connect_primary_only)

        with _run_raw_tls_server(srv_ctx) as port:
            res = inspect_tls_endpoint(
                f"https://nginx-good.test:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://nginx-good.test:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )

        assert call_count == 2
        assert res.primary_status == PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR
        assert res.primary_failure_reason == TLSFailureReason.SAFETY_ERROR
        assert res.error_category == TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR
        assert res.protocol_probes == ()
        assert res.certificate is None
        assert res.is_complete is False

    def test_ip_literal_target_sends_no_sni_and_validates_ip_san(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        ca_cert = tmp_path / "ca.pem"
        ca_key = tmp_path / "ca.key"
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
                "10",
                "-subj",
                "/CN=IPTestCA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
            check=True,
            capture_output=True,
        )
        ip_cert, ip_key = _issue_dated_cert(
            tmp_path,
            name="ip-leaf",
            ca_cert=ca_cert,
            ca_key=ca_key,
            san="IP:127.0.0.1",
            not_before="20260101000000Z",
            not_after="20280101000000Z",
        )

        observed_sni: list[str | None] = []
        completed_handshakes = 0
        srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        srv_ctx.load_cert_chain(certfile=str(ip_cert), keyfile=str(ip_key))
        srv_ctx.sni_callback = lambda _s, name, _c: observed_sni.append(name)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(16)
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        stop_event = threading.Event()

        def _serve() -> None:
            nonlocal completed_handshakes
            while not stop_event.is_set():
                try:
                    conn, _ = listener.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                try:
                    with srv_ctx.wrap_socket(conn, server_side=True) as tls_conn:
                        completed_handshakes += 1
                        tls_conn.settimeout(0.1)
                        with contextlib.suppress(OSError, ssl.SSLError, TimeoutError):
                            tls_conn.recv(1)
                except (OSError, ssl.SSLError):
                    with contextlib.suppress(OSError):
                        conn.close()

        thread = threading.Thread(target=_serve, daemon=True)
        thread.start()
        try:
            # Fail loudly if any hostname DNS lookup is attempted for an IP literal.
            monkeypatch.setattr(
                socket,
                "getaddrinfo",
                _make_mock_getaddrinfo(
                    lambda *_a, **_kw: (_ for _ in ()).throw(
                        AssertionError("no hostname DNS for IP literal")
                    )
                ),
            )
            res = inspect_tls_endpoint(
                f"https://127.0.0.1:{port}/",
                allowed_origins=[],
                local_lab_origins=[f"https://127.0.0.1:{port}"],
                config=TransportConfig(ca_file=str(ca_cert)),
            )
        finally:
            stop_event.set()
            with contextlib.suppress(OSError):
                listener.close()
            thread.join(timeout=2.0)

        # Non-vacuous check: multiple real handshakes invoked sni_callback with None (no SNI extension).
        assert completed_handshakes >= 3
        assert len(observed_sni) >= completed_handshakes
        assert all(name is None for name in observed_sni)
        assert res.sni_hostname is None
        assert res.pinned_ip == "127.0.0.1"
        assert res.primary_status == PrimaryHandshakeStatus.SUCCEEDED
        assert res.certificate_status == CertificateVerificationStatus.VALID
        assert res.certificate is not None
        assert "IP Address:127.0.0.1" in res.certificate.subject_alt_names
        assert res.is_complete is True

    def test_missing_and_corrupt_ca_files_fail_as_tls_configuration_error_without_network(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        missing_ca = tmp_path / "missing-ca.pem"
        empty_ca = tmp_path / "empty-ca.pem"
        empty_ca.write_text("", encoding="utf-8")
        garbage_ca = tmp_path / "garbage-ca.pem"
        garbage_ca.write_text("NOT A PEM CERTIFICATE\n", encoding="utf-8")
        broken_pem_ca = tmp_path / "broken-pem-ca.pem"
        broken_pem_ca.write_text(
            "-----BEGIN CERTIFICATE-----\nINVALIDBASE64DATA\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )

        connect_calls = 0

        def _fail_connect(*_args: object, **_kwargs: object) -> object:
            nonlocal connect_calls
            connect_calls += 1
            raise AssertionError("No TCP connection should occur when CA config is invalid")

        monkeypatch.setattr(PinnedNetworkBackend, "connect_tcp", _fail_connect)
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _make_mock_getaddrinfo(
                lambda _h, p: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            ),
        )

        orig_build = _build_ssl_context
        for bad_ca in (missing_ca, empty_ca, garbage_ca, broken_pem_ca):
            build_calls = 0

            def _counting_build(
                config: TransportConfig,
                *,
                tls_version: ssl.TLSVersion | None = None,
                minimum_version: ssl.TLSVersion | None = None,
            ) -> ssl.SSLContext:
                nonlocal build_calls
                build_calls += 1
                return orig_build(
                    config, tls_version=tls_version, minimum_version=minimum_version
                )

            monkeypatch.setattr(
                "website_security_posture_scanner.safe_transport._build_ssl_context", _counting_build
            )
            res = inspect_tls_endpoint(
                "https://nginx-good.test:8443/",
                allowed_origins=[],
                local_lab_origins=["https://nginx-good.test:8443"],
                config=TransportConfig(ca_file=str(bad_ca)),
            )
            assert connect_calls == 0
            assert build_calls == 1
            assert res.primary_status == PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR
            assert res.primary_failure_reason == TLSFailureReason.CLIENT_CONFIGURATION_ERROR
            assert res.error_category == TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR
            assert res.certificate_status == CertificateVerificationStatus.UNAVAILABLE
            assert res.protocol_probes == ()
            assert res.is_complete is False
