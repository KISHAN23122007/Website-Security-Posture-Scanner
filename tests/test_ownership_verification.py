"""Comprehensive unit, DNS/HTTPS wire-stub, concurrency, secrecy, and scan-gate tests for Group 5C-2 (FR-02)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
import contextlib
from datetime import UTC, datetime, timedelta
import http.server
import logging
import pathlib
import socket
import ssl
import struct
import subprocess
import threading
import time

import httpcore
import pytest
from sqlalchemy import text

import website_security_posture_scanner.ownership_verification as ov_mod
import website_security_posture_scanner.safe_transport as safe_transport_mod
from website_security_posture_scanner.ownership_verification import (
    ChallengeIssuance,
    DNSLookupError,
    DNSResolverConfig,
    OwnershipVerificationService,
    build_verification_transport_config,
    expected_verification_location,
    generate_verification_token,
    query_dns_txt_records,
)
from website_security_posture_scanner.safe_transport import PinnedNetworkBackend, SafeResponse, TransportConfig
from website_security_posture_scanner.scan_engine import ScanExecutionService
from website_security_posture_scanner.storage import (
    OwnershipChallengeRecord,
    OwnershipChallengeRepository,
    create_sqlite_engine,
    init_db,
    run_read_tx,
)
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    InvalidStateTransitionError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)

_T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)


def _setup_services(
    db_url: str = "sqlite:///:memory:",
    *,
    trusted_labs: tuple[str, ...] = ("http://127.0.0.1:8080",),
    dns_config: DNSResolverConfig | None = None,
    transport_config: TransportConfig | None = None,
    txt_resolver: Callable[[str], tuple[str, ...]] | None = None,
    http_fetcher: Callable[..., SafeResponse] | None = None,
) -> tuple[
    object,
    SiteRepository,
    OwnershipChallengeRepository,
    ScanRepository,
    OwnershipVerificationService,
]:
    engine = create_sqlite_engine(db_url)
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=trusted_labs)
    sites = SiteRepository(engine, policy)
    challenges = OwnershipChallengeRepository(engine, policy)
    scans = ScanRepository(engine, policy)
    service = OwnershipVerificationService(
        challenges,
        site_repo=sites,
        dns_config=dns_config,
        transport_config=transport_config,
        txt_resolver=txt_resolver,
        http_fetcher=http_fetcher,
    )
    return engine, sites, challenges, scans, service


def _encode_wire_name(name: str) -> bytes:
    buf = bytearray()
    for part in name.rstrip(".").split("."):
        raw = part.encode("ascii")
        buf.append(len(raw))
        buf.extend(raw)
    buf.append(0)
    return bytes(buf)


def _build_dns_response(
    query: bytes,
    *,
    answers: tuple[tuple[str, int, bytes], ...] = (),
    rcode: int = 0,
    tc: bool = False,
    qr: bool = True,
    override_qid: int | None = None,
    override_qname: str | None = None,
) -> bytes:
    qid, _req_flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", query[:12])
    resp_qid = qid if override_qid is None else override_qid
    flags = (0x8000 if qr else 0x0000) | 0x0180 | (0x0200 if tc else 0) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", resp_qid, flags, qdcount, len(answers), 0, 0)
    question_part = (
        query[12:]
        if override_qname is None
        else _encode_wire_name(override_qname) + struct.pack("!HH", 16, 1)
    )
    ans_buf = bytearray()
    for owner_name, rtype, rdata in answers:
        ans_buf.extend(_encode_wire_name(owner_name))
        ans_buf.extend(struct.pack("!HHIH", rtype, 1, 60, len(rdata)))
        ans_buf.extend(rdata)
    return header + question_part + bytes(ans_buf)


def _encode_txt_rdata(*chunks: bytes) -> bytes:
    out = bytearray()
    for chunk in chunks:
        assert len(chunk) <= 255
        out.append(len(chunk))
        out.extend(chunk)
    return bytes(out)


@contextlib.contextmanager
def _run_dns_udp_server(
    responder: Callable[[bytes], bytes | None],
) -> Iterator[int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop = threading.Event()

    def _serve() -> None:
        while not stop.is_set():
            sock.settimeout(0.1)
            try:
                data, addr = sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            reply = responder(data)
            if reply is not None:
                sock.sendto(reply, addr)

    thread = threading.Thread(target=_serve, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        stop.set()
        sock.close()
        thread.join(timeout=2.0)


@contextlib.contextmanager
def _run_dns_udp_tcp_server(
    udp_responder: Callable[[bytes], bytes],
    tcp_responder: Callable[[bytes], bytes],
) -> Iterator[int]:
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    port = udp_sock.getsockname()[1]
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind(("127.0.0.1", port))
    tcp_sock.listen(8)
    stop = threading.Event()

    def _serve_udp() -> None:
        while not stop.is_set():
            udp_sock.settimeout(0.1)
            try:
                data, addr = udp_sock.recvfrom(4096)
            except TimeoutError:
                continue
            except OSError:
                break
            udp_sock.sendto(udp_responder(data), addr)

    def _serve_tcp() -> None:
        while not stop.is_set():
            tcp_sock.settimeout(0.1)
            try:
                conn, _ = tcp_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                len_hdr = conn.recv(2)
                if len(len_hdr) < 2:
                    continue
                (qlen,) = struct.unpack("!H", len_hdr)
                query = b""
                while len(query) < qlen:
                    part = conn.recv(qlen - len(query))
                    if not part:
                        break
                    query += part
                reply = tcp_responder(query)
                conn.sendall(struct.pack("!H", len(reply)) + reply)

    t_udp = threading.Thread(target=_serve_udp, daemon=True)
    t_tcp = threading.Thread(target=_serve_tcp, daemon=True)
    t_udp.start()
    t_tcp.start()
    try:
        yield port
    finally:
        stop.set()
        udp_sock.close()
        tcp_sock.close()
        t_udp.join(timeout=2.0)
        t_tcp.join(timeout=2.0)


def _create_external_tls_certs(
    tmp_path: pathlib.Path, *, hostname: str
) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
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
            "10",
            "-subj",
            "/CN=FR02 Test CA",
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
            f"/CN={hostname}",
        ],
        check=True,
        capture_output=True,
    )
    ext.write_text(
        f"subjectAltName=DNS:{hostname}\nbasicConstraints=CA:FALSE\n"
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
            "10",
            "-extfile",
            str(ext),
        ],
        check=True,
        capture_output=True,
    )
    return ca_cert, srv_cert, srv_key


@contextlib.contextmanager
def _run_https_server(
    handler_cls: type[http.server.BaseHTTPRequestHandler],
    *,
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


class _SimulatedPublicStream:
    """Delegate real local TLS/TCP I/O while reporting the mocked public peer IP."""

    def __init__(self, inner: object, fake_addr: tuple[str, int]) -> None:
        self._inner = inner
        self._fake_addr = fake_addr

    def get_extra_info(self, info: str) -> object:
        if info == "server_addr":
            return self._fake_addr
        return self._inner.get_extra_info(info)  # type: ignore[attr-defined]

    def start_tls(self, *args: object, **kwargs: object) -> _SimulatedPublicStream:
        return _SimulatedPublicStream(
            self._inner.start_tls(*args, **kwargs),  # type: ignore[attr-defined]
            self._fake_addr,
        )

    def __getattr__(self, name: str) -> object:
        return getattr(self._inner, name)


def _pin_external_domain_to_local_port(
    monkeypatch: pytest.MonkeyPatch,
    *,
    hostname: str,
    local_port: int,
    public_ip: str = "93.184.216.34",
) -> list[tuple[str, int]]:
    """Simulate public DNS pinning for `hostname` -> local HTTPS test server."""
    connect_calls: list[tuple[str, int]] = []
    real_getaddrinfo = socket.getaddrinfo
    real_super_connect_tcp = httpcore.SyncBackend.connect_tcp

    def _mock_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if isinstance(host, bytes):
            host = host.decode("ascii")
        if host == hostname:
            port_num = int(port) if port is not None else local_port
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (public_ip, port_num))]
        return real_getaddrinfo(host, port, family, type, proto, flags)

    def _redirect_pinned_connect(
        self: httpcore.SyncBackend,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options=None,
    ):
        connect_calls.append((host, port))
        if host == public_ip and port == local_port:
            stream = real_super_connect_tcp(
                self,
                host="127.0.0.1",
                port=port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )
            return _SimulatedPublicStream(stream, (public_ip, port))
        return real_super_connect_tcp(
            self,
            host=host,
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    monkeypatch.setattr(safe_transport_mod.socket, "getaddrinfo", _mock_getaddrinfo)
    monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", _redirect_pinned_connect)
    return connect_calls


class TestChallengeIssuanceAndSecrecy:
    """Verify FR-02 challenge issuance, target validation, and complete secret omission."""

    def test_issuance_location_secrecy_and_boundaries(self, caplog: pytest.LogCaptureFixture) -> None:
        caplog.set_level(logging.DEBUG)
        engine, sites, _, scans, svc = _setup_services()

        ext = sites.register_site(name="External", target_url="https://verify.example.com:8443/app", now=_T0)
        lab = sites.register_site(
            name="Local Lab", target_url="http://127.0.0.1:8080", request_local_lab=True, now=_T0
        )
        ip_ext = sites.register_site(name="Public IP", target_url="https://93.184.216.34", now=_T0)

        issued_dns = svc.issue_challenge(ext.id, method="dns_txt", now=_T0)
        assert isinstance(issued_dns, ChallengeIssuance)
        assert issued_dns.challenge.expected_location == "_cehpoint-verification.verify.example.com"
        assert issued_dns.raw_token.startswith("cehpoint-verify-")
        assert len(issued_dns.raw_token) >= 48
        assert issued_dns.raw_token not in repr(issued_dns)
        assert issued_dns.raw_token not in repr(issued_dns.challenge)

        issued_http = svc.issue_challenge(ext.id, method="file_token", now=_T0 + timedelta(seconds=1))
        assert (
            issued_http.challenge.expected_location
            == "https://verify.example.com:8443/.well-known/cehpoint-verification.txt"
        )
        assert svc.get_challenge(issued_dns.challenge.id).status == "superseded"

        # Raw token must never appear in SQLite rows, views, or logs.
        def _inspect_row(session):
            return session.get(OwnershipChallengeRecord, issued_http.challenge.id)

        db_row = run_read_tx(engine, _inspect_row)
        assert db_row is not None
        assert issued_http.raw_token not in db_row.token_hash
        assert issued_http.raw_token not in db_row.token_salt
        assert issued_http.raw_token not in caplog.text
        assert db_row.token_salt not in repr(svc.list_challenges_for_site(ext.id))
        assert db_row.token_hash not in repr(svc.list_challenges_for_site(ext.id))

        # Local lab, IP-literal DNS, and soft-deleted site rejections.
        with pytest.raises(AuthorizationPolicyError, match="Local-lab"):
            svc.issue_challenge(lab.id, method="file_token", now=_T0)
        with pytest.raises(InvalidStateTransitionError, match="domain hostname"):
            svc.issue_challenge(ip_ext.id, method="dns_txt", now=_T0)
        with pytest.raises(InvalidStateTransitionError, match="Unsupported challenge method"):
            svc.issue_challenge(ext.id, method="email", now=_T0)

        sites.soft_delete_site(ip_ext.id, now=_T0 + timedelta(seconds=2))
        with pytest.raises(InvalidStateTransitionError, match="soft-deleted"):
            svc.issue_challenge(ip_ext.id, method="file_token", now=_T0 + timedelta(seconds=3))

        # Unverified external site remains blocked from scanning.
        with pytest.raises(AuthorizationPolicyError, match="verified"):
            ScanExecutionService(scans, policy=sites.policy).trigger_and_run_scan(site_id=ext.id)

        # Plaintext http:// site registration remains allowed (e.g. for HTTP->HTTPS redirect posture),
        # and dns_txt verification works cleanly, while file_token strictly enforces https://.
        http_site = sites.register_site(
            name="Plaintext HTTP", target_url="http://http-only.example.com", now=_T0
        )
        assert http_site.scheme == "http"
        with pytest.raises(InvalidStateTransitionError, match="https://"):
            svc.issue_challenge(http_site.id, method="file_token", now=_T0)
        assert svc.list_challenges_for_site(http_site.id) == []

        dns_on_http = svc.issue_challenge(http_site.id, method="dns_txt", now=_T0)
        assert dns_on_http.challenge.expected_location == "_cehpoint-verification.http-only.example.com"

        # Even if a legacy/raw http:// file_token row exists in SQLite, verify_challenge refuses
        # to issue a cleartext HTTP proof request and fails closed with zero network calls.
        http_site_legacy = sites.register_site(
            name="Plaintext HTTP Legacy", target_url="http://http-legacy.example.com", now=_T0
        )
        http_probe_calls: list[str] = []
        raw_tok, salt, digest = generate_verification_token()
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO ownership_challenges ("
                    "site_id, method, status, target_origin_snapshot, expected_hostname_snapshot, "
                    "expected_location, token_salt, token_hash, attempt_count, max_attempts, "
                    "resolved_attempts_json, created_at, expires_at"
                    ") VALUES ("
                    ":sid, 'file_token', 'pending', 'http://http-legacy.example.com', 'http-legacy.example.com', "
                    "'http://http-legacy.example.com/.well-known/cehpoint-verification.txt', "
                    ":salt, :digest, 0, 5, '[]', '2026-12-06T12:00:00.000000Z', '2026-12-06T12:15:00.000000Z')"
                ),
                {"sid": http_site_legacy.id, "salt": salt, "digest": digest},
            )
            legacy_http_id = int(conn.execute(text("SELECT last_insert_rowid()")).scalar_one())

        svc_no_net = OwnershipVerificationService(
            svc._challenge_repo,
            site_repo=sites,
            http_fetcher=lambda *args, **kwargs: http_probe_calls.append("called"),  # type: ignore[arg-type,return-value]
        )
        http_blocked_out = svc_no_net.verify_challenge(legacy_http_id, now=_T0 + timedelta(seconds=1))
        assert http_blocked_out.verified is False
        assert http_blocked_out.error_code == "invalid_expected_location"
        assert http_probe_calls == []
        assert raw_tok not in repr(http_blocked_out)


class TestDNSTXTClientAndVerification:
    """Verify bounded RFC 1035 DNS TXT wire client (UDP, TCP fallback, CNAME, malformed guards)."""

    def test_dns_txt_udp_multipart_cname_and_tcp_fallback_verify_cleanly(self) -> None:
        _, sites, _, _, svc = _setup_services(txt_resolver=None)
        site = sites.register_site(name="DNS Site", target_url="https://dns.example.com", now=_T0)
        issued = svc.issue_challenge(site.id, method="dns_txt", now=_T0)
        raw_token = issued.raw_token
        half = len(raw_token) // 2

        # 1. Real UDP stub with unrelated TXT record, CNAME target, and split multi-chunk TXT RDATA.
        def _cname_udp(query: bytes) -> bytes:
            return _build_dns_response(
                query,
                answers=(
                    ("wrong-owner.example.com", 16, _encode_txt_rdata(raw_token.encode("ascii"))),
                    (
                        "_cehpoint-verification.dns.example.com",
                        5,
                        _encode_wire_name("verify-cname.provider.example"),
                    ),
                    ("verify-cname.provider.example", 16, _encode_txt_rdata(b"v=spf1 -all")),
                    (
                        "verify-cname.provider.example",
                        16,
                        _encode_txt_rdata(raw_token[:half].encode("ascii"), raw_token[half:].encode("ascii")),
                    ),
                ),
            )

        with _run_dns_udp_server(_cname_udp) as dns_port:
            svc_udp = OwnershipVerificationService(
                svc._challenge_repo,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", dns_port),), timeout_seconds=2.0),
            )
            outcome = svc_udp.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=5))

        assert outcome.verified is True
        assert outcome.challenge.status == "verified"
        assert outcome.site.verification_status == "verified"
        assert outcome.site.verification_method == "dns_txt"
        assert outcome.error_code is None

        # 2. Off-name TXT RR alone must NOT verify; re-verification failure preserves verified status.
        re_issue = svc.issue_challenge(site.id, method="dns_txt", now=_T0 + timedelta(seconds=10))

        def _wrong_owner_udp(query: bytes) -> bytes:
            return _build_dns_response(
                query,
                answers=(
                    ("other.example.com", 16, _encode_txt_rdata(re_issue.raw_token.encode("ascii"))),
                ),
            )

        with _run_dns_udp_server(_wrong_owner_udp) as bad_port:
            svc_bad = OwnershipVerificationService(
                svc._challenge_repo,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", bad_port),), timeout_seconds=2.0),
            )
            fail_out = svc_bad.verify_challenge(re_issue.challenge.id, now=_T0 + timedelta(seconds=11))

        assert fail_out.verified is False
        assert fail_out.error_code == "token_not_found"
        assert fail_out.site.verification_status == "verified"

        # 3. TC=1 truncated UDP falls back cleanly to TCP DNS response.
        tcp_issue = svc.issue_challenge(site.id, method="dns_txt", now=_T0 + timedelta(seconds=15))

        def _tc_udp(query: bytes) -> bytes:
            return _build_dns_response(query, tc=True)

        def _full_tcp(query: bytes) -> bytes:
            return _build_dns_response(
                query,
                answers=(
                    (
                        "_cehpoint-verification.dns.example.com",
                        16,
                        _encode_txt_rdata(tcp_issue.raw_token.encode("ascii")),
                    ),
                ),
            )

        with _run_dns_udp_tcp_server(_tc_udp, _full_tcp) as tc_port:
            svc_tc = OwnershipVerificationService(
                svc._challenge_repo,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", tc_port),), timeout_seconds=2.0),
            )
            tc_out = svc_tc.verify_challenge(tcp_issue.challenge.id, now=_T0 + timedelta(seconds=16))

        # 4. Exact-match enforcement on DNS TXT values & multi-hop CNAME + compressed owner pointer:
        # Whitespace-modified DNS TXT records must be strictly rejected.
        ws_dns = svc.issue_challenge(site.id, method="dns_txt", max_attempts=5, now=_T0 + timedelta(seconds=20))
        ws_tok = ws_dns.raw_token

        def _whitespace_dns_udp(query: bytes) -> bytes:
            return _build_dns_response(
                query,
                answers=(
                    ("_cehpoint-verification.dns.example.com", 16, _encode_txt_rdata(f" {ws_tok}".encode("ascii"))),
                    ("_cehpoint-verification.dns.example.com", 16, _encode_txt_rdata(f"{ws_tok} ".encode("ascii"))),
                    ("_cehpoint-verification.dns.example.com", 16, _encode_txt_rdata(f"  {ws_tok}  ".encode("ascii"))),
                    ("_cehpoint-verification.dns.example.com", 16, _encode_txt_rdata(f"\t{ws_tok}\t".encode("ascii"))),
                ),
            )

        with _run_dns_udp_server(_whitespace_dns_udp) as p_ws:
            svc_ws = OwnershipVerificationService(
                svc._challenge_repo,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_ws),), timeout_seconds=2.0),
            )
            ws_out = svc_ws.verify_challenge(ws_dns.challenge.id, now=_T0 + timedelta(seconds=21))
        assert ws_out.verified is False
        assert ws_out.error_code == "token_not_found"

        # Multi-hop CNAME chain (2 hops) + compressed TXT owner pointer (0xC0 0x0C) verifies cleanly.
        def _multihop_cname_udp(query: bytes) -> bytes:
            qid, *_ = struct.unpack("!HHHHHH", query[:12])
            q_sec = query[12:]
            hdr = struct.pack("!HHHHHH", qid, 0x8180, 1, 3, 0, 0)
            c1_rdata = _encode_wire_name("hop1.cdn.example")
            c2_rdata = _encode_wire_name("hop2.cdn.example")
            txt_rdata = _encode_txt_rdata(ws_tok.encode("ascii"))
            # RR1 uses compression pointer 0xC0 0x0C pointing back to question QNAME!
            rr1 = struct.pack("!HHHIH", 0xC00C, 5, 1, 60, len(c1_rdata)) + c1_rdata
            rr2 = _encode_wire_name("hop1.cdn.example") + struct.pack("!HHIH", 5, 1, 60, len(c2_rdata)) + c2_rdata
            rr3 = _encode_wire_name("hop2.cdn.example") + struct.pack("!HHIH", 16, 1, 60, len(txt_rdata)) + txt_rdata
            return hdr + q_sec + rr1 + rr2 + rr3

        with _run_dns_udp_server(_multihop_cname_udp) as p_mc:
            svc_mc = OwnershipVerificationService(
                svc._challenge_repo,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_mc),), timeout_seconds=2.0),
            )
            mc_out = svc_mc.verify_challenge(ws_dns.challenge.id, now=_T0 + timedelta(seconds=22))
        assert mc_out.verified is True
        assert mc_out.challenge.status == "verified"

        assert tc_out.verified is True
        assert tc_out.challenge.status == "verified"

    def test_dns_error_mapping_nxdomain_servfail_timeout_and_malformed_packets(
        self, tmp_path: pathlib.Path
    ) -> None:
        _, sites, challenges, _, svc = _setup_services()
        site = sites.register_site(name="DNS Err", target_url="https://dnserr.example.com", now=_T0)
        ch = svc.issue_challenge(site.id, method="dns_txt", max_attempts=10, now=_T0)

        # NXDOMAIN
        with _run_dns_udp_server(lambda q: _build_dns_response(q, rcode=3)) as p_nx:
            s_nx = OwnershipVerificationService(
                challenges,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_nx),), timeout_seconds=1.0),
            )
            res = s_nx.verify_challenge(ch.challenge.id, now=_T0 + timedelta(seconds=1))
            assert res.verified is False
            assert res.error_code == "dns_nxdomain"

        # SERVFAIL
        with _run_dns_udp_server(lambda q: _build_dns_response(q, rcode=2)) as p_sf:
            s_sf = OwnershipVerificationService(
                challenges,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_sf),), timeout_seconds=1.0),
            )
            res = s_sf.verify_challenge(ch.challenge.id, now=_T0 + timedelta(seconds=2))
            assert res.error_code == "dns_servfail"

        # Timeout (silent server)
        with _run_dns_udp_server(lambda _q: None) as p_to:
            s_to = OwnershipVerificationService(
                challenges,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_to),), timeout_seconds=0.15),
            )
            res = s_to.verify_challenge(ch.challenge.id, now=_T0 + timedelta(seconds=3))
            assert res.error_code == "dns_timeout"

        # Cyclic compression pointer packet in answer section -> sanitized dns_lookup_error (no infinite loop)
        def _cyclic_pointer_reply(query: bytes) -> bytes:
            qid, *_ = struct.unpack("!HHHHHH", query[:12])
            hdr = struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0)
            q_sec = query[12:]
            # Answer owner pointer points directly to itself at offset len(hdr) + len(q_sec)
            ptr_offset = len(hdr) + len(q_sec)
            ptr = 0xC000 | ptr_offset
            return hdr + q_sec + struct.pack("!HHHIH", ptr, 16, 1, 60, 0)

        with _run_dns_udp_server(_cyclic_pointer_reply) as p_cyc:
            s_cyc = OwnershipVerificationService(
                challenges,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_cyc),), timeout_seconds=1.0),
            )
            res = s_cyc.verify_challenge(ch.challenge.id, now=_T0 + timedelta(seconds=4))
            assert res.error_code == "dns_lookup_error"

        # Invalid resolv.conf config maps safely
        empty_resolv = tmp_path / "empty_resolv.conf"
        empty_resolv.write_text("# no nameservers\n", encoding="utf-8")
        with pytest.raises(DNSLookupError) as err:
            query_dns_txt_records(
                "_cehpoint-verification.dnserr.example.com",
                resolv_conf_path=str(empty_resolv),
            )
        assert err.value.error_code == "dns_config_error"

    def test_dns_wire_rejects_wrong_qid_qr0_question_mismatch_malformed_tcp_and_bounds(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        qname = "_cehpoint-verification.dnswire.example.com"

        # 1. Wrong transaction ID (QID mismatch) is ignored until timeout.
        with _run_dns_udp_server(
            lambda q: _build_dns_response(q, override_qid=(struct.unpack("!H", q[:2])[0] ^ 1))
        ) as p_qid:
            with pytest.raises(DNSLookupError) as exc_qid:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_qid),), timeout_seconds=0.15),
                )
            assert exc_qid.value.error_code == "dns_timeout"

        # 2. QR=0 (query packet posing as reply) fails cleanly.
        with _run_dns_udp_server(lambda q: _build_dns_response(q, qr=False)) as p_qr:
            with pytest.raises(DNSLookupError) as exc_qr:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_qr),), timeout_seconds=1.0),
                )
            assert exc_qr.value.error_code == "dns_lookup_error"

        # 3. Question-section mismatch fails cleanly even if answer matches token.
        with _run_dns_udp_server(
            lambda q: _build_dns_response(
                q,
                override_qname="_cehpoint-verification.other.example.com",
                answers=((qname, 16, _encode_txt_rdata(b"cehpoint-verify-ABCDEFGHIJKLMNOPQRSTUVWXYZ")),),
            )
        ) as p_qm:
            with pytest.raises(DNSLookupError) as exc_qm:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_qm),), timeout_seconds=1.0),
                )
            assert exc_qm.value.error_code == "dns_lookup_error"

        # 4. Malformed TCP length (<12) after TC=1 fails cleanly with dns_lookup_error.
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("127.0.0.1", 0))
        port = udp_sock.getsockname()[1]
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_sock.bind(("127.0.0.1", port))
        tcp_sock.listen(4)
        stop = threading.Event()

        def _udp_tc() -> None:
            while not stop.is_set():
                udp_sock.settimeout(0.1)
                try:
                    data, addr = udp_sock.recvfrom(4096)
                except TimeoutError:
                    continue
                except OSError:
                    break
                udp_sock.sendto(_build_dns_response(data, tc=True), addr)

        def _tcp_bad_len() -> None:
            while not stop.is_set():
                tcp_sock.settimeout(0.1)
                try:
                    conn, _ = tcp_sock.accept()
                except TimeoutError:
                    continue
                except OSError:
                    break
                with conn:
                    conn.recv(1024)
                    # Declare length=4 (<12 byte DNS header)
                    conn.sendall(struct.pack("!H", 4) + b"ABCD")

        t1 = threading.Thread(target=_udp_tc, daemon=True)
        t2 = threading.Thread(target=_tcp_bad_len, daemon=True)
        t1.start()
        t2.start()
        try:
            with pytest.raises(DNSLookupError) as exc_tcp:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", port),), timeout_seconds=1.0),
                )
            assert exc_tcp.value.error_code == "dns_lookup_error"
        finally:
            stop.set()
            udp_sock.close()
            tcp_sock.close()
            t1.join(timeout=2.0)
            t2.join(timeout=2.0)

        # 5. Parser skips decoding additional TXT RDATA once max_records is reached.
        decode_calls = 0
        real_decode = ov_mod._decode_txt_rdata

        def _spy_decode(rdata: bytes, *, max_record_chars: int):
            nonlocal decode_calls
            decode_calls += 1
            return real_decode(rdata, max_record_chars=max_record_chars)

        monkeypatch.setattr(ov_mod, "_decode_txt_rdata", _spy_decode)
        fake_query = ov_mod._build_dns_txt_query(qname, qid=1234)
        packet = _build_dns_response(
            fake_query,
            answers=(
                (qname, 16, _encode_txt_rdata(b"txt-1")),
                (qname, 16, _encode_txt_rdata(b"txt-2")),
                # Extra records beyond max_records=2 (including malformed length) must not be decoded.
                (qname, 16, b"\xffbad-truncated-segment"),
                (qname, 16, _encode_txt_rdata(b"txt-4")),
            ),
        )
        parsed = ov_mod._parse_dns_txt_response(
            packet, expected_qid=1234, expected_qname=qname, max_records=2, max_record_chars=128
        )
        assert parsed == ("txt-1", "txt-2")
        assert decode_calls == 2
        monkeypatch.undo()

        # 6. Injected txt_resolver also enforces max_records, max_record_chars, and NUL filtering.
        _, sites, challenges, _, _ = _setup_services()
        site = sites.register_site(name="BoundsDI", target_url="https://boundsdi.example.com", now=_T0)
        inj_svc_setup = OwnershipVerificationService(challenges, site_repo=sites)
        issued = inj_svc_setup.issue_challenge(site.id, method="dns_txt", now=_T0)
        valid_tok = issued.raw_token

        bounded_svc = OwnershipVerificationService(
            challenges,
            site_repo=sites,
            dns_config=DNSResolverConfig(max_records=2, max_record_chars=80),
            txt_resolver=lambda _q: [  # type: ignore[arg-type,return-value]
                123,  # non-str filtered
                f"{valid_tok}\x00",  # NUL filtered
                "x" * 81,  # over max_record_chars filtered
                "valid-1",
                "valid-2",
                valid_tok,  # beyond max_records=2 -> must not match
            ],
        )
        bounded_out = bounded_svc.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=1))
        assert bounded_out.verified is False
        assert bounded_out.error_code == "token_not_found"

    def test_dns_parser_malformed_packets_pointers_oversize_limits_and_sender_spoof_guard(
        self,
    ) -> None:
        qname = "_cehpoint-verification.hardening.example.com"

        # 1. Malformed packets (<12B header, unsupported label tag 0x80, non-zero opcode,
        # truncated RR RDATA, truncated TXT segment length, oversized TXT exceeding max_record_chars).
        with _run_dns_udp_server(lambda _q: b"\x00" * 6) as p_short:
            with pytest.raises(DNSLookupError) as exc_short:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_short),), timeout_seconds=1.0),
                )
            assert exc_short.value.error_code == "dns_lookup_error"

        fake_q = ov_mod._build_dns_txt_query(qname, qid=777)
        # Non-zero opcode (bits 14..11 != 0)
        bad_opcode = struct.pack("!HHHHHH", 777, 0x8800, 1, 0, 0, 0) + fake_q[12:]
        with pytest.raises(DNSLookupError, match="opcode"):
            ov_mod._parse_dns_txt_response(
                bad_opcode, expected_qid=777, expected_qname=qname, max_records=10, max_record_chars=128
            )
        # Unsupported DNS label type tag (0x80)
        bad_label_tag = struct.pack("!HHHHHH", 777, 0x8180, 1, 1, 0, 0) + fake_q[12:] + b"\x80abc"
        with pytest.raises(DNSLookupError) as exc_tag:
            ov_mod._parse_dns_txt_response(
                bad_label_tag, expected_qid=777, expected_qname=qname, max_records=10, max_record_chars=128
            )
        assert exc_tag.value.error_code == "dns_lookup_error"
        # Out-of-bounds compression pointer (0xC0 0xFF)
        oob_ptr = struct.pack("!HHHHHH", 777, 0x8180, 1, 1, 0, 0) + fake_q[12:] + b"\xc0\xff"
        with pytest.raises(DNSLookupError) as exc_oob:
            ov_mod._parse_dns_txt_response(
                oob_ptr, expected_qid=777, expected_qname=qname, max_records=10, max_record_chars=128
            )
        assert exc_oob.value.error_code == "dns_lookup_error"
        # Overlong pointer chain exceeding _DNS_MAX_POINTER_JUMPS (32)
        chain_pkt = bytearray(struct.pack("!HHHHHH", 777, 0x8180, 1, 1, 0, 0) + fake_q[12:])
        start_chain = len(chain_pkt)
        for i in range(35):
            next_pos = start_chain + (i + 1) * 2
            chain_pkt.extend(struct.pack("!H", 0xC000 | next_pos))
        chain_pkt.extend(b"\x00" + struct.pack("!HHIH", 16, 1, 60, 0))
        with pytest.raises(DNSLookupError) as exc_jumps:
            ov_mod._parse_dns_txt_response(
                bytes(chain_pkt),
                expected_qid=777,
                expected_qname=qname,
                max_records=10,
                max_record_chars=128,
            )
        assert exc_jumps.value.error_code == "dns_lookup_error"
        # Truncated TXT segment length (seg_len=50 inside 5-byte RDATA)
        trunc_txt = (
            struct.pack("!HHHHHH", 777, 0x8180, 1, 1, 0, 0)
            + fake_q[12:]
            + struct.pack("!HHHIH", 0xC00C, 16, 1, 60, 5)
            + b"\x32abcd"
        )
        with pytest.raises(DNSLookupError) as exc_seg:
            ov_mod._parse_dns_txt_response(
                trunc_txt, expected_qid=777, expected_qname=qname, max_records=10, max_record_chars=128
            )
        assert exc_seg.value.error_code == "dns_lookup_error"
        # Record exceeding max_record_chars is safely ignored/filtered on wire
        overlong_txt = _build_dns_response(
            fake_q,
            answers=((qname, 16, _encode_txt_rdata(b"a" * 100)),),
        )
        assert (
            ov_mod._parse_dns_txt_response(
                overlong_txt,
                expected_qid=777,
                expected_qname=qname,
                max_records=10,
                max_record_chars=64,
            )
            == ()
        )

        # 2. UDP response spoofing from wrong source port is ignored cleanly.
        attacker_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        attacker_sock.bind(("127.0.0.1", 0))
        real_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        real_sock.bind(("127.0.0.1", 0))
        real_port = real_sock.getsockname()[1]
        stop_spoof = threading.Event()
        valid_reply_token = "cehpoint-verify-AUTHENTIC_SERVER_REPLY_123456"
        spoofed_token = "cehpoint-verify-SPOOFED_ATTACKER_REPLY_123456"

        def _serve_with_spoof() -> None:
            real_sock.settimeout(2.0)
            try:
                data, client_addr = real_sock.recvfrom(4096)
            except OSError:
                return
            # First, attacker socket sends a spoofed reply with matching QID from wrong UDP port!
            spoof_pkt = _build_dns_response(
                data, answers=((qname, 16, _encode_txt_rdata(spoofed_token.encode("ascii"))),)
            )
            attacker_sock.sendto(spoof_pkt, client_addr)
            time.sleep(0.02)
            # Then legitimate server responds from expected port.
            if not stop_spoof.is_set():
                real_pkt = _build_dns_response(
                    data,
                    answers=((qname, 16, _encode_txt_rdata(valid_reply_token.encode("ascii"))),),
                )
                real_sock.sendto(real_pkt, client_addr)

        th = threading.Thread(target=_serve_with_spoof, daemon=True)
        th.start()
        try:
            records = query_dns_txt_records(
                qname,
                config=DNSResolverConfig(nameservers=(("127.0.0.1", real_port),), timeout_seconds=1.5),
            )
            assert records == (valid_reply_token,)
        finally:
            stop_spoof.set()
            real_sock.close()
            attacker_sock.close()
            th.join(timeout=2.0)

    def test_dns_tcp_fallback_rejects_tc1_truncated_response(self) -> None:
        _, sites, challenges, _, svc = _setup_services()
        site = sites.register_site(name="TCP TC1", target_url="https://tcfail.example.com", now=_T0)
        issued = svc.issue_challenge(site.id, method="dns_txt", now=_T0)
        qname = "_cehpoint-verification.tcfail.example.com"

        def _tc1_with_valid_token(query: bytes) -> bytes:
            return _build_dns_response(
                query,
                tc=True,
                answers=(
                    (qname, 16, _encode_txt_rdata(issued.raw_token.encode("ascii"))),
                ),
            )

        with _run_dns_udp_tcp_server(_tc1_with_valid_token, _tc1_with_valid_token) as p_tc1:
            with pytest.raises(DNSLookupError) as exc_tc:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_tc1),), timeout_seconds=1.5),
                )
            assert exc_tc.value.error_code == "dns_lookup_error"

            svc_tc = OwnershipVerificationService(
                challenges,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", p_tc1),), timeout_seconds=1.5),
            )
            out = svc_tc.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=1))
            assert out.verified is False
            assert out.error_code == "dns_lookup_error"
            assert out.site.verification_status == "unverified"

    def test_dns_wire_rejects_zero_or_multiple_questions(self) -> None:
        qname = "_cehpoint-verification.qdcount.example.com"
        token_rdata = _encode_txt_rdata(b"cehpoint-verify-ABCDEFGHIJKLMNOPQRSTUVWXYZ")

        def _make_custom_qd_reply(
            query: bytes,
            *,
            questions: tuple[tuple[str, int, int], ...],
        ) -> bytes:
            qid, _req_flags, _, _, _, _ = struct.unpack("!HHHHHH", query[:12])
            hdr = struct.pack("!HHHHHH", qid, 0x8180, len(questions), 1, 0, 0)
            q_buf = bytearray()
            for q_host, q_type, q_class in questions:
                q_buf.extend(_encode_wire_name(q_host))
                q_buf.extend(struct.pack("!HH", q_type, q_class))
            ans = _encode_wire_name(qname) + struct.pack("!HHIH", 16, 1, 60, len(token_rdata)) + token_rdata
            return hdr + bytes(q_buf) + ans

        # 1. qdcount=0 rejected even when a matching TXT answer RR is present.
        with _run_dns_udp_server(lambda q: _make_custom_qd_reply(q, questions=())) as p_qd0:
            with pytest.raises(DNSLookupError) as exc_qd0:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_qd0),), timeout_seconds=1.0),
                )
            assert exc_qd0.value.error_code == "dns_lookup_error"

        # 2. qdcount=2 (identical duplicate questions) rejected.
        with _run_dns_udp_server(
            lambda q: _make_custom_qd_reply(q, questions=((qname, 16, 1), (qname, 16, 1)))
        ) as p_qd2:
            with pytest.raises(DNSLookupError) as exc_qd2:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(nameservers=(("127.0.0.1", p_qd2),), timeout_seconds=1.0),
                )
            assert exc_qd2.value.error_code == "dns_lookup_error"

        # 3. Valid first question followed by mismatched second question rejected.
        with _run_dns_udp_server(
            lambda q: _make_custom_qd_reply(
                q,
                questions=(
                    (qname, 16, 1),
                    ("_cehpoint-verification.attacker.example.com", 16, 1),
                ),
            )
        ) as p_qd2_mismatch:
            with pytest.raises(DNSLookupError) as exc_qd2_mm:
                query_dns_txt_records(
                    qname,
                    config=DNSResolverConfig(
                        nameservers=(("127.0.0.1", p_qd2_mismatch),), timeout_seconds=1.0
                    ),
                )
            assert exc_qd2_mm.value.error_code == "dns_lookup_error"


class TestHTTPFileTokenAndRedirectGuards:
    """Verify `.well-known/cehpoint-verification.txt` verification via safe_request with max_redirects=0."""

    def test_file_token_https_end_to_end_content_type_body_and_redirect_blocking(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hostname = "verify.example.com"
        ca_cert, srv_cert, srv_key = _create_external_tls_certs(tmp_path, hostname=hostname)

        response_mode: dict[str, object] = {
            "status": 200,
            "content_type": "text/plain; charset=utf-8",
            "body": b"",
            "location": None,
        }
        requested_paths: list[str] = []

        class WellKnownHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                requested_paths.append(self.path)
                status = int(response_mode["status"])  # type: ignore[arg-type]
                self.send_response(status)
                ct = response_mode["content_type"]
                if ct is not None:
                    self.send_header("Content-Type", str(ct))
                loc = response_mode["location"]
                if loc is not None:
                    self.send_header("Location", str(loc))
                body = response_mode["body"]
                assert isinstance(body, bytes)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                return

        with _run_https_server(WellKnownHandler, cert_file=srv_cert, key_file=srv_key) as port:
            connect_calls = _pin_external_domain_to_local_port(
                monkeypatch, hostname=hostname, local_port=port
            )
            base_cfg = TransportConfig(ca_file=str(ca_cert), max_redirects=5, max_raw_bytes=1_000_000)
            verify_cfg = build_verification_transport_config(base_cfg)
            assert verify_cfg.max_redirects == 0
            assert verify_cfg.max_raw_bytes == 8192
            assert verify_cfg.max_decoded_bytes == 8192

            _, sites, challenges, scans, svc = _setup_services(transport_config=base_cfg)
            site = sites.register_site(
                name="HTTPS File Site",
                target_url=f"https://{hostname}:{port}/dashboard",
                now=_T0,
            )
            ch = svc.issue_challenge(site.id, method="file_token", max_attempts=10, now=_T0)
            raw_token = ch.raw_token

            # 1. All redirects (same-origin, external, loopback, RFC1918, cloud metadata) are blocked (max_redirects=0).
            unconnected_targets: list[str] = [
                f"https://{hostname}:{port}/other.txt",
                "https://evil.example.org/.well-known/cehpoint-verification.txt",
                "http://127.0.0.1/latest",
                "http://10.0.0.1/secret",
                "http://169.254.169.254/latest/meta-data/",
            ]
            # Verify safe_request stops at 302 (max_redirects=0) without opening any socket to redirect targets.
            for idx, redir in enumerate(unconnected_targets, start=1):
                calls_before = len(requested_paths)
                response_mode.update({"status": 302, "content_type": "text/plain", "body": b"", "location": redir})
                out = svc.verify_challenge(ch.challenge.id, now=_T0 + timedelta(seconds=idx))
                assert out.verified is False
                assert out.error_code == "http_redirect_blocked"
                assert out.site.verification_status == "unverified"
                assert len(requested_paths) == calls_before + 1

            # 2. Reject HTTP 404, HTML/JSON/empty/missing Content-Type (even with exact token!),
            # whitespace-altered tokens, substring match, NUL bytes, invalid UTF-8, >64 lines,
            # blank-only, and oversized bodies.
            response_mode["location"] = None
            bad_cases: list[tuple[int, str | None, bytes, str]] = [
                (404, "text/plain", raw_token.encode("ascii"), "http_unexpected_status"),
                (200, "text/html; charset=utf-8", raw_token.encode("ascii"), "http_invalid_content_type"),
                (200, "application/json", raw_token.encode("ascii"), "http_invalid_content_type"),
                (200, "", raw_token.encode("ascii"), "http_invalid_content_type"),
                (200, None, raw_token.encode("ascii"), "http_invalid_content_type"),
                (200, None, f"<!doctype html><html><body>{raw_token}</body></html>\n".encode("ascii"), "http_invalid_content_type"),
                (200, "text/plain", f"  {raw_token}  \n".encode("ascii"), "token_not_found"),
                (200, "text/plain", f" {raw_token}\n".encode("ascii"), "token_not_found"),
                (200, "text/plain", f"{raw_token} \n".encode("ascii"), "token_not_found"),
                (200, "text/plain", f"\t{raw_token}\t\n".encode("ascii"), "token_not_found"),
                (200, "text/plain", f"{raw_token}\r".encode("ascii"), "token_not_found"),
                (200, "text/plain", f"# header\r\n{raw_token}\r".encode("ascii"), "token_not_found"),
                (200, "text/plain", f"{raw_token}\r\r\n".encode("ascii"), "token_not_found"),
                (200, "text/plain", f"token={raw_token}\n".encode("ascii"), "token_not_found"),
                (200, "text/plain", raw_token.encode("ascii") + b"\x00", "http_invalid_body"),
                (200, "text/plain", b"\xff\xfe\xfd", "http_invalid_body"),
                (
                    200,
                    "text/plain",
                    ("\n".join(["filler-line"] * 65 + [raw_token])).encode("ascii"),
                    "http_invalid_body",
                ),
                (200, "text/plain", b"\r\n\n", "http_invalid_body"),
                (200, "text/plain", b"   \n", "token_not_found"),
                (200, "text/plain", b"A" * 9000, "http_size_limit"),
            ]
            ch2 = svc.issue_challenge(site.id, method="file_token", max_attempts=25, now=_T0 + timedelta(seconds=20))
            for idx, (st, ct, body_bytes, expected_err) in enumerate(bad_cases, start=1):
                response_mode.update({"status": st, "content_type": ct, "body": body_bytes})
                out = svc.verify_challenge(ch2.challenge.id, now=_T0 + timedelta(seconds=20 + idx))
                assert out.verified is False
                assert out.error_code == expected_err
                assert out.site.verification_status == "unverified"

            # 3. Exact CRLF and exact LF lines verify cleanly and unlock ScanExecutionService.
            response_mode.update(
                {
                    "status": 200,
                    "content_type": "text/plain; charset=utf-8",
                    "body": f"# verification proof\r\n{ch2.raw_token}\r\n".encode("ascii"),
                    "location": None,
                }
            )
            ok_out = svc.verify_challenge(ch2.challenge.id, now=_T0 + timedelta(seconds=50))
            assert ok_out.verified is True
            assert ok_out.challenge.status == "verified"
            assert ok_out.site.verification_status == "verified"
            assert ok_out.site.verification_method == "file_token"
            assert all(p == "/.well-known/cehpoint-verification.txt" for p in requested_paths)

            # LF line ending also verifies cleanly.
            ch3 = svc.issue_challenge(site.id, method="file_token", now=_T0 + timedelta(seconds=60))
            response_mode.update(
                {
                    "status": 200,
                    "content_type": "text/plain",
                    "body": f"# lf proof\n{ch3.raw_token}\n".encode("ascii"),
                    "location": None,
                }
            )
            lf_out = svc.verify_challenge(ch3.challenge.id, now=_T0 + timedelta(seconds=61))
            assert lf_out.verified is True
            assert lf_out.challenge.status == "verified"

            # Confirm ScanRepository now authorizes the FR-02 verified site!
            scan_view = scans.enqueue_scan(site_id=site.id, requested_checks=("security_headers",))
            assert scan_view.verification_status_snapshot == "verified"
            assert connect_calls
            assert all(h == "93.184.216.34" and p == port for h, p in connect_calls)

        monkeypatch.undo()
        assert expected_verification_location(
            target_origin=f"https://{hostname}:{port}",
            hostname=hostname,
            method="file_token",
        ).endswith(":%d/.well-known/cehpoint-verification.txt" % port)

    def test_file_token_ssrf_mixed_dns_tls_mismatch_and_timeout(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        hostname = "ssrf-guard.example.com"
        _, sites, _, _, _ = _setup_services()
        site = sites.register_site(name="SSRF Guard", target_url=f"https://{hostname}", now=_T0)

        # 1. Direct SSRF DNS validation failures (loopback, metadata, RFC1918, mixed safe+unsafe):
        # verify zero socket/connect calls ever happen.
        socket_connects: list[object] = []
        httpcore_connects: list[tuple[str, int]] = []
        real_socket_connect = socket.socket.connect
        real_httpcore_connect = httpcore.SyncBackend.connect_tcp

        def _spy_socket_connect(sock, addr):
            socket_connects.append(addr)
            return real_socket_connect(sock, addr)

        def _spy_httpcore_connect(self, host, port, **kwargs):
            httpcore_connects.append((host, port))
            return real_httpcore_connect(self, host, port, **kwargs)

        monkeypatch.setattr(socket.socket, "connect", _spy_socket_connect)
        monkeypatch.setattr(httpcore.SyncBackend, "connect_tcp", _spy_httpcore_connect)

        dns_answers: list[tuple[str, ...]] = [
            ("127.0.0.1",),
            ("169.254.169.254",),
            ("10.0.0.1",),
            ("93.184.216.34", "127.0.0.1"),
            ("93.184.216.34", "169.254.169.254"),
        ]
        current_ips: list[str] = []

        def _mock_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            assert host == hostname
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port or 443)))
                for ip in current_ips
            ]

        monkeypatch.setattr(safe_transport_mod.socket, "getaddrinfo", _mock_getaddrinfo)
        svc = OwnershipVerificationService(
            OwnershipChallengeRepository(sites._engine, sites.policy),
            site_repo=sites,
        )
        ch = svc.issue_challenge(site.id, method="file_token", max_attempts=10, now=_T0)
        for idx, ips in enumerate(dns_answers, start=1):
            current_ips[:] = list(ips)
            out = svc.verify_challenge(ch.challenge.id, now=_T0 + timedelta(seconds=idx))
            assert out.verified is False
            assert out.error_code == "http_dns_error"
            assert out.site.verification_status == "unverified"
        assert socket_connects == []
        assert httpcore_connects == []
        monkeypatch.undo()

        # 2. TLS hostname mismatch and read timeout against real pinned local HTTPS servers.
        (tmp_path / "wrong").mkdir()
        ca_cert, wrong_srv_cert, wrong_srv_key = _create_external_tls_certs(
            tmp_path / "wrong", hostname="wrong-host.example.com"
        )
        (tmp_path / "good").mkdir()
        good_ca_cert, good_srv_cert, good_srv_key = _create_external_tls_certs(
            tmp_path / "good", hostname=hostname
        )
        release_stall = threading.Event()
        mode = {"stall": False}

        class TLSAndTimeoutHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if mode["stall"]:
                    release_stall.wait(timeout=1.5)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *args: object) -> None:
                return

        # 2a. Certificate SAN/CN mismatch fails closed as http_transport_error.
        with _run_https_server(TLSAndTimeoutHandler, cert_file=wrong_srv_cert, key_file=wrong_srv_key) as p_bad:
            _pin_external_domain_to_local_port(monkeypatch, hostname=hostname, local_port=p_bad)
            s_bad_site = sites.register_site(
                name="Wrong TLS", target_url=f"https://{hostname}:{p_bad}", now=_T0
            )
            svc_bad = OwnershipVerificationService(
                OwnershipChallengeRepository(sites._engine, sites.policy),
                site_repo=sites,
                transport_config=TransportConfig(ca_file=str(ca_cert), connect_timeout=1.0, read_timeout=1.0),
            )
            ch_bad = svc_bad.issue_challenge(s_bad_site.id, method="file_token", now=_T0)
            out_bad = svc_bad.verify_challenge(ch_bad.challenge.id, now=_T0 + timedelta(seconds=1))
            assert out_bad.verified is False
            assert out_bad.error_code == "http_transport_error"
            assert out_bad.site.verification_status == "unverified"
        monkeypatch.undo()

        # 2b. Stalled server triggers http_timeout cleanly.
        with _run_https_server(TLSAndTimeoutHandler, cert_file=good_srv_cert, key_file=good_srv_key) as p_to:
            _pin_external_domain_to_local_port(monkeypatch, hostname=hostname, local_port=p_to)
            mode["stall"] = True
            s_to_site = sites.register_site(
                name="Timeout TLS", target_url=f"https://{hostname}:{p_to}", now=_T0
            )
            svc_to = OwnershipVerificationService(
                OwnershipChallengeRepository(sites._engine, sites.policy),
                site_repo=sites,
                transport_config=TransportConfig(
                    ca_file=str(good_ca_cert), connect_timeout=1.0, read_timeout=0.1
                ),
            )
            ch_to = svc_to.issue_challenge(s_to_site.id, method="file_token", now=_T0)
            try:
                out_to = svc_to.verify_challenge(ch_to.challenge.id, now=_T0 + timedelta(seconds=1))
            finally:
                release_stall.set()
            assert out_to.verified is False
            assert out_to.error_code == "http_timeout"
            assert out_to.site.verification_status == "unverified"
        monkeypatch.undo()


class TestExpiryExhaustionDriftAndConcurrency:
    """Verify expiry/exhaustion/tamper zero-network guards and concurrent verify_challenge safety."""

    def test_expired_tampered_local_lab_drift_and_unexpected_probe_exception_handling(
        self,
    ) -> None:
        network_calls: list[str] = []

        def _fail_if_called(qname: str) -> tuple[str, ...]:
            network_calls.append(qname)
            raise AssertionError("Network must not be called for expired, drifted, or tampered challenges.")

        engine, sites, challenges, _, svc = _setup_services(txt_resolver=_fail_if_called)
        site = sites.register_site(name="ExpiredGuard", target_url="https://expguard.example.com", now=_T0)
        issued = svc.issue_challenge(site.id, method="dns_txt", ttl_seconds=60, now=_T0)

        out = svc.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=60))
        assert out.verified is False
        assert out.challenge.status == "expired"
        assert out.error_code == "challenge_expired"
        assert network_calls == []

        # Replaying a terminal challenge raises InvalidStateTransitionError without touching network.
        with pytest.raises(InvalidStateTransitionError):
            svc.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=61))
        assert network_calls == []

        # 1. Local-lab drift: mutating site.is_local_lab=1 in SQLite causes claim_attempt()
        # to supersede the challenge with zero network calls.
        drift_site = sites.register_site(name="LabDrift", target_url="https://labdrift.example.com", now=_T0)
        issued_drift = svc.issue_challenge(drift_site.id, method="dns_txt", ttl_seconds=60, now=_T0)
        with engine.begin() as conn:  # type: ignore[union-attr]
            conn.execute(
                text("UPDATE sites SET is_local_lab = 1 WHERE id = :sid"),
                {"sid": drift_site.id},
            )
        drift_out = svc.verify_challenge(issued_drift.challenge.id, now=_T0 + timedelta(seconds=5))
        assert drift_out.verified is False
        assert drift_out.challenge.status == "superseded"
        assert drift_out.error_code == "site_target_changed"
        assert network_calls == []

        # 2. Tampered expected_location directly inserted in SQLite is caught by verify_challenge()
        # with error_code='invalid_expected_location' and zero network calls.
        tamper_site = sites.register_site(name="TamperLoc", target_url="https://tamper.example.com", now=_T0)
        _, salt_t, digest_t = generate_verification_token()
        with engine.begin() as conn:  # type: ignore[union-attr]
            conn.execute(
                text(
                    "INSERT INTO ownership_challenges ("
                    "site_id, method, status, target_origin_snapshot, expected_hostname_snapshot, "
                    "expected_location, token_salt, token_hash, attempt_count, max_attempts, "
                    "resolved_attempts_json, created_at, expires_at"
                    ") VALUES ("
                    ":sid, 'file_token', 'pending', 'https://tamper.example.com', 'tamper.example.com', "
                    "'https://169.254.169.254/latest/meta-data/', :salt, :digest, 0, 5, '[]', "
                    "'2026-12-06T12:00:00.000000Z', '2026-12-06T12:15:00.000000Z')"
                ),
                {"sid": tamper_site.id, "salt": salt_t, "digest": digest_t},
            )
            tamper_ch_id = int(conn.execute(text("SELECT last_insert_rowid()")).scalar_one())

        svc_http_fail = OwnershipVerificationService(
            challenges,
            site_repo=sites,
            http_fetcher=lambda *args, **kwargs: network_calls.append("http"),  # type: ignore[arg-type,return-value]
        )
        tamper_out = svc_http_fail.verify_challenge(tamper_ch_id, now=_T0 + timedelta(seconds=5))
        assert tamper_out.verified is False
        assert tamper_out.error_code == "invalid_expected_location"
        assert tamper_out.challenge.attempt_count == 1
        assert network_calls == []

        # 3. Unexpected probe exceptions resolve the claimed attempt cleanly (no stranded attempt)
        # without leaking raw exception details, and transition cleanly to exhausted at max_attempts.
        def _boom_resolver(_q: str) -> tuple[str, ...]:
            raise RuntimeError("SECRET_INTERNAL_TRACEBACK_INFO")

        boom_site = sites.register_site(name="BoomSite", target_url="https://boom.example.com", now=_T0)
        boom_svc = OwnershipVerificationService(challenges, site_repo=sites, txt_resolver=_boom_resolver)
        boom_ch = boom_svc.issue_challenge(boom_site.id, method="dns_txt", max_attempts=2, now=_T0)
        b1 = boom_svc.verify_challenge(boom_ch.challenge.id, now=_T0 + timedelta(seconds=1))
        assert b1.verified is False
        assert b1.challenge.status == "pending"
        assert b1.error_code == "verification_probe_error"
        assert "SECRET_INTERNAL_TRACEBACK_INFO" not in repr(b1)
        b2 = boom_svc.verify_challenge(boom_ch.challenge.id, now=_T0 + timedelta(seconds=2))
        assert b2.verified is False
        assert b2.challenge.status == "exhausted"
        assert b2.error_code == "verification_probe_error"
        row_boom = run_read_tx(engine, lambda s: s.get(OwnershipChallengeRecord, boom_ch.challenge.id))  # type: ignore[arg-type]
        assert row_boom is not None and row_boom.resolved_attempts_json == "[1,2]"

        # Exhaustion after max_attempts=2 preserves an already-verified site and rejects further verify calls.
        s_re = sites.register_site(name="ReverSite", target_url="https://rever.example.com", now=_T0)
        ok_svc = OwnershipVerificationService(
            challenges,
            site_repo=sites,
            txt_resolver=lambda _q: (ok_issuance.raw_token,),
        )
        ok_issuance = ok_svc.issue_challenge(s_re.id, method="dns_txt", now=_T0)
        ok_out = ok_svc.verify_challenge(ok_issuance.challenge.id, now=_T0 + timedelta(seconds=1))
        assert ok_out.verified is True

        fail_svc = OwnershipVerificationService(
            challenges,
            site_repo=sites,
            txt_resolver=lambda _q: ("cehpoint-verify-WRONG_TOKEN_NEVER_MATCHES_0000",),
        )
        exh_issuance = fail_svc.issue_challenge(
            s_re.id, method="dns_txt", max_attempts=2, now=_T0 + timedelta(seconds=2)
        )
        r1 = fail_svc.verify_challenge(exh_issuance.challenge.id, now=_T0 + timedelta(seconds=3))
        assert r1.challenge.status == "pending"
        assert r1.site.verification_status == "verified"
        r2 = fail_svc.verify_challenge(exh_issuance.challenge.id, now=_T0 + timedelta(seconds=4))
        assert r2.challenge.status == "exhausted"
        assert r2.site.verification_status == "verified"
        with pytest.raises(InvalidStateTransitionError):
            fail_svc.verify_challenge(exh_issuance.challenge.id, now=_T0 + timedelta(seconds=5))

        # Local-lab site remains authorized through ScanRepository even without external challenges.
        lab = sites.register_site(
            name="LocalLab", target_url="http://127.0.0.1:8080", request_local_lab=True, now=_T0
        )
        assert ScanRepository(sites._engine, sites.policy).enqueue_scan(
            site_id=lab.id, requested_checks=("security_headers",)
        ).is_local_lab_snapshot is True

    def test_concurrent_verify_challenge_consumes_strictly_once_within_max_attempts(
        self, tmp_path: pathlib.Path
    ) -> None:
        db_file = tmp_path / "concurrent_verify_service.db"
        _, sites, _, _, svc = _setup_services(f"sqlite:///{db_file}")
        site = sites.register_site(name="ConcVerify", target_url="https://concverify.example.com")
        issued = svc.issue_challenge(site.id, method="dns_txt", max_attempts=5, ttl_seconds=900)

        with _run_dns_udp_server(
            lambda q: _build_dns_response(
                q,
                answers=(
                    (
                        "_cehpoint-verification.concverify.example.com",
                        16,
                        _encode_txt_rdata(issued.raw_token.encode("ascii")),
                    ),
                ),
            )
        ) as dns_port:
            conc_svc = OwnershipVerificationService(
                svc._challenge_repo,
                site_repo=sites,
                dns_config=DNSResolverConfig(nameservers=(("127.0.0.1", dns_port),), timeout_seconds=2.0),
            )
            workers = 8
            barrier = threading.Barrier(workers)
            successes = []
            rejections = []
            lock = threading.Lock()

            def _worker(_idx: int) -> None:
                barrier.wait()
                try:
                    out = conc_svc.verify_challenge(issued.challenge.id)
                    with lock:
                        successes.append(out)
                except InvalidStateTransitionError as exc:
                    with lock:
                        rejections.append(exc)

            with ThreadPoolExecutor(max_workers=workers) as pool:
                list(pool.map(_worker, range(workers)))

        assert len(successes) == 1
        assert successes[0].verified is True
        assert successes[0].challenge.status == "verified"
        assert len(rejections) == workers - 1
        final_challenge = conc_svc.get_challenge(issued.challenge.id)
        assert final_challenge.status == "verified"
        assert final_challenge.attempt_count <= 5
        assert sites.get_site(site.id).verification_status == "verified"
