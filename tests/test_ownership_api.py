"""Focused tests for Group 5C-3 ownership verification FastAPI endpoints."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import logging
from pathlib import Path
import threading

from fastapi.testclient import TestClient
import httpx
import pytest

from website_security_posture_scanner.main import APP_TITLE, app as default_app, create_app
from website_security_posture_scanner.ownership_verification import (
    DEFAULT_MAX_CHALLENGES_PER_WINDOW,
    TOKEN_PREFIX,
)
from website_security_posture_scanner.safe_transport import SafeResponse
from website_security_posture_scanner.storage import CheckCatalogRecord, create_sqlite_engine, run_write_tx
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)


class _MutableClock:
    """Deterministic server-side UTC clock for FastAPI tests."""

    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current


def _db_url(tmp_path: Path, name: str = "api_test.db") -> str:
    return f"sqlite:///{tmp_path / name}"


def _local_client(fastapi_app, *, base_url: str = "http://127.0.0.1:8000") -> TestClient:
    return TestClient(fastapi_app, base_url=base_url, client=("127.0.0.1", 50000))


async def _raw_asgi_status(
    fastapi_app,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    *,
    client: tuple[str, int] = ("127.0.0.1", 50000),
) -> int:
    status_code: int | None = None
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": client,
        "server": ("127.0.0.1", 8000),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]

    await fastapi_app(scope, receive, send)
    assert status_code is not None
    return status_code


def _register_external_site(
    client: TestClient,
    *,
    name: str = "Target App",
    target_url: str = "https://app.example.com/",
) -> dict:
    resp = client.post(
        "/api/sites",
        json={"name": name, "target_url": target_url, "request_local_lab": False},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_site_registration_listing_retrieval_and_policy_guards(tmp_path: Path) -> None:
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc))
    test_app = create_app(database_url=_db_url(tmp_path), policy=policy, now_fn=clock.now)
    client = _local_client(test_app)

    ext = _register_external_site(client)
    assert ext["normalized_origin"] == "https://app.example.com"
    assert ext["verification_status"] == "unverified"
    assert ext["is_local_lab"] is False

    # Duplicate active origin is rejected with 409 Conflict.
    dup = client.post(
        "/api/sites",
        json={"name": "Dup App", "target_url": "https://app.example.com/login"},
    )
    assert dup.status_code == 409

    # Whitelisted local-lab site can register when request_local_lab=True.
    lab = client.post(
        "/api/sites",
        json={
            "name": "Local Lab",
            "target_url": "http://127.0.0.1:8080/",
            "request_local_lab": True,
        },
    )
    assert lab.status_code == 201
    assert lab.json()["is_local_lab"] is True
    assert lab.json()["verification_status"] == "verified"

    # Untrusted local-lab origin and query strings fail policy checks cleanly.
    bad_lab = client.post(
        "/api/sites",
        json={
            "name": "Untrusted Lab",
            "target_url": "http://127.0.0.1:9999/",
            "request_local_lab": True,
        },
    )
    assert bad_lab.status_code == 403

    bad_query = client.post(
        "/api/sites",
        json={"name": "Query URL", "target_url": "https://other.example.com/?x=1"},
    )
    assert bad_query.status_code == 403

    # Unknown payload fields are rejected by extra="forbid".
    extra = client.post(
        "/api/sites",
        json={
            "name": "Extra",
            "target_url": "https://extra.example.com",
            "verification_status": "verified",
        },
    )
    assert extra.status_code == 422

    listed = client.get("/api/sites")
    assert listed.status_code == 200
    assert [item["id"] for item in listed.json()["sites"]] == [ext["id"], lab.json()["id"]]

    fetched = client.get(f"/api/sites/{ext['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["id"] == ext["id"]

    missing = client.get("/api/sites/99999")
    assert missing.status_code == 404


def test_challenge_issuance_returns_token_once_and_sanitizes_reads_and_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc))
    txt_store: dict[str, list[str]] = {}
    test_app = create_app(
        database_url=_db_url(tmp_path),
        txt_resolver=lambda hostname: txt_store.get(hostname, []),
        now_fn=clock.now,
    )
    client = _local_client(test_app)

    ext = _register_external_site(client)
    site_id = ext["id"]

    dns_issue = client.post(
        f"/api/sites/{site_id}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert dns_issue.status_code == 201, dns_issue.text
    assert dns_issue.headers.get("cache-control") == "no-store"
    dns_body = dns_issue.json()
    raw_token = dns_body["raw_token"]
    assert raw_token.startswith(TOKEN_PREFIX)
    assert dns_body["challenge"]["method"] == "dns_txt"
    assert dns_body["challenge"]["expected_location"] == "_cehpoint-verification.app.example.com"
    assert dns_body["instructions"]["dns_record_type"] == "TXT"
    assert dns_body["instructions"]["dns_record_name"] == "_cehpoint-verification.app.example.com"
    assert raw_token not in dns_body["instructions"]["summary"]

    # Issuing a second challenge supersedes the first pending challenge cleanly.
    file_issue = client.post(
        f"/api/sites/{site_id}/verification/challenges",
        json={"method": "file_token"},
    )
    assert file_issue.status_code == 201, file_issue.text
    assert file_issue.headers.get("cache-control") == "no-store"
    file_body = file_issue.json()
    second_token = file_body["raw_token"]
    assert second_token != raw_token
    assert (
        file_body["challenge"]["expected_location"]
        == "https://app.example.com/.well-known/cehpoint-verification.txt"
    )
    assert (
        file_body["instructions"]["http_url"]
        == "https://app.example.com/.well-known/cehpoint-verification.txt"
    )
    assert file_body["instructions"]["http_content_type"] == "text/plain"

    # Challenge read endpoints must never expose raw_token, token_salt, or token_hash.
    first_get = client.get(f"/api/verification/challenges/{dns_body['challenge']['id']}")
    assert first_get.status_code == 200
    assert first_get.json()["status"] == "superseded"
    for forbidden in ("raw_token", "token_salt", "token_hash", raw_token, second_token):
        assert forbidden not in first_get.text

    listed = client.get(f"/api/sites/{site_id}/verification/challenges")
    assert listed.status_code == 200
    challenges = listed.json()["challenges"]
    assert len(challenges) == 2
    for forbidden in ("raw_token", "token_salt", "token_hash", raw_token, second_token):
        assert forbidden not in listed.text

    assert raw_token not in caplog.text
    assert second_token not in caplog.text
    assert "token_salt" not in caplog.text
    assert "token_hash" not in caplog.text


def test_issuance_edge_cases_http_scheme_local_lab_soft_deleted_missing_and_rate_limit(
    tmp_path: Path,
) -> None:
    db_url = _db_url(tmp_path)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc))
    test_app = create_app(database_url=db_url, policy=policy, now_fn=clock.now)
    client = _local_client(test_app)

    # Plaintext http:// external site: dns_txt allowed, file_token blocked with 422.
    http_site = _register_external_site(
        client, name="HTTP External", target_url="http://legacy.example.com"
    )
    bad_file = client.post(
        f"/api/sites/{http_site['id']}/verification/challenges",
        json={"method": "file_token"},
    )
    assert bad_file.status_code == 422
    assert bad_file.json()["detail"]["error_code"] == "unsupported_challenge_method"

    ok_dns = client.post(
        f"/api/sites/{http_site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert ok_dns.status_code == 201

    # Local-lab site cannot issue external challenges.
    lab_site = client.post(
        "/api/sites",
        json={
            "name": "Local Lab",
            "target_url": "http://127.0.0.1:8080/",
            "request_local_lab": True,
        },
    ).json()
    lab_issue = client.post(
        f"/api/sites/{lab_site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert lab_issue.status_code == 403

    # Missing site or challenge returns 404.
    assert client.post("/api/sites/99999/verification/challenges", json={"method": "dns_txt"}).status_code == 404
    assert client.get("/api/sites/99999/verification/challenges").status_code == 404
    assert client.get("/api/verification/challenges/99999").status_code == 404
    assert client.post("/api/verification/challenges/99999/verify").status_code == 404

    # Rate limit returns 429 when max_challenges_per_window is exceeded.
    clock.advance(5)
    for idx in range(DEFAULT_MAX_CHALLENGES_PER_WINDOW - 1):
        clock.advance(1)
        resp = client.post(
            f"/api/sites/{http_site['id']}/verification/challenges",
            json={"method": "dns_txt"},
        )
        assert resp.status_code == 201, f"issuance {idx} failed: {resp.text}"

    clock.advance(1)
    rate_limited = client.post(
        f"/api/sites/{http_site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert rate_limited.status_code == 429
    assert rate_limited.json()["detail"]["error_code"] == "verification_rate_limited"

    # Soft-deleted site rejects new challenge issuance with 409 Conflict.
    clock.advance(5)
    SiteRepository(create_sqlite_engine(db_url), policy).soft_delete_site(
        http_site["id"], now=clock.now()
    )
    deleted_issue = client.post(
        f"/api/sites/{http_site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert deleted_issue.status_code == 409


def test_verify_dns_and_http_flows_preserve_verified_site_and_handle_expiry_and_exhaustion(
    tmp_path: Path,
) -> None:
    db_url = _db_url(tmp_path)
    policy = ScannerPolicyConfig()
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc))
    txt_records: dict[str, list[str]] = {}
    http_bodies: dict[str, bytes] = {}

    def fake_http_fetcher(url: str, **kwargs) -> SafeResponse:
        body = http_bodies.get(url)
        if body is None:
            return SafeResponse(
                url=url,
                origin="https://app.example.com",
                status_code=404,
                headers=httpx.Headers({"content-type": "text/plain"}),
                body=b"not found",
                pinned_ip="93.184.216.34",
                hops=(),
                is_local_lab=False,
            )
        return SafeResponse(
            url=url,
            origin="https://app.example.com",
            status_code=200,
            headers=httpx.Headers({"content-type": "text/plain; charset=utf-8"}),
            body=body,
            pinned_ip="93.184.216.34",
            hops=(),
            is_local_lab=False,
        )

    test_app = create_app(
        database_url=db_url,
        policy=policy,
        txt_resolver=lambda host: txt_records.get(host, []),
        http_fetcher=fake_http_fetcher,
        now_fn=clock.now,
    )
    client = _local_client(test_app)

    site = _register_external_site(client)
    site_id = site["id"]

    # Verify scan authorization stays blocked before proof passes, then unlocks afterward.
    engine = create_sqlite_engine(db_url)

    def _seed_check(session) -> None:
        session.merge(
            CheckCatalogRecord(
                check_id="tls_check",
                title="TLS Check",
                is_active=True,
                introduced_in_version=1,
            )
        )

    run_write_tx(engine, _seed_check)
    scan_repo = ScanRepository(engine, policy)
    with pytest.raises(AuthorizationPolicyError):
        scan_repo.enqueue_scan(
            site_id=site_id,
            requested_checks=("tls_check",),
            now=clock.advance(1),
        )

    # 1. Verify via DNS TXT after one missing-token attempt.
    dns_issue = client.post(
        f"/api/sites/{site_id}/verification/challenges",
        json={"method": "dns_txt", "max_attempts": 2},
    ).json()
    dns_id = dns_issue["challenge"]["id"]
    dns_token = dns_issue["raw_token"]

    clock.advance(5)
    failed = client.post(f"/api/verification/challenges/{dns_id}/verify")
    assert failed.status_code == 200
    assert failed.json()["verified"] is False
    assert failed.json()["error_code"] == "token_not_found"
    assert failed.json()["error_detail"]
    assert failed.json()["site"]["verification_status"] == "unverified"
    assert dns_token not in failed.text

    txt_records["_cehpoint-verification.app.example.com"] = [dns_token]
    clock.advance(5)
    succeeded = client.post(f"/api/verification/challenges/{dns_id}/verify")
    assert succeeded.status_code == 200
    assert succeeded.json()["verified"] is True
    assert succeeded.json()["challenge"]["status"] == "verified"
    assert succeeded.json()["site"]["verification_status"] == "verified"
    assert succeeded.json()["site"]["verification_method"] == "dns_txt"
    assert dns_token not in succeeded.text

    # Scan authorization is now unlocked for this verified site.
    scan = scan_repo.enqueue_scan(
        site_id=site_id,
        requested_checks=("tls_check",),
        now=clock.advance(1),
    )
    assert scan.site_id == site_id

    # Consumed challenge cannot be replayed.
    replay = client.post(f"/api/verification/challenges/{dns_id}/verify")
    assert replay.status_code == 409

    # 2. Re-verification failure/exhaustion must preserve existing verified status.
    reverify_issue = client.post(
        f"/api/sites/{site_id}/verification/challenges",
        json={"method": "file_token", "max_attempts": 1},
    ).json()
    reverify_id = reverify_issue["challenge"]["id"]
    reverify_token = reverify_issue["raw_token"]

    clock.advance(5)
    exhausted = client.post(f"/api/verification/challenges/{reverify_id}/verify")
    assert exhausted.status_code == 200
    assert exhausted.json()["verified"] is False
    assert exhausted.json()["challenge"]["status"] == "exhausted"
    assert exhausted.json()["site"]["verification_status"] == "verified"
    assert exhausted.json()["site"]["verification_method"] == "dns_txt"
    assert reverify_token not in exhausted.text

    assert client.post(f"/api/verification/challenges/{reverify_id}/verify").status_code == 409

    # 3. Successful HTTP file_token re-verification updates method to file_token.
    file_issue = client.post(
        f"/api/sites/{site_id}/verification/challenges",
        json={"method": "file_token", "ttl_seconds": 120},
    ).json()
    file_id = file_issue["challenge"]["id"]
    file_token = file_issue["raw_token"]
    http_bodies[file_issue["challenge"]["expected_location"]] = f"{file_token}\n".encode("utf-8")

    clock.advance(5)
    http_ok = client.post(f"/api/verification/challenges/{file_id}/verify")
    assert http_ok.status_code == 200
    assert http_ok.json()["verified"] is True
    assert http_ok.json()["site"]["verification_status"] == "verified"
    assert http_ok.json()["site"]["verification_method"] == "file_token"

    # 4. Expired challenge transitions to expired on check and rejects subsequent verify calls.
    expiring = client.post(
        f"/api/sites/{site_id}/verification/challenges",
        json={"method": "dns_txt", "ttl_seconds": 60},
    ).json()
    clock.advance(61)
    expired = client.post(f"/api/verification/challenges/{expiring['challenge']['id']}/verify")
    assert expired.status_code == 200
    assert expired.json()["verified"] is False
    assert expired.json()["challenge"]["status"] == "expired"
    assert expired.json()["error_code"] == "challenge_expired"
    assert expired.json()["site"]["verification_status"] == "verified"

    assert (
        client.post(f"/api/verification/challenges/{expiring['challenge']['id']}/verify").status_code
        == 409
    )


def test_concurrent_verify_requests_consume_challenge_at_most_once(tmp_path: Path) -> None:
    barrier = threading.Barrier(2)
    txt_store: dict[str, list[str]] = {}
    probe_barrier = threading.Barrier(2)

    def concurrent_resolver(host: str) -> list[str]:
        probe_barrier.wait(timeout=5.0)
        return txt_store.get(host, [])

    test_app = create_app(
        database_url=_db_url(tmp_path, "concurrent.db"),
        txt_resolver=concurrent_resolver,
    )
    setup_client = _local_client(test_app)
    site = _register_external_site(setup_client)
    issued = setup_client.post(
        f"/api/sites/{site['id']}/verification/challenges",
        json={"method": "dns_txt", "max_attempts": 5},
    ).json()
    challenge_id = issued["challenge"]["id"]
    txt_store["_cehpoint-verification.app.example.com"] = [issued["raw_token"]]

    def call_verify() -> tuple[int, dict]:
        with TestClient(
            test_app,
            base_url="http://127.0.0.1:8000",
            client=("127.0.0.1", 50000),
        ) as worker_client:
            barrier.wait(timeout=5.0)
            resp = worker_client.post(f"/api/verification/challenges/{challenge_id}/verify")
            return resp.status_code, resp.json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(call_verify)
        f2 = pool.submit(call_verify)
        res1 = f1.result(timeout=10.0)
        res2 = f2.result(timeout=10.0)

    statuses = sorted([res1[0], res2[0]])
    assert statuses == [200, 409]
    winner = res1[1] if res1[0] == 200 else res2[1]
    assert winner["verified"] is True
    assert winner["challenge"]["status"] == "verified"
    assert winner["site"]["verification_status"] == "verified"


def test_local_operator_boundary_and_no_verification_bypass_route(tmp_path: Path) -> None:
    test_app = create_app(database_url=_db_url(tmp_path))

    # Health remains reachable, including via default app without configured DB.
    assert TestClient(default_app).get("/health").status_code == 200
    assert default_app.title == APP_TITLE

    # Unconfigured default app fails closed on API routes without creating a stray DB file.
    unconfigured_local = _local_client(default_app)
    unconfigured_resp = unconfigured_local.get("/api/sites")
    assert unconfigured_resp.status_code == 503

    # Non-loopback or proxy-forwarded requests to administrative routes are rejected with 403.
    remote_client = TestClient(
        test_app,
        base_url="http://127.0.0.1:8000",
        client=("203.0.113.10", 50000),
    )
    assert remote_client.get("/health").status_code == 200
    assert remote_client.get("/api/sites").status_code == 403
    assert (
        remote_client.post(
            "/api/sites",
            json={"name": "Remote", "target_url": "https://app.example.com"},
        ).status_code
        == 403
    )

    proxied_local = _local_client(test_app)
    for proxy_headers in (
        {"Forwarded": "for=127.0.0.1;host=localhost"},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Forwarded-Host": "localhost"},
        {"X-Real-IP": "127.0.0.1"},
        {"Via": "1.1 proxy.local"},
    ):
        proxied_resp = proxied_local.get("/api/sites", headers=proxy_headers)
        assert proxied_resp.status_code == 403, f"expected 403 for headers {proxy_headers}"

    # OpenAPI surface exposes no status-override / set_verification_status bypass endpoint.
    schema = test_app.openapi()
    paths = set(schema["paths"].keys())
    assert "/api/sites" in paths
    assert "/api/sites/{site_id}" in paths
    assert "/api/sites/{site_id}/verification/challenges" in paths
    assert "/api/verification/challenges/{challenge_id}" in paths
    assert "/api/verification/challenges/{challenge_id}/verify" in paths
    assert all("set_verification" not in path and "override" not in path for path in paths)


@pytest.mark.parametrize(
    ("host_header", "client_addr"),
    [
        ("localhost", ("127.0.0.1", 50000)),
        ("LOCALHOST:8000", ("127.0.0.1", 50000)),
        ("127.0.0.1", ("127.0.0.1", 50000)),
        ("127.0.0.1:8080", ("127.0.0.1", 50000)),
        ("[::1]", ("::1", 50000)),
        ("[::1]:8000", ("::1", 50000)),
    ],
)
def test_valid_local_host_headers_accepted_across_api_routes(
    tmp_path: Path,
    host_header: str,
    client_addr: tuple[str, int],
) -> None:
    test_app = create_app(database_url=_db_url(tmp_path))
    status = asyncio.run(
        _raw_asgi_status(
            test_app,
            "GET",
            "/api/sites",
            [(b"host", host_header.encode("ascii"))],
            client=client_addr,
        )
    )
    assert status == 200


@pytest.mark.parametrize(
    "bad_host_header",
    [
        b"attacker.example",
        b"rebind.attacker.example:8000",
        b"127.0.0.1.nip.io",
        b"sub.localhost",
        b"localhost.attacker.example",
        b"testserver",
        b"0.0.0.0",
        b"",
        b" localhost",
        b"localhost ",
        b"localhost:",
        b"localhost:0",
        b"localhost:080",
        b"localhost:65536",
        b"::1",
        b"[::1",
        b"[::1]]",
        b"[::1]:",
        b"[::1]:99999",
        b"[::ffff:127.0.0.1]",
        b"127.0.0.1:80:80",
        b"user@localhost",
        b"localhost/admin",
        b"localhost, 127.0.0.1",
    ],
)
def test_host_header_validation_rejects_external_rebinding_and_malformed_hosts(
    tmp_path: Path,
    bad_host_header: bytes,
) -> None:
    test_app = create_app(database_url=_db_url(tmp_path))
    status = asyncio.run(
        _raw_asgi_status(
            test_app,
            "GET",
            "/api/sites",
            [(b"host", bad_host_header)],
        )
    )
    assert status == 403


def test_host_header_validation_rejects_duplicate_missing_and_protects_all_api_routes(
    tmp_path: Path,
) -> None:
    test_app = create_app(database_url=_db_url(tmp_path))
    client = _local_client(test_app)
    site = _register_external_site(client)
    issued = client.post(
        f"/api/sites/{site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert issued.status_code == 201
    assert issued.headers.get("cache-control") == "no-store"
    challenge_id = issued.json()["challenge"]["id"]

    # Missing Host header -> 403
    assert asyncio.run(_raw_asgi_status(test_app, "GET", "/api/sites", [])) == 403

    # Duplicate Host headers (even if identical or mixed) -> 403
    assert (
        asyncio.run(
            _raw_asgi_status(
                test_app,
                "GET",
                "/api/sites",
                [(b"host", b"localhost"), (b"host", b"evil.example")],
            )
        )
        == 403
    )
    assert (
        asyncio.run(
            _raw_asgi_status(
                test_app,
                "GET",
                "/api/sites",
                [(b"host", b"localhost"), (b"host", b"localhost")],
            )
        )
        == 403
    )

    # Consistent Host protection across every /api/* route.
    rebind_client = TestClient(
        test_app,
        base_url="http://rebind.attacker.example:8000",
        client=("127.0.0.1", 50000),
    )
    assert (
        rebind_client.post(
            "/api/sites",
            json={"name": "Rebind", "target_url": "https://rebind.example.com"},
        ).status_code
        == 403
    )
    assert rebind_client.get("/api/sites").status_code == 403
    assert rebind_client.get(f"/api/sites/{site['id']}").status_code == 403
    assert (
        rebind_client.post(
            f"/api/sites/{site['id']}/verification/challenges",
            json={"method": "dns_txt"},
        ).status_code
        == 403
    )
    assert rebind_client.get(f"/api/sites/{site['id']}/verification/challenges").status_code == 403
    assert rebind_client.get(f"/api/verification/challenges/{challenge_id}").status_code == 403
    assert (
        rebind_client.post(f"/api/verification/challenges/{challenge_id}/verify").status_code == 403
    )
