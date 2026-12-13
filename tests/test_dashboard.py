"""Tests for Group 6C Phase 1 & Phase 2 dashboard assets, security boundaries, and API workflows."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import re
import tomllib

from fastapi.testclient import TestClient
import httpx
import pytest

from website_security_posture_scanner.checks import (
    CERTIFICATE_CHECK_ID,
    COOKIES_CHECK_ID,
    EXPOSED_PATHS_CHECK_ID,
    HTTPS_REDIRECT_CHECK_ID,
    MIXED_CONTENT_CHECK_ID,
    SECURITY_HEADERS_CHECK_ID,
    TLS_CHECK_ID,
    CheckResult,
    CheckStatus,
    evaluate_security_headers,
)
from website_security_posture_scanner.main import _DASHBOARD_DIR, app, create_app
from website_security_posture_scanner.safe_transport import SafeResponse
from website_security_posture_scanner.scan_engine import CheckExecutionContext, CheckRunner
from website_security_posture_scanner.storage.repository import ScannerPolicyConfig

_REPO_ROOT = Path(__file__).resolve().parent.parent
_JS_MODULES = ("app.js", "api.js", "dom.js", "charts.js", "views.js")
_ALL_STATIC_FILES = ("styles.css", *_JS_MODULES)


class _MutableClock:
    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current


def _local_client(
    fastapi_app=app,
    *,
    base_url: str = "http://127.0.0.1:8000",
    client: tuple[str, int] = ("127.0.0.1", 50000),
) -> TestClient:
    return TestClient(fastapi_app, base_url=base_url, client=client)


async def _raw_asgi_request(
    fastapi_app,
    method: str,
    path: str,
    headers: list[tuple[bytes, bytes]],
    *,
    client: tuple[str, int] = ("127.0.0.1", 50000),
) -> tuple[int, bytes]:
    status_code: int | None = None
    body_chunks: list[bytes] = []
    request_delivered = False
    response_done = asyncio.Event()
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
        nonlocal request_delivered
        if not request_delivered:
            request_delivered = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await response_done.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = message["status"]
        elif message["type"] == "http.response.body":
            body_chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                response_done.set()

    await fastapi_app(scope, receive, send)
    assert status_code is not None
    return status_code, b"".join(body_chunks)


def test_dashboard_root_entry_point_html_and_security_headers() -> None:
    client = _local_client()
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")

    csp = response.headers.get("content-security-policy", "")
    assert "default-src 'self'" in csp
    assert "script-src 'self'" in csp
    assert "style-src 'self'" in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert "frame-ancestors 'none'" in csp
    assert "'unsafe-inline'" not in csp

    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("x-frame-options") == "DENY"
    assert response.headers.get("referrer-policy") == "no-referrer"
    assert response.headers.get("cache-control") == "no-store"

    body = response.text
    for required_id in (
        "Overview",
        "Websites",
        "Scans",
        "Findings",
        "Batch Scans",
        "Schedules",
        "Alerts",
        'id="site-selector"',
        'id="refresh-dashboard-btn"',
        'id="status-banner"',
        'id="overview-kpi-strip"',
        'id="overview-gauge-body"',
        'id="overview-severity-body"',
        'id="overview-activity-body"',
        'id="overview-trend-body"',
        'id="overview-regressions-body"',
        'id="overview-inventory-body"',
        'id="view-websites-root"',
        'id="view-scans-root"',
        'id="view-findings-root"',
        'id="view-batches-root"',
        'id="view-schedules-root"',
        'id="view-alerts-root"',
    ):
        assert required_id in body

    assert 'href="/static/styles.css"' in body
    assert 'src="/static/app.js"' in body

    # Enforce no external CDNs, inline scripts, inline styles, or inline event handlers.
    assert "https://" not in body
    assert "http://" not in body
    assert re.search(r"\bon(?:click|load|change|input|submit)\s*=", body, re.IGNORECASE) is None
    assert re.search(r"<style\b", body, re.IGNORECASE) is None
    assert re.search(r"\bstyle\s*=", body, re.IGNORECASE) is None
    for script_match in re.finditer(r"<script\b([^>]*)>(.*?)</script>", body, re.DOTALL | re.IGNORECASE):
        attrs, inner = script_match.groups()
        assert "src=" in attrs.lower()
        assert inner.strip() == ""


def test_dashboard_static_assets_and_strict_js_hygiene() -> None:
    client = _local_client()

    css_resp = client.get("/static/styles.css")
    assert css_resp.status_code == 200
    assert "text/css" in css_resp.headers["content-type"]
    assert css_resp.headers.get("x-content-type-options") == "nosniff"
    assert css_resp.headers.get("x-frame-options") == "DENY"
    assert css_resp.headers.get("referrer-policy") == "no-referrer"
    assert "url(http" not in css_resp.text.lower()

    js_sources: dict[str, str] = {}
    for filename in _JS_MODULES:
        js_resp = client.get(f"/static/{filename}")
        assert js_resp.status_code == 200
        assert "javascript" in js_resp.headers["content-type"]
        assert js_resp.headers.get("x-content-type-options") == "nosniff"
        assert js_resp.headers.get("x-frame-options") == "DENY"
        assert js_resp.headers.get("referrer-policy") == "no-referrer"

        text = js_resp.text
        js_sources[filename] = text
        for forbidden in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "localStorage",
            "sessionStorage",
            "eval(",
            "new Function",
        ):
            assert forbidden not in text, f"{forbidden} found in {filename}"

    # Verify every ES module import target and named import resolves cleanly.
    exports_by_file: dict[str, set[str]] = {}
    for filename, text in js_sources.items():
        exports = set(
            re.findall(
                r"\bexport\s+(?:async\s+)?(?:function|const|let|class)\s+([A-Za-z0-9_]+)",
                text,
            )
        )
        exports_by_file[filename] = exports

    for filename, text in js_sources.items():
        for match in re.finditer(
            r'import\s+\{([^}]+)\}\s+from\s+"(/static/([^"]+))"\s*;',
            text,
            re.DOTALL,
        ):
            names_raw, _, target_file = match.groups()
            assert target_file in js_sources
            imported_names = [n.strip() for n in names_raw.split(",") if n.strip()]
            for sym in imported_names:
                assert sym in exports_by_file[target_file], (
                    f"{filename} imports missing symbol {sym} from {target_file}"
                )

    direct_html_resp = client.get("/static/index.html")
    assert direct_html_resp.status_code == 200
    assert "default-src 'self'" in direct_html_resp.headers.get("content-security-policy", "")

    missing_resp = client.get("/static/missing.js")
    assert missing_resp.status_code == 404


@pytest.mark.parametrize("path", ["/", "/favicon.ico", *(f"/static/{name}" for name in _ALL_STATIC_FILES)])
@pytest.mark.parametrize(
    ("host_header", "client_addr"),
    [
        ("127.0.0.1:8000", ("127.0.0.1", 50000)),
        ("localhost:8000", ("127.0.0.1", 50000)),
        ("[::1]:8000", ("::1", 50000)),
    ],
)
def test_dashboard_allows_direct_loopback_operators(
    path: str,
    host_header: str,
    client_addr: tuple[str, int],
) -> None:
    status, _ = asyncio.run(
        _raw_asgi_request(
            app,
            "GET",
            path,
            [(b"host", host_header.encode("ascii"))],
            client=client_addr,
        )
    )
    assert status == 200


@pytest.mark.parametrize("path", ["/", "/favicon.ico", "/static/styles.css", "/static/app.js", "/static/api.js", "/static/missing.js"])
@pytest.mark.parametrize(
    "remote_client",
    [
        ("198.51.100.25", 50000),
        ("10.0.0.5", 50000),
        ("::ffff:127.0.0.1", 50000),
    ],
)
def test_dashboard_rejects_non_loopback_clients(
    path: str,
    remote_client: tuple[str, int],
) -> None:
    client = _local_client(client=remote_client)
    resp = client.get(path)
    assert resp.status_code == 403
    assert resp.json()["detail"]["error_code"] == "local_operator_required"


@pytest.mark.parametrize("path", ["/", "/favicon.ico", "/static/styles.css", "/static/app.js", "/static/views.js"])
@pytest.mark.parametrize(
    ("header_name", "header_value"),
    [
        ("X-Forwarded-For", "127.0.0.1"),
        ("Forwarded", "for=127.0.0.1"),
        ("X-Real-IP", "127.0.0.1"),
        ("X-Forwarded-Host", "localhost:8000"),
    ],
)
def test_dashboard_rejects_proxy_forwarding_headers(
    path: str,
    header_name: str,
    header_value: str,
) -> None:
    client = _local_client()
    resp = client.get(path, headers={header_name: header_value})
    assert resp.status_code == 403
    assert resp.json()["detail"]["error_code"] == "local_operator_required"


@pytest.mark.parametrize("path", ["/", "/favicon.ico", "/static/styles.css", "/static/app.js", "/static/charts.js"])
@pytest.mark.parametrize(
    "bad_headers",
    [
        [],
        [(b"host", b"attacker.example:8000")],
        [(b"host", b"sub.localhost")],
        [(b"host", b"localhost:080")],
        [(b"host", b"localhost"), (b"host", b"localhost")],
        [(b"host", b"testserver")],
    ],
)
def test_dashboard_rejects_invalid_or_missing_host_headers(
    path: str,
    bad_headers: list[tuple[bytes, bytes]],
) -> None:
    status, body = asyncio.run(_raw_asgi_request(app, "GET", path, bad_headers))
    assert status == 403
    assert b"local_operator_required" in body


def test_dashboard_package_data_and_local_operator_api_unchanged(tmp_path: Path) -> None:
    assert _DASHBOARD_DIR.is_dir()
    assert (_DASHBOARD_DIR / "index.html").is_file()
    for asset in _ALL_STATIC_FILES:
        assert (_DASHBOARD_DIR / asset).is_file()

    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    package_data = pyproject["tool"]["setuptools"]["package-data"]["website_security_posture_scanner"]
    assert "dashboard/*.html" in package_data
    assert "dashboard/*.css" in package_data
    assert "dashboard/*.js" in package_data

    db_url = f"sqlite:///{tmp_path / 'dashboard_boundary.db'}"
    test_app = create_app(database_url=db_url)

    local_client = _local_client(test_app)
    assert local_client.get("/").status_code == 200
    assert local_client.get("/static/styles.css").status_code == 200
    assert local_client.get("/api/sites").status_code == 200

    assert (
        local_client.get(
            "/api/sites",
            headers={"X-Forwarded-For": "203.0.113.5"},
        ).status_code
        == 403
    )

    rebind_client = _local_client(test_app, base_url="http://attacker.example:8000")
    blocked = rebind_client.get("/api/sites")
    assert blocked.status_code == 403
    assert blocked.json()["detail"]["error_code"] == "local_operator_required"


def test_dashboard_connected_workflows_and_unscored_states(tmp_path: Path) -> None:
    """Verify every dashboard API workflow end-to-end with real persisted data and Unscored semantics."""
    clock = _MutableClock(datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc))
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    issued_tokens: dict[str, list[str]] = {}
    toggle_partial = {"fail_tls": False}

    def _finding_headers_runner(context: CheckExecutionContext) -> CheckResult:
        resp = SafeResponse(
            url=context.validated_target.url,
            origin=context.validated_target.origin,
            status_code=200,
            headers=httpx.Headers([("Referrer-Policy", "strict-origin-when-cross-origin")]),
            body=b"<html></html>",
            pinned_ip="127.0.0.1",
            hops=(),
            is_local_lab=True,
        )
        return evaluate_security_headers(resp)

    def _tls_runner(context: CheckExecutionContext) -> CheckResult:
        if toggle_partial["fail_tls"]:
            return CheckResult(
                check_id=TLS_CHECK_ID,
                status=CheckStatus.ERROR,
                target_origin=context.validated_target.origin,
                assessed_controls={},
                is_complete=False,
                findings=(),
                error_code="timeout_error",
                error_message="TLS probe timed out.",
            )
        return CheckResult(
            check_id=TLS_CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=context.validated_target.origin,
            assessed_controls={},
            is_complete=True,
            findings=(),
        )

    def _pass_runner(check_id: str) -> CheckRunner:
        def _runner(context: CheckExecutionContext) -> CheckResult:
            return CheckResult(
                check_id=check_id,
                status=CheckStatus.PASSED,
                target_origin=context.validated_target.origin,
                assessed_controls={},
                is_complete=True,
                findings=(),
            )

        return _runner

    runners: dict[str, CheckRunner] = {
        SECURITY_HEADERS_CHECK_ID: _finding_headers_runner,
        TLS_CHECK_ID: _tls_runner,
        CERTIFICATE_CHECK_ID: _pass_runner(CERTIFICATE_CHECK_ID),
        COOKIES_CHECK_ID: _pass_runner(COOKIES_CHECK_ID),
        HTTPS_REDIRECT_CHECK_ID: _pass_runner(HTTPS_REDIRECT_CHECK_ID),
        MIXED_CONTENT_CHECK_ID: _pass_runner(MIXED_CONTENT_CHECK_ID),
        EXPOSED_PATHS_CHECK_ID: _pass_runner(EXPOSED_PATHS_CHECK_ID),
    }

    test_app = create_app(
        database_url=f"sqlite:///{tmp_path / 'dashboard_e2e.db'}",
        policy=policy,
        txt_resolver=lambda hostname: issued_tokens.get(hostname, []),
        check_runners=runners,
        now_fn=clock.now,
    )
    client = _local_client(test_app)

    # 1. Register local-lab site and external unverified site.
    lab_resp = client.post(
        "/api/sites",
        json={
            "name": "Local Nginx Lab",
            "target_url": "http://127.0.0.1:8080/",
            "request_local_lab": True,
        },
    )
    assert lab_resp.status_code == 201
    lab_site = lab_resp.json()
    assert lab_site["verification_status"] == "verified"

    ext_resp = client.post(
        "/api/sites",
        json={
            "name": "Client Portal",
            "target_url": "https://portal.example.com/",
            "request_local_lab": False,
        },
    )
    assert ext_resp.status_code == 201
    ext_site = ext_resp.json()
    assert ext_site["verification_status"] == "unverified"

    # 2. Issue & verify ownership challenge on external site; verify token never leaks on GET.
    ch_issue = client.post(
        f"/api/sites/{ext_site['id']}/verification/challenges",
        json={"method": "dns_txt"},
    )
    assert ch_issue.status_code == 201
    assert ch_issue.headers.get("cache-control") == "no-store"
    issuance_payload = ch_issue.json()
    raw_token = issuance_payload["raw_token"]
    dns_name = issuance_payload["challenge"]["expected_location"]
    issued_tokens[dns_name] = [raw_token]

    ch_list = client.get(f"/api/sites/{ext_site['id']}/verification/challenges")
    assert ch_list.status_code == 200
    assert raw_token not in ch_list.text

    verify_resp = client.post(
        f"/api/verification/challenges/{issuance_payload['challenge']['id']}/verify"
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["verified"] is True

    # 3. Run completed scored scan and then partial Unscored scan.
    scan_ok = client.post(f"/api/sites/{lab_site['id']}/scans", json={"profile": "basic"})
    assert scan_ok.status_code == 201
    scan_ok_data = scan_ok.json()["scan"]
    assert scan_ok_data["status"] == "completed"
    assert scan_ok_data["is_complete_coverage"] is True
    assert scan_ok_data["posture_score"] is not None
    assert 0 <= scan_ok_data["posture_score"] <= 100

    clock.advance(60)
    toggle_partial["fail_tls"] = True
    scan_partial = client.post(f"/api/sites/{lab_site['id']}/scans", json={"profile": "basic"})
    assert scan_partial.status_code == 201
    scan_partial_data = scan_partial.json()["scan"]
    assert scan_partial_data["status"] == "partial"
    assert scan_partial_data["is_complete_coverage"] is False
    assert scan_partial_data["posture_score"] is None
    assert scan_partial_data["posture_status"] == "Unscored"
    assert scan_partial_data["coverage"]["failed_check_ids"] == ["tls"]

    # 4. Inspect checks, observations, canonical findings, lifecycle events, and printable report.
    checks_resp = client.get(f"/api/scans/{scan_partial_data['id']}/checks")
    assert checks_resp.status_code == 200
    assert checks_resp.json()["posture_status"] == "Unscored"

    findings_resp = client.get(f"/api/sites/{lab_site['id']}/findings")
    assert findings_resp.status_code == 200
    findings = findings_resp.json()["findings"]
    assert len(findings) >= 1
    finding_id = findings[0]["id"]

    events_resp = client.get(f"/api/findings/{finding_id}/events")
    assert events_resp.status_code == 200
    assert len(events_resp.json()["events"]) >= 1

    obs_resp = client.get(f"/api/scans/{scan_ok_data['id']}/observations")
    assert obs_resp.status_code == 200
    observations = obs_resp.json()["observations"]
    assert any(obs["remediation"].get("nginx") for obs in observations)

    report_resp = client.get(f"/api/scans/{scan_partial_data['id']}/report")
    assert report_resp.status_code == 200
    assert "Unscored" in report_resp.text

    # 5. Batch scan, schedules, regressions, and notifications endpoints.
    toggle_partial["fail_tls"] = False
    clock.advance(60)
    batch_resp = client.post(
        "/api/batches",
        json={"site_ids": [lab_site["id"]], "profile": "basic", "max_workers": 2},
    )
    assert batch_resp.status_code == 201
    batch_id = batch_resp.json()["batch"]["id"]
    assert client.get("/api/batches").status_code == 200
    assert client.get(f"/api/batches/{batch_id}").status_code == 200

    sched_put = client.put(
        f"/api/sites/{lab_site['id']}/schedule",
        json={
            "enabled": True,
            "schedule_hour_utc": 12,
            "schedule_minute_utc": 0,
            "interval_hours": 24,
            "alert_min_severity": "medium",
            "notify_on_reappeared": True,
        },
    )
    assert sched_put.status_code == 200
    assert client.get("/api/schedules").status_code == 200
    assert client.post("/api/schedules/run-due", json={"limit": 10}).status_code == 200
    assert client.get("/api/regressions").status_code == 200
    assert client.get("/api/notifications").status_code == 200
    assert client.post("/api/notifications/dispatch").status_code == 200

    # 6. Soft-delete and reactivation workflow.
    del_resp = client.delete(f"/api/sites/{ext_site['id']}")
    assert del_resp.status_code == 200
    assert del_resp.json()["is_active"] is False

    react_resp = client.post(f"/api/sites/{ext_site['id']}/reactivate")
    assert react_resp.status_code == 200
    assert react_resp.json()["is_active"] is True
    assert react_resp.json()["verification_status"] == "unverified"


def test_dashboard_favicon_route_and_security_headers() -> None:
    client = _local_client()
    resp = client.get("/favicon.ico")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("image/x-icon")
    assert resp.content.startswith(b"\x00\x00\x01\x00")
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "no-referrer"
    assert resp.headers.get("cache-control") == "no-store"


def test_dashboard_phase2_defect_correction_assets_and_docs() -> None:
    client = _local_client()
    css_text = client.get("/static/styles.css").text
    app_text = client.get("/static/app.js").text
    views_text = client.get("/static/views.js").text
    charts_text = client.get("/static/charts.js").text

    # Defect 1 & 5: Finding fingerprint wrapping and mobile topbar responsive wrap
    assert ".detail-meta-grid > *" in css_text
    assert "min-width: 0;" in css_text
    assert "overflow-wrap: anywhere;" in css_text
    assert "flex-wrap: wrap;" in css_text

    # Defect 2: withBusyAction updates buttons without wiping live forms
    assert "syncBusyButtons()" in app_text
    assert "draftRegisterSite" in app_text
    assert "draftScheduleBySite" in app_text
    assert "withBusyAction" in app_text
    with_busy_block = app_text.split("async function withBusyAction", 1)[1].split("async function loadSiteAuxiliaryData", 1)[0]
    assert "renderCurrentView()" not in with_busy_block

    # Defect 3, 6 & 8: terminal report guard, empty check validation, and accessible outbox body toggle
    assert "hasTerminalReport" in views_text
    assert "isTerminalScanStatus(activeScanStatus)" in views_text
    assert "Select at least one check module before starting a scan." in views_text
    assert "notif-body-row" in views_text
    assert '"aria-expanded"' in views_text
    assert '"aria-controls"' in views_text

    # Defect 4: accessible Unscored marker group focus & timestamp disambiguation
    assert "trend-point-group" in charts_text
    assert "buildTrendAxisLabels" in charts_text
    assert "formatShortUtcWithSeconds" in charts_text
    assert '"aria-live": "polite"' in charts_text

    # Documentation: local-operator & trusted local-lab startup
    readme_text = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "trusted_local_lab_origins" in readme_text
    assert "CEHPOINT_TRUSTED_LOCAL_LAB_ORIGINS" in readme_text
    assert "uvicorn website_security_posture_scanner.main:app" in readme_text
