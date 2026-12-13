"""Focused CLI integration tests for Group 6B-2 (FR-19)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import importlib
import io
import json
import logging
from pathlib import Path
import subprocess
import sys
import tomllib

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
from website_security_posture_scanner.cli import (
    DATABASE_URL_ENV_VAR,
    EXIT_CLEAN,
    EXIT_FINDINGS,
    EXIT_OPERATIONAL_OR_INCOMPLETE,
    run_cli,
)
from website_security_posture_scanner.ownership_verification import OwnershipVerificationService
from website_security_posture_scanner.safe_transport import SafeResponse
from website_security_posture_scanner.scan_engine import CheckExecutionContext, CheckRunner
from website_security_posture_scanner.storage import (
    OwnershipChallengeRepository,
    create_sqlite_engine,
    init_db,
)
from website_security_posture_scanner.storage.repository import (
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)

_T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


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


def _error_runner(check_id: str, error_code: str = "timeout_error") -> CheckRunner:
    def _runner(context: CheckExecutionContext) -> CheckResult:
        return CheckResult(
            check_id=check_id,
            status=CheckStatus.ERROR,
            target_origin=context.validated_target.origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code=error_code,
            error_message="Network request timed out.",
        )

    return _runner


def _all_pass_runners() -> dict[str, CheckRunner]:
    return {
        SECURITY_HEADERS_CHECK_ID: _pass_runner(SECURITY_HEADERS_CHECK_ID),
        TLS_CHECK_ID: _pass_runner(TLS_CHECK_ID),
        CERTIFICATE_CHECK_ID: _pass_runner(CERTIFICATE_CHECK_ID),
        COOKIES_CHECK_ID: _pass_runner(COOKIES_CHECK_ID),
        HTTPS_REDIRECT_CHECK_ID: _pass_runner(HTTPS_REDIRECT_CHECK_ID),
        MIXED_CONTENT_CHECK_ID: _pass_runner(MIXED_CONTENT_CHECK_ID),
        EXPOSED_PATHS_CHECK_ID: _pass_runner(EXPOSED_PATHS_CHECK_ID),
    }


def _header_finding_runners(headers: list[tuple[str, str]]) -> dict[str, CheckRunner]:
    def _headers(context: CheckExecutionContext) -> CheckResult:
        resp = SafeResponse(
            url=context.validated_target.url,
            origin=context.validated_target.origin,
            status_code=200,
            headers=httpx.Headers(headers),
            body=b"<html></html>",
            pinned_ip="93.184.216.34",
            hops=(),
            is_local_lab=False,
        )
        return evaluate_security_headers(resp)

    runners = _all_pass_runners()
    runners[SECURITY_HEADERS_CHECK_ID] = _headers
    return runners


def test_pyproject_script_entrypoint_and_help_cli_execution() -> None:
    pyproject_path = Path(__file__).resolve().parents[1] / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    target = data["project"]["scripts"]["cehpoint-scanner"]
    assert target == "website_security_posture_scanner.cli:entrypoint"
    module_name, attr_name = target.split(":", 1)
    assert callable(getattr(importlib.import_module(module_name), attr_name))

    top_help = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert top_help.returncode == 0
    assert "scan" in top_help.stdout
    assert "batch" in top_help.stdout
    assert "CI Exit Codes" in top_help.stdout

    scan_help = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "scan", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert scan_help.returncode == 0
    assert "--site-id" in scan_help.stdout
    assert "--fail-on" in scan_help.stdout
    assert "--json" in scan_help.stdout

    batch_help = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "batch", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert batch_help.returncode == 0
    assert "--site-ids" in batch_help.stdout
    assert "--max-workers" in batch_help.stdout

    version_proc = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert version_proc.returncode == 0
    assert "cehpoint-scanner" in version_proc.stdout


def test_cli_single_scan_exit_codes_json_text_and_secret_hygiene(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    db_file = tmp_path / "cli_single.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    site_repo = SiteRepository(engine, policy)
    challenge_repo = OwnershipChallengeRepository(engine, policy)
    verifier = OwnershipVerificationService(
        challenge_repo,
        site_repo=site_repo,
        txt_resolver=lambda host: [issued.raw_token],
    )

    ext_site = site_repo.register_site(
        name="Client Web", target_url="https://client.example.com/", now=_T0
    )
    issued = verifier.issue_challenge(ext_site.id, method="dns_txt", now=_T0 + timedelta(seconds=1))
    outcome = verifier.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=2))
    assert outcome.verified is True

    # 1. Clean scan -> exit code 0 in both text and JSON modes.
    stdout_text = io.StringIO()
    stderr_text = io.StringIO()
    code_clean = run_cli(
        ["scan", "--db", str(db_file), "--site-id", str(ext_site.id)],
        stdout=stdout_text,
        stderr=stderr_text,
        check_runners=_all_pass_runners(),
        now_fn=lambda: _T0 + timedelta(seconds=10),
    )
    assert code_clean == EXIT_CLEAN
    assert stderr_text.getvalue() == ""
    assert "Posture Score: 100/100 (Strong)" in stdout_text.getvalue()
    assert issued.raw_token not in stdout_text.getvalue()

    # Persisted scan records trigger_source="cli".
    scan_repo = ScanRepository(engine, policy)
    assert scan_repo.list_scans_for_site(ext_site.id)[0].trigger_source == "cli"

    # 2. Scan with missing Referrer-Policy (medium) & missing CSP (high) tests threshold exit codes.
    partial_headers = [
        ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ("X-Frame-Options", "DENY"),
        ("Permissions-Policy", "camera=()"),
        # missing CSP (medium/high) + missing Referrer-Policy (low/medium)
    ]
    stdout_json = io.StringIO()
    stderr_json = io.StringIO()
    code_finding = run_cli(
        [
            "scan",
            "--db",
            str(db_file),
            "--site-id",
            str(ext_site.id),
            "--fail-on",
            "medium",
            "--json",
        ],
        stdout=stdout_json,
        stderr=stderr_json,
        check_runners=_header_finding_runners(partial_headers),
        now_fn=lambda: _T0 + timedelta(seconds=20),
    )
    assert code_finding == EXIT_FINDINGS
    parsed = json.loads(stdout_json.getvalue())
    assert parsed["mode"] == "scan"
    assert parsed["exit_code"] == EXIT_FINDINGS
    assert parsed["scan"]["is_complete_coverage"] is True
    assert parsed["scan"]["posture_score"] is not None
    assert parsed["threshold_matches"]["count"] >= 1
    assert parsed["findings"]
    assert issued.raw_token not in stdout_json.getvalue()
    assert "token_salt" not in stdout_json.getvalue()
    assert "token_hash" not in stdout_json.getvalue()

    # Raising --fail-on threshold to critical ignores medium/high findings -> exit 0.
    stdout_high = io.StringIO()
    code_below_threshold = run_cli(
        [
            "scan",
            "--db",
            str(db_file),
            "--site-id",
            str(ext_site.id),
            "--fail-on",
            "critical",
            "--json",
        ],
        stdout=stdout_high,
        stderr=io.StringIO(),
        check_runners=_header_finding_runners(partial_headers),
        now_fn=lambda: _T0 + timedelta(seconds=25),
    )
    assert code_below_threshold == EXIT_CLEAN
    assert json.loads(stdout_high.getvalue())["threshold_matches"]["count"] == 0

    # 3. Incomplete scan (even with findings present) must return Unscored and exit code 2.
    incomplete_runners = _header_finding_runners(partial_headers)
    incomplete_runners[TLS_CHECK_ID] = _error_runner(TLS_CHECK_ID)
    stdout_inc = io.StringIO()
    code_incomplete = run_cli(
        [
            "scan",
            "--db",
            str(db_file),
            "--site-id",
            str(ext_site.id),
            "--fail-on",
            "low",
            "--json",
        ],
        stdout=stdout_inc,
        stderr=io.StringIO(),
        check_runners=incomplete_runners,
        now_fn=lambda: _T0 + timedelta(seconds=30),
    )
    assert code_incomplete == EXIT_OPERATIONAL_OR_INCOMPLETE
    inc_payload = json.loads(stdout_inc.getvalue())
    assert inc_payload["scan"]["status"] == "partial"
    assert inc_payload["scan"]["is_complete_coverage"] is False
    assert inc_payload["scan"]["posture_score"] is None
    assert inc_payload["scan"]["posture_status"] == "Unscored"
    assert inc_payload["scan"]["failed_check_ids"] == [TLS_CHECK_ID]

    assert issued.raw_token not in caplog.text


def test_cli_authorization_gates_and_invalid_input_exit_2(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "cli_auth.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    site_repo = SiteRepository(engine, policy)

    unverified_ext = site_repo.register_site(
        name="Unverified", target_url="https://unverified.example.com/", now=_T0
    )
    local_lab = site_repo.register_site(
        name="Local Lab",
        target_url="http://127.0.0.1:8080/",
        request_local_lab=True,
        now=_T0,
    )

    # Attempting to pass --local-lab-origin for an external unverified site still fails authorization (exit 2).
    err_buf = io.StringIO()
    out_buf = io.StringIO()
    code_bypass = run_cli(
        [
            "scan",
            "--db",
            str(db_file),
            "--site-id",
            str(unverified_ext.id),
            "--local-lab-origin",
            "https://unverified.example.com",
            "--json",
        ],
        stdout=out_buf,
        stderr=err_buf,
        check_runners=_all_pass_runners(),
        now_fn=lambda: _T0 + timedelta(seconds=5),
    )
    assert code_bypass == EXIT_OPERATIONAL_OR_INCOMPLETE
    err_payload = json.loads(out_buf.getvalue())
    assert err_payload["ok"] is False
    assert err_payload["error"]["code"] == "authorization_error"

    # Registered local-lab site fails without explicit allowlist, succeeds when explicitly configured.
    assert (
        run_cli(
            ["scan", "--db", str(db_file), "--site-id", str(local_lab.id)],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            check_runners=_all_pass_runners(),
            now_fn=lambda: _T0 + timedelta(seconds=6),
        )
        == EXIT_OPERATIONAL_OR_INCOMPLETE
    )
    assert (
        run_cli(
            [
                "scan",
                "--db",
                str(db_file),
                "--site-id",
                str(local_lab.id),
                "--local-lab-origin",
                "http://127.0.0.1:8080",
            ],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
            check_runners=_all_pass_runners(),
            now_fn=lambda: _T0 + timedelta(seconds=7),
        )
        == EXIT_CLEAN
    )

    # Missing DB env/flag, nonexistent site ID, invalid URL, and bad CLI syntax all return exit 2.
    monkeypatch.delenv(DATABASE_URL_ENV_VAR, raising=False)
    for bad_argv in (
        [],
        ["scan", "--site-id", "1"],
        ["scan", "--db", "postgresql://localhost/db", "--site-id", "1"],
        ["scan", "--db", str(db_file), "--site-id", "99999"],
        ["scan", "--db", str(db_file), "--site-id", "0"],
        ["scan", "--db", str(db_file), "--site-id", str(unverified_ext.id), "--check", "bogus"],
    ):
        assert (
            run_cli(
                bad_argv,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                check_runners=_all_pass_runners(),
            )
            == EXIT_OPERATIONAL_OR_INCOMPLETE
        )


def test_cli_batch_scan_exit_codes_failure_isolation_and_validation(tmp_path: Path) -> None:
    db_file = tmp_path / "cli_batch.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    site_repo = SiteRepository(engine, policy)

    s1 = site_repo.register_site(name="Verified 1", target_url="https://s1.example.com/", now=_T0)
    site_repo.set_verification_status(
        s1.id, status="verified", method="dns_txt", now=_T0 + timedelta(seconds=1)
    )
    s2 = site_repo.register_site(name="Verified 2", target_url="https://s2.example.com/", now=_T0)
    site_repo.set_verification_status(
        s2.id, status="verified", method="dns_txt", now=_T0 + timedelta(seconds=1)
    )
    s_unverified = site_repo.register_site(
        name="Blocked", target_url="https://blocked.example.com/", now=_T0
    )

    # 1. Clean multi-site batch -> exit code 0, max-workers=2 bounded concurrency.
    out_clean = io.StringIO()
    code_clean = run_cli(
        [
            "batch",
            "--db",
            str(db_file),
            "--site-ids",
            str(s1.id),
            str(s2.id),
            "--max-workers",
            "2",
            "--json",
        ],
        stdout=out_clean,
        stderr=io.StringIO(),
        check_runners=_all_pass_runners(),
        now_fn=lambda: _T0 + timedelta(seconds=5),
    )
    assert code_clean == EXIT_CLEAN
    clean_payload = json.loads(out_clean.getvalue())
    assert clean_payload["batch"]["status"] == "completed"
    assert clean_payload["batch"]["trigger_source"] == "cli"
    assert clean_payload["batch"]["completed_sites_count"] == 2

    # 2. Complete batch with findings meeting threshold on one site -> exit code 1.
    def headers_bad_on_s2(context: CheckExecutionContext) -> CheckResult:
        if context.validated_target.hostname == "s2.example.com":
            resp = SafeResponse(
                url=context.validated_target.url,
                origin=context.validated_target.origin,
                status_code=200,
                headers=httpx.Headers([]),
                body=b"<html></html>",
                pinned_ip="93.184.216.34",
                hops=(),
                is_local_lab=False,
            )
            return evaluate_security_headers(resp)
        return _pass_runner(SECURITY_HEADERS_CHECK_ID)(context)

    finding_runners = _all_pass_runners()
    finding_runners[SECURITY_HEADERS_CHECK_ID] = headers_bad_on_s2
    out_findings = io.StringIO()
    code_findings = run_cli(
        [
            "batch",
            "--db",
            str(db_file),
            "--site-ids",
            str(s1.id),
            str(s2.id),
            "--fail-on",
            "low",
            "--json",
        ],
        stdout=out_findings,
        stderr=io.StringIO(),
        check_runners=finding_runners,
        now_fn=lambda: _T0 + timedelta(seconds=10),
    )
    assert code_findings == EXIT_FINDINGS
    findings_payload = json.loads(out_findings.getvalue())
    assert findings_payload["batch"]["status"] == "completed"
    assert findings_payload["threshold_matches"]["count"] >= 1

    # 3. Partial/blocked batch (contains unverified site) -> isolates valid site, exits 2.
    out_partial = io.StringIO()
    code_partial = run_cli(
        [
            "batch",
            "--db",
            str(db_file),
            "--site-ids",
            str(s1.id),
            str(s_unverified.id),
        ],
        stdout=out_partial,
        stderr=io.StringIO(),
        check_runners=_all_pass_runners(),
        now_fn=lambda: _T0 + timedelta(seconds=15),
    )
    assert code_partial == EXIT_OPERATIONAL_OR_INCOMPLETE
    assert "Status: partial" in out_partial.getvalue()
    assert "blocked" in out_partial.getvalue()

    # 4. Duplicate site IDs and over-limit workers exit 2.
    for bad_batch_argv in (
        ["batch", "--db", str(db_file), "--site-ids", str(s1.id), str(s1.id)],
        ["batch", "--db", str(db_file), "--site-ids", str(s1.id), "--max-workers", "5"],
        ["batch", "--db", str(db_file), "--site-ids", str(s1.id), "--delay-seconds", "-1"],
    ):
        assert (
            run_cli(
                bad_batch_argv,
                stdout=io.StringIO(),
                stderr=io.StringIO(),
                check_runners=_all_pass_runners(),
            )
            == EXIT_OPERATIONAL_OR_INCOMPLETE
        )


def test_cli_missing_db_parent_dir_and_malformed_json_args_subprocess(tmp_path: Path) -> None:
    missing_parent = tmp_path / "missing_parent_dir"
    missing_db = missing_parent / "scanner.db"

    # 1. Missing SQLite parent directory exits 2 cleanly in both text and JSON modes without tracebacks or path leakage.
    out_text = io.StringIO()
    err_text = io.StringIO()
    code_text = run_cli(
        ["scan", "--db", str(missing_db), "--site-id", "1"],
        stdout=out_text,
        stderr=err_text,
    )
    assert code_text == EXIT_OPERATIONAL_OR_INCOMPLETE
    assert not missing_parent.exists()
    assert out_text.getvalue() == ""
    assert "Traceback" not in err_text.getvalue()
    assert str(missing_parent) not in err_text.getvalue()
    assert "Database storage operation failed." in err_text.getvalue()

    out_json = io.StringIO()
    err_json = io.StringIO()
    code_json = run_cli(
        ["scan", "--db", str(missing_db), "--site-id", "1", "--json"],
        stdout=out_json,
        stderr=err_json,
    )
    assert code_json == EXIT_OPERATIONAL_OR_INCOMPLETE
    assert err_json.getvalue() == ""
    parsed_err = json.loads(out_json.getvalue())
    assert parsed_err["ok"] is False
    assert parsed_err["exit_code"] == EXIT_OPERATIONAL_OR_INCOMPLETE
    assert parsed_err["error"]["code"] == "storage_error"
    assert str(missing_parent) not in out_json.getvalue()

    proc_missing_db = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "scan", "--db", str(missing_db), "--site-id", "1", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_missing_db.returncode == EXIT_OPERATIONAL_OR_INCOMPLETE
    assert "Traceback" not in proc_missing_db.stdout
    assert "Traceback" not in proc_missing_db.stderr
    assert json.loads(proc_missing_db.stdout)["error"]["code"] == "storage_error"

    # 2. Malformed CLI arguments (including --json) return exit code 2 cleanly with JSON errors.
    for bad_args in (
        ["--unknown-flag", "--json"],
        ["scan", "--site-id", "abc", "--json"],
        ["scan", "--json"],
        ["batch", "--site-ids", "1", "--max-workers", "abc", "--json"],
        ["--json"],
    ):
        proc = subprocess.run(
            [sys.executable, "-m", "website_security_posture_scanner", *bad_args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == EXIT_OPERATIONAL_OR_INCOMPLETE, (
            f"Expected exit 2 for {bad_args}, got {proc.returncode}"
        )
        assert "Traceback" not in proc.stdout
        assert "Traceback" not in proc.stderr
        err_obj = json.loads(proc.stdout)
        assert err_obj["ok"] is False
        assert err_obj["exit_code"] == EXIT_OPERATIONAL_OR_INCOMPLETE
        assert err_obj["error"]["code"] == "invalid_arguments"

