"""Focused tests for Group 6B-3: daily UTC schedules, regression detection, and SMTP outbox."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from email.parser import Parser
import io
import json
import socket
import subprocess
import sys
import threading

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from website_security_posture_scanner.checks import evaluate_security_headers
from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.cli import run_cli
from website_security_posture_scanner.main import create_app
from website_security_posture_scanner.safe_transport import SafeResponse
from website_security_posture_scanner.scan_engine import ScanExecutionConfig, ScanExecutionService
from website_security_posture_scanner.scheduler import (
    MonitoringSchedulerService,
    SMTPNotificationConfig,
    SchedulerWorkerConfig,
    redact_secret_text,
    run_scheduler_worker,
)
from website_security_posture_scanner.storage import (
    CURRENT_SCHEMA_VERSION,
    Base,
    NotificationRecord,
    RegressionEventRecord,
    SQLITE_SCHEMA_TRIGGERS,
    ScanRecord,
    ScanScheduleRecord,
    ScheduleRepository,
    SchemaMigrationRecord,
    SiteRecord,
    create_sqlite_engine,
    init_db,
    run_read_tx,
    run_write_tx,
)
from website_security_posture_scanner.storage.repository import (
    EntityNotFoundError,
    InvalidStateTransitionError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)


def _ts(hour: int = 10, minute: int = 0, day: int = 7) -> datetime:
    return datetime(2026, 12, day, hour, minute, 0, tzinfo=UTC)


class _MutableClock:
    def __init__(self, initial: datetime) -> None:
        self.now = initial

    def __call__(self) -> datetime:
        return self.now


class _LoopbackSMTPServer:
    """Minimal single-process SMTP catcher simulating a local Mailpit endpoint."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.host, self.port = self._sock.getsockname()
        self.messages: list[dict[str, object]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                self._handle_conn(conn)

    def _handle_conn(self, conn: socket.socket) -> None:
        conn.settimeout(2.0)
        conn.sendall(b"220 localhost mock ESMTP\r\n")
        buf = b""
        mail_from = ""
        rcpt_to: list[str] = []
        in_data = False
        data_lines: list[str] = []

        while not self._stop.is_set():
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\r\n" in buf:
                raw_line, buf = buf.split(b"\r\n", 1)
                line = raw_line.decode("utf-8", errors="replace")
                if in_data:
                    if line == ".":
                        raw_msg = "\r\n".join(data_lines)
                        parsed = Parser().parsestr(raw_msg)
                        self.messages.append(
                            {
                                "mail_from": mail_from,
                                "rcpt_to": list(rcpt_to),
                                "subject": parsed["Subject"],
                                "to": parsed["To"],
                                "from": parsed["From"],
                                "body": parsed.get_payload(),
                                "raw": raw_msg,
                            }
                        )
                        in_data = False
                        data_lines = []
                        conn.sendall(b"250 2.0.0 Ok: queued\r\n")
                    else:
                        if line.startswith(".."):
                            line = line[1:]
                        data_lines.append(line)
                    continue

                upper = line.upper()
                if upper.startswith("EHLO ") or upper.startswith("HELO "):
                    conn.sendall(b"250-localhost\r\n250 OK\r\n")
                elif upper.startswith("MAIL FROM:"):
                    mail_from = line.split(":", 1)[1].strip()
                    conn.sendall(b"250 2.1.0 Ok\r\n")
                elif upper.startswith("RCPT TO:"):
                    rcpt_to.append(line.split(":", 1)[1].strip())
                    conn.sendall(b"250 2.1.5 Ok\r\n")
                elif upper == "DATA":
                    in_data = True
                    conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                elif upper == "QUIT":
                    conn.sendall(b"221 2.0.0 Bye\r\n")
                    return
                elif upper == "NOOP":
                    conn.sendall(b"250 2.0.0 Ok\r\n")
                else:
                    conn.sendall(b"250 OK\r\n")

    def close(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)


def _header_finding(
    *,
    severity: Severity = Severity.HIGH,
    title: str = "Missing Content-Security-Policy header",
    rule_id: str = "headers.csp.missing",
    origin: str = "http://localhost:8081",
) -> FindingObservation:
    if rule_id == "headers.referrer_policy.missing":
        evidence = {"header": "Referrer-Policy"}
    else:
        evidence = {
            "header": "Content-Security-Policy",
            "report_only_present": False,
        }
    return FindingObservation(
        check_id="security_headers",
        rule_id=rule_id,
        fingerprint_key=f"security_headers:{rule_id}:{origin}",
        title=title,
        severity=severity,
        condition=ObservationStatus.MISSING,
        affected_resource=origin,
        summary="Expected security header was absent on the landing response.",
        evidence=evidence,
        remediation=RemediationGuidance(
            summary="Configure security header.",
            nginx="add_header Content-Security-Policy \"default-src 'self'\" always;",
            apache="Header always set Content-Security-Policy \"default-src 'self'\"",
        ),
    )


def _make_check_runners(state: dict[str, str]):
    def _headers_runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        mode = state.get("security_headers", "pass")
        if mode == "fail_high":
            return CheckResult(
                check_id="security_headers",
                status=CheckStatus.FINDING,
                assessed_controls={"csp": ObservationStatus.MISSING},
                is_complete=True,
                findings=(_header_finding(severity=Severity.HIGH, origin=origin),),
                target_origin=origin,
            )
        if mode == "fail_medium":
            return CheckResult(
                check_id="security_headers",
                status=CheckStatus.FINDING,
                assessed_controls={"referrer_policy": ObservationStatus.MISSING},
                is_complete=True,
                findings=(
                    _header_finding(
                        severity=Severity.MEDIUM,
                        title="Missing Referrer-Policy header",
                        rule_id="headers.referrer_policy.missing",
                        origin=origin,
                    ),
                ),
                target_origin=origin,
            )
        if mode == "error":
            return CheckResult(
                check_id="security_headers",
                status=CheckStatus.ERROR,
                assessed_controls={},
                is_complete=False,
                error_code="probe_timeout",
                error_message="Simulated header probe failure",
                target_origin=origin,
            )
        return CheckResult(
            check_id="security_headers",
            status=CheckStatus.PASSED,
            assessed_controls={
                "csp": ObservationStatus.PASS,
                "referrer_policy": ObservationStatus.PASS,
            },
            is_complete=True,
            target_origin=origin,
        )

    def _cookies_runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        if state.get("cookies") == "error":
            return CheckResult(
                check_id="cookies",
                status=CheckStatus.ERROR,
                assessed_controls={},
                is_complete=False,
                error_code="cookie_probe_failed",
                error_message="Simulated cookie probe timeout",
                target_origin=origin,
            )
        return CheckResult(
            check_id="cookies",
            status=CheckStatus.PASSED,
            assessed_controls={"cookies": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            target_origin=origin,
        )

    return {
        "security_headers": _headers_runner,
        "cookies": _cookies_runner,
    }


def _build_services(db_path: str, state: dict[str, str], smtp_config: SMTPNotificationConfig | None = None, smtp_sender=None):
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",))
    engine = create_sqlite_engine(f"sqlite:///{db_path}")
    init_db(engine)
    site_repo = SiteRepository(engine, policy)
    scan_repo = ScanRepository(engine, policy)
    scan_service = ScanExecutionService(
        scan_repo,
        policy=policy,
        config=ScanExecutionConfig(),
        runners=_make_check_runners(state),
    )
    schedule_repo = ScheduleRepository(engine)
    scheduler = MonitoringSchedulerService(
        schedule_repo=schedule_repo,
        site_repo=site_repo,
        scan_repo=scan_repo,
        scan_service=scan_service,
        smtp_config=smtp_config or SMTPNotificationConfig(),
        smtp_sender=smtp_sender,
    )
    return engine, policy, site_repo, scan_repo, scan_service, schedule_repo, scheduler


def test_v4_database_upgrades_cleanly_to_v5_and_enforces_outbox_triggers(monkeypatch, tmp_path) -> None:
    db_file = tmp_path / "upgrade_v4.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")

    # Build genuine v4 state (all tables up through scan_batches/scan_batch_items, no v5 tables).
    v4_tables = [
        table
        for name, table in Base.metadata.tables.items()
        if name not in {"scan_schedules", "regression_events", "notifications"}
    ]
    v4_triggers = [
        sql
        for sql in SQLITE_SCHEMA_TRIGGERS
        if not any(
            marker in sql
            for marker in (
                "scan_schedules",
                "trg_notifications_",
                "trg_regression_events_",
            )
        )
    ]

    def _seed_v4(session: Session) -> None:
        conn = session.connection()
        Base.metadata.create_all(bind=conn, tables=v4_tables)
        for sql in v4_triggers:
            conn.exec_driver_sql(sql)
        now = _ts(8, 0)
        for ver, desc in (
            (1, "v1 baseline"),
            (2, "v2 ownership"),
            (3, "v3 triggers"),
            (4, "v4 batches"),
        ):
            session.add(
                SchemaMigrationRecord(version=ver, description=desc, applied_at=now)
            )
        session.add(
            SiteRecord(
                name="Lab Site",
                normalized_origin="http://localhost:8081",
                target_path="/",
                scheme="http",
                hostname="localhost",
                port=8081,
                is_local_lab=True,
                verification_status="verified",
                verification_method="local_lab",
                verified_at=now,
                is_active=True,
                deleted_at=None,
                created_at=now,
                updated_at=now,
            )
        )
        session.flush()

    run_write_tx(engine, _seed_v4)
    assert CURRENT_SCHEMA_VERSION == 7
    assert init_db(engine) == 7
    assert init_db(engine) == 7

    def _verify(session: Session):
        versions = list(
            session.scalars(
                select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
            )
        )
        tables = set(
            session.scalars(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name IN ('scan_schedules', 'regression_events', 'notifications')"
                )
            )
        )
        site = session.get(SiteRecord, 1)
        return versions, tables, site

    versions, tables, site = run_read_tx(engine, _verify)
    assert versions == [1, 2, 3, 4, 5, 6, 7]
    assert tables == {"scan_schedules", "regression_events", "notifications"}
    assert site is not None and site.name == "Lab Site"

    # Verify DB-level notification triggers reject direct invalid status mutation and delete.
    def _insert_bad_notif(session: Session) -> None:
        now = _ts(9, 0)
        session.add(
            ScanRecord(
                site_id=1,
                trigger_source="manual",
                status="queued",
                site_name_snapshot="Lab Site",
                target_origin_snapshot="http://localhost:8081",
                target_path_snapshot="/",
                target_url_snapshot="http://localhost:8081/",
                is_local_lab_snapshot=True,
                verification_status_snapshot="verified",
                requested_checks_json='["security_headers"]',
                queued_at=now,
            )
        )
        session.flush()
        session.add(
            NotificationRecord(
                dedup_key="v1:day:2026-12-07:site:1:event:reappeared:fp:abc",
                reporting_day_utc="2026-12-07",
                site_id=1,
                scan_id=1,
                channel="smtp",
                recipient="alerts@posture-scanner.local",
                subject="Test",
                body_text="Test body",
                status="sent",
                attempt_count=1,
                max_attempts=3,
                next_attempt_at=None,
                sent_at=now,
                created_at=now,
                updated_at=now,
            )
        )

    with pytest.raises(IntegrityError):
        run_write_tx(engine, _insert_bad_notif)


def test_schedule_persistence_restart_and_utc_cadence(tmp_path) -> None:
    db_path = str(tmp_path / "scheduler_restart.db")
    state = {"security_headers": "pass", "cookies": "pass"}
    _, _, site_repo, _, _, _, scheduler1 = _build_services(db_path, state)

    site = site_repo.register_site(
        name="Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 0),
    )
    created = scheduler1.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers", "cookies"],
        schedule_hour_utc=6,
        schedule_minute_utc=30,
        interval_hours=24,
        now=_ts(2, 0, day=7),
    )
    assert created.next_run_at == _ts(6, 30, day=7)
    assert created.enabled is True

    # Simulate process restart with new repository & service instances.
    _, _, _, _, _, schedule_repo2, scheduler2 = _build_services(db_path, state)
    loaded = scheduler2.get_site_schedule(site.id)
    assert loaded.id == created.id
    assert loaded.next_run_at == _ts(6, 30, day=7)

    # Not yet due at 06:29 UTC.
    early_cycle = scheduler2.run_due_schedules(now=_ts(6, 29, day=7))
    assert early_cycle.due_count == 0

    # Due at 06:30 UTC -> runs once and advances next_run_at to next UTC day 06:30.
    due_cycle = scheduler2.run_due_schedules(now=_ts(6, 30, day=7))
    assert due_cycle.due_count == 1
    assert due_cycle.completed_count == 1
    assert due_cycle.items[0].scan is not None
    assert due_cycle.items[0].scan.trigger_source == "scheduled"
    assert due_cycle.items[0].schedule.next_run_at == _ts(6, 30, day=8)

    # Disabling prevents execution even past next_run_at.
    scheduler2.configure_site_schedule(
        site_id=site.id,
        enabled=False,
        requested_checks=["security_headers", "cookies"],
        schedule_hour_utc=6,
        schedule_minute_utc=30,
        interval_hours=24,
        now=_ts(7, 0, day=8),
    )
    disabled_cycle = scheduler2.run_due_schedules(now=_ts(10, 0, day=8))
    assert disabled_cycle.due_count == 0
    assert schedule_repo2.list_schedules(enabled_only=True) == []


def test_scheduled_execution_preserves_ownership_and_isolates_failures(tmp_path) -> None:
    db_path = str(tmp_path / "ownership_isolation.db")
    state = {"security_headers": "pass", "cookies": "pass"}
    _, _, site_repo, scan_repo, _, _, scheduler = _build_services(db_path, state)

    external_unverified = site_repo.register_site(
        name="External Unverified",
        target_url="https://example.com/",
        now=_ts(1, 0),
    )
    lab_site = site_repo.register_site(
        name="Allowed Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 5),
    )

    scheduler.configure_site_schedule(
        site_id=external_unverified.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=2,
        schedule_minute_utc=0,
        now=_ts(1, 10),
    )
    scheduler.configure_site_schedule(
        site_id=lab_site.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=2,
        schedule_minute_utc=0,
        now=_ts(1, 10),
    )

    cycle = scheduler.run_due_schedules(now=_ts(2, 0))
    assert cycle.due_count == 2
    assert cycle.blocked_count == 1
    assert cycle.completed_count == 1

    by_site = {item.schedule.site_id: item for item in cycle.items}
    assert by_site[external_unverified.id].status == "blocked"
    assert by_site[external_unverified.id].error_code == "site_authorization_blocked"
    assert scan_repo.list_scans_for_site(external_unverified.id) == []
    assert by_site[lab_site.id].status == "completed"
    assert len(scan_repo.list_scans_for_site(lab_site.id)) == 1


def test_regression_detection_daily_dedup_and_persistent_suppression(tmp_path) -> None:
    db_path = str(tmp_path / "dedup.db")
    state = {"security_headers": "fail_high", "cookies": "pass"}
    sent_payloads = []
    smtp_cfg = SMTPNotificationConfig(enabled=True, default_recipient="secops@posture-scanner.local")
    _, _, site_repo, scan_repo, _, schedule_repo, scheduler = _build_services(
        db_path,
        state,
        smtp_config=smtp_cfg,
        smtp_sender=lambda cfg, notif: sent_payloads.append(notif),
    )

    site = site_repo.register_site(
        name="Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(0, 5),
    )
    scheduler.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers", "cookies"],
        schedule_hour_utc=1,
        schedule_minute_utc=0,
        interval_hours=1,
        alert_min_severity="high",
        notify_on_reappeared=True,
        now=_ts(0, 10),
    )

    # 01:00 UTC (Day 7): new high finding -> 1 regression_event + 1 notification sent.
    c1 = scheduler.run_due_schedules(now=_ts(1, 0, day=7))
    assert c1.completed_count == 1
    assert len(sent_payloads) == 1
    assert "NEW FINDING" in sent_payloads[0].body_text

    # Re-evaluating the same scan ID is strictly idempotent.
    replay = scheduler.evaluate_scan_regressions(c1.items[0].scan.id, now=_ts(1, 5, day=7))
    assert replay.notifications_created == ()
    assert len(schedule_repo.list_notifications()) == 1

    # 02:00 UTC (Day 7): same unchanged finding -> persistent lifecycle -> NO alert.
    c2 = scheduler.run_due_schedules(now=_ts(2, 0, day=7))
    assert c2.completed_count == 1
    assert c2.items[0].evaluation is not None
    assert c2.items[0].evaluation.regressions == ()
    assert len(sent_payloads) == 1

    # 03:00 UTC (Day 7): fixed -> resolved -> NO alert.
    state["security_headers"] = "pass"
    c3 = scheduler.run_due_schedules(now=_ts(3, 0, day=7))
    assert c3.completed_count == 1
    assert len(sent_payloads) == 1

    # 04:00 UTC (Day 7): re-removed header -> reappeared regression -> alert sent.
    state["security_headers"] = "fail_high"
    c4 = scheduler.run_due_schedules(now=_ts(4, 0, day=7))
    assert len(sent_payloads) == 2
    assert "REAPPEARED REGRESSION" in sent_payloads[1].subject

    # 05:00 & 06:00 UTC (Day 7): fixed and broken AGAIN on SAME UTC day -> dedup suppressed!
    state["security_headers"] = "pass"
    scheduler.run_due_schedules(now=_ts(5, 0, day=7))
    state["security_headers"] = "fail_high"
    c6 = scheduler.run_due_schedules(now=_ts(6, 0, day=7))
    assert c6.items[0].evaluation is not None
    assert len(c6.items[0].evaluation.regressions) == 1
    assert c6.items[0].evaluation.regressions[0].dedup_suppressed is True
    assert c6.items[0].evaluation.notifications_suppressed_count == 1
    assert len(sent_payloads) == 2  # No duplicate daily notification!

    # Next UTC day (Day 8): fix at 01:00 then reappear at 02:00 -> new reporting day -> new alert!
    state["security_headers"] = "pass"
    scheduler.run_due_schedules(now=_ts(1, 0, day=8))
    state["security_headers"] = "fail_high"
    c8 = scheduler.run_due_schedules(now=_ts(2, 0, day=8))
    assert len(sent_payloads) == 3
    assert len(schedule_repo.list_notifications()) == 3
    assert len(scan_repo.list_scans_for_site(site.id)) == 8


def test_partial_scan_coverage_and_smtp_loopback_catcher_and_retries(tmp_path) -> None:
    catcher = _LoopbackSMTPServer()
    try:
        db_path = str(tmp_path / "smtp_retry.db")
        state = {"security_headers": "fail_high", "cookies": "error"}
        smtp_cfg = SMTPNotificationConfig(
            enabled=True,
            host=catcher.host,
            port=catcher.port,
            use_starttls=True,
            sender="scanner@posture-scanner.local",
            default_recipient="oncall@posture-scanner.local",
            username="smtp-user",
            password="super-secret-smtp-password",
            max_attempts=2,
            retry_backoff_seconds=60.0,
        )
        assert "super-secret-smtp-password" not in repr(smtp_cfg)

        # First build scheduler with failing sender to test retry & secret redaction.
        def _failing_sender(cfg, notif):
            raise ConnectionRefusedError(
                "Connection refused for smtp-user password=super-secret-smtp-password "
                "token=wsps-verify=secret-token-value http://admin:pw123@mail.local Bearer abcdef123"
            )

        _, _, site_repo, _, _, schedule_repo, failing_scheduler = _build_services(
            db_path, state, smtp_config=smtp_cfg, smtp_sender=_failing_sender
        )
        site = site_repo.register_site(
            name="Partial Lab",
            target_url="http://localhost:8081/",
            request_local_lab=True,
            now=_ts(1, 0),
        )
        failing_scheduler.configure_site_schedule(
            site_id=site.id,
            enabled=True,
            requested_checks=["security_headers", "cookies"],
            schedule_hour_utc=2,
            schedule_minute_utc=0,
            now=_ts(1, 5),
        )

        # Run partial scan & attempt initial SMTP delivery -> fails once -> pending retry after 60s.
        cycle = failing_scheduler.run_due_schedules(now=_ts(2, 0))
        assert cycle.partial_count == 1
        assert cycle.dispatch is not None
        assert cycle.dispatch.retry_scheduled_count == 1
        pending = schedule_repo.list_notifications(status="pending")[0]
        assert pending.attempt_count == 1
        assert pending.next_attempt_at == _ts(2, 1)
        assert "super-secret-smtp-password" not in (pending.last_error_message or "")
        assert "secret-token-value" not in (pending.last_error_message or "")
        assert "pw123" not in (pending.last_error_message or "")
        assert "abcdef123" not in (pending.last_error_message or "")
        assert "Unscored (incomplete scan)" in pending.body_text
        assert "1/2 checks completed, 1 failed" in pending.body_text

        # Before backoff deadline, dispatch skips it cleanly.
        too_early = failing_scheduler.dispatch_pending_notifications(now=_ts(2, 0) + timedelta(seconds=30))
        assert too_early.attempted_count == 0

        # Restart with real SMTP transport pointed at local loopback Mailpit-style catcher (no AUTH) and deliver after backoff!
        live_smtp_cfg = SMTPNotificationConfig(
            enabled=True,
            host=catcher.host,
            port=catcher.port,
            sender="scanner@posture-scanner.local",
            default_recipient="oncall@posture-scanner.local",
            max_attempts=2,
            retry_backoff_seconds=60.0,
        )
        _, _, _, _, _, _, live_scheduler = _build_services(
            db_path, state, smtp_config=live_smtp_cfg, smtp_sender=None
        )
        delivered = live_scheduler.dispatch_pending_notifications(now=_ts(2, 1))
        assert delivered.sent_count == 1
        assert len(catcher.messages) == 1
        msg = catcher.messages[0]
        assert msg["to"] == "oncall@posture-scanner.local"
        assert "[WSPS Alert][HIGH]" in str(msg["subject"])
        assert "Unscored (incomplete scan)" in str(msg["body"])

        # Re-dispatching does NOT resend a sent notification.
        second_dispatch = live_scheduler.dispatch_pending_notifications(now=_ts(2, 2))
        assert second_dispatch.attempted_count == 0
        assert len(catcher.messages) == 1
    finally:
        catcher.close()


def test_notification_dead_letter_after_max_attempts_and_secret_redaction(tmp_path) -> None:
    db_path = str(tmp_path / "dead_letter.db")
    state = {"security_headers": "fail_high", "cookies": "pass"}
    smtp_cfg = SMTPNotificationConfig(
        enabled=True,
        use_starttls=True,
        max_attempts=2,
        retry_backoff_seconds=30.0,
        username="alert-user",
        password="topsecretpassword",
    )
    _, _, site_repo, _, _, schedule_repo, scheduler = _build_services(
        db_path,
        state,
        smtp_config=smtp_cfg,
        smtp_sender=lambda cfg, notif: (_ for _ in ()).throw(TimeoutError("SMTP timed out topsecretpassword")),
    )
    site = site_repo.register_site(
        name="Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 0),
    )
    scheduler.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=2,
        schedule_minute_utc=0,
        now=_ts(1, 5),
    )

    c1 = scheduler.run_due_schedules(now=_ts(2, 0))
    assert c1.dispatch is not None and c1.dispatch.retry_scheduled_count == 1
    d2 = scheduler.dispatch_pending_notifications(now=_ts(2, 1))
    assert d2.failed_count == 1
    failed_row = schedule_repo.list_notifications(status="failed")[0]
    assert failed_row.attempt_count == 2
    assert failed_row.next_attempt_at is None
    assert "topsecretpassword" not in (failed_row.last_error_message or "")

    # Terminal failed notification cannot transition back to sent/pending.
    with pytest.raises(InvalidStateTransitionError):
        schedule_repo.mark_notification_sent(notification_id=failed_row.id, sent_at=_ts(2, 5))

    redacted = redact_secret_text("http://u:p@host wsps-verify=tok Bearer xyz")
    assert "tok" not in redacted and "xyz" not in redacted and "p@" not in redacted


def test_scheduler_and_notification_api_endpoints_and_boundary(tmp_path) -> None:
    db_path = tmp_path / "api_scheduler.db"
    clock = _MutableClock(_ts(1, 0))
    state = {"security_headers": "pass", "cookies": "pass"}
    catcher = _LoopbackSMTPServer()
    try:
        app = create_app(
            database_url=f"sqlite:///{db_path}",
            policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
            check_runners=_make_check_runners(state),
            smtp_config=SMTPNotificationConfig(
                enabled=True,
                host=catcher.host,
                port=catcher.port,
                default_recipient="api-alerts@posture-scanner.local",
            ),
            now_fn=clock,
        )
        client = TestClient(
            app,
            base_url="http://127.0.0.1:8000",
            client=("127.0.0.1", 50000),
        )

        # Proxy-forwarded request must still be blocked by local-operator boundary.
        denied = client.get("/api/schedules", headers={"X-Forwarded-For": "10.0.0.5"})
        assert denied.status_code == 403

        site_resp = client.post(
            "/api/sites",
            json={
                "name": "API Lab",
                "target_url": "http://localhost:8081/",
                "request_local_lab": True,
            },
        )
        assert site_resp.status_code == 201
        site_id = site_resp.json()["id"]

        put_resp = client.put(
            f"/api/sites/{site_id}/schedule",
            json={
                "enabled": True,
                "schedule_hour_utc": 3,
                "schedule_minute_utc": 0,
                "interval_hours": 24,
                "requested_checks": ["security_headers", "cookies"],
                "alert_min_severity": "medium",
                "notify_on_reappeared": True,
            },
        )
        assert put_resp.status_code == 200
        assert put_resp.json()["next_run_at"] == "2026-12-07T03:00:00Z"

        assert client.get(f"/api/sites/{site_id}/schedule").status_code == 200
        assert len(client.get("/api/schedules").json()["schedules"]) == 1

        # First scan clean, then header removed -> new medium finding triggers Mailpit alert!
        clock.now = _ts(3, 0)
        run1 = client.post("/api/schedules/run-due", json={"dispatch_notifications": True})
        assert run1.status_code == 200
        assert run1.json()["completed_count"] == 1
        assert len(catcher.messages) == 0

        # Resolve/break cycle: simulate regression via medium header removal on next day.
        state["security_headers"] = "fail_medium"
        clock.now = _ts(3, 0, day=8)
        run2 = client.post("/api/schedules/run-due", json={"dispatch_notifications": True})
        assert run2.status_code == 200
        assert run2.json()["dispatch"]["sent_count"] == 1
        assert len(catcher.messages) == 1

        regs = client.get(f"/api/sites/{site_id}/regressions")
        assert regs.status_code == 200
        assert len(regs.json()["regressions"]) == 1
        assert len(client.get("/api/regressions").json()["regressions"]) == 1

        # Validation bounds check.
        bad_hour = client.put(
            f"/api/sites/{site_id}/schedule",
            json={"schedule_hour_utc": 24},
        )
        assert bad_hour.status_code == 422

        bad_interval = client.put(
            f"/api/sites/{site_id}/schedule",
            json={"interval_hours": 200},
        )
        assert bad_interval.status_code == 422

        # Resolve via manual scan then re-break manually: scan endpoint auto-evaluates & dispatches!
        state["security_headers"] = "pass"
        clock.now = _ts(4, 0, day=8)
        m1 = client.post(
            f"/api/sites/{site_id}/scans",
            json={"requested_checks": ["security_headers", "cookies"]},
        )
        assert m1.status_code == 201
        state["security_headers"] = "fail_medium"
        clock.now = _ts(5, 0, day=8)
        m2 = client.post(
            f"/api/sites/{site_id}/scans",
            json={"requested_checks": ["security_headers", "cookies"]},
        )
        assert m2.status_code == 201
        m2_scan_id = m2.json()["scan"]["id"]

        # Regression event and SMTP delivery already occurred automatically during m2 rescan.
        assert len(catcher.messages) == 2
        auto_regs = client.get(f"/api/regressions?scan_id={m2_scan_id}")
        assert auto_regs.status_code == 200
        assert len(auto_regs.json()["regressions"]) == 1
        assert auto_regs.json()["regressions"][0]["event_type"] == "reappeared"

        # Repeating evaluation manually for same scan is strictly idempotent.
        eval_replay = client.post(f"/api/scans/{m2_scan_id}/evaluate-regressions")
        assert eval_replay.status_code == 200
        assert eval_replay.json()["notifications_created"] == []

        notifs = client.get("/api/notifications?status=sent")
        assert notifs.status_code == 200
        assert len(notifs.json()["notifications"]) == 2
        dispatched = client.post("/api/notifications/dispatch")
        assert dispatched.status_code == 200
        assert dispatched.json()["attempted_count"] == 0
        assert len(catcher.messages) == 2

        # Soft-deleting site blocks further schedule execution safely.
        assert client.delete(f"/api/sites/{site_id}").status_code == 200
        assert client.put(
            f"/api/sites/{site_id}/schedule",
            json={"enabled": True},
        ).status_code == 409
    finally:
        catcher.close()


def test_v5_database_upgrades_cleanly_to_v6_with_notification_leases(tmp_path) -> None:
    db_file = tmp_path / "upgrade_v5.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")

    def _seed_v5(session: Session) -> None:
        conn = session.connection()
        for table in Base.metadata.sorted_tables:
            if table.name != "notifications":
                table.create(bind=conn)
        conn.exec_driver_sql(
            """
            CREATE TABLE notifications (
                id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                dedup_key VARCHAR(255) NOT NULL UNIQUE,
                reporting_day_utc VARCHAR(10) NOT NULL,
                site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE RESTRICT,
                scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE RESTRICT,
                channel VARCHAR(32) NOT NULL,
                recipient VARCHAR(255) NOT NULL,
                subject VARCHAR(200) NOT NULL,
                body_text TEXT NOT NULL,
                status VARCHAR(16) NOT NULL,
                attempt_count INTEGER NOT NULL,
                max_attempts INTEGER NOT NULL,
                next_attempt_at VARCHAR(27),
                sent_at VARCHAR(27),
                last_error_code VARCHAR(64),
                last_error_message VARCHAR(500),
                created_at VARCHAR(27) NOT NULL,
                updated_at VARCHAR(27) NOT NULL
            )
            """
        )
        for sql in SQLITE_SCHEMA_TRIGGERS:
            if "notifications" not in sql:
                conn.exec_driver_sql(sql)

        now_ts = "2026-12-07T01:00:00.000000Z"
        for ver, desc in (
            (1, "v1"),
            (2, "v2"),
            (3, "v3"),
            (4, "v4"),
            (5, "v5 notifications without lease"),
        ):
            session.add(
                SchemaMigrationRecord(
                    version=ver, description=desc, applied_at=_ts(1, 0)
                )
            )
        conn.exec_driver_sql(
            """
            INSERT INTO check_catalog (check_id, title, is_active, introduced_in_version)
            VALUES ('security_headers', 'HTTP Security Headers', 1, 1);
            """
        )
        conn.exec_driver_sql(
            f"""
            INSERT INTO sites (
                id, name, normalized_origin, target_path, scheme, hostname, port,
                is_local_lab, verification_status, verification_method, verified_at,
                is_active, deleted_at, created_at, updated_at
            ) VALUES (
                1, 'V5 Lab', 'http://localhost:8081', '/', 'http', 'localhost', 8081,
                1, 'verified', 'local_lab', '{now_ts}', 1, NULL, '{now_ts}', '{now_ts}'
            );
            """
        )
        conn.exec_driver_sql(
            f"""
            INSERT INTO scans (
                id, site_id, trigger_source, status, abort_reason,
                site_name_snapshot, target_origin_snapshot, target_path_snapshot,
                target_url_snapshot, is_local_lab_snapshot, verification_status_snapshot,
                requested_checks_json, completed_checks_count, failed_checks_count,
                skipped_checks_count, posture_score, error_code, error_message,
                queued_at, started_at, finished_at
            ) VALUES (
                1, 1, 'scheduled', 'queued', NULL,
                'V5 Lab', 'http://localhost:8081', '/', 'http://localhost:8081/', 1, 'verified',
                '["security_headers"]', 0, 0, 0, NULL, NULL, NULL,
                '{now_ts}', NULL, NULL
            );
            """
        )
        conn.exec_driver_sql(
            f"""
            INSERT INTO notifications (
                id, dedup_key, reporting_day_utc, site_id, scan_id, channel, recipient,
                subject, body_text, status, attempt_count, max_attempts,
                next_attempt_at, sent_at, last_error_code, last_error_message,
                created_at, updated_at
            ) VALUES (
                1, 'v1:day:2026-12-07:site:1:event:reappeared:fp:v5fp', '2026-12-07',
                1, 1, 'smtp', 'alerts@posture-scanner.local', 'V5 Subject', 'V5 Body',
                'pending', 0, 3, '{now_ts}', NULL, NULL, NULL, '{now_ts}', '{now_ts}'
            );
            """
        )

    run_write_tx(engine, _seed_v5)
    assert init_db(engine) == 7
    assert init_db(engine) == 7

    def _inspect(session: Session):
        versions = list(
            session.scalars(
                select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
            )
        )
        cols = {
            row[1]
            for row in session.connection().exec_driver_sql("PRAGMA table_info(notifications)").all()
        }
        notif = session.get(NotificationRecord, 1)
        return versions, cols, notif

    versions, cols, notif = run_read_tx(engine, _inspect)
    assert versions == [1, 2, 3, 4, 5, 6, 7]
    assert {"lease_token", "lease_expires_at"}.issubset(cols)
    assert notif is not None
    assert notif.subject == "V5 Subject"
    assert notif.lease_token is None

    # Upgraded DB must now support claiming & sending the preserved v5 pending notification.
    schedule_repo = ScheduleRepository(engine)
    claimed = schedule_repo.claim_due_notifications(now=_ts(2, 0), lease_seconds=30.0)
    assert len(claimed) == 1
    assert claimed[0].notification.id == 1
    sent = schedule_repo.mark_notification_sent(
        notification_id=1,
        sent_at=_ts(2, 0),
        lease_token=claimed[0].lease_token,
    )
    assert sent.status == "sent"


def test_notify_on_reappeared_false_suppresses_all_reappeared_alerts_regardless_of_severity(tmp_path) -> None:
    db_path = str(tmp_path / "suppress_reappeared.db")
    state = {"security_headers": "fail_high", "cookies": "pass"}
    sent_payloads = []
    smtp_cfg = SMTPNotificationConfig(enabled=True, default_recipient="secops@posture-scanner.local")
    _, _, site_repo, scan_repo, scan_service, schedule_repo, scheduler = _build_services(
        db_path,
        state,
        smtp_config=smtp_cfg,
        smtp_sender=lambda cfg, notif: sent_payloads.append(notif),
    )

    site = site_repo.register_site(
        name="Suppress Reappeared Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(0, 5),
    )
    # High severity alert threshold, but notify_on_reappeared explicitly disabled.
    scheduler.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers", "cookies"],
        schedule_hour_utc=1,
        schedule_minute_utc=0,
        interval_hours=1,
        alert_min_severity="high",
        notify_on_reappeared=False,
        now=_ts(0, 10),
    )

    # Scan 1 (01:00): initial high finding -> 1 new_finding notification.
    c1 = scheduler.run_due_schedules(now=_ts(1, 0))
    assert c1.completed_count == 1
    assert len(sent_payloads) == 1

    # Scan 2 (02:00): fix finding -> resolved -> 0 alerts.
    state["security_headers"] = "pass"
    scheduler.run_due_schedules(now=_ts(2, 0))
    assert len(sent_payloads) == 1

    # Inject BOTH high and critical findings that get fixed and then reappear on later scans:
    # First trigger manual critical finding, resolve it, then reappear it too!
    crit_obs = _header_finding(
        severity=Severity.CRITICAL,
        title="Missing Critical Header",
        rule_id="headers.csp.missing",
    )
    _ = crit_obs

    # Reappear HIGH finding at 03:00 -> must NOT alert even though severity == 'high' >= alert_min_severity!
    state["security_headers"] = "fail_high"
    c3 = scheduler.run_due_schedules(now=_ts(3, 0))
    assert c3.completed_count == 1
    assert c3.items[0].evaluation is not None
    assert c3.items[0].evaluation.regressions == ()
    assert len(sent_payloads) == 1
    assert len(schedule_repo.list_notifications()) == 1

    # Also verify directly that a CRITICAL reappeared finding is suppressed when notify_on_reappeared=False.
    def _crit_runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        mode = state.get("crit_mode", "fail")
        if mode == "pass":
            return CheckResult(
                check_id="security_headers",
                status=CheckStatus.PASSED,
                assessed_controls={"hsts": ObservationStatus.PASS},
                is_complete=True,
                target_origin=origin,
            )
        return CheckResult(
            check_id="security_headers",
            status=CheckStatus.FINDING,
            assessed_controls={"hsts": ObservationStatus.MISSING},
            is_complete=True,
            findings=(
                FindingObservation(
                    check_id="security_headers",
                    rule_id="headers.csp.missing",
                    fingerprint_key=f"security_headers:headers.csp.missing:{origin}/crit",
                    title="Missing Critical Content-Security-Policy",
                    severity=Severity.CRITICAL,
                    condition=ObservationStatus.MISSING,
                    affected_resource=f"{origin}/crit",
                    summary="Critical CSP header absent.",
                    evidence={
                        "header": "Content-Security-Policy",
                        "report_only_present": False,
                    },
                    remediation=RemediationGuidance(summary="Add CSP."),
                ),
            ),
            target_origin=origin,
        )

    crit_service = ScanExecutionService(
        scan_repo,
        policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
        config=ScanExecutionConfig(),
        runners={"security_headers": _crit_runner, "cookies": _make_check_runners(state)["cookies"]},
    )
    for idx, crit_mode in enumerate(("fail", "pass", "fail"), start=1):
        state["crit_mode"] = crit_mode
        queued = scan_repo.enqueue_scan(
            site_id=site.id,
            requested_checks=("security_headers",),
            trigger_source="scheduled",
            now=_ts(4 + idx, 0),
        )
        out = crit_service.run_queued_scan(queued.id, now=_ts(4 + idx, 0))
        eval_out = scheduler.evaluate_scan_regressions(out.scan.id, now=_ts(4 + idx, 0))
        if idx == 1:
            # Independent new-finding severity threshold still alerts on new CRITICAL finding.
            assert len(eval_out.regressions) == 1
            assert eval_out.regressions[0].event_type == "new_finding"
            assert len(eval_out.notifications_created) == 1
        elif idx == 3:
            # notify_on_reappeared=False suppresses CRITICAL reappeared alert too!
            assert eval_out.regressions == ()
            assert eval_out.notifications_created == ()


def test_smtp_config_requires_starttls_for_auth_and_preserves_local_mailpit() -> None:
    # Local unauthenticated Mailpit workflow (no username/password, use_starttls=False) succeeds.
    mailpit_cfg = SMTPNotificationConfig(
        host="127.0.0.1",
        port=1025,
        use_starttls=False,
        username=None,
        password=None,
    )
    assert mailpit_cfg.use_starttls is False

    # Any credential without use_starttls=True must fail closed.
    with pytest.raises(ValueError, match="use_starttls=True"):
        SMTPNotificationConfig(
            use_starttls=False,
            username="smtp-user",
            password="smtp-password",
        )
    with pytest.raises(ValueError, match="use_starttls=True"):
        SMTPNotificationConfig(use_starttls=False, username="smtp-user")
    with pytest.raises(ValueError, match="use_starttls=True"):
        SMTPNotificationConfig(use_starttls=False, password="smtp-password")

    # Even with STARTTLS enabled, username and password must be paired cleanly.
    with pytest.raises(ValueError, match="both be provided"):
        SMTPNotificationConfig(use_starttls=True, username="smtp-user", password=None)
    with pytest.raises(ValueError, match="both be provided"):
        SMTPNotificationConfig(use_starttls=True, username=None, password="smtp-password")

    # Authenticated SMTP with STARTTLS enabled is allowed.
    auth_cfg = SMTPNotificationConfig(
        host="smtp.internal.local",
        port=587,
        use_starttls=True,
        username="smtp-user",
        password="smtp-password",
    )
    assert auth_cfg.use_starttls is True
    assert "smtp-password" not in repr(auth_cfg)


def test_concurrent_dispatch_across_two_independent_services_and_lease_recovery(tmp_path) -> None:
    db_path = str(tmp_path / "concurrent_leases.db")
    state = {"security_headers": "fail_high", "cookies": "pass"}
    delivery_log: list[tuple[str, int]] = []
    delivery_lock = threading.Lock()
    entered_sender = threading.Event()
    release_sender = threading.Event()

    smtp_cfg = SMTPNotificationConfig(
        enabled=True,
        lease_duration_seconds=30.0,
        retry_backoff_seconds=10.0,
    )

    def _make_worker_sender(worker_name: str, *, hold_first: bool = False):
        def _send(cfg, notif):
            if hold_first:
                entered_sender.set()
                assert release_sender.wait(timeout=5.0)
            with delivery_lock:
                delivery_log.append((worker_name, notif.id))

        return _send

    _, _, site_repo, _, _, schedule_repo, service_a = _build_services(
        db_path,
        state,
        smtp_config=smtp_cfg,
        smtp_sender=_make_worker_sender("worker-a", hold_first=True),
    )
    # Completely independent Engine + ScheduleRepository + MonitoringSchedulerService sharing the same SQLite file!
    _, _, _, _, _, _, service_b = _build_services(
        db_path,
        state,
        smtp_config=smtp_cfg,
        smtp_sender=_make_worker_sender("worker-b", hold_first=False),
    )

    site = site_repo.register_site(
        name="Concurrent Lease Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 0),
    )
    service_a.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=2,
        schedule_minute_utc=0,
        interval_hours=1,
        now=_ts(1, 5),
    )
    # Run schedule WITHOUT immediate dispatch so pending notification is waiting in shared SQLite DB.
    cycle = service_a.run_due_schedules(now=_ts(2, 0), dispatch_notifications=False)
    assert cycle.completed_count == 1
    assert len(schedule_repo.list_notifications(status="pending")) == 1

    results: dict[str, object] = {}

    def _run_a() -> None:
        results["a"] = service_a.dispatch_pending_notifications(now=_ts(2, 0))

    def _run_b() -> None:
        assert entered_sender.wait(timeout=5.0)
        results["b"] = service_b.dispatch_pending_notifications(
            now=_ts(2, 0) + timedelta(seconds=5)
        )
        release_sender.set()

    thread_a = threading.Thread(target=_run_a)
    thread_b = threading.Thread(target=_run_b)
    thread_a.start()
    thread_b.start()
    thread_a.join(timeout=10.0)
    thread_b.join(timeout=10.0)

    # Exactly ONE delivery occurred even though Service A was blocked in SMTP I/O while Service B polled!
    assert len(delivery_log) == 1
    assert delivery_log[0][0] == "worker-a"
    assert results["a"].sent_count == 1
    assert results["b"].attempted_count == 0
    assert schedule_repo.get_notification(1).status == "sent"

    # Second part: bounded lease expiry recovery after a crashed process + stale worker fencing!
    state["security_headers"] = "pass"
    service_a.run_due_schedules(now=_ts(2, 0, day=8), dispatch_notifications=False)
    state["security_headers"] = "fail_high"
    service_a.run_due_schedules(now=_ts(3, 0, day=8), dispatch_notifications=False)
    pending_all = schedule_repo.list_notifications(status="pending")
    assert len(pending_all) == 1
    crashed_id = pending_all[0].id

    # Simulate crashed Process A claiming with a 10s lease and never completing.
    claimed_by_crashed = schedule_repo.claim_due_notifications(
        now=_ts(3, 0, day=8), lease_seconds=10.0
    )
    assert len(claimed_by_crashed) == 1
    stale_token = claimed_by_crashed[0].lease_token

    # Before lease expiry (+5s), independent Service B cannot claim it.
    early_b = service_b.dispatch_pending_notifications(
        now=_ts(3, 0, day=8) + timedelta(seconds=5)
    )
    assert early_b.attempted_count == 0

    # After lease expiry (+12s), independent Service B reclaims and delivers cleanly!
    recovered_b = service_b.dispatch_pending_notifications(
        now=_ts(3, 0, day=8) + timedelta(seconds=12)
    )
    assert recovered_b.sent_count == 1
    assert schedule_repo.get_notification(crashed_id).status == "sent"

    # Stale crashed worker cannot overwrite completion later.
    with pytest.raises(InvalidStateTransitionError):
        schedule_repo.mark_notification_sent(
            notification_id=crashed_id,
            sent_at=_ts(3, 5, day=8),
            lease_token=stale_token,
        )


def test_acceptance_clean_scan_remove_header_rescan_auto_alerts(tmp_path) -> None:
    """Verify acceptance flow: clean -> remove CSP header -> rescan auto-alerts Mailpit."""
    db_path = tmp_path / "acceptance.db"
    clock = _MutableClock(_ts(9, 0))
    header_toggle = {"include_csp": True, "include_cookies_ok": True}
    catcher = _LoopbackSMTPServer()

    def _real_headers_runner(ctx) -> CheckResult:
        hdrs: dict[str, str] = {
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        }
        if header_toggle["include_csp"]:
            hdrs["Content-Security-Policy"] = "default-src 'self'; object-src 'none'"
        resp = SafeResponse(
            url=f"{ctx.validated_target.origin}/",
            origin=ctx.validated_target.origin,
            status_code=200,
            headers=httpx.Headers(hdrs),
            body=None,
            pinned_ip="127.0.0.1",
            hops=(),
            is_local_lab=True,
        )
        return evaluate_security_headers(resp)

    try:
        app = create_app(
            database_url=f"sqlite:///{db_path}",
            policy=ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",)),
            check_runners={
                "security_headers": _real_headers_runner,
                "cookies": _make_check_runners({"cookies": "pass"})["cookies"],
            },
            smtp_config=SMTPNotificationConfig(
                enabled=True,
                host=catcher.host,
                port=catcher.port,
                default_recipient="engineer@posture-scanner.local",
            ),
            now_fn=clock,
        )
        client = TestClient(
            app,
            base_url="http://127.0.0.1:8000",
            client=("127.0.0.1", 50000),
        )
        site_id = client.post(
            "/api/sites",
            json={
                "name": "Example Lab Web",
                "target_url": "http://localhost:8081/",
                "request_local_lab": True,
            },
        ).json()["id"]

        # 1. Clean scan -> score 100, zero regressions, zero notifications.
        s1 = client.post(
            f"/api/sites/{site_id}/scans",
            json={"requested_checks": ["security_headers", "cookies"]},
        )
        assert s1.status_code == 201
        assert s1.json()["scan"]["posture_score"] == 100
        assert client.get(f"/api/sites/{site_id}/regressions").json()["regressions"] == []
        assert len(catcher.messages) == 0

        # 2. Remove Content-Security-Policy header and rescan -> auto-evaluates & auto-alerts Mailpit!
        header_toggle["include_csp"] = False
        clock.now = _ts(9, 10)
        s2 = client.post(
            f"/api/sites/{site_id}/scans",
            json={"requested_checks": ["security_headers", "cookies"]},
        )
        assert s2.status_code == 201
        assert s2.json()["scan"]["posture_score"] < 100
        assert len(catcher.messages) == 1
        assert "Missing Content-Security-Policy" in str(catcher.messages[0]["subject"])
        assert "Missing Content-Security-Policy" in str(catcher.messages[0]["body"])
        regs = client.get(f"/api/sites/{site_id}/regressions").json()["regressions"]
        assert len(regs) == 1
        assert regs[0]["severity"] == "medium"

        # 3. Same-day unchanged rescan -> persistent -> suppressed, still only 1 email.
        clock.now = _ts(9, 20)
        s3 = client.post(
            f"/api/sites/{site_id}/scans",
            json={"requested_checks": ["security_headers", "cookies"]},
        )
        assert s3.status_code == 201
        assert len(catcher.messages) == 1

        # 4. Also verify CLI normal scan auto-evaluates and dispatches when header breaks again next day!
        header_toggle["include_csp"] = True
        clock.now = _ts(9, 30)
        assert (
            client.post(
                f"/api/sites/{site_id}/scans",
                json={"requested_checks": ["security_headers", "cookies"]},
            ).status_code
            == 201
        )
        header_toggle["include_csp"] = False
        cli_out = io.StringIO()
        cli_code = run_cli(
            [
                "scan",
                "--db",
                str(db_path),
                "--local-lab-origin",
                "http://localhost:8081",
                "--site-id",
                str(site_id),
                "--check",
                "security_headers",
                "--check",
                "cookies",
                "--json",
            ],
            stdout=cli_out,
            check_runners={
                "security_headers": _real_headers_runner,
                "cookies": _make_check_runners({"cookies": "pass"})["cookies"],
            },
            smtp_config=SMTPNotificationConfig(
                enabled=True,
                host=catcher.host,
                port=catcher.port,
                default_recipient="engineer@posture-scanner.local",
            ),
            now_fn=lambda: _ts(10, 0, day=8),
        )
        assert cli_code == 1
        assert len(catcher.messages) == 2
        assert "REAPPEARED REGRESSION" in str(catcher.messages[1]["subject"])
    finally:
        catcher.close()


def test_scheduler_cli_worker_automatic_execution_restart_and_anti_duplication(tmp_path) -> None:
    db_path = str(tmp_path / "worker_cli.db")
    state = {"security_headers": "fail_high", "cookies": "pass"}
    catcher = _LoopbackSMTPServer()

    help_proc = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "scheduler", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--once" in help_proc.stdout
    assert "--max-ticks" in help_proc.stdout
    assert "--poll-interval-seconds" in help_proc.stdout

    try:
        smtp_cfg = SMTPNotificationConfig(
            enabled=True,
            host=catcher.host,
            port=catcher.port,
            default_recipient="ops@posture-scanner.local",
        )
        _, _, site_repo, scan_repo, _, _, service_a = _build_services(
            db_path,
            state,
            smtp_config=smtp_cfg,
        )
        site = site_repo.register_site(
            name="Worker Lab",
            target_url="http://localhost:8081/",
            request_local_lab=True,
            now=_ts(1, 0, day=7),
        )
        service_a.configure_site_schedule(
            site_id=site.id,
            enabled=True,
            requested_checks=["security_headers", "cookies"],
            schedule_hour_utc=6,
            schedule_minute_utc=0,
            interval_hours=24,
            alert_min_severity="medium",
            now=_ts(1, 5, day=7),
        )

        # 1. Dedicated CLI scheduler worker runs due schedule once cleanly and sends Mailpit alert.
        clock = _MutableClock(_ts(6, 0, day=7))
        out1 = io.StringIO()
        code1 = run_cli(
            [
                "scheduler",
                "--db",
                db_path,
                "--local-lab-origin",
                "http://localhost:8081",
                "--once",
                "--json",
            ],
            stdout=out1,
            check_runners=_make_check_runners(state),
            smtp_config=smtp_cfg,
            now_fn=clock,
        )
        assert code1 == 0
        payload1 = json.loads(out1.getvalue())
        assert payload1["ticks_executed"] == 1
        assert payload1["completed_count"] == 1
        assert payload1["notifications_sent_count"] == 1
        assert len(catcher.messages) == 1

        # 2. Immediate restart of scheduler worker must NOT duplicate today's scan!
        clock.now = _ts(6, 5, day=7)
        out2 = io.StringIO()
        code2 = run_cli(
            [
                "scheduler",
                "--db",
                db_path,
                "--local-lab-origin",
                "http://localhost:8081",
                "--once",
                "--json",
            ],
            stdout=out2,
            check_runners=_make_check_runners(state),
            smtp_config=smtp_cfg,
            now_fn=clock,
        )
        assert code2 == 0
        payload2 = json.loads(out2.getvalue())
        assert payload2["total_due_schedules"] == 0
        assert len(scan_repo.list_scans_for_site(site.id)) == 1

        # 3. Concurrent scheduler workers racing on the next due UTC day (day 8) execute ONLY 1 scan.
        _, _, _, _, _, _, service_b = _build_services(db_path, state, smtp_config=smtp_cfg)
        state["security_headers"] = "pass"
        day8_now = _ts(6, 0, day=8)
        worker_results: list[int] = []
        barrier = threading.Barrier(2)

        def _race_worker(svc: MonitoringSchedulerService) -> None:
            barrier.wait(timeout=5.0)
            res = run_scheduler_worker(
                scheduler_service=svc,
                config=SchedulerWorkerConfig(poll_interval_seconds=0.01, max_ticks=1),
                now_fn=lambda: day8_now,
            )
            worker_results.append(res.completed_count)

        t1 = threading.Thread(target=_race_worker, args=(service_a,))
        t2 = threading.Thread(target=_race_worker, args=(service_b,))
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        assert sorted(worker_results) == [0, 1]
        assert len(scan_repo.list_scans_for_site(site.id)) == 2
    finally:
        catcher.close()


def test_v6_database_upgrades_cleanly_to_v7_with_schedule_leases(tmp_path) -> None:
    db_file = tmp_path / "upgrade_v6.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")

    def _seed_v6(session: Session) -> None:
        conn = session.connection()
        for table in Base.metadata.sorted_tables:
            if table.name != "scan_schedules":
                table.create(bind=conn)
        conn.exec_driver_sql(
            """
            CREATE TABLE scan_schedules (
                id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL UNIQUE REFERENCES sites(id) ON DELETE RESTRICT,
                enabled BOOLEAN NOT NULL,
                profile VARCHAR(32) NOT NULL,
                requested_checks_json TEXT NOT NULL,
                schedule_hour_utc INTEGER NOT NULL,
                schedule_minute_utc INTEGER NOT NULL,
                interval_hours INTEGER NOT NULL,
                alert_min_severity VARCHAR(16) NOT NULL,
                notify_on_reappeared BOOLEAN NOT NULL,
                next_run_at VARCHAR(27) NOT NULL,
                last_run_at VARCHAR(27),
                last_scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
                last_run_status VARCHAR(16) NOT NULL,
                last_error_code VARCHAR(64),
                last_error_message VARCHAR(500),
                created_at VARCHAR(27) NOT NULL,
                updated_at VARCHAR(27) NOT NULL
            )
            """
        )
        for sql in SQLITE_SCHEMA_TRIGGERS:
            if "scan_schedules" not in sql:
                conn.exec_driver_sql(sql)

        now_ts = "2026-12-07T01:00:00.000000Z"
        for ver, desc in (
            (1, "v1"),
            (2, "v2"),
            (3, "v3"),
            (4, "v4"),
            (5, "v5"),
            (6, "v6 without schedule leases"),
        ):
            session.add(
                SchemaMigrationRecord(version=ver, description=desc, applied_at=_ts(1, 0))
            )
        conn.exec_driver_sql(
            "INSERT INTO check_catalog (check_id, title, is_active, introduced_in_version) "
            "VALUES ('security_headers', 'HTTP Security Headers', 1, 1);"
        )
        conn.exec_driver_sql(
            f"""
            INSERT INTO sites (
                id, name, normalized_origin, target_path, scheme, hostname, port,
                is_local_lab, verification_status, verification_method, verified_at,
                is_active, deleted_at, created_at, updated_at
            ) VALUES (
                1, 'V6 Lab', 'http://localhost:8081', '/', 'http', 'localhost', 8081,
                1, 'verified', 'local_lab', '{now_ts}', 1, NULL, '{now_ts}', '{now_ts}'
            );
            """
        )
        conn.exec_driver_sql(
            f"""
            INSERT INTO scan_schedules (
                id, site_id, enabled, profile, requested_checks_json,
                schedule_hour_utc, schedule_minute_utc, interval_hours,
                alert_min_severity, notify_on_reappeared,
                next_run_at, last_run_at, last_scan_id, last_run_status,
                last_error_code, last_error_message, created_at, updated_at
            ) VALUES (
                1, 1, 1, 'basic', '["security_headers"]',
                6, 0, 24, 'medium', 1,
                '2026-12-07T06:00:00.000000Z', NULL, NULL, 'never',
                NULL, NULL, '{now_ts}', '{now_ts}'
            );
            """
        )

    run_write_tx(engine, _seed_v6)
    assert init_db(engine) == 7
    assert init_db(engine) == 7

    def _inspect(session: Session):
        versions = list(
            session.scalars(
                select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
            )
        )
        cols = {
            row[1]
            for row in session.connection().exec_driver_sql("PRAGMA table_info(scan_schedules)").all()
        }
        sched = session.get(ScanScheduleRecord, 1)
        return versions, cols, sched

    versions, cols, sched = run_read_tx(engine, _inspect)
    assert versions == [1, 2, 3, 4, 5, 6, 7]
    assert {"lease_token", "lease_expires_at"}.issubset(cols)
    assert sched is not None and sched.lease_token is None


def test_schedule_crash_after_claim_recovers_after_lease_expiry_and_runs_once(tmp_path) -> None:
    db_path = str(tmp_path / "schedule_crash_recovery.db")
    state = {"security_headers": "pass", "cookies": "pass"}
    _, _, site_repo, scan_repo, _, schedule_repo, service_a = _build_services(db_path, state)
    _, _, _, _, _, _, service_b = _build_services(db_path, state)

    site = site_repo.register_site(
        name="Crash Recovery Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 0, day=7),
    )
    service_a.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=6,
        schedule_minute_utc=0,
        interval_hours=24,
        now=_ts(1, 5, day=7),
    )

    # Simulate Worker A claiming due schedule with 15s bounded lease, then crashing before running scan.
    claimed = schedule_repo.claim_due_schedules(
        now=_ts(6, 0, day=7),
        lease_seconds=15.0,
    )
    assert len(claimed) == 1
    crashed_token = claimed[0].lease_token
    # Critically: next_run_at must still be today's 06:00Z until finalized!
    assert claimed[0].schedule.next_run_at == _ts(6, 0, day=7)
    assert scan_repo.list_scans_for_site(site.id) == []

    # While active lease has not expired (+10s), Worker B skips safely and DB rejects lease theft.
    before_expiry = service_b.run_due_schedules(now=_ts(6, 0, day=7) + timedelta(seconds=10))
    assert before_expiry.due_count == 0
    assert scan_repo.list_scans_for_site(site.id) == []

    def _steal_active_lease(session: Session) -> None:
        session.connection().exec_driver_sql(
            """
            UPDATE scan_schedules
            SET lease_token = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                lease_expires_at = '2026-12-07T06:05:00.000000Z',
                updated_at = '2026-12-07T06:00:10.000000Z'
            WHERE id = 1
            """
        )

    with pytest.raises(IntegrityError):
        run_write_tx(service_b._schedule_repo._engine, _steal_active_lease)

    # After Worker A's bounded lease expires (+16s), restarted Worker B reclaims and executes ONCE.
    recovered = service_b.run_due_schedules(now=_ts(6, 0, day=7) + timedelta(seconds=16))
    assert recovered.due_count == 1
    assert recovered.completed_count == 1
    scans = scan_repo.list_scans_for_site(site.id)
    assert len(scans) == 1
    assert scans[0].trigger_source == "scheduled"

    # Lease cleared and next_run_at advanced to tomorrow 06:00Z.
    updated_sched = schedule_repo.get_schedule(claimed[0].schedule.id)
    assert updated_sched.next_run_at == _ts(6, 0, day=8)
    assert updated_sched.last_run_status == "completed"
    assert updated_sched.last_scan_id == scans[0].id

    # Stalled Worker A waking up with stale claim token is fenced cleanly and cannot corrupt schedule.
    with pytest.raises(InvalidStateTransitionError):
        schedule_repo.record_schedule_run_outcome(
            schedule_id=claimed[0].schedule.id,
            status="failed",
            executed_at=_ts(6, 1, day=7),
            error_code="stale",
            error_message="stale attempt",
            lease_token=crashed_token,
        )

    # Subsequent tick on day 7 does not re-run today's recovered scan.
    no_dup = service_b.run_due_schedules(now=_ts(6, 2, day=7))
    assert no_dup.due_count == 0
    assert len(scan_repo.list_scans_for_site(site.id)) == 1


def test_concurrent_schedule_workers_cannot_double_execute_active_claim(tmp_path) -> None:
    db_path = str(tmp_path / "concurrent_schedule_claim.db")
    entered_scan = threading.Event()
    release_scan = threading.Event()
    exec_count = 0
    exec_lock = threading.Lock()

    def _blocking_runner(ctx) -> CheckResult:
        nonlocal exec_count
        entered_scan.set()
        assert release_scan.wait(timeout=5.0)
        with exec_lock:
            exec_count += 1
        return CheckResult(
            check_id="security_headers",
            status=CheckStatus.PASSED,
            assessed_controls={"csp": ObservationStatus.PASS},
            is_complete=True,
            target_origin=ctx.validated_target.origin,
        )

    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://localhost:8081",))
    engine_a = create_sqlite_engine(f"sqlite:///{db_path}")
    init_db(engine_a)
    site_repo_a = SiteRepository(engine_a, policy)
    scan_repo_a = ScanRepository(engine_a, policy)
    service_a = MonitoringSchedulerService(
        schedule_repo=ScheduleRepository(engine_a),
        site_repo=site_repo_a,
        scan_repo=scan_repo_a,
        scan_service=ScanExecutionService(
            scan_repo_a,
            policy=policy,
            config=ScanExecutionConfig(),
            runners={"security_headers": _blocking_runner},
        ),
        schedule_lease_duration_seconds=30.0,
    )

    engine_b = create_sqlite_engine(f"sqlite:///{db_path}")
    scan_repo_b = ScanRepository(engine_b, policy)
    service_b = MonitoringSchedulerService(
        schedule_repo=ScheduleRepository(engine_b),
        site_repo=SiteRepository(engine_b, policy),
        scan_repo=scan_repo_b,
        scan_service=ScanExecutionService(
            scan_repo_b,
            policy=policy,
            config=ScanExecutionConfig(),
            runners={"security_headers": _blocking_runner},
        ),
        schedule_lease_duration_seconds=30.0,
    )

    site = site_repo_a.register_site(
        name="Concurrent Claim Lab",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 0, day=7),
    )
    service_a.configure_site_schedule(
        site_id=site.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=6,
        schedule_minute_utc=0,
        interval_hours=24,
        now=_ts(1, 5, day=7),
    )

    outcomes: dict[str, object] = {}

    def _run_a() -> None:
        outcomes["a"] = service_a.run_due_schedules(
            now=_ts(6, 0, day=7), dispatch_notifications=False
        )

    def _run_b() -> None:
        assert entered_scan.wait(timeout=5.0)
        # Worker B polls while Worker A holds an active schedule lease mid-scan!
        outcomes["b"] = service_b.run_due_schedules(
            now=_ts(6, 0, day=7) + timedelta(seconds=5),
            dispatch_notifications=False,
        )
        release_scan.set()

    ta = threading.Thread(target=_run_a)
    tb = threading.Thread(target=_run_b)
    ta.start()
    tb.start()
    ta.join(timeout=10.0)
    tb.join(timeout=10.0)

    assert exec_count == 1
    assert outcomes["a"].completed_count == 1
    assert outcomes["b"].due_count == 0
    assert len(scan_repo_a.list_scans_for_site(site.id)) == 1


def test_slow_first_scan_longer_than_lease_keeps_later_schedule_protected_from_double_execution(tmp_path) -> None:
    db_path = str(tmp_path / "slow_first_scan_lease.db")
    clock = _MutableClock(_ts(6, 0, day=7))
    entered_site2 = threading.Event()
    release_site2 = threading.Event()
    site2_lease_during_site1: list[object] = []
    exec_counts: dict[str, int] = {}
    exec_lock = threading.Lock()

    policy = ScannerPolicyConfig(
        trusted_local_lab_origins=("http://localhost:8081", "http://localhost:8082")
    )
    engine_a = create_sqlite_engine(f"sqlite:///{db_path}")
    init_db(engine_a)
    site_repo_a = SiteRepository(engine_a, policy)
    scan_repo_a = ScanRepository(engine_a, policy)
    schedule_repo_a = ScheduleRepository(engine_a)

    site1 = site_repo_a.register_site(
        name="Slow First Site",
        target_url="http://localhost:8081/",
        request_local_lab=True,
        now=_ts(1, 0, day=7),
    )
    site2 = site_repo_a.register_site(
        name="Second Site",
        target_url="http://localhost:8082/",
        request_local_lab=True,
        now=_ts(1, 5, day=7),
    )

    def _runner(ctx) -> CheckResult:
        origin = ctx.validated_target.origin
        with exec_lock:
            exec_counts[origin] = exec_counts.get(origin, 0) + 1
        if origin == "http://localhost:8081":
            # While Site 1 runs, Site 2 must NOT have been pre-claimed yet.
            row2 = run_read_tx(
                engine_a,
                lambda s: s.scalar(
                    select(ScanScheduleRecord).where(ScanScheduleRecord.site_id == site2.id)
                ),
            )
            site2_lease_during_site1.append(row2.lease_token if row2 else "missing")
            # Simulate Scan 1 taking 25s, strictly longer than the 10s lease duration!
            clock.now = _ts(6, 0, day=7) + timedelta(seconds=25)
        elif origin == "http://localhost:8082":
            clock.now = _ts(6, 0, day=7) + timedelta(seconds=27)
            entered_site2.set()
            assert release_site2.wait(timeout=5.0)
        return CheckResult(
            check_id="security_headers",
            status=CheckStatus.PASSED,
            assessed_controls={"csp": ObservationStatus.PASS},
            is_complete=True,
            target_origin=origin,
        )

    service_a = MonitoringSchedulerService(
        schedule_repo=schedule_repo_a,
        site_repo=site_repo_a,
        scan_repo=scan_repo_a,
        scan_service=ScanExecutionService(
            scan_repo_a,
            policy=policy,
            config=ScanExecutionConfig(),
            runners={"security_headers": _runner},
        ),
        schedule_lease_duration_seconds=10.0,
        now_fn=clock,
    )

    engine_b = create_sqlite_engine(f"sqlite:///{db_path}")
    scan_repo_b = ScanRepository(engine_b, policy)
    service_b = MonitoringSchedulerService(
        schedule_repo=ScheduleRepository(engine_b),
        site_repo=SiteRepository(engine_b, policy),
        scan_repo=scan_repo_b,
        scan_service=ScanExecutionService(
            scan_repo_b,
            policy=policy,
            config=ScanExecutionConfig(),
            runners={"security_headers": _runner},
        ),
        schedule_lease_duration_seconds=10.0,
        now_fn=clock,
    )

    sched1 = service_a.configure_site_schedule(
        site_id=site1.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=6,
        schedule_minute_utc=0,
        interval_hours=24,
        now=_ts(1, 10, day=7),
    )
    sched2 = service_a.configure_site_schedule(
        site_id=site2.id,
        enabled=True,
        requested_checks=["security_headers"],
        schedule_hour_utc=6,
        schedule_minute_utc=0,
        interval_hours=24,
        now=_ts(1, 10, day=7),
    )

    outcomes: dict[str, object] = {}

    def _run_a() -> None:
        outcomes["a"] = service_a.run_due_schedules(
            limit=10,
            dispatch_notifications=False,
        )

    def _run_b() -> None:
        assert entered_site2.wait(timeout=5.0)
        # Worker B polls at 06:00:27Z while Worker A is executing Site 2.
        # Because Site 2 was claimed at 06:00:25Z (expires 06:00:35Z), Worker B cannot steal it!
        outcomes["b"] = service_b.run_due_schedules(
            now=_ts(6, 0, day=7) + timedelta(seconds=27),
            dispatch_notifications=False,
        )
        release_site2.set()

    ta = threading.Thread(target=_run_a)
    tb = threading.Thread(target=_run_b)
    ta.start()
    tb.start()
    ta.join(timeout=10.0)
    tb.join(timeout=10.0)

    assert site2_lease_during_site1 == [None]
    assert exec_counts == {
        "http://localhost:8081": 1,
        "http://localhost:8082": 1,
    }
    assert outcomes["a"].due_count == 2
    assert outcomes["a"].completed_count == 2
    assert outcomes["b"].due_count == 0
    assert len(scan_repo_a.list_scans_for_site(site1.id)) == 1
    assert len(scan_repo_a.list_scans_for_site(site2.id)) == 1
    final1 = schedule_repo_a.get_schedule(sched1.id)
    final2 = schedule_repo_a.get_schedule(sched2.id)
    assert final1.next_run_at == _ts(6, 0, day=8)
    assert final2.next_run_at == _ts(6, 0, day=8)
