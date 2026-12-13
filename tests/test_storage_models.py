"""Unit and direct-SQL integrity tests for storage DB, ORM models, triggers, and sanitization."""

from __future__ import annotations

from dataclasses import fields, replace
from datetime import UTC, datetime, timedelta, timezone
import json
import pathlib
import sqlite3
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import event, func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError, StatementError
from sqlalchemy.orm import Session

from website_security_posture_scanner.checks import (
    REGISTERED_CHECK_SPECS,
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
    evaluate_certificate,
    evaluate_security_headers,
    evaluate_tls_posture,
)
from website_security_posture_scanner.safe_transport import (
    CertificateVerificationStatus,
    PrimaryHandshakeStatus,
    ProtocolSupportStatus,
    SafeResponse,
    TLSCertificateDetails,
    TLSEndpointInspection,
    TLSFailureReason,
    TLSProtocolProbe,
    TLSTransportErrorCategory,
)
from website_security_posture_scanner.storage import (
    CURRENT_SCHEMA_VERSION,
    CheckCatalogRecord,
    CheckResultRecord,
    FindingLifecycleEventRecord,
    FindingObservationRecord,
    FindingRecord,
    PersistenceValidationError,
    ScanRecord,
    SchemaMigrationRecord,
    SiteRecord,
    UTCDateTime,
    create_sqlite_engine,
    init_db,
    run_read_tx,
    run_write_tx,
    sanitize_controlled_text,
    sanitize_persisted_origin,
    sanitize_persisted_path,
    sanitize_persisted_resource,
    serialize_remediation,
    serialize_validated_evidence,
    validate_check_result_for_persistence,
    validate_sanitized_finding,
)


_T0 = datetime(2026, 12, 1, 10, 0, 0, 123456, tzinfo=UTC)
_T1 = _T0 + timedelta(seconds=10)
_T2 = _T1 + timedelta(seconds=20)
_TS0 = "2026-12-01T10:00:00.123456Z"
_TS1 = "2026-12-01T10:00:10.123456Z"
_TS2 = "2026-12-01T10:00:30.123456Z"


def _make_memory_engine() -> Engine:
    engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(engine)
    return engine


def _create_site(
    engine: Engine,
    *,
    name: str = "Example Site",
    origin: str = "https://example.com",
    path: str = "/",
) -> int:
    def _op(session: Session) -> int:
        site = SiteRecord(
            name=name,
            normalized_origin=origin,
            target_path=path,
            scheme="https",
            hostname=origin.removeprefix("https://").split(":")[0],
            port=443,
            is_local_lab=False,
            verification_status="verified",
            verification_method="dns_txt",
            verified_at=_T0,
            is_active=True,
            deleted_at=None,
            created_at=_T0,
            updated_at=_T0,
        )
        session.add(site)
        session.flush()
        return site.id

    return run_write_tx(engine, _op)


def _create_scan(
    engine: Engine,
    site_id: int,
    *,
    checks: tuple[str, ...] = ("security_headers", "tls"),
    queued_at: datetime = _T0,
) -> int:
    def _op(session: Session) -> int:
        scan = ScanRecord(
            site_id=site_id,
            trigger_source="manual",
            status="queued",
            site_name_snapshot="Example Site",
            target_origin_snapshot="https://example.com",
            target_path_snapshot="/",
            target_url_snapshot="https://example.com/",
            is_local_lab_snapshot=False,
            verification_status_snapshot="verified",
            requested_checks_json=json.dumps(list(checks)),
            queued_at=queued_at,
        )
        session.add(scan)
        session.flush()
        return scan.id

    return run_write_tx(engine, _op)


def _start_scan(engine: Engine, scan_id: int, *, started_at: datetime = _T1) -> None:
    def _op(session: Session) -> None:
        scan = session.get(ScanRecord, scan_id)
        assert scan is not None
        scan.status = "running"
        scan.started_at = started_at

    run_write_tx(engine, _op)


def _add_check_result(
    engine: Engine,
    *,
    site_id: int,
    scan_id: int,
    check_id: str,
    status: str = "passed",
    is_complete: bool = True,
    error_code: str | None = None,
    error_message: str | None = None,
    executed_at: datetime = _T1,
) -> int:
    def _op(session: Session) -> int:
        row = CheckResultRecord(
            site_id=site_id,
            scan_id=scan_id,
            check_id=check_id,
            status=status,
            is_complete=is_complete,
            target_origin="https://example.com",
            assessed_controls_json="{}",
            error_code=error_code,
            error_message=error_message,
            executed_at=executed_at,
        )
        session.add(row)
        session.flush()
        return row.id

    return run_write_tx(engine, _op)


def _create_finding_anchor(
    engine: Engine,
    *,
    site_id: int,
    scan_id: int,
    check_id: str = "security_headers",
    rule_id: str = "headers.hsts.missing",
    affected_resource: str = "https://example.com",
) -> tuple[int, str]:
    fp = f"{check_id}:{rule_id}:{affected_resource}"

    def _op(session: Session) -> int:
        rec = FindingRecord(
            site_id=site_id,
            fingerprint_key=fp,
            check_id=check_id,
            rule_id=rule_id,
            affected_resource=affected_resource,
            lifecycle_state="new",
            latest_severity="medium",
            latest_title="Missing HSTS header",
            first_seen_scan_id=scan_id,
            last_seen_scan_id=scan_id,
            last_resolved_scan_id=None,
            occurrence_count=1,
            reappearance_count=0,
            first_seen_at=_T1,
            last_seen_at=_T1,
            last_resolved_at=None,
            updated_at=_T1,
        )
        session.add(rec)
        session.flush()
        return rec.id

    return run_write_tx(engine, _op), fp


def _sqlite_busy_operational_error(message: str = "database is locked", code: int = 5) -> OperationalError:
    orig = sqlite3.OperationalError(message)
    orig.sqlite_errorcode = code
    return OperationalError("BEGIN IMMEDIATE", {}, orig)


class TestDatabaseEngineAndCatalogInitialization:
    """Tests for PRAGMA configuration, WAL file initialization, and check catalog sync."""

    def test_rejects_non_sqlite_url(self) -> None:
        with pytest.raises(ValueError, match="Only sqlite"):
            create_sqlite_engine("postgresql://user:pass@localhost/db")

    def test_init_db_is_idempotent_and_syncs_catalog_with_registered_checks(self) -> None:
        engine = create_sqlite_engine("sqlite:///:memory:")
        version1 = init_db(engine)
        version2 = init_db(engine)
        assert version1 == CURRENT_SCHEMA_VERSION
        assert version2 == CURRENT_SCHEMA_VERSION

        def _inspect(session: Session) -> tuple[int, list[str], tuple[int, int, int]]:
            mig_count = session.scalar(select(func.count()).select_from(SchemaMigrationRecord))
            active_checks = list(
                session.scalars(
                    select(CheckCatalogRecord.check_id)
                    .where(CheckCatalogRecord.is_active.is_(True))
                    .order_by(CheckCatalogRecord.check_id)
                )
            )
            fk_on = session.execute(text("PRAGMA foreign_keys")).scalar_one()
            busy_ms = session.execute(text("PRAGMA busy_timeout")).scalar_one()
            sync_mode = session.execute(text("PRAGMA synchronous")).scalar_one()
            return int(mig_count or 0), active_checks, (int(fk_on), int(busy_ms), int(sync_mode))

        mig_count, active_checks, pragmas = run_read_tx(engine, _inspect)
        assert mig_count == 1
        assert active_checks == sorted(spec.check_id for spec in REGISTERED_CHECK_SPECS)
        assert pragmas == (1, 5000, 1)

    def test_file_backed_db_enables_wal_mode_on_init_db_only(self, tmp_path: pathlib.Path) -> None:
        db_file = tmp_path / "scanner.db"
        engine = create_sqlite_engine(f"sqlite:///{db_file}")
        init_db(engine)

        mode = run_read_tx(
            engine,
            lambda s: str(s.execute(text("PRAGMA journal_mode")).scalar_one()).lower(),
        )
        assert mode == "wal"

        sql_log: list[str] = []

        @event.listens_for(engine, "before_cursor_execute")
        def _capture(conn, cursor, statement, parameters, context, executemany):
            sql_log.append(statement)

        run_read_tx(engine, lambda s: s.execute(text("SELECT 1")).scalar_one())
        assert not any("journal_mode" in stmt.lower() for stmt in sql_log)

    def test_run_write_tx_uses_begin_immediate_and_retries_only_busy_errors(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        engine = _make_memory_engine()
        begin_statements: list[str] = []

        @event.listens_for(engine, "before_cursor_execute")
        def _capture_sql(conn, cursor, statement, parameters, context, executemany):
            begin_statements.append(statement)

        run_read_tx(engine, lambda s: s.execute(text("SELECT 1")).scalar_one())
        _create_site(engine)
        assert "BEGIN" in begin_statements
        assert "BEGIN IMMEDIATE" in begin_statements

        monkeypatch.setattr("website_security_posture_scanner.storage.db.time.sleep", lambda _: None)
        attempts = {"count": 0}

        def _flaky_op(session: Session) -> str:
            attempts["count"] += 1
            if attempts["count"] < 3:
                session.add(
                    CheckCatalogRecord(
                        check_id=f"temp_{attempts['count']}",
                        title="Temporary",
                        is_active=True,
                        introduced_in_version=1,
                    )
                )
                raise _sqlite_busy_operational_error()
            return "recovered"

        assert run_write_tx(engine, _flaky_op, max_attempts=5, base_backoff=0.0) == "recovered"
        assert attempts["count"] == 3
        temp_rows = run_read_tx(
            engine,
            lambda s: list(
                s.scalars(select(CheckCatalogRecord.check_id).where(CheckCatalogRecord.check_id.like("temp_%")))
            ),
        )
        assert temp_rows == []

        non_busy_calls = {"count": 0}

        def _syntax_error(session: Session) -> None:
            non_busy_calls["count"] += 1
            raise OperationalError("SELECT bad", {}, sqlite3.OperationalError("no such table: missing"))

        with pytest.raises(OperationalError, match="no such table"):
            run_write_tx(engine, _syntax_error, max_attempts=4, base_backoff=0.0)
        assert non_busy_calls["count"] == 1

        integrity_calls = {"count": 0}

        def _integrity_error(session: Session) -> None:
            integrity_calls["count"] += 1
            raise IntegrityError("INSERT", {}, sqlite3.IntegrityError("UNIQUE constraint failed"))

        with pytest.raises(IntegrityError):
            run_write_tx(engine, _integrity_error, max_attempts=4, base_backoff=0.0)
        assert integrity_calls["count"] == 1

        exhausted_calls = {"count": 0}

        def _always_busy(session: Session) -> None:
            exhausted_calls["count"] += 1
            raise _sqlite_busy_operational_error(code=6)

        with pytest.raises(OperationalError, match="database is locked"):
            run_write_tx(engine, _always_busy, max_attempts=3, base_backoff=0.0)
        assert exhausted_calls["count"] == 3


class TestUTCDateTimeAndGregorianConstraints:
    """Tests for Python UTCDateTime TypeDecorator and SQLite Gregorian/GLOB checks."""

    def test_utc_datetime_bind_and_result_validation(self) -> None:
        dt_type = UTCDateTime()
        assert dt_type.process_bind_param(None, None) is None  # type: ignore[arg-type]
        assert dt_type.process_result_value(None, None) is None  # type: ignore[arg-type]

        formatted = dt_type.process_bind_param(_T0, None)  # type: ignore[arg-type]
        assert formatted == _TS0
        assert dt_type.process_result_value(formatted, None) == _T0  # type: ignore[arg-type]

        naive = datetime(2026, 12, 1, 10, 0, 0)
        with pytest.raises(ValueError, match="Naive datetime"):
            dt_type.process_bind_param(naive, None)  # type: ignore[arg-type]

        ist = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone(timedelta(hours=5, minutes=30)))
        with pytest.raises(ValueError, match="Non-UTC datetime"):
            dt_type.process_bind_param(ist, None)  # type: ignore[arg-type]

        with pytest.raises(TypeError, match="Expected datetime"):
            dt_type.process_bind_param(_TS0, None)  # type: ignore[arg-type]

        for bad_stored in ("2026-12-01T10:00:00Z", "2026-12-01T10:00:00:123456Z", 12345):
            with pytest.raises(ValueError, match="violates canonical UTC format"):
                dt_type.process_result_value(bad_stored, None)  # type: ignore[arg-type]

    def test_orm_rejects_naive_and_non_utc_datetime_on_insert(self) -> None:
        engine = _make_memory_engine()
        with pytest.raises(StatementError):
            run_write_tx(
                engine,
                lambda s: s.add(
                    SchemaMigrationRecord(version=99, description="bad", applied_at=datetime(2026, 1, 1))
                ),
            )

    @pytest.mark.parametrize(
        "valid_ts",
        [
            "2024-02-29T23:59:59.999999Z",
            "2000-02-29T00:00:00.000000Z",
            "2026-04-30T12:34:56.000001Z",
            "0001-01-01T00:00:00.000000Z",
        ],
    )
    def test_direct_sql_accepts_valid_leap_and_calendar_dates(self, valid_ts: str) -> None:
        engine = _make_memory_engine()
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO schema_migrations (version, description, applied_at) "
                    "VALUES (99, 'valid date', :ts)"
                ),
                {"ts": valid_ts},
            )

    @pytest.mark.parametrize(
        "bad_ts",
        [
            "0000-01-01T00:00:00.000000Z",
            "2026-02-29T12:00:00.000000Z",
            "1900-02-29T12:00:00.000000Z",
            "2100-02-29T12:00:00.000000Z",
            "2024-02-30T12:00:00.000000Z",
            "2024-02-31T12:00:00.000000Z",
            "2026-04-31T12:00:00.000000Z",
            "2026-06-31T12:00:00.000000Z",
            "2026-09-31T12:00:00.000000Z",
            "2026-11-31T12:00:00.000000Z",
            "2026-00-10T12:00:00.000000Z",
            "2026-13-10T12:00:00.000000Z",
            "2026-01-00T12:00:00.000000Z",
            "2026-01-10T24:00:00.000000Z",
            "2026-12-01T10:00:00:123456Z",
            "2026-12-01T10:00:00-123456Z",
            "2026-12-01T10:00:00x123456Z",
        ],
    )
    def test_direct_sql_insert_and_update_reject_invalid_dates_and_non_dot_microseconds(
        self, bad_ts: str
    ) -> None:
        engine = _make_memory_engine()
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO schema_migrations (version, description, applied_at) "
                        "VALUES (100, 'bad insert', :ts)"
                    ),
                    {"ts": bad_ts},
                )

        site_id = _create_site(engine)
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE sites SET updated_at = :ts WHERE id = :id"),
                    {"ts": bad_ts, "id": site_id},
                )


class TestCheckCatalogImmutabilityAndMidFlightDeactivation:
    """Tests for catalog immutability, deactivation policy, and mid-flight scan behavior."""

    def test_check_catalog_id_immutable_and_rows_cannot_be_deleted(self) -> None:
        engine = _make_memory_engine()
        with pytest.raises(IntegrityError, match="immutable"):
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE check_catalog SET check_id = 'tls_v2' WHERE check_id = 'tls'")
                )

        with pytest.raises(IntegrityError, match="cannot be deleted"):
            with engine.begin() as conn:
                conn.execute(text("DELETE FROM check_catalog WHERE check_id = 'tls'"))

    def test_deactivation_preserves_history_blocks_new_or_queued_start_allows_running(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        running_scan_id = _create_scan(engine, site_id, checks=("security_headers", "tls"), queued_at=_T0)
        _start_scan(engine, running_scan_id, started_at=_T1)
        _add_check_result(engine, site_id=site_id, scan_id=running_scan_id, check_id="security_headers")

        queued_scan_id = _create_scan(engine, site_id, checks=("tls",), queued_at=_T1)

        with engine.begin() as conn:
            conn.execute(text("UPDATE check_catalog SET is_active = 0 WHERE check_id = 'tls'"))

        # New scan requesting deactivated check is blocked.
        with pytest.raises(IntegrityError, match="unknown or inactive"):
            _create_scan(engine, site_id, checks=("tls",), queued_at=_T2)

        # Already-queued scan cannot transition queued -> running after check deactivation.
        with pytest.raises(IntegrityError, match="inactive check_id"):
            _start_scan(engine, queued_scan_id, started_at=_T2)

        # Queued scan can cleanly abort as policy_disabled.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'aborted', abort_reason = 'policy_disabled', finished_at = :fin "
                    "WHERE id = :id"
                ),
                {"fin": _TS2, "id": queued_scan_id},
            )

        # Already-running scan preserves its snapshot, can persist 'tls' check_result, and complete.
        _add_check_result(engine, site_id=site_id, scan_id=running_scan_id, check_id="tls")
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'completed', completed_checks_count = 2, "
                    "posture_score = 95, finished_at = :fin WHERE id = :id"
                ),
                {"fin": _TS2, "id": running_scan_id},
            )


class TestScanStateMachineAndCounterConsistency:
    """Direct-SQL tests for scan snapshots, transition rules, counters, and abort reasons."""

    @pytest.mark.parametrize("bad_status", ["running", "completed", "partial", "failed", "aborted"])
    def test_direct_sql_insert_non_queued_scan_fails(self, bad_status: str) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO scans ("
                        "site_id, trigger_source, status, site_name_snapshot, target_origin_snapshot, "
                        "target_path_snapshot, target_url_snapshot, is_local_lab_snapshot, "
                        "verification_status_snapshot, requested_checks_json, completed_checks_count, "
                        "failed_checks_count, skipped_checks_count, queued_at, started_at, finished_at"
                        ") VALUES ("
                        ":site_id, 'manual', :status, 'Site', 'https://example.com', '/', "
                        "'https://example.com/', 0, 'verified', '[\"tls\"]', 0, 0, 0, :ts, :ts, :ts)"
                    ),
                    {"site_id": site_id, "status": bad_status, "ts": _TS0},
                )

    def test_queued_duplicate_and_unknown_checks_rejected(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        with pytest.raises(IntegrityError, match="unique check_id"):
            _create_scan(engine, site_id, checks=("tls", "tls"))
        with pytest.raises(IntegrityError, match="unknown or inactive"):
            _create_scan(engine, site_id, checks=("nonexistent_check",))

    def test_snapshot_immutability_started_at_freeze_and_invalid_transitions(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        scan_id = _create_scan(engine, site_id, checks=("tls",), queued_at=_T0)

        for col, val in (
            ("site_name_snapshot", "'Tampered'"),
            ("target_origin_snapshot", "'https://evil.example'"),
            ("target_path_snapshot", "'/admin'"),
            ("target_url_snapshot", "'https://evil.example/admin'"),
            ("is_local_lab_snapshot", "1"),
            ("verification_status_snapshot", "'unverified'"),
            ("requested_checks_json", "'[\"certificate\"]'"),
            ("queued_at", f"'{_TS1}'"),
            ("trigger_source", "'cli'"),
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as conn:
                    conn.execute(
                        text(
                            f"UPDATE scans SET {col} = {val}, status = 'running', started_at = :ts "
                            "WHERE id = :id"
                        ),
                        {"ts": _TS1, "id": scan_id},
                    )

        # Cannot jump queued -> completed directly.
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'completed', started_at = :s, finished_at = :f, "
                        "completed_checks_count = 1, posture_score = 100 WHERE id = :id"
                    ),
                    {"s": _TS1, "f": _TS2, "id": scan_id},
                )

        # Same-state queued -> queued update disallowed.
        with pytest.raises(IntegrityError, match="same-state"):
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE scans SET started_at = :s WHERE id = :id"),
                    {"s": _TS1, "id": scan_id},
                )

        # started_at < queued_at disallowed.
        earlier_ts = "2026-12-01T09:59:59.000000Z"
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text("UPDATE scans SET status = 'running', started_at = :s WHERE id = :id"),
                    {"s": earlier_ts, "id": scan_id},
                )

        _start_scan(engine, scan_id, started_at=_T1)

        # Once running, started_at is frozen and cannot change.
        with pytest.raises(IntegrityError, match="started_at is immutable"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'aborted', abort_reason = 'user_cancelled', "
                        "started_at = :s, finished_at = :f WHERE id = :id"
                    ),
                    {"s": _TS2, "f": _TS2, "id": scan_id},
                )

        # finished_at < started_at rejected.
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'aborted', abort_reason = 'user_cancelled', "
                        "finished_at = :f WHERE id = :id"
                    ),
                    {"f": _TS0, "id": scan_id},
                )

        # Clean abort, then verify terminal row is completely immutable.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'aborted', abort_reason = 'user_cancelled', "
                    "finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan_id},
            )
        with pytest.raises(IntegrityError, match="terminal scan row is immutable"):
            with engine.begin() as conn:
                conn.execute(text("UPDATE scans SET error_code = 'x' WHERE id = :id"), {"id": scan_id})

    def test_counter_and_type_checks_completed_partial_failed_and_aborted(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        scan_id = _create_scan(
            engine, site_id, checks=("security_headers", "tls", "certificate"), queued_at=_T0
        )
        _start_scan(engine, scan_id, started_at=_T1)

        # Unrequested check_result cannot be inserted into check_results.
        with pytest.raises(IntegrityError, match="check_result requires running parent scan"):
            with engine.begin() as conn:
                conn.execute(
                    text("INSERT INTO check_catalog VALUES ('extra', 'Extra', 1, 1)")
                )
                conn.execute(
                    text(
                        "INSERT INTO check_results (site_id, scan_id, check_id, status, is_complete, "
                        "assessed_controls_json, executed_at) "
                        "VALUES (:site_id, :scan_id, 'extra', 'passed', 1, '{}', :ts)"
                    ),
                    {"site_id": site_id, "scan_id": scan_id, "ts": _TS1},
                )

        _add_check_result(engine, site_id=site_id, scan_id=scan_id, check_id="security_headers", status="passed", is_complete=True)
        _add_check_result(
            engine,
            site_id=site_id,
            scan_id=scan_id,
            check_id="tls",
            status="finding",
            is_complete=False,
            error_code="tls_probe_inconclusive",
            error_message="Probe incomplete.",
        )

        # Missing 'certificate' check_result -> cannot mark partial yet.
        with pytest.raises(IntegrityError, match="missing requested check_result"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'partial', completed_checks_count = 1, "
                        "failed_checks_count = 1, skipped_checks_count = 0, finished_at = :f WHERE id = :id"
                    ),
                    {"f": _TS2, "id": scan_id},
                )

        _add_check_result(
            engine,
            site_id=site_id,
            scan_id=scan_id,
            check_id="certificate",
            status="skipped",
            is_complete=False,
        )

        # Wrong counter / fractional / negative / non-int types fail.
        for sql in (
            "UPDATE scans SET status = 'partial', completed_checks_count = 2, failed_checks_count = 0, skipped_checks_count = 1, finished_at = :f WHERE id = :id",
            "UPDATE scans SET status = 'partial', completed_checks_count = 1.5, failed_checks_count = 1, skipped_checks_count = 1, finished_at = :f WHERE id = :id",
            "UPDATE scans SET status = 'partial', completed_checks_count = -1, failed_checks_count = 2, skipped_checks_count = 1, finished_at = :f WHERE id = :id",
            "UPDATE scans SET status = 'partial', completed_checks_count = 1, failed_checks_count = 1, skipped_checks_count = 1, posture_score = 101, finished_at = :f WHERE id = :id",
            "UPDATE scans SET status = 'failed', completed_checks_count = 1, failed_checks_count = 1, skipped_checks_count = 1, error_code = 'err', error_message = 'msg', finished_at = :f WHERE id = :id",
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as conn:
                    conn.execute(text(sql), {"f": _TS2, "id": scan_id})

        # Exact counters succeed for partial.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'partial', completed_checks_count = 1, "
                    "failed_checks_count = 1, skipped_checks_count = 1, posture_score = 72, "
                    "finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan_id},
            )

    def test_all_skipped_must_be_aborted_with_all_checks_skipped_not_failed(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        scan_id = _create_scan(engine, site_id, checks=("tls", "certificate"), queued_at=_T0)
        _start_scan(engine, scan_id, started_at=_T1)
        _add_check_result(engine, site_id=site_id, scan_id=scan_id, check_id="tls", status="skipped", is_complete=False)
        _add_check_result(engine, site_id=site_id, scan_id=scan_id, check_id="certificate", status="skipped", is_complete=False)

        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'failed', skipped_checks_count = 2, "
                        "error_code = 'all_skipped', error_message = 'Skipped', finished_at = :f WHERE id = :id"
                    ),
                    {"f": _TS2, "id": scan_id},
                )

        with pytest.raises(IntegrityError, match="all_checks_skipped"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'aborted', abort_reason = 'user_cancelled', "
                        "skipped_checks_count = 2, finished_at = :f WHERE id = :id"
                    ),
                    {"f": _TS2, "id": scan_id},
                )

        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'aborted', abort_reason = 'all_checks_skipped', "
                    "skipped_checks_count = 2, finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan_id},
            )

    def test_running_failed_requires_zero_completed_and_at_least_one_error(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        scan_id = _create_scan(engine, site_id, checks=("tls", "certificate"), queued_at=_T0)
        _start_scan(engine, scan_id, started_at=_T1)
        _add_check_result(
            engine,
            site_id=site_id,
            scan_id=scan_id,
            check_id="tls",
            status="error",
            is_complete=False,
            error_code="tls_handshake_error",
            error_message="TLS handshake failed.",
        )
        _add_check_result(
            engine,
            site_id=site_id,
            scan_id=scan_id,
            check_id="certificate",
            status="skipped",
            is_complete=False,
        )

        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'failed', failed_checks_count = 1, "
                    "skipped_checks_count = 1, error_code = 'scan_checks_failed', "
                    "error_message = 'All executed checks failed.', finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan_id},
            )

    def test_superseded_and_policy_disabled_abort_reason_enforcement(self) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        other_site_id = _create_site(engine, name="Other", origin="https://other.example")
        s1 = _create_scan(engine, site_id, checks=("tls",), queued_at=_T0)

        # Cannot abort as policy_disabled while check is active.
        with pytest.raises(IntegrityError, match="policy_disabled"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'aborted', abort_reason = 'policy_disabled', "
                        "finished_at = :f WHERE id = :id"
                    ),
                    {"f": _TS1, "id": s1},
                )

        # Cannot abort as superseded when only another site has a newer scan.
        _create_scan(engine, other_site_id, checks=("tls",), queued_at=_T1)
        with pytest.raises(IntegrityError, match="newer scan on the same site"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "UPDATE scans SET status = 'aborted', abort_reason = 'superseded', "
                        "finished_at = :f WHERE id = :id"
                    ),
                    {"f": _TS1, "id": s1},
                )

        # Creating a newer scan on same site unlocks superseded.
        _create_scan(engine, site_id, checks=("tls",), queued_at=_T1)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'aborted', abort_reason = 'superseded', "
                    "finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": s1},
            )


class TestCompositeFKsImmutabilityCVSSAndLifecycleGuards:
    """Tests for composite foreign keys, v1 CVSS restrictions, and append-only triggers."""

    def test_composite_fks_cvss_constraints_and_immutability_triggers(self) -> None:
        engine = _make_memory_engine()
        site1 = _create_site(engine, name="Site 1", origin="https://site1.example")
        site2 = _create_site(engine, name="Site 2", origin="https://site2.example")
        scan1 = _create_scan(engine, site1, checks=("security_headers",), queued_at=_T0)
        scan2 = _create_scan(engine, site2, checks=("security_headers",), queued_at=_T0)
        _start_scan(engine, scan1, started_at=_T1)
        _start_scan(engine, scan2, started_at=_T1)

        cr1 = _add_check_result(
            engine, site_id=site1, scan_id=scan1, check_id="security_headers", status="finding", is_complete=True
        )
        cr2 = _add_check_result(
            engine, site_id=site2, scan_id=scan2, check_id="security_headers", status="finding", is_complete=True
        )
        fr1, fp1 = _create_finding_anchor(engine, site_id=site1, scan_id=scan1)

        # Cross-site check_result_id on finding_observations rejected by composite FK.
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO finding_observations ("
                        "site_id, scan_id, check_result_id, finding_record_id, fingerprint_key, "
                        "check_id, rule_id, title, severity, condition, lifecycle_status, "
                        "affected_resource, summary, evidence_json, remediation_json, "
                        "is_vulnerability, cvss_v4_vector, cvss_v4_score_tenths, observed_at"
                        ") VALUES ("
                        ":s1, :sc1, :cr2, :fr1, :fp1, 'security_headers', 'headers.hsts.missing', "
                        "'Missing HSTS', 'medium', 'missing', 'new', 'https://site1.example', 'Missing', "
                        "'{}', '{}', 0, NULL, NULL, :ts)"
                    ),
                    {"s1": site1, "sc1": scan1, "cr2": cr2, "fr1": fr1, "fp1": fp1, "ts": _TS1},
                )

        # Mismatched fingerprint_key rejected by composite FK to finding_records.
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO finding_observations ("
                        "site_id, scan_id, check_result_id, finding_record_id, fingerprint_key, "
                        "check_id, rule_id, title, severity, condition, lifecycle_status, "
                        "affected_resource, summary, evidence_json, remediation_json, "
                        "is_vulnerability, cvss_v4_vector, cvss_v4_score_tenths, observed_at"
                        ") VALUES ("
                        ":s1, :sc1, :cr1, :fr1, 'security_headers:other:res', 'security_headers', "
                        "'headers.hsts.missing', 'Missing HSTS', 'medium', 'missing', 'new', "
                        "'https://site1.example', 'Missing', '{}', '{}', 0, NULL, NULL, :ts)"
                    ),
                    {"s1": site1, "sc1": scan1, "cr1": cr1, "fr1": fr1, "ts": _TS1},
                )

        # Direct-SQL CVSS & is_vulnerability enforcement.
        for bad_vuln, bad_vec, bad_tenths in (
            (None, None, None),
            (1, None, None),
            (2, None, None),
            (0, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 50),
            (0, "CVSS:4.0/AV:N", None),
            (0, None, 75),
            (0, None, -1),
            (0, None, 101),
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as conn:
                    conn.execute(
                        text(
                            "INSERT INTO finding_observations ("
                            "site_id, scan_id, check_result_id, finding_record_id, fingerprint_key, "
                            "check_id, rule_id, title, severity, condition, lifecycle_status, "
                            "affected_resource, summary, evidence_json, remediation_json, "
                            "is_vulnerability, cvss_v4_vector, cvss_v4_score_tenths, observed_at"
                            ") VALUES ("
                            ":s1, :sc1, :cr1, :fr1, :fp1, 'security_headers', 'headers.hsts.missing', "
                            "'Missing HSTS', 'medium', 'missing', 'new', 'https://site1.example', 'Missing', "
                            "'{}', '{}', :iv, :vec, :tenths, :ts)"
                        ),
                        {
                            "s1": site1,
                            "sc1": scan1,
                            "cr1": cr1,
                            "fr1": fr1,
                            "fp1": fp1,
                            "iv": bad_vuln,
                            "vec": bad_vec,
                            "tenths": bad_tenths,
                            "ts": _TS1,
                        },
                    )

        # Valid 'new' lifecycle event cannot precede matching finding_observation.
        with pytest.raises(IntegrityError, match="matching finding_observation"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO finding_lifecycle_events ("
                        "site_id, scan_id, check_result_id, finding_record_id, check_id, "
                        "fingerprint_key, previous_state, new_state, created_at"
                        ") VALUES (:s1, :sc1, :cr1, :fr1, 'security_headers', :fp1, NULL, 'new', :ts)"
                    ),
                    {"s1": site1, "sc1": scan1, "cr1": cr1, "fr1": fr1, "fp1": fp1, "ts": _TS1},
                )

        # Insert valid finding_observation + matching 'new' lifecycle event.
        def _persist_obs_and_event(session: Session) -> tuple[int, int]:
            obs = FindingObservationRecord(
                site_id=site1,
                scan_id=scan1,
                check_result_id=cr1,
                finding_record_id=fr1,
                fingerprint_key=fp1,
                check_id="security_headers",
                rule_id="headers.hsts.missing",
                title="Missing HSTS",
                severity="medium",
                condition="missing",
                lifecycle_status="new",
                affected_resource="https://site1.example",
                summary="Strict-Transport-Security header was absent.",
                evidence_json='{"header":"Strict-Transport-Security"}',
                remediation_json='{"summary":"Enable HSTS","nginx":null,"apache":null}',
                is_vulnerability=False,
                cvss_v4_vector=None,
                cvss_v4_score_tenths=None,
                observed_at=_T1,
            )
            evt = FindingLifecycleEventRecord(
                site_id=site1,
                scan_id=scan1,
                check_result_id=cr1,
                finding_record_id=fr1,
                check_id="security_headers",
                fingerprint_key=fp1,
                previous_state=None,
                new_state="new",
                created_at=_T1,
            )
            session.add(obs)
            session.flush()
            session.add(evt)
            session.flush()
            return obs.id, evt.id

        obs_id, evt_id = run_write_tx(engine, _persist_obs_and_event)

        # Complete scan1.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'completed', completed_checks_count = 1, "
                    "posture_score = 80, finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan1},
            )

        # Verify immutability triggers & ON DELETE RESTRICT on historical rows.
        for stmt in (
            f"UPDATE check_results SET status = 'passed' WHERE id = {cr1}",
            f"DELETE FROM check_results WHERE id = {cr1}",
            f"UPDATE finding_observations SET severity = 'low' WHERE id = {obs_id}",
            f"DELETE FROM finding_observations WHERE id = {obs_id}",
            f"UPDATE finding_lifecycle_events SET new_state = 'resolved' WHERE id = {evt_id}",
            f"DELETE FROM finding_lifecycle_events WHERE id = {evt_id}",
            f"DELETE FROM scans WHERE id = {scan1}",
            f"DELETE FROM sites WHERE id = {site1}",
        ):
            with pytest.raises(IntegrityError):
                with engine.begin() as conn:
                    conn.execute(text(stmt))

    def test_resolved_lifecycle_event_requires_completed_or_partial_scan_and_complete_check(
        self,
    ) -> None:
        engine = _make_memory_engine()
        site_id = _create_site(engine)
        scan1 = _create_scan(engine, site_id, checks=("security_headers",), queued_at=_T0)
        _start_scan(engine, scan1, started_at=_T1)
        cr1 = _add_check_result(
            engine, site_id=site_id, scan_id=scan1, check_id="security_headers", status="finding", is_complete=True
        )
        fr_id, fp = _create_finding_anchor(engine, site_id=site_id, scan_id=scan1)
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'completed', completed_checks_count = 1, "
                    "posture_score = 80, finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan1},
            )

        # Running follow-up scan with incomplete check cannot record resolved event yet.
        scan2 = _create_scan(engine, site_id, checks=("security_headers",), queued_at=_T2)
        _start_scan(engine, scan2, started_at=_T2)
        cr2_err = _add_check_result(
            engine,
            site_id=site_id,
            scan_id=scan2,
            check_id="security_headers",
            status="error",
            is_complete=False,
            error_code="timeout",
            error_message="Timed out",
            executed_at=_T2,
        )
        with pytest.raises(IntegrityError, match="resolved lifecycle event"):
            with engine.begin() as conn:
                conn.execute(
                    text(
                        "INSERT INTO finding_lifecycle_events ("
                        "site_id, scan_id, check_result_id, finding_record_id, check_id, "
                        "fingerprint_key, previous_state, new_state, created_at"
                        ") VALUES (:s, :sc, :cr, :fr, 'security_headers', :fp, 'new', 'resolved', :ts)"
                    ),
                    {"s": site_id, "sc": scan2, "cr": cr2_err, "fr": fr_id, "fp": fp, "ts": _TS2},
                )

        # Completed follow-up scan with passed complete check unlocks 'resolved'.
        scan3 = _create_scan(engine, site_id, checks=("security_headers",), queued_at=_T2)
        _start_scan(engine, scan3, started_at=_T2)
        cr3 = _add_check_result(
            engine,
            site_id=site_id,
            scan_id=scan3,
            check_id="security_headers",
            status="passed",
            is_complete=True,
            executed_at=_T2,
        )
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE scans SET status = 'completed', completed_checks_count = 1, "
                    "posture_score = 100, finished_at = :f WHERE id = :id"
                ),
                {"f": _TS2, "id": scan3},
            )
            conn.execute(
                text(
                    "INSERT INTO finding_lifecycle_events ("
                    "site_id, scan_id, check_result_id, finding_record_id, check_id, "
                    "fingerprint_key, previous_state, new_state, created_at"
                    ") VALUES (:s, :sc, :cr, :fr, 'security_headers', :fp, 'new', 'resolved', :ts)"
                ),
                {"s": site_id, "sc": scan3, "cr": cr3, "fr": fr_id, "fp": fp, "ts": _TS2},
            )
        assert cr1 != cr3


class TestPersistenceSanitizationAndEvidenceAllowlists:
    """Tests for strict evidence allowlists, anti-reflection guards, and v1 CVSS guards."""

    def test_real_check_evaluators_produce_persistence_valid_results(self) -> None:
        resp = SafeResponse(
            url="https://example.com/",
            origin="https://example.com",
            status_code=200,
            headers=httpx.Headers(
                [
                    ("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline'"),
                    ("Content-Security-Policy", "script-src 'self'"),
                    ("Referrer-Policy", "unsafe-url"),
                    ("Permissions-Policy", "camera=(*)"),
                ]
            ),
            body=None,
            pinned_ip="93.184.216.34",
            hops=(),
            is_local_lab=False,
        )
        hdr_res = evaluate_security_headers(resp)
        assert hdr_res.status == CheckStatus.FINDING
        assert hdr_res.findings
        assert validate_check_result_for_persistence(hdr_res)[0] == "https://example.com"

        tls_inspection = TLSEndpointInspection(
            target_origin="https://example.com",
            scheme="https",
            is_local_lab=False,
            pinned_ip="93.184.216.34",
            sni_hostname="example.com",
            primary_status=PrimaryHandshakeStatus.SUCCEEDED,
            primary_failure_reason=None,
            negotiated_protocol="TLSv1.0",
            negotiated_cipher="AES128-SHA",
            negotiated_cipher_bits=128,
            certificate_status=CertificateVerificationStatus.VALID,
            certificate_verify_code=None,
            certificate=TLSCertificateDetails(
                subject_common_name="example.com",
                issuer_common_name="Example CA",
                issuer_organization="Example",
                not_before_epoch=1_700_000_000,
                not_after_epoch=int((_T0 + timedelta(days=5)).timestamp()),
                subject_alt_names=(),
                serial_number="01",
                verified_chain_length=2,
            ),
            protocol_probes=(
                TLSProtocolProbe("TLSv1.3", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.2", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.1", ProtocolSupportStatus.UNSUPPORTED, failure_reason=TLSFailureReason.PROTOCOL_VERSION_ALERT),
                TLSProtocolProbe("TLSv1.0", ProtocolSupportStatus.SUPPORTED, "AES128-SHA", 128),
            ),
            is_complete=True,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )
        tls_res = evaluate_tls_posture(tls_inspection)
        cert_res = evaluate_certificate(tls_inspection, now=_T0)
        assert tls_res.findings
        assert cert_res.findings
        validate_check_result_for_persistence(tls_res)
        validate_check_result_for_persistence(cert_res)

        expired_cert_inspection = TLSEndpointInspection(
            target_origin="https://example.com",
            scheme="https",
            is_local_lab=False,
            pinned_ip="93.184.216.34",
            sni_hostname="example.com",
            primary_status=PrimaryHandshakeStatus.CERTIFICATE_VERIFICATION_FAILED,
            primary_failure_reason=TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.EXPIRED,
            certificate_verify_code=10,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )
        expired_res = evaluate_certificate(expired_cert_inspection, now=_T0)
        assert expired_res.findings
        validate_check_result_for_persistence(expired_res)

    def test_rejects_unknown_rules_unexpected_evidence_keys_urls_pem_and_tracebacks(self) -> None:
        with pytest.raises(PersistenceValidationError, match="Unregistered"):
            serialize_validated_evidence(
                check_id="security_headers",
                rule_id="headers.unknown.rule",
                evidence={"header": "X-Test"},
            )

        with pytest.raises(PersistenceValidationError, match="Unallowlisted"):
            serialize_validated_evidence(
                check_id="security_headers",
                rule_id="headers.hsts.missing",
                evidence={
                    "header": "Strict-Transport-Security",
                    "scheme": "https",
                    "observed_value": "secret=abc",
                },
            )

        for bad_origin in (
            "https://user:pass@example.com",
            "https://example.com/path",
            "https://example.com?token=SECRET",
            "ftp://example.com",
        ):
            with pytest.raises(PersistenceValidationError):
                sanitize_persisted_origin(bad_origin)

        with pytest.raises(PersistenceValidationError):
            sanitize_persisted_path("/login?token=SECRET")

        for bad_res in (
            "https://example.com?secret=1",
            "https://example.com#frag",
            "cookie:session=SECRET",
        ):
            with pytest.raises(PersistenceValidationError):
                sanitize_persisted_resource(bad_res)

        with pytest.raises(PersistenceValidationError, match="PEM"):
            sanitize_controlled_text(
                "-----BEGIN CERTIFICATE-----\nMII...",
                field_name="summary",
                max_len=512,
                allow_newlines=True,
            )

        for bad_err in (
            CheckResult(
                check_id="tls",
                status=CheckStatus.ERROR,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=False,
                findings=(),
                error_code="timeout_error",
                error_message="Traceback (most recent call last): leaked",
            ),
            CheckResult(
                check_id="tls",
                status=CheckStatus.ERROR,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=False,
                findings=(),
                error_code="timeout_error",
                error_message="Failed fetching https://example.com?token=SECRET",
            ),
            CheckResult(
                check_id="tls",
                status=CheckStatus.ERROR,
                target_origin="https://example.com",
                assessed_controls={},
                is_complete=False,
                findings=(),
                error_code="BAD CODE!",
                error_message="Safe message",
            ),
        ):
            with pytest.raises(PersistenceValidationError):
                validate_check_result_for_persistence(bad_err)

    def test_rejects_mismatched_fingerprint_oversized_payload_and_v1_cvss_leak(self) -> None:
        valid_finding = FindingObservation(
            check_id="security_headers",
            rule_id="headers.hsts.missing",
            title="Missing HSTS",
            severity=Severity.MEDIUM,
            condition=ObservationStatus.MISSING,
            affected_resource="https://example.com",
            fingerprint_key="security_headers:headers.hsts.missing:https://example.com",
            summary="HSTS header is missing.",
            evidence={"header": "Strict-Transport-Security", "scheme": "https"},
            remediation=RemediationGuidance(summary="Add Strict-Transport-Security."),
        )
        validate_sanitized_finding(valid_finding)

        bad_fp = replace(valid_finding, fingerprint_key="tampered:fp")
        with pytest.raises(PersistenceValidationError, match="fingerprint_key"):
            validate_sanitized_finding(bad_fp)

        vuln_dict = {f.name: getattr(valid_finding, f.name) for f in fields(valid_finding)}
        vuln_dict["is_vulnerability"] = True
        vuln_like = SimpleNamespace(**vuln_dict)
        with pytest.raises(PersistenceValidationError, match="vulnerability"):
            validate_sanitized_finding(vuln_like)  # type: ignore[arg-type]

        too_large = RemediationGuidance(summary="A" * 1024, nginx="B" * 20000)
        with pytest.raises(PersistenceValidationError, match="exceeds"):
            serialize_remediation(too_large)

    def test_count_truncated_and_evidence_count_limits_are_enforced_strictly(self) -> None:
        serialize_validated_evidence(
            check_id="mixed_content",
            rule_id="mixed_content.passive_resource",
            evidence={
                "page_scheme": "https",
                "tag_names": ("img",),
                "resource_origins": ("http://img.example.com",),
                "occurrence_count": 10_000,
                "count_truncated": True,
            },
        )
        serialize_validated_evidence(
            check_id="cookies",
            rule_id="cookies.missing_secure",
            evidence={
                "header": "Set-Cookie",
                "cookie_names": ("session",),
                "cookie_count": 256,
                "has_high_sensitivity_cookie": True,
                "scheme": "https",
                "count_truncated": True,
            },
        )
        serialize_validated_evidence(
            check_id="cookies",
            rule_id="cookies.obsolete_set_cookie2",
            evidence={
                "header": "Set-Cookie2",
                "cookie_names": ("legacy",),
                "cookie_count": 256,
                "has_high_sensitivity_cookie": False,
                "scheme": "https",
                "count_truncated": True,
            },
        )

        with pytest.raises(PersistenceValidationError, match="Expected bool True"):
            serialize_validated_evidence(
                check_id="mixed_content",
                rule_id="mixed_content.passive_resource",
                evidence={
                    "page_scheme": "https",
                    "tag_names": ("img",),
                    "resource_origins": ("http://img.example.com",),
                    "occurrence_count": 5,
                    "count_truncated": False,
                },
            )
        with pytest.raises(PersistenceValidationError, match="Expected bool True"):
            serialize_validated_evidence(
                check_id="cookies",
                rule_id="cookies.missing_secure",
                evidence={
                    "header": "Set-Cookie",
                    "cookie_names": ("session",),
                    "cookie_count": 2,
                    "has_high_sensitivity_cookie": True,
                    "scheme": "https",
                    "count_truncated": False,
                },
            )
        with pytest.raises(PersistenceValidationError, match="Expected bool True"):
            serialize_validated_evidence(
                check_id="cookies",
                rule_id="cookies.obsolete_set_cookie2",
                evidence={
                    "header": "Set-Cookie2",
                    "cookie_names": ("legacy",),
                    "cookie_count": 2,
                    "has_high_sensitivity_cookie": False,
                    "scheme": "https",
                    "count_truncated": False,
                },
            )

        with pytest.raises(PersistenceValidationError, match="above maximum 10000"):
            serialize_validated_evidence(
                check_id="mixed_content",
                rule_id="mixed_content.passive_resource",
                evidence={
                    "page_scheme": "https",
                    "tag_names": ("img",),
                    "resource_origins": ("http://img.example.com",),
                    "occurrence_count": 10_001,
                },
            )
        with pytest.raises(PersistenceValidationError, match="above maximum 256"):
            serialize_validated_evidence(
                check_id="cookies",
                rule_id="cookies.missing_secure",
                evidence={
                    "header": "Set-Cookie",
                    "cookie_names": ("session",),
                    "cookie_count": 257,
                    "has_high_sensitivity_cookie": True,
                    "scheme": "https",
                },
            )
        with pytest.raises(PersistenceValidationError, match="above maximum 256"):
            serialize_validated_evidence(
                check_id="cookies",
                rule_id="cookies.obsolete_set_cookie2",
                evidence={
                    "header": "Set-Cookie2",
                    "cookie_names": ("legacy",),
                    "cookie_count": 257,
                    "has_high_sensitivity_cookie": False,
                    "scheme": "https",
                },
            )
