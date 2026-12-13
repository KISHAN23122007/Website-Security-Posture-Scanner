"""Focused tests for Group 6B-1 batch persistence, bounded concurrency, and API routes."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import threading

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from website_security_posture_scanner.batch_scanner import (
    BatchExecutionConfig,
    BatchScanService,
)
from website_security_posture_scanner.checks import (
    CERTIFICATE_CHECK_ID,
    COOKIES_CHECK_ID,
    EXPOSED_PATHS_CHECK_ID,
    HTTPS_REDIRECT_CHECK_ID,
    MIXED_CONTENT_CHECK_ID,
    REGISTERED_CHECK_SPECS,
    SECURITY_HEADERS_CHECK_ID,
    TLS_CHECK_ID,
    CheckResult,
    CheckStatus,
)
from website_security_posture_scanner.main import create_app
from website_security_posture_scanner.ownership_verification import generate_verification_token
from website_security_posture_scanner.scan_engine import CheckExecutionContext, CheckRunner, ScanExecutionService
from website_security_posture_scanner.storage import (
    CURRENT_SCHEMA_VERSION,
    CheckCatalogRecord,
    CheckResultRecord,
    MAX_BATCH_WORKERS,
    OwnershipChallengeRecord,
    OwnershipChallengeRepository,
    SQLITE_SCHEMA_TRIGGERS,
    ScanBatchItemRecord,
    ScanBatchRecord,
    ScanBatchRepository,
    ScanRecord,
    SchemaMigrationRecord,
    SiteRecord,
    create_sqlite_engine,
    init_db,
    run_read_tx,
    run_write_tx,
)
from website_security_posture_scanner.storage.repository import (
    InvalidStateTransitionError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)

_T0 = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)


class _MutableClock:
    def __init__(self, initial: datetime) -> None:
        self.current = initial

    def now(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current


def _db_url(tmp_path: Path, name: str = "batch_test.db") -> str:
    return f"sqlite:///{tmp_path / name}"


def _local_client(fastapi_app) -> TestClient:
    return TestClient(
        fastapi_app,
        base_url="http://127.0.0.1:8000",
        client=("127.0.0.1", 50000),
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
            error_message="Check failed due to simulated transport timeout.",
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


def _build_genuine_v3_db(db_file: Path, *, pending_salt: str, pending_hash: str) -> None:
    """Create a standalone v3 SQLite database via raw v3 DDL without Base.metadata."""
    conn = sqlite3.connect(db_file)
    try:
        conn.executescript(
            f"""
            PRAGMA foreign_keys = ON;
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY,
                description VARCHAR(255) NOT NULL,
                applied_at VARCHAR(27) NOT NULL
            );
            CREATE TABLE check_catalog (
                check_id VARCHAR(64) PRIMARY KEY,
                title VARCHAR(120) NOT NULL,
                is_active INTEGER NOT NULL,
                introduced_in_version INTEGER NOT NULL
            );
            CREATE TABLE sites (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name VARCHAR(120) NOT NULL,
                normalized_origin VARCHAR(512) NOT NULL UNIQUE,
                target_path VARCHAR(1024) NOT NULL,
                scheme VARCHAR(8) NOT NULL,
                hostname VARCHAR(255) NOT NULL,
                port INTEGER NOT NULL,
                is_local_lab INTEGER NOT NULL,
                verification_status VARCHAR(16) NOT NULL,
                verification_method VARCHAR(16) NOT NULL,
                verified_at VARCHAR(27),
                is_active INTEGER NOT NULL,
                deleted_at VARCHAR(27),
                created_at VARCHAR(27) NOT NULL,
                updated_at VARCHAR(27) NOT NULL
            );
            CREATE TABLE scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE RESTRICT,
                trigger_source VARCHAR(16) NOT NULL,
                status VARCHAR(16) NOT NULL,
                abort_reason VARCHAR(32),
                site_name_snapshot VARCHAR(120) NOT NULL,
                target_origin_snapshot VARCHAR(512) NOT NULL,
                target_path_snapshot VARCHAR(1024) NOT NULL,
                target_url_snapshot VARCHAR(1536) NOT NULL,
                is_local_lab_snapshot INTEGER NOT NULL,
                verification_status_snapshot VARCHAR(16) NOT NULL,
                requested_checks_json TEXT NOT NULL,
                completed_checks_count INTEGER NOT NULL,
                failed_checks_count INTEGER NOT NULL,
                skipped_checks_count INTEGER NOT NULL,
                posture_score INTEGER,
                error_code VARCHAR(64),
                error_message VARCHAR(512),
                queued_at VARCHAR(27) NOT NULL,
                started_at VARCHAR(27),
                finished_at VARCHAR(27),
                UNIQUE (site_id, id)
            );
            CREATE TABLE check_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                check_id VARCHAR(64) NOT NULL REFERENCES check_catalog(check_id) ON DELETE RESTRICT,
                status VARCHAR(16) NOT NULL,
                is_complete INTEGER NOT NULL,
                target_origin VARCHAR(512),
                assessed_controls_json TEXT NOT NULL,
                error_code VARCHAR(64),
                error_message VARCHAR(512),
                executed_at VARCHAR(27) NOT NULL,
                FOREIGN KEY (site_id, scan_id) REFERENCES scans(site_id, id) ON DELETE RESTRICT,
                UNIQUE (scan_id, check_id),
                UNIQUE (site_id, scan_id, id, check_id)
            );
            CREATE TABLE finding_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE RESTRICT,
                fingerprint_key VARCHAR(512) NOT NULL,
                check_id VARCHAR(64) NOT NULL REFERENCES check_catalog(check_id) ON DELETE RESTRICT,
                rule_id VARCHAR(128) NOT NULL,
                affected_resource VARCHAR(512) NOT NULL,
                lifecycle_state VARCHAR(16) NOT NULL,
                latest_severity VARCHAR(16) NOT NULL,
                latest_title VARCHAR(255) NOT NULL,
                first_seen_scan_id INTEGER NOT NULL,
                last_seen_scan_id INTEGER NOT NULL,
                last_resolved_scan_id INTEGER,
                occurrence_count INTEGER NOT NULL,
                reappearance_count INTEGER NOT NULL,
                first_seen_at VARCHAR(27) NOT NULL,
                last_seen_at VARCHAR(27) NOT NULL,
                last_resolved_at VARCHAR(27),
                updated_at VARCHAR(27) NOT NULL,
                UNIQUE (site_id, fingerprint_key),
                UNIQUE (site_id, id, check_id, fingerprint_key)
            );
            CREATE TABLE finding_observations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                check_result_id INTEGER NOT NULL,
                finding_record_id INTEGER NOT NULL,
                fingerprint_key VARCHAR(512) NOT NULL,
                check_id VARCHAR(64) NOT NULL REFERENCES check_catalog(check_id) ON DELETE RESTRICT,
                rule_id VARCHAR(128) NOT NULL,
                title VARCHAR(255) NOT NULL,
                severity VARCHAR(16) NOT NULL,
                condition VARCHAR(32) NOT NULL,
                lifecycle_status VARCHAR(16) NOT NULL,
                affected_resource VARCHAR(512) NOT NULL,
                summary TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                remediation_json TEXT NOT NULL,
                is_vulnerability INTEGER NOT NULL,
                cvss_v4_vector VARCHAR(128),
                cvss_v4_score_tenths INTEGER,
                observed_at VARCHAR(27) NOT NULL,
                UNIQUE (scan_id, fingerprint_key)
            );
            CREATE TABLE finding_lifecycle_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL,
                scan_id INTEGER NOT NULL,
                check_result_id INTEGER NOT NULL,
                finding_record_id INTEGER NOT NULL,
                check_id VARCHAR(64) NOT NULL REFERENCES check_catalog(check_id) ON DELETE RESTRICT,
                fingerprint_key VARCHAR(512) NOT NULL,
                previous_state VARCHAR(16),
                new_state VARCHAR(16) NOT NULL,
                created_at VARCHAR(27) NOT NULL,
                UNIQUE (scan_id, finding_record_id)
            );
            CREATE TABLE ownership_challenges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_id INTEGER NOT NULL REFERENCES sites(id) ON DELETE RESTRICT,
                method VARCHAR(16) NOT NULL,
                status VARCHAR(16) NOT NULL,
                target_origin_snapshot VARCHAR(512) NOT NULL,
                expected_hostname_snapshot VARCHAR(255) NOT NULL,
                expected_location VARCHAR(512) NOT NULL,
                token_salt VARCHAR(64) NOT NULL CHECK (
                    typeof(token_salt) = 'text'
                    AND length(token_salt) BETWEEN 32 AND 64
                    AND (length(token_salt) % 2) = 0
                ),
                token_hash VARCHAR(64) NOT NULL,
                attempt_count INTEGER NOT NULL,
                max_attempts INTEGER NOT NULL,
                resolved_attempts_json TEXT NOT NULL,
                last_error_code VARCHAR(64),
                created_at VARCHAR(27) NOT NULL,
                expires_at VARCHAR(27) NOT NULL,
                last_attempted_at VARCHAR(27),
                consumed_at VARCHAR(27)
            );
            CREATE UNIQUE INDEX ux_ownership_challenges_one_pending_per_site
                ON ownership_challenges (site_id) WHERE status = 'pending';

            CREATE TRIGGER trg_ownership_challenges_insert_guard
            BEFORE INSERT ON ownership_challenges
            FOR EACH ROW BEGIN
                SELECT CASE
                    WHEN NEW.status IS NOT 'pending' OR NEW.attempt_count != 0
                      OR NEW.resolved_attempts_json IS NOT '[]'
                      THEN RAISE(ABORT, 'new ownership_challenges must start pending with zero attempts')
                END;
            END;
            CREATE TRIGGER trg_ownership_challenges_state_machine
            BEFORE UPDATE ON ownership_challenges
            FOR EACH ROW BEGIN
                SELECT CASE
                    WHEN OLD.status IN ('verified', 'failed', 'expired', 'superseded', 'exhausted')
                      THEN RAISE(ABORT, 'terminal ownership_challenge row is immutable')
                END;
            END;
            CREATE TRIGGER trg_ownership_challenges_no_delete
            BEFORE DELETE ON ownership_challenges
            FOR EACH ROW BEGIN
                SELECT RAISE(ABORT, 'ownership_challenges cannot be deleted');
            END;

            INSERT INTO schema_migrations (version, description, applied_at) VALUES
                (1, 'v1 baseline', '2026-12-05T10:00:00.000000Z'),
                (2, 'v2 ownership_challenges', '2026-12-06T10:00:00.000000Z'),
                (3, 'v3 refreshed triggers', '2026-12-07T10:00:00.000000Z');
            INSERT INTO check_catalog (check_id, title, is_active, introduced_in_version) VALUES
                ('{SECURITY_HEADERS_CHECK_ID}', 'HTTP Security Headers', 1, 1);
            INSERT INTO sites (
                id, name, normalized_origin, target_path, scheme, hostname, port,
                is_local_lab, verification_status, verification_method, verified_at,
                is_active, deleted_at, created_at, updated_at
            ) VALUES
                (
                    1, 'Verified V3 Site', 'https://v3.example.com', '/', 'https', 'v3.example.com', 443,
                    0, 'verified', 'dns_txt', '2026-12-07T10:05:00.000000Z',
                    1, NULL, '2026-12-07T10:00:00.000000Z', '2026-12-07T10:05:00.000000Z'
                ),
                (
                    2, 'Pending V3 Site', 'https://pending-v3.example.com', '/', 'https', 'pending-v3.example.com', 443,
                    0, 'unverified', 'none', NULL,
                    1, NULL, '2026-12-07T10:00:00.000000Z', '2026-12-07T10:00:00.000000Z'
                );
            INSERT INTO ownership_challenges (
                id, site_id, method, status, target_origin_snapshot,
                expected_hostname_snapshot, expected_location, token_salt, token_hash,
                attempt_count, max_attempts, resolved_attempts_json, last_error_code,
                created_at, expires_at, last_attempted_at, consumed_at
            ) VALUES
                (
                    1, 1, 'dns_txt', 'pending', 'https://v3.example.com',
                    'v3.example.com', '_cehpoint-verification.v3.example.com',
                    '{"a" * 32}', '{"b" * 64}',
                    0, 5, '[]', NULL,
                    '2026-12-07T10:01:00.000000Z', '2026-12-07T10:16:00.000000Z',
                    NULL, NULL
                ),
                (
                    2, 2, 'dns_txt', 'pending', 'https://pending-v3.example.com',
                    'pending-v3.example.com', '_cehpoint-verification.pending-v3.example.com',
                    '{pending_salt}', '{pending_hash}',
                    0, 5, '[]', NULL,
                    '2026-12-07T10:02:00.000000Z', '2026-12-07T10:30:00.000000Z',
                    NULL, NULL
                );
            UPDATE ownership_challenges
               SET status = 'verified',
                   attempt_count = 1,
                   resolved_attempts_json = '[1]',
                   last_attempted_at = '2026-12-07T10:04:00.000000Z',
                   consumed_at = '2026-12-07T10:05:00.000000Z'
             WHERE id = 1;
            INSERT INTO scans (
                id, site_id, trigger_source, status, abort_reason,
                site_name_snapshot, target_origin_snapshot, target_path_snapshot, target_url_snapshot,
                is_local_lab_snapshot, verification_status_snapshot, requested_checks_json,
                completed_checks_count, failed_checks_count, skipped_checks_count, posture_score,
                error_code, error_message, queued_at, started_at, finished_at
            ) VALUES (
                1, 1, 'manual', 'completed', NULL,
                'Verified V3 Site', 'https://v3.example.com', '/', 'https://v3.example.com/',
                0, 'verified', '["{SECURITY_HEADERS_CHECK_ID}"]',
                1, 0, 0, 100,
                NULL, NULL,
                '2026-12-07T10:06:00.000000Z', '2026-12-07T10:06:01.000000Z', '2026-12-07T10:06:03.000000Z'
            );
            INSERT INTO check_results (
                id, site_id, scan_id, check_id, status, is_complete,
                target_origin, assessed_controls_json, error_code, error_message, executed_at
            ) VALUES (
                1, 1, 1, '{SECURITY_HEADERS_CHECK_ID}', 'passed', 1,
                'https://v3.example.com', '{{}}', NULL, NULL, '2026-12-07T10:06:02.000000Z'
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def test_v3_database_upgrades_cleanly_to_v4_preserving_data_and_triggers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_file = tmp_path / "authentic_v3.db"
    raw_token, pending_salt, pending_hash = generate_verification_token()
    _build_genuine_v3_db(db_file, pending_salt=pending_salt, pending_hash=pending_hash)

    # Confirm genuine v3 DB does not yet contain v4 batch tables before migration.
    pre_engine = create_sqlite_engine(f"sqlite:///{db_file}")
    initial_tables = set(
        run_read_tx(
            pre_engine,
            lambda s: list(s.scalars(text("SELECT name FROM sqlite_master WHERE type='table'"))),
        )
    )
    assert "scan_batches" not in initial_tables
    assert "scan_batch_items" not in initial_tables
    pre_engine.dispose()

    # Simulate a mid-migration failure during v3 -> v4 trigger installation and verify atomic rollback.
    import website_security_posture_scanner.storage.db as db_mod

    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    monkeypatch.setattr(
        db_mod,
        "SQLITE_SCHEMA_TRIGGERS",
        (*SQLITE_SCHEMA_TRIGGERS, "CREATE TRIGGER broken SYNTAX ERROR;"),
    )
    with pytest.raises(OperationalError):
        init_db(engine)

    versions_pre, pre_batch_tables = run_read_tx(
        engine,
        lambda s: (
            list(
                s.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            ),
            set(
                s.scalars(
                    text(
                        "SELECT name FROM sqlite_master WHERE type='table' "
                        "AND name IN ('scan_batches', 'scan_batch_items')"
                    )
                )
            ),
        ),
    )
    assert versions_pre == [1, 2, 3]
    assert pre_batch_tables == set()

    # Restore triggers and perform genuine v3 -> current schema upgrade + idempotent reinit.
    monkeypatch.undo()
    assert CURRENT_SCHEMA_VERSION == 7
    assert init_db(engine) == CURRENT_SCHEMA_VERSION
    assert init_db(engine) == CURRENT_SCHEMA_VERSION

    def _inspect(session: Session):
        versions = list(
            session.scalars(
                select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
            )
        )
        tables = set(
            session.scalars(
                text(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name IN ('scan_batches', 'scan_batch_items', 'ownership_challenges')"
                )
            )
        )
        triggers = set(
            session.scalars(
                text(
                    "SELECT name FROM sqlite_master WHERE type='trigger' "
                    "AND tbl_name IN ('scan_batches', 'scan_batch_items', 'ownership_challenges')"
                )
            )
        )
        s1 = session.get(SiteRecord, 1)
        s2 = session.get(SiteRecord, 2)
        ch1 = session.get(OwnershipChallengeRecord, 1)
        ch2 = session.get(OwnershipChallengeRecord, 2)
        scan1 = session.get(ScanRecord, 1)
        return versions, tables, triggers, s1, s2, ch1, ch2, scan1

    versions, tables, triggers, s1, s2, ch1, ch2, scan1 = run_read_tx(engine, _inspect)
    assert versions == [1, 2, 3, 4, 5, 6, 7]
    assert tables == {"ownership_challenges", "scan_batches", "scan_batch_items"}
    assert {
        "trg_ownership_challenges_insert_guard",
        "trg_ownership_challenges_state_machine",
        "trg_ownership_challenges_no_delete",
        "trg_scan_batches_insert_guard",
        "trg_scan_batches_state_machine",
        "trg_scan_batches_no_delete",
        "trg_scan_batch_items_insert_guard",
        "trg_scan_batch_items_state_machine",
        "trg_scan_batch_items_no_delete",
    }.issubset(triggers)
    assert s1 is not None and s1.verification_status == "verified"
    assert s2 is not None and s2.verification_status == "unverified"
    assert ch1 is not None and ch1.status == "verified"
    assert ch2 is not None and ch2.status == "pending"
    assert scan1 is not None and scan1.status == "completed" and scan1.posture_score == 100

    # Group 5C ownership triggers still protect existing terminal v3 rows.
    with pytest.raises(IntegrityError):
        run_write_tx(
            engine,
            lambda s: s.execute(
                text("UPDATE ownership_challenges SET status = 'pending' WHERE id = 1")
            ),
        )
    with pytest.raises(IntegrityError):
        run_write_tx(
            engine,
            lambda s: s.execute(text("DELETE FROM ownership_challenges WHERE id = 1")),
        )

    # Group 5C ownership repository resolves pre-existing pending v3 challenge cleanly.
    policy = ScannerPolicyConfig()
    ch_repo = OwnershipChallengeRepository(engine, policy)
    verify_ts = datetime(2026, 12, 7, 10, 10, tzinfo=timezone.utc)
    claimed = ch_repo.claim_attempt(2, now=verify_ts)
    resolved_ch, verified_s2 = ch_repo.resolve_attempt(
        2,
        claimed_attempt=claimed.attempt_count,
        candidate_tokens=[raw_token],
        now=verify_ts,
    )
    assert resolved_ch.status == "verified"
    assert verified_s2.verification_status == "verified"

    # Batch repository operates cleanly on the upgraded v4 database.
    batch_repo = ScanBatchRepository(engine)
    batch, items = batch_repo.create_batch(
        site_ids=[1, 2],
        requested_checks=[SECURITY_HEADERS_CHECK_ID],
        now=_T0,
    )
    assert batch.status == "queued"
    assert len(items) == 2


def test_batch_repository_validation_and_sqlite_trigger_safeguards() -> None:
    engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    sites = SiteRepository(engine, policy)
    site1 = sites.register_site(
        name="Lab 1", target_url="http://127.0.0.1:8080/", request_local_lab=True, now=_T0
    )
    batch_repo = ScanBatchRepository(engine)

    with pytest.raises(InvalidStateTransitionError, match="Duplicate site_id"):
        batch_repo.create_batch(
            site_ids=[site1.id, site1.id],
            requested_checks=[SECURITY_HEADERS_CHECK_ID],
            now=_T0,
        )
    with pytest.raises(ValueError, match="at least one"):
        batch_repo.create_batch(
            site_ids=[],
            requested_checks=[SECURITY_HEADERS_CHECK_ID],
            now=_T0,
        )
    with pytest.raises(ValueError, match="max_workers"):
        batch_repo.create_batch(
            site_ids=[site1.id],
            requested_checks=[SECURITY_HEADERS_CHECK_ID],
            max_workers=MAX_BATCH_WORKERS + 1,
            now=_T0,
        )
    with pytest.raises(InvalidStateTransitionError, match="unknown or inactive"):
        batch_repo.create_batch(
            site_ids=[site1.id],
            requested_checks=["does_not_exist"],
            now=_T0,
        )

    batch, items = batch_repo.create_batch(
        site_ids=[site1.id],
        requested_checks=[SECURITY_HEADERS_CHECK_ID],
        now=_T0,
    )
    batch_repo.start_batch(batch.id, now=_T0)
    batch_repo.mark_item_running(items[0].id, now=_T0)
    batch_repo.complete_item(
        items[0].id,
        scan_id=None,
        item_status="failed",
        error_code="scan_failed",
        error_message="Failed cleanly.",
        now=_T0,
    )
    final_batch, _ = batch_repo.finalize_batch(batch.id, now=_T0)
    assert final_batch.status == "failed"

    # Triggers forbid deleting or mutating terminal scan_batches / scan_batch_items.
    with pytest.raises(IntegrityError):
        run_write_tx(
            engine,
            lambda s: s.execute(text("DELETE FROM scan_batches WHERE id = :id"), {"id": batch.id}),
        )
    with pytest.raises(IntegrityError):
        run_write_tx(
            engine,
            lambda s: s.execute(
                text("UPDATE scan_batches SET status = 'running' WHERE id = :id"),
                {"id": batch.id},
            ),
        )
    with pytest.raises(IntegrityError):
        run_write_tx(
            engine,
            lambda s: s.execute(
                text("DELETE FROM scan_batch_items WHERE id = :id"), {"id": items[0].id}
            ),
        )


def test_batch_coordinator_failure_isolation_authorization_and_in_memory_fallback() -> None:
    engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))
    site_repo = SiteRepository(engine, policy)
    scan_repo = ScanRepository(engine, policy)
    batch_repo = ScanBatchRepository(engine)

    ext_verified = site_repo.register_site(
        name="Verified Ext", target_url="https://verified.example.com/", now=_T0
    )
    site_repo.set_verification_status(
        ext_verified.id, status="verified", method="dns_txt", now=_T0 + timedelta(seconds=1)
    )
    ext_partial = site_repo.register_site(
        name="Partial Ext", target_url="https://partial.example.com/", now=_T0
    )
    site_repo.set_verification_status(
        ext_partial.id, status="verified", method="dns_txt", now=_T0 + timedelta(seconds=1)
    )
    ext_unverified = site_repo.register_site(
        name="Unverified Ext", target_url="https://unverified.example.com/", now=_T0
    )
    ext_deleted = site_repo.register_site(
        name="Deleted Ext", target_url="https://deleted.example.com/", now=_T0
    )
    site_repo.soft_delete_site(ext_deleted.id, now=_T0 + timedelta(seconds=1))
    local_lab = site_repo.register_site(
        name="Trusted Lab", target_url="http://127.0.0.1:8080/", request_local_lab=True, now=_T0
    )

    def tls_runner(context: CheckExecutionContext) -> CheckResult:
        if context.validated_target.hostname == "partial.example.com":
            return _error_runner(TLS_CHECK_ID)(context)
        return _pass_runner(TLS_CHECK_ID)(context)

    runners = _all_pass_runners()
    runners[TLS_CHECK_ID] = tls_runner
    scan_service = ScanExecutionService(scan_repo, policy=policy, runners=runners)
    batch_service = BatchScanService(
        batch_repo=batch_repo,
        scan_repo=scan_repo,
        scan_service=scan_service,
        config=BatchExecutionConfig(max_workers=4),
    )

    # In-memory DB forces sequential max_workers=1 even when max_workers=4 is requested.
    outcome = batch_service.run_batch(
        site_ids=[
            ext_verified.id,
            ext_partial.id,
            ext_unverified.id,
            ext_deleted.id,
            local_lab.id,
            99999,
        ],
        max_workers=4,
        now=_T0 + timedelta(seconds=5),
    )

    assert outcome.batch.max_workers == 1
    assert outcome.batch.status == "partial"
    assert outcome.batch.total_sites_count == 6
    assert outcome.batch.completed_sites_count == 2
    assert outcome.batch.partial_sites_count == 1
    assert outcome.batch.blocked_sites_count == 2
    assert outcome.batch.failed_sites_count == 1

    items_by_site = {it.item.site_id: it for it in outcome.items}
    assert items_by_site[ext_verified.id].item.status == "completed"
    assert items_by_site[ext_verified.id].scan is not None
    assert items_by_site[ext_verified.id].scan.trigger_source == "batch"
    assert items_by_site[ext_verified.id].scan.posture_score == 100

    assert items_by_site[local_lab.id].item.status == "completed"
    assert items_by_site[local_lab.id].scan is not None

    assert items_by_site[ext_partial.id].item.status == "partial"
    assert items_by_site[ext_partial.id].scan is not None
    assert items_by_site[ext_partial.id].scan.posture_score is None

    assert items_by_site[ext_unverified.id].item.status == "blocked"
    assert items_by_site[ext_unverified.id].scan is None
    assert items_by_site[ext_deleted.id].item.status == "blocked"
    assert items_by_site[ext_deleted.id].scan is None
    assert items_by_site[99999].item.status == "failed"
    assert items_by_site[99999].item.error_code == "site_not_found"


def test_bounded_concurrency_and_concurrent_sqlite_writes_on_file_db(tmp_path: Path) -> None:
    db_file = tmp_path / "concurrent_batch.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    init_db(engine)
    policy = ScannerPolicyConfig()
    site_repo = SiteRepository(engine, policy)
    scan_repo = ScanRepository(engine, policy)
    batch_repo = ScanBatchRepository(engine)

    site_ids: list[int] = []
    for idx in range(4):
        s = site_repo.register_site(
            name=f"Site {idx}", target_url=f"https://site{idx}.example.com/", now=_T0
        )
        site_repo.set_verification_status(
            s.id, status="verified", method="dns_txt", now=_T0 + timedelta(seconds=1)
        )
        site_ids.append(s.id)

    barrier = threading.Barrier(4)
    lock = threading.Lock()
    active_workers = 0
    peak_workers = 0

    def barrier_header_runner(context: CheckExecutionContext) -> CheckResult:
        nonlocal active_workers, peak_workers
        with lock:
            active_workers += 1
            peak_workers = max(peak_workers, active_workers)
        try:
            barrier.wait(timeout=5.0)
            return _pass_runner(SECURITY_HEADERS_CHECK_ID)(context)
        finally:
            with lock:
                active_workers -= 1

    runners = _all_pass_runners()
    runners[SECURITY_HEADERS_CHECK_ID] = barrier_header_runner

    scan_service = ScanExecutionService(scan_repo, policy=policy, runners=runners)
    batch_service = BatchScanService(
        batch_repo=batch_repo,
        scan_repo=scan_repo,
        scan_service=scan_service,
        config=BatchExecutionConfig(max_workers=MAX_BATCH_WORKERS),
    )
    outcome = batch_service.run_batch(site_ids=site_ids, max_workers=4)

    assert peak_workers == 4
    assert outcome.batch.max_workers == 4
    assert outcome.batch.status == "completed"
    assert outcome.batch.completed_sites_count == 4
    assert all(it.scan is not None and it.scan.posture_score == 100 for it in outcome.items)

    # Verify strict cap rejection above MAX_BATCH_WORKERS.
    with pytest.raises(ValueError, match="max_workers"):
        BatchExecutionConfig(max_workers=5)
    with pytest.raises(ValueError, match="max_workers"):
        BatchExecutionConfig(max_workers=0)


def test_batch_api_endpoints_isolation_validation_and_trust_boundary(tmp_path: Path) -> None:
    clock = _MutableClock(_T0)
    txt_store: dict[str, list[str]] = {}
    policy = ScannerPolicyConfig(trusted_local_lab_origins=("http://127.0.0.1:8080",))

    def partial_for_second(context: CheckExecutionContext) -> CheckResult:
        if context.validated_target.hostname == "partial.example.com":
            return _error_runner(EXPOSED_PATHS_CHECK_ID)(context)
        return _pass_runner(EXPOSED_PATHS_CHECK_ID)(context)

    runners = _all_pass_runners()
    runners[EXPOSED_PATHS_CHECK_ID] = partial_for_second

    test_app = create_app(
        database_url=_db_url(tmp_path, "batch_api.db"),
        policy=policy,
        txt_resolver=lambda host: txt_store.get(host, []),
        batch_config=BatchExecutionConfig(max_workers=2),
        check_runners=runners,
        now_fn=clock.now,
    )
    client = _local_client(test_app)

    # Register verified external site, partial external site, unverified site, and trusted lab.
    s_ok = client.post(
        "/api/sites", json={"name": "OK", "target_url": "https://ok.example.com"}
    ).json()
    s_partial = client.post(
        "/api/sites", json={"name": "Partial", "target_url": "https://partial.example.com"}
    ).json()
    s_unverified = client.post(
        "/api/sites", json={"name": "Unverified", "target_url": "https://blocked.example.com"}
    ).json()
    s_lab = client.post(
        "/api/sites",
        json={
            "name": "Lab",
            "target_url": "http://127.0.0.1:8080",
            "request_local_lab": True,
        },
    ).json()

    for verified_site in (s_ok, s_partial):
        clock.advance(1)
        ch = client.post(
            f"/api/sites/{verified_site['id']}/verification/challenges",
            json={"method": "dns_txt"},
        ).json()
        txt_store[ch["challenge"]["expected_location"]] = [ch["raw_token"]]
        clock.advance(1)
        assert client.post(f"/api/verification/challenges/{ch['challenge']['id']}/verify").json()["verified"] is True

    clock.advance(1)
    created = client.post(
        "/api/batches",
        json={
            "site_ids": [s_ok["id"], s_partial["id"], s_unverified["id"], s_lab["id"]],
            "max_workers": 2,
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["batch"]["status"] == "partial"
    assert body["batch"]["completed_sites_count"] == 2
    assert body["batch"]["partial_sites_count"] == 1
    assert body["batch"]["blocked_sites_count"] == 1
    assert body["batch"]["max_workers"] == 2

    items_by_id = {item["site_id"]: item for item in body["items"]}
    assert items_by_id[s_ok["id"]]["scan"]["posture_score"] == 100
    assert items_by_id[s_ok["id"]]["scan"]["posture_status"] == "Strong"
    assert items_by_id[s_partial["id"]]["status"] == "partial"
    assert items_by_id[s_partial["id"]]["scan"]["posture_score"] is None
    assert items_by_id[s_partial["id"]]["scan"]["posture_status"] == "Unscored"
    assert items_by_id[s_partial["id"]]["scan"]["coverage"]["failed_check_ids"] == [
        EXPOSED_PATHS_CHECK_ID
    ]
    assert items_by_id[s_unverified["id"]]["status"] == "blocked"
    assert items_by_id[s_unverified["id"]]["scan"] is None

    # All-blocked batch resolves to terminal failed status cleanly.
    clock.advance(1)
    all_blocked = client.post("/api/batches", json={"site_ids": [s_unverified["id"]]})
    assert all_blocked.status_code == 201
    assert all_blocked.json()["batch"]["status"] == "failed"

    # List & get endpoints preserve newest-first ordering and 404 on unknown batch ID.
    listed = client.get("/api/batches")
    assert listed.status_code == 200
    assert [b["id"] for b in listed.json()["batches"]] == [
        all_blocked.json()["batch"]["id"],
        body["batch"]["id"],
    ]
    fetched = client.get(f"/api/batches/{body['batch']['id']}")
    assert fetched.status_code == 200
    assert fetched.json()["batch"]["id"] == body["batch"]["id"]
    assert client.get("/api/batches/99999").status_code == 404

    # Validation checks: duplicates, empty, bool site IDs, >4 workers, unknown check, deep profile.
    assert client.post("/api/batches", json={"site_ids": [s_ok["id"], s_ok["id"]]}).status_code == 422
    assert client.post("/api/batches", json={"site_ids": []}).status_code == 422
    assert client.post("/api/batches", json={"site_ids": [True]}).status_code == 422
    assert client.post("/api/batches", json={"site_ids": [s_ok["id"]], "max_workers": 5}).status_code == 422
    assert client.post("/api/batches", json={"site_ids": [s_ok["id"]], "max_workers": 0}).status_code == 422
    assert client.post("/api/batches", json={"site_ids": [s_ok["id"]], "profile": "deep"}).status_code == 422
    assert (
        client.post(
            "/api/batches",
            json={"site_ids": [s_ok["id"]], "requested_checks": ["bogus_check"]},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/batches",
            json={"site_ids": [s_ok["id"]], "extra_field": 1},
        ).status_code
        == 422
    )

    # Host / loopback / proxy-header protections enforced across all /api/batches* routes.
    rebind = TestClient(
        test_app,
        base_url="http://rebind.attacker.example:8000",
        client=("127.0.0.1", 50000),
    )
    remote = TestClient(
        test_app,
        base_url="http://127.0.0.1:8000",
        client=("203.0.113.10", 50000),
    )
    for attacker in (rebind, remote):
        assert attacker.post("/api/batches", json={"site_ids": [s_ok["id"]]}).status_code == 403
        assert attacker.get("/api/batches").status_code == 403
        assert attacker.get(f"/api/batches/{body['batch']['id']}").status_code == 403

    assert (
        client.get("/api/batches", headers={"X-Forwarded-For": "127.0.0.1"}).status_code == 403
    )


def test_worker_exceptions_at_start_execution_and_completion_recover_and_finalize_batch(
    tmp_path: Path,
) -> None:
    db_file = tmp_path / "worker_recovery.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    init_db(engine)
    policy = ScannerPolicyConfig()
    site_repo = SiteRepository(engine, policy)
    scan_repo = ScanRepository(engine, policy)
    batch_repo = ScanBatchRepository(engine)

    site_ids: list[int] = []
    for idx in range(3):
        site = site_repo.register_site(
            name=f"Recovery Site {idx}",
            target_url=f"https://rec{idx}.example.com/",
            now=_T0,
        )
        site_repo.set_verification_status(
            site.id,
            status="verified",
            method="dns_txt",
            now=_T0 + timedelta(seconds=1),
        )
        site_ids.append(site.id)

    scan_service = ScanExecutionService(scan_repo, policy=policy, runners=_all_pass_runners())

    # 1. Ordinary exception inside mark_item_running for first item does not stop siblings or wedge batch.
    orig_mark_running = batch_repo.mark_item_running

    def faulty_mark_running(item_id: int, *, now=None):
        batch_id_view, items_view = batch_repo.get_batch(batch_repo.list_batches(limit=1)[0].id)
        if item_id == items_view[0].id:
            raise RuntimeError("simulated start failure")
        return orig_mark_running(item_id, now=now)

    batch_repo.mark_item_running = faulty_mark_running  # type: ignore[method-assign]
    svc = BatchScanService(
        batch_repo=batch_repo,
        scan_repo=scan_repo,
        scan_service=scan_service,
        config=BatchExecutionConfig(max_workers=1),
    )
    out_start_err = svc.run_batch(site_ids=site_ids, now=_T0 + timedelta(seconds=5))
    batch_repo.mark_item_running = orig_mark_running  # type: ignore[method-assign]

    assert out_start_err.batch.status == "partial"
    assert out_start_err.batch.completed_sites_count == 2
    assert out_start_err.batch.failed_sites_count == 1
    assert out_start_err.items[0].item.status == "failed"
    assert out_start_err.items[0].item.error_code == "batch_item_start_error"
    assert out_start_err.items[1].item.status == "completed"
    assert out_start_err.items[2].item.status == "completed"

    # 2. Ordinary exception directly from scan_service on second site recovers cleanly.
    orig_enqueue = scan_repo.enqueue_scan

    def faulty_enqueue(*, site_id: int, **kwargs):
        if site_id == site_ids[1]:
            raise RuntimeError("unexpected enqueue failure")
        return orig_enqueue(site_id=site_id, **kwargs)

    scan_repo.enqueue_scan = faulty_enqueue  # type: ignore[method-assign]
    out_exec_err = svc.run_batch(site_ids=site_ids, now=_T0 + timedelta(seconds=10))
    scan_repo.enqueue_scan = orig_enqueue  # type: ignore[method-assign]

    assert out_exec_err.batch.status == "partial"
    assert out_exec_err.batch.completed_sites_count == 2
    assert out_exec_err.batch.failed_sites_count == 1
    assert out_exec_err.items[1].item.status == "failed"
    assert out_exec_err.items[1].item.error_code == "batch_item_error"

    # 3. Ordinary exception inside complete_item recovers via fail_item and never falsely marks completed.
    orig_complete_item = batch_repo.complete_item

    def faulty_complete_item(item_id: int, **kwargs):
        _, items_view = batch_repo.get_batch(batch_repo.list_batches(limit=1)[0].id)
        if item_id == items_view[2].id:
            raise RuntimeError("simulated completion persistence failure")
        return orig_complete_item(item_id, **kwargs)

    batch_repo.complete_item = faulty_complete_item  # type: ignore[method-assign]
    out_complete_err = svc.run_batch(site_ids=site_ids, now=_T0 + timedelta(seconds=15))
    batch_repo.complete_item = orig_complete_item  # type: ignore[method-assign]

    assert out_complete_err.batch.status == "partial"
    assert out_complete_err.batch.completed_sites_count == 2
    assert out_complete_err.batch.failed_sites_count == 1
    assert out_complete_err.items[2].item.status == "failed"
    assert out_complete_err.items[2].item.error_code == "batch_item_completion_error"

    # 4. Concurrent bounded pool: unhandled worker RuntimeError on one item does not wedge siblings or batch.
    conc_svc = BatchScanService(
        batch_repo=batch_repo,
        scan_repo=scan_repo,
        scan_service=scan_service,
        config=BatchExecutionConfig(max_workers=3),
    )
    orig_run_single = conc_svc._run_single_item

    def crashing_middle_worker(item, **kwargs):
        if item.site_id == site_ids[1]:
            raise RuntimeError("unhandled worker crash")
        return orig_run_single(item, **kwargs)

    conc_svc._run_single_item = crashing_middle_worker  # type: ignore[method-assign]
    out_conc = conc_svc.run_batch(site_ids=site_ids, max_workers=3, now=_T0 + timedelta(seconds=20))
    assert out_conc.batch.status == "partial"
    assert out_conc.batch.completed_sites_count == 2
    assert out_conc.batch.failed_sites_count == 1
    assert out_conc.items[1].item.status == "failed"
    assert out_conc.items[1].item.error_code == "batch_item_worker_error"


def test_database_infrastructure_error_not_swallowed_and_drains_workers(tmp_path: Path) -> None:
    db_file = tmp_path / "infra_error.db"
    engine = create_sqlite_engine(f"sqlite:///{db_file}")
    init_db(engine)
    policy = ScannerPolicyConfig()
    site_repo = SiteRepository(engine, policy)
    scan_repo = ScanRepository(engine, policy)
    batch_repo = ScanBatchRepository(engine)

    site_ids: list[int] = []
    for idx in range(2):
        s = site_repo.register_site(
            name=f"Infra {idx}", target_url=f"https://infra{idx}.example.com/", now=_T0
        )
        site_repo.set_verification_status(
            s.id, status="verified", method="dns_txt", now=_T0 + timedelta(seconds=1)
        )
        site_ids.append(s.id)

    sibling_finished = threading.Event()
    runners = _all_pass_runners()

    def slow_pass_headers(context: CheckExecutionContext) -> CheckResult:
        if context.validated_target.hostname == "infra1.example.com":
            sibling_finished.wait(timeout=2.0)
        return _pass_runner(SECURITY_HEADERS_CHECK_ID)(context)

    runners[SECURITY_HEADERS_CHECK_ID] = slow_pass_headers
    scan_service = ScanExecutionService(scan_repo, policy=policy, runners=runners)
    batch_service = BatchScanService(
        batch_repo=batch_repo,
        scan_repo=scan_repo,
        scan_service=scan_service,
        config=BatchExecutionConfig(max_workers=2),
    )

    orig_complete = batch_repo.complete_item

    def db_boom_on_first(item_id: int, **kwargs):
        _, items_view = batch_repo.get_batch(batch_repo.list_batches(limit=1)[0].id)
        if item_id == items_view[0].id:
            sibling_finished.set()
            raise OperationalError("COMMIT", {}, Exception("transient item persistence error"))
        return orig_complete(item_id, **kwargs)

    batch_repo.complete_item = db_boom_on_first  # type: ignore[method-assign]
    with pytest.raises(OperationalError, match="transient item persistence error"):
        batch_service.run_batch(site_ids=site_ids, max_workers=2, now=_T0 + timedelta(seconds=5))

    # Because the DB remained writable, reconciliation transitioned item 0 to failed and finalized the batch
    # instead of leaving it stuck in 'running', while still surfacing the OperationalError.
    assert sibling_finished.is_set()
    latest = batch_repo.list_batches(limit=1)[0]
    _, persisted_items = batch_repo.get_batch(latest.id)
    assert persisted_items[0].status == "failed"
    assert persisted_items[0].error_code == "batch_item_uncompleted"
    assert persisted_items[1].status == "completed"
    assert latest.status == "partial"
    assert latest.completed_sites_count == 1
    assert latest.failed_sites_count == 1

    # Restore complete_item, and verify state-transition / constraint exceptions on item completion
    # also reconcile cleanly (returning BatchScanOutcome without leaving the batch stuck 'running').
    batch_repo.complete_item = orig_complete  # type: ignore[method-assign]

    def state_error_on_second(item_id: int, **kwargs):
        _, items_view = batch_repo.get_batch(batch_repo.list_batches(limit=1)[0].id)
        if item_id == items_view[1].id:
            raise InvalidStateTransitionError("simulated item completion transition conflict")
        return orig_complete(item_id, **kwargs)

    batch_repo.complete_item = state_error_on_second  # type: ignore[method-assign]
    reconciled = batch_service.run_batch(
        site_ids=site_ids, max_workers=2, now=_T0 + timedelta(seconds=10)
    )
    batch_repo.complete_item = orig_complete  # type: ignore[method-assign]
    assert reconciled.batch.status == "partial"
    assert reconciled.batch.completed_sites_count == 1
    assert reconciled.batch.failed_sites_count == 1
    assert reconciled.items[0].item.status == "completed"
    assert reconciled.items[1].item.status == "failed"
    assert reconciled.items[1].item.error_code == "batch_item_completion_error"

    # Also verify a genuine non-writable DB outage during finalize_batch still surfaces cleanly.
    orig_finalize = batch_repo.finalize_batch

    def broken_finalize(batch_id: int, *, now=None):
        raise OperationalError("COMMIT", {}, Exception("database disk is read-only"))

    batch_repo.finalize_batch = broken_finalize  # type: ignore[method-assign]
    with pytest.raises(OperationalError, match="database disk is read-only"):
        batch_service.run_batch(site_ids=site_ids, max_workers=1, now=_T0 + timedelta(seconds=15))
    batch_repo.finalize_batch = orig_finalize  # type: ignore[method-assign]
