"""SQLite engine configuration, WAL initialization, and retryable write transactions."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime
import json
import random
import re
import sqlite3
import time
from typing import TypeVar

from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from website_security_posture_scanner.checks import CheckCatalogSpec, REGISTERED_CHECK_SPECS
from website_security_posture_scanner.storage.models import (
    NOTIFICATION_TRIGGER_NAMES,
    OWNERSHIP_CHALLENGE_TRIGGER_NAMES,
    SCAN_SCHEDULE_TRIGGER_NAMES,
    Base,
    CheckCatalogRecord,
    OwnershipChallengeRecord,
    SQLITE_SCHEMA_TRIGGERS,
    SchemaMigrationRecord,
)

CURRENT_SCHEMA_VERSION = 7
_VALID_LEGACY_SALT_RE = re.compile(r"^(?:[0-9a-f]{2}){16,32}$")

_T = TypeVar("_T")


def _is_sqlite_lock_error(exc: OperationalError) -> bool:
    """Return True strictly for genuine SQLite BUSY or LOCKED errors."""
    orig = exc.orig
    if isinstance(orig, sqlite3.OperationalError):
        code = getattr(orig, "sqlite_errorcode", None)
        if isinstance(code, int) and (code & 0xFF) in (
            sqlite3.SQLITE_BUSY,
            sqlite3.SQLITE_LOCKED,
        ):
            return True
        msg = str(orig).lower()
        return (
            "database is locked" in msg
            or "database table is locked" in msg
            or "database schema is locked" in msg
            or "busy" in msg
        )
    return False


def create_sqlite_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy 2.x SQLite engine with strict per-connection PRAGMAs.

    Per-connection PRAGMAs set ``isolation_level = None`` (eliminating ``sqlite3``
    implicit transaction conflicts with SQLAlchemy ``BEGIN`` / ``BEGIN IMMEDIATE``),
    ``PRAGMA foreign_keys = ON``, ``PRAGMA busy_timeout = 5000``, and
    ``PRAGMA synchronous = NORMAL``. ``WAL`` journal mode is enabled once in
    :func:`init_db` for file-backed databases rather than on every connect.
    """
    if not isinstance(database_url, str) or not database_url.startswith("sqlite"):
        raise ValueError("Only sqlite database URLs are supported in v1.")

    engine = create_engine(
        database_url,
        connect_args={"timeout": 5.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _on_connect(dbapi_connection: sqlite3.Connection, _record: object) -> None:
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys = ON")
            cursor.execute("PRAGMA busy_timeout = 5000")
            cursor.execute("PRAGMA synchronous = NORMAL")
        finally:
            cursor.close()

    @event.listens_for(engine, "begin")
    def _on_begin(conn) -> None:  # type: ignore[no-untyped-def]
        mode = conn.info.get("begin_mode", "DEFERRED")
        conn.exec_driver_sql("BEGIN IMMEDIATE" if mode == "IMMEDIATE" else "BEGIN")

    return engine


def run_read_tx(engine: Engine, fn: Callable[[Session], _T]) -> _T:
    """Execute a read-only unit of work inside a fresh DEFERRED transaction."""
    with engine.connect() as conn:
        conn.info["begin_mode"] = "DEFERRED"
        try:
            with conn.begin():
                with Session(bind=conn, expire_on_commit=False) as session:
                    return fn(session)
        finally:
            conn.info.pop("begin_mode", None)


def run_write_tx(
    engine: Engine,
    fn: Callable[[Session], _T],
    *,
    max_attempts: int = 5,
    base_backoff: float = 0.02,
) -> _T:
    """Execute a write unit of work inside ``BEGIN IMMEDIATE`` with bounded BUSY retries.

    On a genuine SQLite BUSY/LOCKED condition, the failed transaction rolls back,
    the connection/session is closed, and each retry opens a completely fresh
    connection, session, and ``BEGIN IMMEDIATE`` transaction.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1.")

    for attempt in range(1, max_attempts + 1):
        try:
            with engine.connect() as conn:
                conn.info["begin_mode"] = "IMMEDIATE"
                try:
                    with conn.begin():
                        with Session(bind=conn, expire_on_commit=False) as session:
                            result = fn(session)
                            session.flush()
                            return result
                finally:
                    conn.info.pop("begin_mode", None)
        except OperationalError as exc:
            if not _is_sqlite_lock_error(exc) or attempt >= max_attempts:
                raise
            delay = base_backoff * (2 ** (attempt - 1)) + random.uniform(0.0, base_backoff)
            time.sleep(delay)

    raise AssertionError("Unreachable write retry exit.")


def _enable_wal_if_file_backed(engine: Engine) -> None:
    """Enable WAL once during schema initialization for file-backed SQLite DBs."""
    db_name = engine.url.database
    if db_name is None or db_name == "" or db_name == ":memory:":
        return
    raw_conn = engine.raw_connection()
    try:
        cursor = raw_conn.cursor()
        try:
            cursor.execute("PRAGMA journal_mode = WAL")
        finally:
            cursor.close()
    finally:
        raw_conn.close()


def _handle_legacy_v2_ownership_challenges(session: Session, *, now: datetime) -> None:
    """Inspect existing v2 ownership_challenges rows and safely supersede invalid pending salts."""
    rows = list(session.scalars(select(OwnershipChallengeRecord).order_by(OwnershipChallengeRecord.id)))
    for row in rows:
        salt_valid = isinstance(row.token_salt, str) and bool(
            _VALID_LEGACY_SALT_RE.fullmatch(row.token_salt)
        )
        try:
            resolved = json.loads(row.resolved_attempts_json)
        except Exception as exc:
            raise RuntimeError(
                f"Cannot migrate ownership_challenges row {row.id}: malformed resolved_attempts_json."
            ) from exc

        if not isinstance(resolved, list) or any(
            isinstance(elem, bool)
            or not isinstance(elem, int)
            or elem < 1
            or elem > row.attempt_count
            for elem in resolved
        ) or len(set(resolved)) != len(resolved):
            raise RuntimeError(
                f"Cannot migrate ownership_challenges row {row.id}: invalid resolved_attempts_json entries."
            )

        if not salt_valid:
            if row.status == "pending":
                min_ts = max(row.created_at, row.last_attempted_at or row.created_at)
                consume_ts = now if now >= min_ts else min_ts
                row.status = "superseded"
                row.consumed_at = consume_ts
                row.last_error_code = "legacy_invalid_salt"
            elif row.status == "verified":
                raise RuntimeError(
                    f"Cannot safely migrate verified ownership_challenges row {row.id} with invalid legacy token_salt."
                )
            # Terminal non-verified historical rows (failed/expired/superseded/exhausted)
            # are preserved untouched without rewriting token_salt or token_hash.
    if rows:
        session.flush()


def init_db(
    engine: Engine,
    *,
    check_specs: Iterable[CheckCatalogSpec] = REGISTERED_CHECK_SPECS,
) -> int:
    """Idempotently initialize schema, triggers, WAL mode, and check catalog."""
    specs = tuple(check_specs)
    _enable_wal_if_file_backed(engine)

    def _migrate(session: Session) -> int:
        conn = session.connection()
        has_migrations_table = bool(
            conn.exec_driver_sql(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_migrations'"
            ).scalar()
        )
        pre_versions = (
            list(session.scalars(select(SchemaMigrationRecord.version)).all())
            if has_migrations_table
            else []
        )
        pre_max_version = max(pre_versions, default=0)

        if pre_max_version in (5, 6):
            notif_cols = {
                row[1]
                for row in conn.exec_driver_sql("PRAGMA table_info(notifications)").all()
            }
            if notif_cols:
                if "lease_token" not in notif_cols:
                    conn.exec_driver_sql(
                        "ALTER TABLE notifications ADD COLUMN lease_token VARCHAR(64)"
                    )
                if "lease_expires_at" not in notif_cols:
                    conn.exec_driver_sql(
                        "ALTER TABLE notifications ADD COLUMN lease_expires_at VARCHAR(27)"
                    )
                conn.exec_driver_sql(
                    "CREATE INDEX IF NOT EXISTS ix_notifications_pending_lease "
                    "ON notifications (status, next_attempt_at, lease_expires_at)"
                )
            sched_cols = {
                row[1]
                for row in conn.exec_driver_sql("PRAGMA table_info(scan_schedules)").all()
            }
            if sched_cols:
                if "lease_token" not in sched_cols:
                    conn.exec_driver_sql(
                        "ALTER TABLE scan_schedules ADD COLUMN lease_token VARCHAR(64)"
                    )
                if "lease_expires_at" not in sched_cols:
                    conn.exec_driver_sql(
                        "ALTER TABLE scan_schedules ADD COLUMN lease_expires_at VARCHAR(27)"
                    )
                conn.exec_driver_sql(
                    "CREATE INDEX IF NOT EXISTS ix_scan_schedules_due_claim "
                    "ON scan_schedules (enabled, next_run_at, lease_expires_at)"
                )

        Base.metadata.create_all(bind=conn)

        existing_versions = session.scalars(select(SchemaMigrationRecord.version)).all()
        max_version = max(existing_versions, default=0)
        migration_now = datetime.now(UTC)

        if max_version == 2:
            _handle_legacy_v2_ownership_challenges(session, now=migration_now)

        if 0 < max_version < 3:
            for trigger_name in OWNERSHIP_CHALLENGE_TRIGGER_NAMES:
                conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {trigger_name}")

        if 0 < max_version < 6:
            for trigger_name in NOTIFICATION_TRIGGER_NAMES:
                conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {trigger_name}")

        if 0 < max_version < 7:
            for trigger_name in SCAN_SCHEDULE_TRIGGER_NAMES:
                conn.exec_driver_sql(f"DROP TRIGGER IF EXISTS {trigger_name}")

        for trigger_sql in SQLITE_SCHEMA_TRIGGERS:
            conn.exec_driver_sql(trigger_sql)

        for spec in specs:
            existing_spec = session.get(CheckCatalogRecord, spec.check_id)
            if existing_spec is None:
                session.add(
                    CheckCatalogRecord(
                        check_id=spec.check_id,
                        title=spec.title,
                        is_active=True,
                        introduced_in_version=CURRENT_SCHEMA_VERSION,
                    )
                )
            elif existing_spec.title != spec.title:
                existing_spec.title = spec.title

        if max_version == 0:
            session.add(
                SchemaMigrationRecord(
                    version=CURRENT_SCHEMA_VERSION,
                    description=(
                        "Initial sites, scans, check_results, finding_records, "
                        "finding_observations, finding_lifecycle_events, check_catalog, "
                        "ownership_challenges, scan_batches, scan_batch_items, "
                        "scan_schedules, regression_events, and notifications v7 schema "
                        "with SQLite integrity triggers."
                    ),
                    applied_at=migration_now,
                )
            )
            return CURRENT_SCHEMA_VERSION

        migration_notes = {
            2: "Add ownership_challenges table and SQLite integrity triggers for FR-02.",
            3: (
                "Migrate v2 ownership_challenges records and refresh SQLite triggers "
                "for even-length salts and resolved attempt integrity."
                if max_version == 2
                else "Refresh ownership_challenges SQLite triggers for even-length salts and resolved attempt integrity."
            ),
            4: "Add scan_batches and scan_batch_items tables and triggers for Group 6B-1.",
            5: "Add scan_schedules, regression_events, and notifications tables and triggers for Group 6B-3.",
            6: "Add notification lease_token and lease_expires_at claiming safeguards for Group 6B-3.",
            7: "Add scan_schedule lease_token and lease_expires_at durable crash recovery for Group 6B-3.",
        }
        if 1 <= max_version < CURRENT_SCHEMA_VERSION:
            for ver in range(max_version + 1, CURRENT_SCHEMA_VERSION + 1):
                session.add(
                    SchemaMigrationRecord(
                        version=ver,
                        description=migration_notes[ver],
                        applied_at=migration_now,
                    )
                )
            return CURRENT_SCHEMA_VERSION

        return max_version

    return run_write_tx(engine, _migrate)
