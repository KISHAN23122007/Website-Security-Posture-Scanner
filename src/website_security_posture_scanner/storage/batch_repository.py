"""Isolated SQLAlchemy repository for parent scan batches and per-site outcomes."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import json

from sqlalchemy import asc, desc, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from website_security_posture_scanner.storage.db import run_read_tx, run_write_tx
from website_security_posture_scanner.storage.models import (
    BATCH_TRIGGER_SOURCES,
    MAX_BATCH_WORKERS,
    TERMINAL_BATCH_ITEM_STATUSES,
    TERMINAL_BATCH_STATUSES,
    CheckCatalogRecord,
    ScanBatchItemRecord,
    ScanBatchRecord,
)
from website_security_posture_scanner.storage.repository import (
    EntityNotFoundError,
    InvalidStateTransitionError,
)
from website_security_posture_scanner.storage.sanitization import sanitize_controlled_text

MAX_BATCH_SITES = 50


@dataclass(frozen=True, slots=True)
class ScanBatchItemView:
    """Immutable read-only snapshot of a single site's execution state inside a batch."""

    id: int
    batch_id: int
    position: int
    site_id: int
    scan_id: int | None
    status: str
    error_code: str | None
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None


@dataclass(frozen=True, slots=True)
class ScanBatchView:
    """Immutable read-only snapshot of a parent batch scan record."""

    id: int
    trigger_source: str
    profile: str
    status: str
    requested_checks: tuple[str, ...]
    max_workers: int
    total_sites_count: int
    completed_sites_count: int
    partial_sites_count: int
    failed_sites_count: int
    blocked_sites_count: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


def _validate_optional_now(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamps must be timezone-aware UTC datetimes.")
    return value.astimezone(UTC)


def _resolve_tx_now(
    explicit_now: datetime | None,
    *,
    min_ts: datetime | None = None,
    error_message: str = "Timestamp cannot precede prior batch lifecycle timestamps.",
) -> datetime:
    if explicit_now is not None:
        if min_ts is not None and explicit_now < min_ts:
            raise InvalidStateTransitionError(error_message)
        return explicit_now
    current = datetime.now(UTC)
    if min_ts is not None and current < min_ts:
        return min_ts
    return current


def _batch_to_view(row: ScanBatchRecord) -> ScanBatchView:
    return ScanBatchView(
        id=row.id,
        trigger_source=row.trigger_source,
        profile=row.profile,
        status=row.status,
        requested_checks=tuple(json.loads(row.requested_checks_json)),
        max_workers=row.max_workers,
        total_sites_count=row.total_sites_count,
        completed_sites_count=row.completed_sites_count,
        partial_sites_count=row.partial_sites_count,
        failed_sites_count=row.failed_sites_count,
        blocked_sites_count=row.blocked_sites_count,
        created_at=row.created_at,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def _item_to_view(row: ScanBatchItemRecord) -> ScanBatchItemView:
    return ScanBatchItemView(
        id=row.id,
        batch_id=row.batch_id,
        position=row.position,
        site_id=row.site_id,
        scan_id=row.scan_id,
        status=row.status,
        error_code=row.error_code,
        error_message=row.error_message,
        started_at=row.started_at,
        finished_at=row.finished_at,
    )


def _validate_unique_site_ids(site_ids: Sequence[int]) -> tuple[int, ...]:
    if not site_ids:
        raise ValueError("site_ids must contain at least one site ID.")
    if len(site_ids) > MAX_BATCH_SITES:
        raise ValueError(f"site_ids cannot exceed {MAX_BATCH_SITES} sites per batch.")
    seen: set[int] = set()
    ordered: list[int] = []
    for raw_id in site_ids:
        if isinstance(raw_id, bool) or not isinstance(raw_id, int) or raw_id < 1:
            raise ValueError("Every site_id in site_ids must be a positive integer.")
        if raw_id in seen:
            raise InvalidStateTransitionError(
                f"Duplicate site_id={raw_id} is not permitted in a single batch."
            )
        seen.add(raw_id)
        ordered.append(raw_id)
    return tuple(ordered)


class ScanBatchRepository:
    """Transactional persistence for Group 6B scan batches and per-site outcomes."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine

    @property
    def engine(self) -> Engine:
        """Return the SQLAlchemy Engine bound to this repository."""
        return self._engine

    def create_batch(
        self,
        *,
        site_ids: Sequence[int],
        requested_checks: Sequence[str],
        trigger_source: str = "manual",
        profile: str = "basic",
        max_workers: int = 1,
        now: datetime | None = None,
    ) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
        """Persist a new queued parent batch together with ordered per-site items."""
        ordered_sites = _validate_unique_site_ids(site_ids)
        if trigger_source not in BATCH_TRIGGER_SOURCES:
            raise InvalidStateTransitionError(
                f"Unsupported batch trigger_source: {trigger_source!r}."
            )
        clean_profile = sanitize_controlled_text(
            profile, field_name="batch.profile", max_len=32
        )
        checks = tuple(requested_checks)
        if not checks or len(set(checks)) != len(checks):
            raise InvalidStateTransitionError(
                "requested_checks must be a non-empty sequence of distinct check IDs."
            )
        if (
            isinstance(max_workers, bool)
            or not isinstance(max_workers, int)
            or not 1 <= max_workers <= MAX_BATCH_WORKERS
        ):
            raise ValueError(f"max_workers must be between 1 and {MAX_BATCH_WORKERS}.")
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
            catalog_rows = {
                row.check_id: row
                for row in session.scalars(
                    select(CheckCatalogRecord).where(CheckCatalogRecord.check_id.in_(checks))
                )
            }
            for cid in checks:
                cat = catalog_rows.get(cid)
                if cat is None or not cat.is_active:
                    raise InvalidStateTransitionError(
                        f"Check {cid!r} is unknown or inactive in check_catalog."
                    )

            ts = _resolve_tx_now(explicit_now)
            batch = ScanBatchRecord(
                trigger_source=trigger_source,
                profile=clean_profile,
                status="queued",
                requested_checks_json=json.dumps(list(checks), separators=(",", ":")),
                max_workers=max_workers,
                total_sites_count=len(ordered_sites),
                completed_sites_count=0,
                partial_sites_count=0,
                failed_sites_count=0,
                blocked_sites_count=0,
                created_at=ts,
                started_at=None,
                finished_at=None,
            )
            session.add(batch)
            session.flush()

            item_rows: list[ScanBatchItemRecord] = []
            for idx, sid in enumerate(ordered_sites):
                item = ScanBatchItemRecord(
                    batch_id=batch.id,
                    position=idx,
                    site_id=sid,
                    scan_id=None,
                    status="queued",
                    error_code=None,
                    error_message=None,
                    started_at=None,
                    finished_at=None,
                )
                session.add(item)
                item_rows.append(item)
            session.flush()
            return _batch_to_view(batch), [_item_to_view(row) for row in item_rows]

        return run_write_tx(self._engine, _op)

    def start_batch(self, batch_id: int, *, now: datetime | None = None) -> ScanBatchView:
        """Transition a queued batch to running."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanBatchView:
            batch = session.get(ScanBatchRecord, batch_id)
            if batch is None:
                raise EntityNotFoundError(f"Batch {batch_id} does not exist.")
            if batch.status != "queued":
                raise InvalidStateTransitionError(
                    f"Only queued batches can start; batch {batch_id} is {batch.status!r}."
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=batch.created_at,
                error_message="Batch started_at timestamp cannot precede created_at.",
            )
            batch.status = "running"
            batch.started_at = ts
            session.flush()
            return _batch_to_view(batch)

        return run_write_tx(self._engine, _op)

    def mark_item_running(
        self,
        item_id: int,
        *,
        now: datetime | None = None,
    ) -> ScanBatchItemView:
        """Transition a queued batch item to running."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanBatchItemView:
            item = session.get(ScanBatchItemRecord, item_id)
            if item is None:
                raise EntityNotFoundError(f"Batch item {item_id} does not exist.")
            batch = session.get(ScanBatchRecord, item.batch_id)
            if batch is None or batch.status != "running" or batch.started_at is None:
                raise InvalidStateTransitionError(
                    f"Batch {item.batch_id} must be running before starting item {item_id}."
                )
            if item.status != "queued":
                raise InvalidStateTransitionError(
                    f"Batch item {item_id} is {item.status!r} and cannot start."
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=batch.started_at,
                error_message="Batch item started_at cannot precede parent batch started_at.",
            )
            item.status = "running"
            item.started_at = ts
            session.flush()
            return _item_to_view(item)

        return run_write_tx(self._engine, _op)

    def complete_item(
        self,
        item_id: int,
        *,
        scan_id: int | None,
        item_status: str,
        error_code: str | None = None,
        error_message: str | None = None,
        now: datetime | None = None,
    ) -> ScanBatchItemView:
        """Record terminal outcome for one running batch item cleanly."""
        if item_status not in TERMINAL_BATCH_ITEM_STATUSES:
            raise InvalidStateTransitionError(
                f"Unsupported terminal batch item status: {item_status!r}."
            )
        clean_code: str | None = None
        clean_msg: str | None = None
        if error_code is not None:
            clean_code = sanitize_controlled_text(
                error_code, field_name="batch_item.error_code", max_len=64
            )
        if item_status == "blocked" and clean_code is None:
            clean_code = "authorization_blocked"
        if error_message is not None:
            clean_msg = sanitize_controlled_text(
                error_message, field_name="batch_item.error_message", max_len=512
            )
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanBatchItemView:
            item = session.get(ScanBatchItemRecord, item_id)
            if item is None:
                raise EntityNotFoundError(f"Batch item {item_id} does not exist.")
            if item.status != "running" or item.started_at is None:
                raise InvalidStateTransitionError(
                    f"Batch item {item_id} must be running to complete; status is {item.status!r}."
                )
            batch = session.get(ScanBatchRecord, item.batch_id)
            if batch is None or batch.status in TERMINAL_BATCH_STATUSES:
                raise InvalidStateTransitionError(
                    f"Parent batch {item.batch_id} is already terminal."
                )
            min_ts = max(item.started_at, batch.started_at or item.started_at)
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Batch item finished_at cannot precede started_at.",
            )
            item.scan_id = scan_id
            item.status = item_status
            item.error_code = clean_code
            item.error_message = clean_msg
            item.finished_at = ts
            session.flush()
            return _item_to_view(item)

        return run_write_tx(self._engine, _op)

    def fail_item(
        self,
        item_id: int,
        *,
        error_code: str,
        error_message: str,
        scan_id: int | None = None,
        now: datetime | None = None,
    ) -> ScanBatchItemView:
        """Recover a queued or running batch item into terminal 'failed' state legally."""
        clean_code = sanitize_controlled_text(
            error_code, field_name="batch_item.error_code", max_len=64
        )
        clean_msg = sanitize_controlled_text(
            error_message, field_name="batch_item.error_message", max_len=512
        )
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanBatchItemView:
            item = session.get(ScanBatchItemRecord, item_id)
            if item is None:
                raise EntityNotFoundError(f"Batch item {item_id} does not exist.")
            if item.status in TERMINAL_BATCH_ITEM_STATUSES:
                return _item_to_view(item)
            batch = session.get(ScanBatchRecord, item.batch_id)
            if batch is None or batch.status in TERMINAL_BATCH_STATUSES:
                raise InvalidStateTransitionError(
                    f"Parent batch {item.batch_id} is already terminal."
                )

            base_min = max(
                batch.started_at or batch.created_at,
                item.started_at or batch.started_at or batch.created_at,
            )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=base_min,
                error_message="Batch item recovery timestamp cannot precede start timestamps.",
            )
            if item.status == "queued":
                item.status = "running"
                item.started_at = ts
                session.flush()

            item.scan_id = scan_id
            item.status = "failed"
            item.error_code = clean_code
            item.error_message = clean_msg
            item.finished_at = ts
            session.flush()
            return _item_to_view(item)

        return run_write_tx(self._engine, _op)

    def finalize_batch(
        self,
        batch_id: int,
        *,
        now: datetime | None = None,
    ) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
        """Aggregate persisted per-item outcomes and transition a running batch to terminal."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
            batch = session.get(ScanBatchRecord, batch_id)
            if batch is None:
                raise EntityNotFoundError(f"Batch {batch_id} does not exist.")
            if batch.status != "running" or batch.started_at is None:
                raise InvalidStateTransitionError(
                    f"Only running batches can finalize; batch {batch_id} is {batch.status!r}."
                )

            items = list(
                session.scalars(
                    select(ScanBatchItemRecord)
                    .where(ScanBatchItemRecord.batch_id == batch_id)
                    .order_by(asc(ScanBatchItemRecord.position))
                )
            )
            if len(items) != batch.total_sites_count:
                raise InvalidStateTransitionError(
                    f"Batch {batch_id} item count mismatch."
                )
            non_terminal = [it.site_id for it in items if it.status not in TERMINAL_BATCH_ITEM_STATUSES]
            if non_terminal:
                raise InvalidStateTransitionError(
                    f"Batch {batch_id} still has non-terminal items for site IDs {non_terminal!r}."
                )

            completed_count = sum(1 for it in items if it.status == "completed")
            partial_count = sum(1 for it in items if it.status == "partial")
            failed_count = sum(1 for it in items if it.status in ("failed", "aborted"))
            blocked_count = sum(1 for it in items if it.status == "blocked")

            if completed_count == batch.total_sites_count:
                final_status = "completed"
            elif completed_count + partial_count > 0:
                final_status = "partial"
            else:
                final_status = "failed"

            min_ts = max(
                [batch.started_at, *(it.finished_at for it in items if it.finished_at is not None)]
            )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Batch finished_at cannot precede item or batch start timestamps.",
            )

            batch.completed_sites_count = completed_count
            batch.partial_sites_count = partial_count
            batch.failed_sites_count = failed_count
            batch.blocked_sites_count = blocked_count
            batch.status = final_status
            batch.finished_at = ts
            session.flush()
            return _batch_to_view(batch), [_item_to_view(row) for row in items]

        return run_write_tx(self._engine, _op)

    def get_batch(self, batch_id: int) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
        """Return parent batch snapshot and ordered per-site items, or raise EntityNotFoundError."""

        def _op(session: Session) -> tuple[ScanBatchView, list[ScanBatchItemView]]:
            batch = session.get(ScanBatchRecord, batch_id)
            if batch is None:
                raise EntityNotFoundError(f"Batch {batch_id} does not exist.")
            items = list(
                session.scalars(
                    select(ScanBatchItemRecord)
                    .where(ScanBatchItemRecord.batch_id == batch_id)
                    .order_by(asc(ScanBatchItemRecord.position))
                )
            )
            return _batch_to_view(batch), [_item_to_view(row) for row in items]

        return run_read_tx(self._engine, _op)

    def list_batches(self, *, limit: int = 50) -> list[ScanBatchView]:
        """Return scan batches ordered newest-first by ID."""
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200.")

        def _op(session: Session) -> list[ScanBatchView]:
            stmt = select(ScanBatchRecord).order_by(desc(ScanBatchRecord.id)).limit(limit)
            return [_batch_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)
