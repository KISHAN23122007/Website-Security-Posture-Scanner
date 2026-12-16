"""Isolated SQLite repository for daily schedules, regressions, and notification outbox."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import json
import math
import secrets

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from website_security_posture_scanner.storage.db import run_read_tx, run_write_tx
from website_security_posture_scanner.storage.models import (
    CHECK_STATUS_VALUES,
    DEFAULT_NOTIFICATION_LEASE_SECONDS,
    DEFAULT_SCHEDULE_LEASE_SECONDS,
    MAX_NOTIFICATION_ATTEMPTS,
    MAX_NOTIFICATION_LEASE_SECONDS,
    MAX_SCHEDULE_LEASE_SECONDS,
    MIN_NOTIFICATION_LEASE_SECONDS,
    MIN_SCHEDULE_LEASE_SECONDS,
    NOTIFICATION_CHANNELS,
    NOTIFICATION_STATUSES,
    REGRESSION_EVENT_TYPES,
    SCHEDULE_DEFAULT_INTERVAL_HOURS,
    SCHEDULE_MAX_INTERVAL_HOURS,
    SCHEDULE_MIN_INTERVAL_HOURS,
    SCHEDULE_RUN_STATUSES,
    SEVERITY_VALUES,
    CheckCatalogRecord,
    NotificationRecord,
    RegressionEventRecord,
    ScanRecord,
    ScanScheduleRecord,
    SiteRecord,
)
from website_security_posture_scanner.storage.repository import (
    EntityNotFoundError,
    InvalidStateTransitionError,
    RepositoryError,
)
from website_security_posture_scanner.storage.sanitization import sanitize_controlled_text

_ = (CHECK_STATUS_VALUES,)


def _bounded_controlled_text(
    value: str,
    *,
    field_name: str,
    max_len: int,
    allow_newlines: bool = False,
) -> str:
    cleaned = value.replace("\r\n", "\n").replace("\r", "\n" if allow_newlines else " ")
    cleaned = "".join(
        ch if (ord(ch) >= 32 or (allow_newlines and ch == "\n")) and ord(ch) != 127 else " "
        for ch in cleaned
    ).strip()
    if not cleaned:
        cleaned = "n/a"
    if len(cleaned) > max_len:
        cleaned = cleaned[: max(1, max_len - 3)].rstrip() + "..."
    return sanitize_controlled_text(
        cleaned,
        field_name=field_name,
        max_len=max_len,
        allow_newlines=allow_newlines,
    )


@dataclass(frozen=True, slots=True)
class ScanScheduleView:
    """Immutable snapshot of a persisted site scan schedule."""

    id: int
    site_id: int
    enabled: bool
    profile: str
    requested_checks: tuple[str, ...]
    schedule_hour_utc: int
    schedule_minute_utc: int
    interval_hours: int
    alert_min_severity: str
    notify_on_reappeared: bool
    next_run_at: datetime
    last_run_at: datetime | None
    last_scan_id: int | None
    last_run_status: str
    last_error_code: str | None
    last_error_message: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ClaimedNotification:
    """Notification leased exclusively to one worker via an atomic DB claim token."""

    notification: NotificationView
    lease_token: str
    lease_expires_at: datetime


@dataclass(frozen=True, slots=True)
class ClaimedSchedule:
    """Due site schedule leased exclusively to one worker via an atomic DB claim token."""

    schedule: ScanScheduleView
    lease_token: str
    lease_expires_at: datetime


@dataclass(frozen=True, slots=True)
class NotificationView:
    """Immutable snapshot of a persisted outbox notification."""

    id: int
    dedup_key: str
    reporting_day_utc: str
    site_id: int
    scan_id: int
    channel: str
    recipient: str
    subject: str
    body_text: str
    status: str
    attempt_count: int
    max_attempts: int
    next_attempt_at: datetime | None
    sent_at: datetime | None
    last_error_code: str | None
    last_error_message: str | None
    created_at: datetime
    updated_at: datetime


@dataclass(frozen=True, slots=True)
class ClaimedNotification:
    """Notification leased exclusively to one worker via an atomic DB claim token."""

    notification: NotificationView
    lease_token: str
    lease_expires_at: datetime


@dataclass(frozen=True, slots=True)
class ClaimedSchedule:
    """Due site schedule leased exclusively to one worker via an atomic DB claim token."""

    schedule: ScanScheduleView
    lease_token: str
    lease_expires_at: datetime


@dataclass(frozen=True, slots=True)
class RegressionEventView:
    """Immutable snapshot of a persisted regression or notable finding transition."""

    id: int
    site_id: int
    scan_id: int
    schedule_id: int | None
    finding_record_id: int
    lifecycle_event_id: int
    notification_id: int
    check_id: str
    fingerprint_key: str
    event_type: str
    severity: str
    title: str
    affected_resource: str
    reporting_day_utc: str
    dedup_key: str
    dedup_suppressed: bool
    created_at: datetime


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Datetime values must be timezone-aware UTC.")
    return value.astimezone(UTC)


def compute_next_run_at(
    *,
    schedule_hour_utc: int,
    schedule_minute_utc: int,
    interval_hours: int,
    now: datetime,
) -> datetime:
    """Compute the earliest scheduled UTC run timestamp strictly after ``now``."""
    if not (0 <= schedule_hour_utc <= 23):
        raise ValueError("schedule_hour_utc must be between 0 and 23.")
    if not (0 <= schedule_minute_utc <= 59):
        raise ValueError("schedule_minute_utc must be between 0 and 59.")
    if not (SCHEDULE_MIN_INTERVAL_HOURS <= interval_hours <= SCHEDULE_MAX_INTERVAL_HOURS):
        raise ValueError(
            f"interval_hours must be between {SCHEDULE_MIN_INTERVAL_HOURS} "
            f"and {SCHEDULE_MAX_INTERVAL_HOURS}."
        )
    now_utc = _ensure_utc(now)
    anchor = now_utc.replace(
        hour=schedule_hour_utc,
        minute=schedule_minute_utc,
        second=0,
        microsecond=0,
    )
    step = timedelta(hours=interval_hours)
    if anchor > now_utc:
        while anchor - step > now_utc:
            anchor -= step
        return anchor
    while anchor <= now_utc:
        anchor += step
    return anchor


def _schedule_to_view(row: ScanScheduleRecord) -> ScanScheduleView:
    checks = tuple(json.loads(row.requested_checks_json))
    return ScanScheduleView(
        id=row.id,
        site_id=row.site_id,
        enabled=row.enabled,
        profile=row.profile,
        requested_checks=checks,
        schedule_hour_utc=row.schedule_hour_utc,
        schedule_minute_utc=row.schedule_minute_utc,
        interval_hours=row.interval_hours,
        alert_min_severity=row.alert_min_severity,
        notify_on_reappeared=row.notify_on_reappeared,
        next_run_at=row.next_run_at,
        last_run_at=row.last_run_at,
        last_scan_id=row.last_scan_id,
        last_run_status=row.last_run_status,
        last_error_code=row.last_error_code,
        last_error_message=row.last_error_message,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _notification_to_view(row: NotificationRecord) -> NotificationView:
    return NotificationView(
        id=row.id,
        dedup_key=row.dedup_key,
        reporting_day_utc=row.reporting_day_utc,
        site_id=row.site_id,
        scan_id=row.scan_id,
        channel=row.channel,
        recipient=row.recipient,
        subject=row.subject,
        body_text=row.body_text,
        status=row.status,
        attempt_count=row.attempt_count,
        max_attempts=row.max_attempts,
        next_attempt_at=row.next_attempt_at,
        sent_at=row.sent_at,
        last_error_code=row.last_error_code,
        last_error_message=row.last_error_message,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _regression_to_view(row: RegressionEventRecord) -> RegressionEventView:
    return RegressionEventView(
        id=row.id,
        site_id=row.site_id,
        scan_id=row.scan_id,
        schedule_id=row.schedule_id,
        finding_record_id=row.finding_record_id,
        lifecycle_event_id=row.lifecycle_event_id,
        notification_id=row.notification_id,
        check_id=row.check_id,
        fingerprint_key=row.fingerprint_key,
        event_type=row.event_type,
        severity=row.severity,
        title=row.title,
        affected_resource=row.affected_resource,
        reporting_day_utc=row.reporting_day_utc,
        dedup_key=row.dedup_key,
        dedup_suppressed=row.dedup_suppressed,
        created_at=row.created_at,
    )


class ScheduleRepository:
    """Repository for scan schedules, regression events, and outbox notifications."""

    def __init__(self, engine) -> None:
        self._engine = engine

    def upsert_schedule(
        self,
        *,
        site_id: int,
        enabled: bool = True,
        profile: str = "basic",
        requested_checks: list[str] | tuple[str, ...],
        schedule_hour_utc: int = 0,
        schedule_minute_utc: int = 0,
        interval_hours: int = SCHEDULE_DEFAULT_INTERVAL_HOURS,
        alert_min_severity: str = "medium",
        notify_on_reappeared: bool = True,
        next_run_at: datetime | None = None,
        now: datetime | None = None,
    ) -> ScanScheduleView:
        """Create or update the UTC scan schedule for a registered site."""
        if not isinstance(site_id, int) or isinstance(site_id, bool) or site_id < 1:
            raise ValueError("site_id must be a positive integer.")
        if profile != "basic":
            raise ValueError(f"Unsupported schedule profile: {profile!r}.")
        if alert_min_severity not in SEVERITY_VALUES:
            raise ValueError(f"Unsupported alert_min_severity: {alert_min_severity!r}.")
        checks_tuple = tuple(requested_checks)
        if not checks_tuple or len(set(checks_tuple)) != len(checks_tuple):
            raise InvalidStateTransitionError(
                "requested_checks must be a non-empty list of unique check IDs."
            )

        current_now = _ensure_utc(now or datetime.now(UTC))
        effective_next_run = (
            _ensure_utc(next_run_at)
            if next_run_at is not None
            else compute_next_run_at(
                schedule_hour_utc=schedule_hour_utc,
                schedule_minute_utc=schedule_minute_utc,
                interval_hours=interval_hours,
                now=current_now,
            )
        )
        checks_json = json.dumps(list(checks_tuple), separators=(",", ":"))

        def _tx(session: Session) -> ScanScheduleView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            if not site.is_active:
                raise InvalidStateTransitionError(
                    f"Cannot configure a schedule for deleted site {site_id}."
                )

            active_checks = set(
                session.scalars(
                    select(CheckCatalogRecord.check_id).where(
                        CheckCatalogRecord.check_id.in_(checks_tuple),
                        CheckCatalogRecord.is_active.is_(True),
                    )
                ).all()
            )
            missing = [cid for cid in checks_tuple if cid not in active_checks]
            if missing:
                raise InvalidStateTransitionError(
                    f"requested_checks contains unknown or inactive check IDs: {missing}"
                )

            existing = session.scalar(
                select(ScanScheduleRecord).where(ScanScheduleRecord.site_id == site_id)
            )
            if existing is None:
                row = ScanScheduleRecord(
                    site_id=site_id,
                    enabled=bool(enabled),
                    profile=profile,
                    requested_checks_json=checks_json,
                    schedule_hour_utc=schedule_hour_utc,
                    schedule_minute_utc=schedule_minute_utc,
                    interval_hours=interval_hours,
                    alert_min_severity=alert_min_severity,
                    notify_on_reappeared=bool(notify_on_reappeared),
                    next_run_at=effective_next_run,
                    last_run_at=None,
                    last_scan_id=None,
                    last_run_status="never",
                    last_error_code=None,
                    last_error_message=None,
                    lease_token=None,
                    lease_expires_at=None,
                    created_at=current_now,
                    updated_at=current_now,
                )
                session.add(row)
                session.flush()
                return _schedule_to_view(row)

            existing.enabled = bool(enabled)
            existing.profile = profile
            existing.requested_checks_json = checks_json
            existing.schedule_hour_utc = schedule_hour_utc
            existing.schedule_minute_utc = schedule_minute_utc
            existing.interval_hours = interval_hours
            existing.alert_min_severity = alert_min_severity
            existing.notify_on_reappeared = bool(notify_on_reappeared)
            existing.next_run_at = effective_next_run
            existing.updated_at = current_now
            session.flush()
            return _schedule_to_view(existing)

        return run_write_tx(self._engine, _tx)

    def get_schedule_for_site(self, site_id: int) -> ScanScheduleView:
        """Fetch the schedule configured for a specific site."""

        def _tx(session: Session) -> ScanScheduleView:
            if session.get(SiteRecord, site_id) is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            row = session.scalar(
                select(ScanScheduleRecord).where(ScanScheduleRecord.site_id == site_id)
            )
            if row is None:
                raise EntityNotFoundError(f"Schedule for site {site_id} does not exist.")
            return _schedule_to_view(row)

        return run_read_tx(self._engine, _tx)

    def get_schedule(self, schedule_id: int) -> ScanScheduleView:
        """Fetch one schedule by ID."""

        def _tx(session: Session) -> ScanScheduleView:
            row = session.get(ScanScheduleRecord, schedule_id)
            if row is None:
                raise EntityNotFoundError(f"Schedule {schedule_id} does not exist.")
            return _schedule_to_view(row)

        return run_read_tx(self._engine, _tx)

    def list_schedules(
        self, *, enabled_only: bool = False, limit: int = 100
    ) -> list[ScanScheduleView]:
        """List persisted schedules ordered by next_run_at ascending."""
        if limit < 1 or limit > 200:
            raise ValueError("limit must be between 1 and 200.")

        def _tx(session: Session) -> list[ScanScheduleView]:
            stmt = select(ScanScheduleRecord).order_by(
                ScanScheduleRecord.next_run_at.asc(),
                ScanScheduleRecord.id.asc(),
            )
            if enabled_only:
                stmt = stmt.where(ScanScheduleRecord.enabled.is_(True))
            rows = session.scalars(stmt.limit(limit)).all()
            return [_schedule_to_view(row) for row in rows]

        return run_read_tx(self._engine, _tx)

    def list_due_schedules(
        self, *, now: datetime | None = None, limit: int = 20
    ) -> list[ScanScheduleView]:
        """List enabled schedules due at or before ``now`` without an active unexpired lease."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        current_now = _ensure_utc(now or datetime.now(UTC))

        def _tx(session: Session) -> list[ScanScheduleView]:
            rows = session.scalars(
                select(ScanScheduleRecord)
                .where(
                    ScanScheduleRecord.enabled.is_(True),
                    ScanScheduleRecord.next_run_at <= current_now,
                    (
                        ScanScheduleRecord.lease_token.is_(None)
                        | (ScanScheduleRecord.lease_expires_at <= current_now)
                    ),
                )
                .order_by(
                    ScanScheduleRecord.next_run_at.asc(),
                    ScanScheduleRecord.id.asc(),
                )
                .limit(limit)
            ).all()
            return [_schedule_to_view(row) for row in rows]

        return run_read_tx(self._engine, _tx)

    def claim_due_schedules(
        self,
        *,
        now: datetime | None = None,
        limit: int = 20,
        lease_seconds: float = DEFAULT_SCHEDULE_LEASE_SECONDS,
        exclude_schedule_ids: set[int] | frozenset[int] | None = None,
    ) -> list[ClaimedSchedule]:
        """Atomically lease due schedules without advancing next_run_at until finalized.

        If a worker crashes after claiming, ``next_run_at`` remains due and another worker
        can reclaim the schedule once ``lease_expires_at`` elapses.
        """
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        if (
            not math.isfinite(lease_seconds)
            or lease_seconds < MIN_SCHEDULE_LEASE_SECONDS
            or lease_seconds > MAX_SCHEDULE_LEASE_SECONDS
        ):
            raise ValueError(
                f"lease_seconds must be between {MIN_SCHEDULE_LEASE_SECONDS} "
                f"and {MAX_SCHEDULE_LEASE_SECONDS}."
            )
        current_now = _ensure_utc(now or datetime.now(UTC))
        expires_at = current_now + timedelta(seconds=lease_seconds)
        claim_token = secrets.token_hex(16)
        excluded = sorted(exclude_schedule_ids) if exclude_schedule_ids else ()

        def _tx(session: Session) -> list[ClaimedSchedule]:
            stmt = select(ScanScheduleRecord).where(
                ScanScheduleRecord.enabled.is_(True),
                ScanScheduleRecord.next_run_at <= current_now,
                (
                    ScanScheduleRecord.lease_token.is_(None)
                    | (ScanScheduleRecord.lease_expires_at <= current_now)
                ),
            )
            if excluded:
                stmt = stmt.where(ScanScheduleRecord.id.notin_(excluded))
            rows = session.scalars(
                stmt.order_by(
                    ScanScheduleRecord.next_run_at.asc(),
                    ScanScheduleRecord.id.asc(),
                ).limit(limit)
            ).all()
            claimed: list[ClaimedSchedule] = []
            for row in rows:
                row.lease_token = claim_token
                row.lease_expires_at = expires_at
                row.updated_at = current_now
                claimed.append(
                    ClaimedSchedule(
                        schedule=_schedule_to_view(row),
                        lease_token=claim_token,
                        lease_expires_at=expires_at,
                    )
                )
            session.flush()
            return claimed

        return run_write_tx(self._engine, _tx)

    def record_schedule_run_outcome(
        self,
        *,
        schedule_id: int,
        status: str,
        executed_at: datetime,
        scan_id: int | None = None,
        error_code: str | None = None,
        error_message: str | None = None,
        lease_token: str | None = None,
    ) -> ScanScheduleView:
        """Persist scheduled run outcome, clear active lease, and advance next_run_at."""
        if status not in SCHEDULE_RUN_STATUSES or status == "never":
            raise ValueError(f"Unsupported schedule execution status: {status!r}.")
        run_ts = _ensure_utc(executed_at)
        safe_code = (
            _bounded_controlled_text(error_code, field_name="error_code", max_len=64)
            if error_code
            else None
        )
        safe_msg = (
            _bounded_controlled_text(error_message, field_name="error_message", max_len=500)
            if error_message
            else None
        )

        def _tx(session: Session) -> ScanScheduleView:
            row = session.get(ScanScheduleRecord, schedule_id)
            if row is None:
                raise EntityNotFoundError(f"Schedule {schedule_id} does not exist.")
            if lease_token is not None and row.lease_token != lease_token:
                raise InvalidStateTransitionError(
                    f"Schedule {schedule_id} lease was lost or reclaimed."
                )
            if scan_id is not None:
                scan = session.get(ScanRecord, scan_id)
                if scan is None or scan.site_id != row.site_id:
                    raise InvalidStateTransitionError(
                        f"Scan {scan_id} does not belong to site {row.site_id}."
                    )
            row.last_run_at = run_ts
            row.last_run_status = status
            row.last_scan_id = scan_id
            row.last_error_code = safe_code
            row.last_error_message = safe_msg
            row.lease_token = None
            row.lease_expires_at = None
            row.next_run_at = compute_next_run_at(
                schedule_hour_utc=row.schedule_hour_utc,
                schedule_minute_utc=row.schedule_minute_utc,
                interval_hours=row.interval_hours,
                now=run_ts,
            )
            row.updated_at = run_ts
            session.flush()
            return _schedule_to_view(row)

        return run_write_tx(self._engine, _tx)

    def record_regression_and_notification(
        self,
        *,
        site_id: int,
        scan_id: int,
        schedule_id: int | None,
        finding_record_id: int,
        lifecycle_event_id: int,
        check_id: str,
        fingerprint_key: str,
        event_type: str,
        severity: str,
        title: str,
        affected_resource: str,
        reporting_day_utc: str,
        dedup_key: str,
        recipient: str,
        subject: str,
        body_text: str,
        max_attempts: int = 3,
        now: datetime | None = None,
    ) -> tuple[RegressionEventView, NotificationView, bool]:
        """Persist a regression event and deduplicated outbox notification atomically.

        Returns ``(regression_event, notification, notification_created)`` where
        ``notification_created`` is False when suppressed either by existing lifecycle
        idempotency or an existing same-day ``dedup_key``.
        """
        if event_type not in REGRESSION_EVENT_TYPES:
            raise ValueError(f"Unsupported event_type: {event_type!r}.")
        if severity not in SEVERITY_VALUES:
            raise ValueError(f"Unsupported severity: {severity!r}.")
        if max_attempts < 1 or max_attempts > MAX_NOTIFICATION_ATTEMPTS:
            raise ValueError(
                f"max_attempts must be between 1 and {MAX_NOTIFICATION_ATTEMPTS}."
            )

        current_now = _ensure_utc(now or datetime.now(UTC))
        safe_title = _bounded_controlled_text(title, field_name="title", max_len=200)
        safe_resource = _bounded_controlled_text(
            affected_resource, field_name="affected_resource", max_len=500
        )
        safe_recipient = _bounded_controlled_text(
            recipient, field_name="recipient", max_len=255
        )
        safe_subject = _bounded_controlled_text(subject, field_name="subject", max_len=200)
        safe_body = _bounded_controlled_text(
            body_text, field_name="body_text", max_len=4000, allow_newlines=True
        )
        safe_dedup = _bounded_controlled_text(dedup_key, field_name="dedup_key", max_len=255)

        def _tx(session: Session) -> tuple[RegressionEventView, NotificationView, bool]:
            existing_reg = session.scalar(
                select(RegressionEventRecord).where(
                    RegressionEventRecord.lifecycle_event_id == lifecycle_event_id
                )
            )
            if existing_reg is not None:
                existing_notif = session.get(NotificationRecord, existing_reg.notification_id)
                if existing_notif is None:
                    raise RepositoryError(
                        f"Missing notification {existing_reg.notification_id} for regression {existing_reg.id}."
                    )
                return (
                    _regression_to_view(existing_reg),
                    _notification_to_view(existing_notif),
                    False,
                )

            existing_notif = session.scalar(
                select(NotificationRecord).where(NotificationRecord.dedup_key == safe_dedup)
            )
            created_new = False
            if existing_notif is None:
                notif_row = NotificationRecord(
                    dedup_key=safe_dedup,
                    reporting_day_utc=reporting_day_utc,
                    site_id=site_id,
                    scan_id=scan_id,
                    channel="smtp",
                    recipient=safe_recipient,
                    subject=safe_subject,
                    body_text=safe_body,
                    status="pending",
                    attempt_count=0,
                    max_attempts=max_attempts,
                    next_attempt_at=current_now,
                    sent_at=None,
                    last_error_code=None,
                    last_error_message=None,
                    lease_token=None,
                    lease_expires_at=None,
                    created_at=current_now,
                    updated_at=current_now,
                )
                session.add(notif_row)
                try:
                    session.flush()
                    created_new = True
                except IntegrityError:
                    # Another concurrent writer inserted the same dedup_key first.
                    session.rollback()
                    notif_row = session.scalar(
                        select(NotificationRecord).where(
                            NotificationRecord.dedup_key == safe_dedup
                        )
                    )
                    if notif_row is None:
                        raise
            else:
                notif_row = existing_notif

            reg_row = RegressionEventRecord(
                site_id=site_id,
                scan_id=scan_id,
                schedule_id=schedule_id,
                finding_record_id=finding_record_id,
                lifecycle_event_id=lifecycle_event_id,
                notification_id=notif_row.id,
                check_id=check_id,
                fingerprint_key=fingerprint_key,
                event_type=event_type,
                severity=severity,
                title=safe_title,
                affected_resource=safe_resource,
                reporting_day_utc=reporting_day_utc,
                dedup_key=safe_dedup,
                dedup_suppressed=not created_new,
                created_at=current_now,
            )
            session.add(reg_row)
            session.flush()
            return (
                _regression_to_view(reg_row),
                _notification_to_view(notif_row),
                created_new,
            )

        return run_write_tx(self._engine, _tx)

    def list_regression_events(
        self,
        *,
        site_id: int | None = None,
        scan_id: int | None = None,
        limit: int = 100,
    ) -> list[RegressionEventView]:
        """List persisted regression events newest-first."""
        if limit < 1 or limit > 200:
            raise ValueError("limit must be between 1 and 200.")

        def _tx(session: Session) -> list[RegressionEventView]:
            stmt = select(RegressionEventRecord).order_by(RegressionEventRecord.id.desc())
            if site_id is not None:
                stmt = stmt.where(RegressionEventRecord.site_id == site_id)
            if scan_id is not None:
                stmt = stmt.where(RegressionEventRecord.scan_id == scan_id)
            rows = session.scalars(stmt.limit(limit)).all()
            return [_regression_to_view(row) for row in rows]

        return run_read_tx(self._engine, _tx)

    def get_notification(self, notification_id: int) -> NotificationView:
        """Fetch one outbox notification by ID."""

        def _tx(session: Session) -> NotificationView:
            row = session.get(NotificationRecord, notification_id)
            if row is None:
                raise EntityNotFoundError(f"Notification {notification_id} does not exist.")
            return _notification_to_view(row)

        return run_read_tx(self._engine, _tx)

    def list_notifications(
        self,
        *,
        site_id: int | None = None,
        status: str | None = None,
        limit: int = 100,
    ) -> list[NotificationView]:
        """List persisted notifications newest-first."""
        if status is not None and status not in NOTIFICATION_STATUSES:
            raise ValueError(f"Unsupported notification status: {status!r}.")
        if limit < 1 or limit > 200:
            raise ValueError("limit must be between 1 and 200.")

        def _tx(session: Session) -> list[NotificationView]:
            stmt = select(NotificationRecord).order_by(NotificationRecord.id.desc())
            if site_id is not None:
                stmt = stmt.where(NotificationRecord.site_id == site_id)
            if status is not None:
                stmt = stmt.where(NotificationRecord.status == status)
            rows = session.scalars(stmt.limit(limit)).all()
            return [_notification_to_view(row) for row in rows]

        return run_read_tx(self._engine, _tx)

    def list_due_notifications(
        self, *, now: datetime | None = None, limit: int = 20
    ) -> list[NotificationView]:
        """List pending outbox notifications whose next_attempt_at and lease are due."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        current_now = _ensure_utc(now or datetime.now(UTC))

        def _tx(session: Session) -> list[NotificationView]:
            rows = session.scalars(
                select(NotificationRecord)
                .where(
                    NotificationRecord.status == "pending",
                    (
                        NotificationRecord.next_attempt_at.is_(None)
                        | (NotificationRecord.next_attempt_at <= current_now)
                    ),
                    (
                        NotificationRecord.lease_token.is_(None)
                        | (NotificationRecord.lease_expires_at <= current_now)
                    ),
                )
                .order_by(NotificationRecord.created_at.asc(), NotificationRecord.id.asc())
                .limit(limit)
            ).all()
            return [_notification_to_view(row) for row in rows]

        return run_read_tx(self._engine, _tx)

    def claim_due_notifications(
        self,
        *,
        now: datetime | None = None,
        limit: int = 20,
        lease_seconds: float = DEFAULT_NOTIFICATION_LEASE_SECONDS,
    ) -> list[ClaimedNotification]:
        """Atomically claim due pending notifications with a bounded DB worker lease."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        if (
            not math.isfinite(lease_seconds)
            or lease_seconds < MIN_NOTIFICATION_LEASE_SECONDS
            or lease_seconds > MAX_NOTIFICATION_LEASE_SECONDS
        ):
            raise ValueError(
                f"lease_seconds must be between {MIN_NOTIFICATION_LEASE_SECONDS} "
                f"and {MAX_NOTIFICATION_LEASE_SECONDS}."
            )
        current_now = _ensure_utc(now or datetime.now(UTC))
        expires_at = current_now + timedelta(seconds=lease_seconds)
        claim_token = secrets.token_hex(16)

        def _tx(session: Session) -> list[ClaimedNotification]:
            rows = session.scalars(
                select(NotificationRecord)
                .where(
                    NotificationRecord.status == "pending",
                    (
                        NotificationRecord.next_attempt_at.is_(None)
                        | (NotificationRecord.next_attempt_at <= current_now)
                    ),
                    (
                        NotificationRecord.lease_token.is_(None)
                        | (NotificationRecord.lease_expires_at <= current_now)
                    ),
                )
                .order_by(NotificationRecord.created_at.asc(), NotificationRecord.id.asc())
                .limit(limit)
            ).all()
            claimed: list[ClaimedNotification] = []
            for row in rows:
                row.lease_token = claim_token
                row.lease_expires_at = expires_at
                row.updated_at = current_now
                claimed.append(
                    ClaimedNotification(
                        notification=_notification_to_view(row),
                        lease_token=claim_token,
                        lease_expires_at=expires_at,
                    )
                )
            session.flush()
            return claimed

        return run_write_tx(self._engine, _tx)

    def mark_notification_sent(
        self,
        *,
        notification_id: int,
        sent_at: datetime,
        lease_token: str | None = None,
    ) -> NotificationView:
        """Mark a pending outbox notification as delivered cleanly."""
        ts = _ensure_utc(sent_at)

        def _tx(session: Session) -> NotificationView:
            row = session.get(NotificationRecord, notification_id)
            if row is None:
                raise EntityNotFoundError(f"Notification {notification_id} does not exist.")
            if row.status != "pending":
                raise InvalidStateTransitionError(
                    f"Notification {notification_id} is already in terminal status {row.status!r}."
                )
            if lease_token is not None and row.lease_token != lease_token:
                raise InvalidStateTransitionError(
                    f"Notification {notification_id} lease was lost or reclaimed."
                )
            row.attempt_count = row.attempt_count + 1
            row.status = "sent"
            row.sent_at = ts
            row.next_attempt_at = None
            row.lease_token = None
            row.lease_expires_at = None
            row.last_error_code = None
            row.last_error_message = None
            row.updated_at = ts
            session.flush()
            return _notification_to_view(row)

        return run_write_tx(self._engine, _tx)

    def mark_notification_failed(
        self,
        *,
        notification_id: int,
        error_code: str,
        error_message: str,
        attempted_at: datetime,
        retry_backoff_seconds: float = 60.0,
        lease_token: str | None = None,
    ) -> NotificationView:
        """Record a failed delivery attempt and either schedule bounded retry or dead-letter."""
        ts = _ensure_utc(attempted_at)
        safe_code = _bounded_controlled_text(error_code, field_name="error_code", max_len=64)
        safe_msg = _bounded_controlled_text(
            error_message, field_name="error_message", max_len=500
        )
        if retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds must be non-negative.")

        def _tx(session: Session) -> NotificationView:
            row = session.get(NotificationRecord, notification_id)
            if row is None:
                raise EntityNotFoundError(f"Notification {notification_id} does not exist.")
            if row.status != "pending":
                raise InvalidStateTransitionError(
                    f"Notification {notification_id} is already in terminal status {row.status!r}."
                )
            if lease_token is not None and row.lease_token != lease_token:
                raise InvalidStateTransitionError(
                    f"Notification {notification_id} lease was lost or reclaimed."
                )
            next_attempt = row.attempt_count + 1
            row.attempt_count = next_attempt
            row.last_error_code = safe_code
            row.last_error_message = safe_msg
            row.lease_token = None
            row.lease_expires_at = None
            row.updated_at = ts
            if next_attempt >= row.max_attempts:
                row.status = "failed"
                row.next_attempt_at = None
            else:
                backoff_multiplier = 2 ** max(0, next_attempt - 1)
                row.status = "pending"
                row.next_attempt_at = ts + timedelta(
                    seconds=retry_backoff_seconds * backoff_multiplier
                )
            session.flush()
            return _notification_to_view(row)

        return run_write_tx(self._engine, _tx)

    def count_notifications(self) -> int:
        """Return total persisted outbox notification count."""

        def _tx(session: Session) -> int:
            return int(session.scalar(select(func.count(NotificationRecord.id))) or 0)

        return run_read_tx(self._engine, _tx)


__all__ = [
    "ClaimedNotification",
    "ClaimedSchedule",
    "NOTIFICATION_CHANNELS",
    "NotificationView",
    "RegressionEventView",
    "ScanScheduleView",
    "ScheduleRepository",
    "compute_next_run_at",
]
