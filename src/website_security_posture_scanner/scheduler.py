"""Daily UTC scan scheduler, regression detector, and bounded SMTP outbox."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.message import EmailMessage
import math
import os
import re
import smtplib
import threading

from website_security_posture_scanner.scan_engine import (
    ScanExecutionOutcome,
    ScanExecutionService,
    ScanOrchestrationError,
    ScanProfile,
)
from website_security_posture_scanner.storage.models import (
    DEFAULT_NOTIFICATION_LEASE_SECONDS,
    DEFAULT_SCHEDULE_LEASE_SECONDS,
    MAX_NOTIFICATION_ATTEMPTS,
    MAX_NOTIFICATION_LEASE_SECONDS,
    MAX_SCHEDULE_LEASE_SECONDS,
    MIN_NOTIFICATION_LEASE_SECONDS,
    MIN_SCHEDULE_LEASE_SECONDS,
    SCHEDULE_DEFAULT_INTERVAL_HOURS,
    SEVERITY_VALUES,
)
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    EntityNotFoundError,
    FindingLifecycleEventView,
    FindingObservationView,
    InvalidStateTransitionError,
    ScanRepository,
    ScanView,
    SiteRepository,
    SiteView,
)
from website_security_posture_scanner.storage.sanitization import PersistenceValidationError
from website_security_posture_scanner.storage.schedule_repository import (
    NotificationView,
    RegressionEventView,
    ScanScheduleView,
    ScheduleRepository,
    _bounded_controlled_text,
)
from website_security_posture_scanner.target_safety import TargetValidationError

_SEVERITY_RANK: dict[str, int] = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "informational": 1,
}
_USERINFO_URL_RE = re.compile(r"(https?://)[^/@\s]+@")
_VERIFY_TOKEN_RE = re.compile(r"cehpoint-verify=[^\s,;]+", re.IGNORECASE)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._\-+=]+", re.IGNORECASE)
_HEADER_LINE_BREAK_RE = re.compile(r"[\r\n\x00]+")

SMTPTransport = Callable[["SMTPNotificationConfig", NotificationView], None]


@dataclass(frozen=True, slots=True)
class SMTPNotificationConfig:
    """Configuration for bounded SMTP outbox delivery to a local mail catcher."""

    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 1025
    use_starttls: bool = False
    timeout_seconds: float = 5.0
    sender: str = "scanner@cehpoint.local"
    default_recipient: str = "security-alerts@cehpoint.local"
    username: str | None = None
    password: str | None = field(default=None, repr=False)
    max_attempts: int = 3
    retry_backoff_seconds: float = 60.0
    lease_duration_seconds: float = DEFAULT_NOTIFICATION_LEASE_SECONDS

    def __post_init__(self) -> None:
        clean_host = _strip_header_breaks(self.host).strip()
        clean_sender = _strip_header_breaks(self.sender).strip()
        clean_recipient = _strip_header_breaks(self.default_recipient).strip()
        if not clean_host:
            raise ValueError("SMTP host must not be empty.")
        if not (1 <= self.port <= 65535):
            raise ValueError("SMTP port must be between 1 and 65535.")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be a positive finite number.")
        if not clean_sender or "@" not in clean_sender:
            raise ValueError("sender must be a valid email address.")
        if not clean_recipient or "@" not in clean_recipient:
            raise ValueError("default_recipient must be a valid email address.")
        if self.username is not None and not self.username.strip():
            raise ValueError("SMTP username must not be blank.")
        if self.password is not None and self.password == "":
            raise ValueError("SMTP password must not be empty.")
        if (self.username is not None or self.password is not None) and not self.use_starttls:
            raise ValueError(
                "SMTP username/password authentication requires use_starttls=True."
            )
        if (self.username is None) != (self.password is None):
            raise ValueError(
                "SMTP username and password must both be provided when authentication is enabled."
            )
        if not (1 <= self.max_attempts <= MAX_NOTIFICATION_ATTEMPTS):
            raise ValueError(
                f"max_attempts must be between 1 and {MAX_NOTIFICATION_ATTEMPTS}."
            )
        if not math.isfinite(self.retry_backoff_seconds) or self.retry_backoff_seconds < 0:
            raise ValueError("retry_backoff_seconds must be a finite non-negative number.")
        if (
            not math.isfinite(self.lease_duration_seconds)
            or self.lease_duration_seconds < MIN_NOTIFICATION_LEASE_SECONDS
            or self.lease_duration_seconds > MAX_NOTIFICATION_LEASE_SECONDS
        ):
            raise ValueError(
                f"lease_duration_seconds must be between {MIN_NOTIFICATION_LEASE_SECONDS} "
                f"and {MAX_NOTIFICATION_LEASE_SECONDS}."
            )
        object.__setattr__(self, "host", clean_host)
        object.__setattr__(self, "sender", clean_sender)
        object.__setattr__(self, "default_recipient", clean_recipient)

    @classmethod
    def from_env(cls) -> "SMTPNotificationConfig":
        """Build SMTP configuration from CEHPOINT_* environment variables."""
        enabled_raw = os.environ.get("CEHPOINT_SMTP_ENABLED", "1").strip().lower()
        enabled = enabled_raw not in {"0", "false", "no", "off"}
        starttls_raw = os.environ.get("CEHPOINT_SMTP_STARTTLS", "0").strip().lower()
        use_starttls = starttls_raw in {"1", "true", "yes", "on"}
        host = os.environ.get("CEHPOINT_SMTP_HOST", "127.0.0.1").strip() or "127.0.0.1"
        port = int(os.environ.get("CEHPOINT_SMTP_PORT", "1025"))
        timeout_seconds = float(os.environ.get("CEHPOINT_SMTP_TIMEOUT", "5.0"))
        sender = (
            os.environ.get("CEHPOINT_SMTP_SENDER", "scanner@cehpoint.local").strip()
            or "scanner@cehpoint.local"
        )
        recipient = (
            os.environ.get(
                "CEHPOINT_ALERT_RECIPIENT", "security-alerts@cehpoint.local"
            ).strip()
            or "security-alerts@cehpoint.local"
        )
        username = os.environ.get("CEHPOINT_SMTP_USERNAME") or None
        password = os.environ.get("CEHPOINT_SMTP_PASSWORD") or None
        max_attempts = int(os.environ.get("CEHPOINT_NOTIFICATION_MAX_ATTEMPTS", "3"))
        retry_backoff = float(
            os.environ.get("CEHPOINT_NOTIFICATION_RETRY_BACKOFF_SECONDS", "60.0")
        )
        lease_seconds = float(
            os.environ.get(
                "CEHPOINT_NOTIFICATION_LEASE_SECONDS",
                str(DEFAULT_NOTIFICATION_LEASE_SECONDS),
            )
        )
        return cls(
            enabled=enabled,
            host=host,
            port=port,
            use_starttls=use_starttls,
            timeout_seconds=timeout_seconds,
            sender=sender,
            default_recipient=recipient,
            username=username,
            password=password,
            max_attempts=max_attempts,
            retry_backoff_seconds=retry_backoff,
            lease_duration_seconds=lease_seconds,
        )


@dataclass(frozen=True, slots=True)
class RegressionEvaluationOutcome:
    """Summary of regression events and notifications evaluated from one scan."""

    scan_id: int
    evaluated: bool
    regressions: tuple[RegressionEventView, ...]
    notifications_created: tuple[NotificationView, ...]
    notifications_suppressed_count: int


@dataclass(frozen=True, slots=True)
class ScheduleRunItemOutcome:
    """Outcome of executing a single due site schedule inside a scheduler tick."""

    schedule: ScanScheduleView
    status: str
    scan: ScanView | None
    evaluation: RegressionEvaluationOutcome | None
    error_code: str | None
    error_message: str | None


@dataclass(frozen=True, slots=True)
class NotificationDispatchItemOutcome:
    """Outcome of attempting delivery for a single outbox notification."""

    notification: NotificationView
    outcome: str
    error_code: str | None
    error_message: str | None


@dataclass(frozen=True, slots=True)
class NotificationDispatchOutcome:
    """Batch summary returned by bounded outbox delivery."""

    skipped_disabled: bool
    attempted_count: int
    sent_count: int
    retry_scheduled_count: int
    failed_count: int
    items: tuple[NotificationDispatchItemOutcome, ...]


@dataclass(frozen=True, slots=True)
class ScheduleRunCycleOutcome:
    """Aggregate result of running due schedules and dispatching due notifications."""

    executed_at: datetime
    due_count: int
    completed_count: int
    partial_count: int
    failed_count: int
    blocked_count: int
    items: tuple[ScheduleRunItemOutcome, ...]
    dispatch: NotificationDispatchOutcome | None


def _strip_header_breaks(value: str) -> str:
    return _HEADER_LINE_BREAK_RE.sub(" ", value)


def redact_secret_text(
    raw: str, config: SMTPNotificationConfig | None = None
) -> str:
    """Scrub credentials, verification tokens, and control chars from alert/error text."""
    text = raw
    if config is not None and config.password:
        text = text.replace(config.password, "[REDACTED]")
    text = _USERINFO_URL_RE.sub(r"\1[REDACTED]@", text)
    text = _VERIFY_TOKEN_RE.sub("cehpoint-verify=[REDACTED]", text)
    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    return text


def _severity_meets_threshold(severity: str, min_severity: str) -> bool:
    if severity not in _SEVERITY_RANK or min_severity not in _SEVERITY_RANK:
        return False
    return _SEVERITY_RANK[severity] >= _SEVERITY_RANK[min_severity]


def build_dedup_key(
    *,
    reporting_day_utc: str,
    site_id: int,
    event_type: str,
    fingerprint_key: str,
) -> str:
    """Build the persistent daily deduplication key for an alert condition."""
    return f"v1:day:{reporting_day_utc}:site:{site_id}:event:{event_type}:fp:{fingerprint_key}"


def _build_alert_message(
    *,
    site: SiteView,
    scan: ScanView,
    event: FindingLifecycleEventView,
    observation: FindingObservationView,
    event_type: str,
    reporting_day_utc: str,
) -> tuple[str, str]:
    event_label = "REAPPEARED REGRESSION" if event_type == "reappeared" else "NEW FINDING"
    safe_site_name = _bounded_controlled_text(
        redact_secret_text(site.name), field_name="site_name", max_len=120
    )
    safe_origin = _bounded_controlled_text(
        redact_secret_text(site.normalized_origin), field_name="origin", max_len=255
    )
    safe_title = _bounded_controlled_text(
        redact_secret_text(observation.title), field_name="title", max_len=180
    )
    safe_resource = _bounded_controlled_text(
        redact_secret_text(observation.affected_resource),
        field_name="affected_resource",
        max_len=300,
    )
    raw_subject = _strip_header_breaks(
        f"[Cehpoint Alert][{observation.severity.upper()}] "
        f"{event_label}: {safe_title} ({safe_site_name})"
    )
    subject = _bounded_controlled_text(raw_subject, field_name="subject", max_len=200)

    total_checks = max(len(scan.requested_checks), 1)
    posture_display = (
        f"{scan.posture_score}/100"
        if scan.posture_score is not None
        else "Unscored (incomplete scan)"
    )
    ts_display = (scan.finished_at or scan.queued_at).astimezone(UTC).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    previous_state = event.previous_state or "none"

    lines = [
        f"Alert Type: {event_label}",
        f"Reporting Day (UTC): {reporting_day_utc}",
        f"Site: {safe_site_name} (ID {site.id})",
        f"Origin: {safe_origin}",
        f"Scan ID: {scan.id} | Trigger: {scan.trigger_source} | Status: {scan.status}",
        f"Scan Time (UTC): {ts_display}",
        f"Posture Score: {posture_display}",
        (
            "Scan Coverage: "
            f"{scan.completed_checks_count}/{total_checks} checks completed, "
            f"{scan.failed_checks_count} failed, {scan.skipped_checks_count} skipped"
        ),
        f"Severity: {observation.severity}",
        f"Check / Rule: {observation.check_id} / {observation.rule_id}",
        f"Lifecycle Transition: {previous_state} -> {event.new_state}",
        f"Finding: {safe_title}",
        f"Affected Resource: {safe_resource}",
        f"Fingerprint Prefix: {event.fingerprint_key[:16]}",
    ]
    body = _bounded_controlled_text(
        "\n".join(lines), field_name="body_text", max_len=4000, allow_newlines=True
    )
    return subject, body


def _default_smtp_send(
    config: SMTPNotificationConfig, notification: NotificationView
) -> None:
    """Deliver one notification via stdlib smtplib to a local SMTP server or mail catcher."""
    message = EmailMessage()
    message["From"] = _strip_header_breaks(config.sender)
    message["To"] = _strip_header_breaks(notification.recipient)
    message["Subject"] = _strip_header_breaks(notification.subject)
    message["X-Cehpoint-Notification-Id"] = str(notification.id)
    message["X-Cehpoint-Site-Id"] = str(notification.site_id)
    message["X-Cehpoint-Reporting-Day"] = notification.reporting_day_utc
    message.set_content(notification.body_text)

    with smtplib.SMTP(
        host=config.host,
        port=config.port,
        timeout=config.timeout_seconds,
    ) as client:
        if config.use_starttls:
            client.starttls()
        if config.username is not None and config.password is not None:
            client.login(config.username, config.password)
        client.send_message(message)


def _classify_smtp_error(
    exc: Exception, config: SMTPNotificationConfig
) -> tuple[str, str]:
    if isinstance(exc, TimeoutError):
        code = "smtp_timeout"
    elif isinstance(exc, smtplib.SMTPAuthenticationError):
        code = "smtp_auth_error"
    elif isinstance(exc, (smtplib.SMTPConnectError, OSError)):
        code = "smtp_connection_error"
    elif isinstance(exc, smtplib.SMTPException):
        code = "smtp_delivery_error"
    else:
        code = "smtp_delivery_error"
    sanitized = _bounded_controlled_text(
        redact_secret_text(f"{type(exc).__name__}: {exc}", config) or type(exc).__name__,
        field_name="error_message",
        max_len=500,
    )
    return code, sanitized


def _classify_schedule_error(exc: Exception) -> tuple[str, str, str]:
    if isinstance(exc, AuthorizationPolicyError):
        status = "blocked"
        code = "site_authorization_blocked"
    elif isinstance(exc, InvalidStateTransitionError):
        lowered = str(exc).lower()
        status = "blocked" if ("deleted" in lowered or "inactive" in lowered) else "failed"
        code = "site_state_blocked" if status == "blocked" else "schedule_invalid_state"
    elif isinstance(exc, EntityNotFoundError):
        status = "blocked"
        code = "site_not_found"
    elif isinstance(exc, (ScanOrchestrationError, TargetValidationError, PersistenceValidationError)):
        status = "failed"
        code = "scan_execution_error"
    else:
        status = "failed"
        code = "scheduled_run_error"

    message = _bounded_controlled_text(
        redact_secret_text(str(exc) or type(exc).__name__),
        field_name="error_message",
        max_len=500,
    )
    return status, code, message


class MonitoringSchedulerService:
    """Coordinator for daily UTC scheduled scans, regression detection, and SMTP outbox."""

    def __init__(
        self,
        *,
        schedule_repo: ScheduleRepository,
        site_repo: SiteRepository,
        scan_repo: ScanRepository,
        scan_service: ScanExecutionService,
        smtp_config: SMTPNotificationConfig | None = None,
        smtp_sender: SMTPTransport | None = None,
        schedule_lease_duration_seconds: float = DEFAULT_SCHEDULE_LEASE_SECONDS,
        now_fn: Callable[[], datetime] | None = None,
    ) -> None:
        if (
            not math.isfinite(schedule_lease_duration_seconds)
            or schedule_lease_duration_seconds < MIN_SCHEDULE_LEASE_SECONDS
            or schedule_lease_duration_seconds > MAX_SCHEDULE_LEASE_SECONDS
        ):
            raise ValueError(
                f"schedule_lease_duration_seconds must be between "
                f"{MIN_SCHEDULE_LEASE_SECONDS} and {MAX_SCHEDULE_LEASE_SECONDS}."
            )
        self._schedule_repo = schedule_repo
        self._site_repo = site_repo
        self._scan_repo = scan_repo
        self._scan_service = scan_service
        self._smtp_config = smtp_config if smtp_config is not None else SMTPNotificationConfig()
        self._smtp_sender = smtp_sender if smtp_sender is not None else _default_smtp_send
        self._schedule_lease_seconds = schedule_lease_duration_seconds
        self._now_fn = now_fn if now_fn is not None else (lambda: datetime.now(UTC))
        self._lock = threading.Lock()

    @property
    def smtp_config(self) -> SMTPNotificationConfig:
        """Return active SMTP outbox configuration."""
        return self._smtp_config

    def configure_site_schedule(
        self,
        *,
        site_id: int,
        enabled: bool = True,
        requested_checks: Sequence[str] | None = None,
        schedule_hour_utc: int = 0,
        schedule_minute_utc: int = 0,
        interval_hours: int = SCHEDULE_DEFAULT_INTERVAL_HOURS,
        alert_min_severity: str = "medium",
        notify_on_reappeared: bool = True,
        next_run_at: datetime | None = None,
        now: datetime | None = None,
    ) -> ScanScheduleView:
        """Validate and persist a site's daily UTC scan schedule."""
        resolved_checks = self._scan_service.resolve_checks_for_profile(
            ScanProfile.BASIC,
            requested_checks=requested_checks,
        )
        return self._schedule_repo.upsert_schedule(
            site_id=site_id,
            enabled=enabled,
            profile=ScanProfile.BASIC.value,
            requested_checks=list(resolved_checks),
            schedule_hour_utc=schedule_hour_utc,
            schedule_minute_utc=schedule_minute_utc,
            interval_hours=interval_hours,
            alert_min_severity=alert_min_severity,
            notify_on_reappeared=notify_on_reappeared,
            next_run_at=next_run_at,
            now=now,
        )

    def get_site_schedule(self, site_id: int) -> ScanScheduleView:
        """Fetch persisted schedule for one site."""
        return self._schedule_repo.get_schedule_for_site(site_id)

    def list_schedules(
        self, *, enabled_only: bool = False, limit: int = 100
    ) -> list[ScanScheduleView]:
        """List persisted schedules ordered by next due timestamp."""
        return self._schedule_repo.list_schedules(enabled_only=enabled_only, limit=limit)

    def list_regressions(
        self, *, site_id: int | None = None, scan_id: int | None = None, limit: int = 100
    ) -> list[RegressionEventView]:
        """List persisted regression events newest-first."""
        return self._schedule_repo.list_regression_events(
            site_id=site_id, scan_id=scan_id, limit=limit
        )

    def list_notifications(
        self, *, site_id: int | None = None, status: str | None = None, limit: int = 100
    ) -> list[NotificationView]:
        """List persisted outbox notifications newest-first."""
        return self._schedule_repo.list_notifications(
            site_id=site_id, status=status, limit=limit
        )

    def evaluate_scan_regressions(
        self,
        scan_id: int,
        *,
        schedule: ScanScheduleView | None = None,
        alert_min_severity: str | None = None,
        notify_on_reappeared: bool | None = None,
        now: datetime | None = None,
    ) -> RegressionEvaluationOutcome:
        """Detect regressions and new alertable findings for one scan with daily deduplication."""
        scan = self._scan_repo.get_scan(scan_id)
        if scan.status not in ("completed", "partial"):
            return RegressionEvaluationOutcome(
                scan_id=scan_id,
                evaluated=False,
                regressions=(),
                notifications_created=(),
                notifications_suppressed_count=0,
            )

        site = self._site_repo.get_site(scan.site_id)
        if schedule is None:
            try:
                schedule = self._schedule_repo.get_schedule_for_site(site.id)
            except EntityNotFoundError:
                schedule = None

        min_severity = (
            alert_min_severity
            if alert_min_severity is not None
            else (schedule.alert_min_severity if schedule is not None else "medium")
        )
        if min_severity not in SEVERITY_VALUES:
            raise ValueError(f"Unsupported alert_min_severity: {min_severity!r}.")
        reappeared_enabled = (
            notify_on_reappeared
            if notify_on_reappeared is not None
            else (schedule.notify_on_reappeared if schedule is not None else True)
        )

        events = self._scan_repo.list_lifecycle_events_for_scan(scan_id)
        observations = self._scan_repo.list_observations_for_scan(scan_id)
        obs_by_finding_id = {obs.finding_record_id: obs for obs in observations}
        obs_by_fp = {(obs.check_id, obs.fingerprint_key): obs for obs in observations}

        reporting_day_utc = (
            (scan.finished_at or scan.queued_at).astimezone(UTC).strftime("%Y-%m-%d")
        )
        current_now = now or (scan.finished_at or scan.queued_at)

        regressions: list[RegressionEventView] = []
        created_notifications: list[NotificationView] = []
        suppressed_count = 0

        for ev in events:
            obs = obs_by_finding_id.get(ev.finding_record_id) or obs_by_fp.get(
                (ev.check_id, ev.fingerprint_key)
            )
            if obs is None:
                continue

            if ev.new_state == "reappeared":
                if not reappeared_enabled:
                    continue
                event_type = "reappeared"
            elif ev.new_state == "new":
                if not _severity_meets_threshold(obs.severity, min_severity):
                    continue
                event_type = "new_finding"
            else:
                # Never re-alert on persistent unchanged findings or resolved transitions.
                continue

            dedup_key = build_dedup_key(
                reporting_day_utc=reporting_day_utc,
                site_id=site.id,
                event_type=event_type,
                fingerprint_key=ev.fingerprint_key,
            )
            subject, body_text = _build_alert_message(
                site=site,
                scan=scan,
                event=ev,
                observation=obs,
                event_type=event_type,
                reporting_day_utc=reporting_day_utc,
            )
            reg_view, notif_view, created_new = (
                self._schedule_repo.record_regression_and_notification(
                    site_id=site.id,
                    scan_id=scan.id,
                    schedule_id=schedule.id if schedule is not None else None,
                    finding_record_id=ev.finding_record_id,
                    lifecycle_event_id=ev.id,
                    check_id=ev.check_id,
                    fingerprint_key=ev.fingerprint_key,
                    event_type=event_type,
                    severity=obs.severity,
                    title=obs.title,
                    affected_resource=obs.affected_resource,
                    reporting_day_utc=reporting_day_utc,
                    dedup_key=dedup_key,
                    recipient=self._smtp_config.default_recipient,
                    subject=subject,
                    body_text=body_text,
                    max_attempts=self._smtp_config.max_attempts,
                    now=current_now,
                )
            )
            regressions.append(reg_view)
            if created_new:
                created_notifications.append(notif_view)
            else:
                suppressed_count += 1

        return RegressionEvaluationOutcome(
            scan_id=scan_id,
            evaluated=True,
            regressions=tuple(regressions),
            notifications_created=tuple(created_notifications),
            notifications_suppressed_count=suppressed_count,
        )

    def dispatch_pending_notifications(
        self, *, now: datetime | None = None, limit: int = 20
    ) -> NotificationDispatchOutcome:
        """Claim and deliver bounded pending outbox notifications with DB worker leases."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")
        current_now = now or datetime.now(UTC)

        if not self._smtp_config.enabled:
            return NotificationDispatchOutcome(
                skipped_disabled=True,
                attempted_count=0,
                sent_count=0,
                retry_scheduled_count=0,
                failed_count=0,
                items=(),
            )

        claimed_items = self._schedule_repo.claim_due_notifications(
            now=current_now,
            limit=limit,
            lease_seconds=self._smtp_config.lease_duration_seconds,
        )
        items: list[NotificationDispatchItemOutcome] = []
        sent_count = 0
        retry_scheduled_count = 0
        failed_count = 0

        for claimed in claimed_items:
            notif = claimed.notification
            lease_token = claimed.lease_token
            try:
                self._smtp_sender(self._smtp_config, notif)
            except Exception as exc:
                err_code, err_msg = _classify_smtp_error(exc, self._smtp_config)
                try:
                    updated = self._schedule_repo.mark_notification_failed(
                        notification_id=notif.id,
                        error_code=err_code,
                        error_message=err_msg,
                        attempted_at=current_now,
                        retry_backoff_seconds=self._smtp_config.retry_backoff_seconds,
                        lease_token=lease_token,
                    )
                except InvalidStateTransitionError:
                    latest = self._schedule_repo.get_notification(notif.id)
                    items.append(
                        NotificationDispatchItemOutcome(
                            notification=latest,
                            outcome="lease_lost",
                            error_code="notification_lease_lost",
                            error_message="Notification lease expired or was reclaimed by another worker.",
                        )
                    )
                    continue
                if updated.status == "failed":
                    failed_count += 1
                    outcome_label = "failed"
                else:
                    retry_scheduled_count += 1
                    outcome_label = "retry_scheduled"
                items.append(
                    NotificationDispatchItemOutcome(
                        notification=updated,
                        outcome=outcome_label,
                        error_code=err_code,
                        error_message=err_msg,
                    )
                )
            else:
                try:
                    updated = self._schedule_repo.mark_notification_sent(
                        notification_id=notif.id,
                        sent_at=current_now,
                        lease_token=lease_token,
                    )
                except InvalidStateTransitionError:
                    latest = self._schedule_repo.get_notification(notif.id)
                    items.append(
                        NotificationDispatchItemOutcome(
                            notification=latest,
                            outcome="lease_lost",
                            error_code="notification_lease_lost",
                            error_message="Notification lease expired or was reclaimed by another worker.",
                        )
                    )
                    continue
                sent_count += 1
                items.append(
                    NotificationDispatchItemOutcome(
                        notification=updated,
                        outcome="sent",
                        error_code=None,
                        error_message=None,
                    )
                )

        return NotificationDispatchOutcome(
            skipped_disabled=False,
            attempted_count=len(items),
            sent_count=sent_count,
            retry_scheduled_count=retry_scheduled_count,
            failed_count=failed_count,
            items=tuple(items),
        )

    def _finalize_claimed_schedule(
        self,
        *,
        schedule_id: int,
        run_status: str,
        executed_at: datetime,
        scan_view: ScanView | None,
        eval_outcome: RegressionEvaluationOutcome | None,
        err_code: str | None,
        err_msg: str | None,
        lease_token: str,
    ) -> ScheduleRunItemOutcome:
        try:
            updated_sched = self._schedule_repo.record_schedule_run_outcome(
                schedule_id=schedule_id,
                status=run_status,
                executed_at=executed_at,
                scan_id=scan_view.id if scan_view is not None else None,
                error_code=err_code,
                error_message=err_msg,
                lease_token=lease_token,
            )
        except InvalidStateTransitionError:
            latest = self._schedule_repo.get_schedule(schedule_id)
            return ScheduleRunItemOutcome(
                schedule=latest,
                status="lease_lost",
                scan=scan_view,
                evaluation=eval_outcome,
                error_code="schedule_lease_lost",
                error_message="Schedule lease expired or was reclaimed by another worker.",
            )
        return ScheduleRunItemOutcome(
            schedule=updated_sched,
            status=run_status,
            scan=scan_view,
            evaluation=eval_outcome,
            error_code=err_code,
            error_message=err_msg,
        )

    def run_due_schedules(
        self,
        *,
        now: datetime | None = None,
        limit: int = 20,
        dispatch_notifications: bool = True,
    ) -> ScheduleRunCycleOutcome:
        """Claim and execute due daily schedules one at a time up to ``limit``."""
        if limit < 1 or limit > 100:
            raise ValueError("limit must be between 1 and 100.")

        def _sample_now() -> datetime:
            return now if now is not None else self._now_fn()

        cycle_started_at = _sample_now()
        results: list[ScheduleRunItemOutcome] = []
        seen_schedule_ids: set[int] = set()
        completed_count = 0
        partial_count = 0
        failed_count = 0
        blocked_count = 0

        for _ in range(limit):
            claim_now = _sample_now()
            claimed_batch = self._schedule_repo.claim_due_schedules(
                now=claim_now,
                limit=1,
                lease_seconds=self._schedule_lease_seconds,
                exclude_schedule_ids=seen_schedule_ids or None,
            )
            if not claimed_batch:
                break

            claimed = claimed_batch[0]
            sched = claimed.schedule
            lease_token = claimed.lease_token
            seen_schedule_ids.add(sched.id)
            scan_view: ScanView | None = None
            eval_outcome: RegressionEvaluationOutcome | None = None
            err_code: str | None = None
            err_msg: str | None = None

            try:
                queued = self._scan_repo.enqueue_scan(
                    site_id=sched.site_id,
                    requested_checks=sched.requested_checks,
                    trigger_source="scheduled",
                    supersede_pending=False,
                    now=claim_now,
                )
                scan_outcome: ScanExecutionOutcome = self._scan_service.run_queued_scan(
                    queued.id,
                    now=claim_now,
                )
                scan_view = scan_outcome.scan
                if scan_view.status == "completed":
                    run_status = "completed"
                elif scan_view.status == "partial":
                    run_status = "partial"
                else:
                    run_status = "failed"
                    err_code = scan_view.error_code
                    err_msg = scan_view.error_message

                finish_now = _sample_now()
                eval_outcome = self.evaluate_scan_regressions(
                    scan_view.id,
                    schedule=sched,
                    now=finish_now,
                )
                item_outcome = self._finalize_claimed_schedule(
                    schedule_id=sched.id,
                    run_status=run_status,
                    executed_at=finish_now,
                    scan_view=scan_view,
                    eval_outcome=eval_outcome,
                    err_code=err_code,
                    err_msg=err_msg,
                    lease_token=lease_token,
                )
            except Exception as exc:
                run_status, err_code, err_msg = _classify_schedule_error(exc)
                finish_now = _sample_now()
                item_outcome = self._finalize_claimed_schedule(
                    schedule_id=sched.id,
                    run_status=run_status,
                    executed_at=finish_now,
                    scan_view=scan_view,
                    eval_outcome=eval_outcome,
                    err_code=err_code,
                    err_msg=err_msg,
                    lease_token=lease_token,
                )

            results.append(item_outcome)
            if item_outcome.status == "completed":
                completed_count += 1
            elif item_outcome.status == "partial":
                partial_count += 1
            elif item_outcome.status == "blocked":
                blocked_count += 1
            elif item_outcome.status == "failed":
                failed_count += 1

        dispatch_outcome: NotificationDispatchOutcome | None = None
        if dispatch_notifications:
            dispatch_outcome = self.dispatch_pending_notifications(now=_sample_now())

        return ScheduleRunCycleOutcome(
            executed_at=cycle_started_at,
            due_count=len(results),
            completed_count=completed_count,
            partial_count=partial_count,
            failed_count=failed_count,
            blocked_count=blocked_count,
            items=tuple(results),
            dispatch=dispatch_outcome,
        )


@dataclass(frozen=True, slots=True)
class SchedulerWorkerConfig:
    """Bounded polling settings for the dedicated automatic scheduler worker process."""

    poll_interval_seconds: float = 60.0
    max_schedules_per_tick: int = 20
    max_ticks: int | None = None
    dispatch_notifications: bool = True

    def __post_init__(self) -> None:
        if (
            not math.isfinite(self.poll_interval_seconds)
            or self.poll_interval_seconds < 0.01
            or self.poll_interval_seconds > 3600.0
        ):
            raise ValueError(
                "poll_interval_seconds must be a finite number between 0.01 and 3600.0."
            )
        if not (1 <= self.max_schedules_per_tick <= 100):
            raise ValueError("max_schedules_per_tick must be between 1 and 100.")
        if self.max_ticks is not None and self.max_ticks < 1:
            raise ValueError("max_ticks must be >= 1 when specified.")


@dataclass(frozen=True, slots=True)
class SchedulerWorkerOutcome:
    """Execution summary returned by a bounded scheduler worker run."""

    ticks_executed: int
    total_due_schedules: int
    completed_count: int
    partial_count: int
    failed_count: int
    blocked_count: int
    notifications_sent_count: int
    notifications_failed_count: int
    stopped_reason: str


def run_scheduler_worker(
    *,
    scheduler_service: MonitoringSchedulerService,
    config: SchedulerWorkerConfig | None = None,
    stop_event: threading.Event | None = None,
    now_fn: Callable[[], datetime] | None = None,
    sleep_fn: Callable[[float], None] | None = None,
) -> SchedulerWorkerOutcome:
    """Run bounded automatic due-schedule + outbox dispatch polling cycles safely."""
    effective = config if config is not None else SchedulerWorkerConfig()
    stopper = stop_event if stop_event is not None else threading.Event()
    clock = now_fn if now_fn is not None else (lambda: datetime.now(UTC))

    ticks = 0
    total_due = 0
    completed = 0
    partial = 0
    failed = 0
    blocked = 0
    notif_sent = 0
    notif_failed = 0
    stopped_reason = "stop_requested"

    while not stopper.is_set():
        tick_now = now_fn() if now_fn is not None else None
        cycle = scheduler_service.run_due_schedules(
            now=tick_now,
            limit=effective.max_schedules_per_tick,
            dispatch_notifications=effective.dispatch_notifications,
        )
        ticks += 1
        total_due += cycle.due_count
        completed += cycle.completed_count
        partial += cycle.partial_count
        failed += cycle.failed_count
        blocked += cycle.blocked_count
        if cycle.dispatch is not None:
            notif_sent += cycle.dispatch.sent_count
            notif_failed += cycle.dispatch.failed_count

        if effective.max_ticks is not None and ticks >= effective.max_ticks:
            stopped_reason = "max_ticks"
            break

        if sleep_fn is not None:
            sleep_fn(effective.poll_interval_seconds)
        else:
            if stopper.wait(effective.poll_interval_seconds):
                stopped_reason = "stop_requested"
                break

    return SchedulerWorkerOutcome(
        ticks_executed=ticks,
        total_due_schedules=total_due,
        completed_count=completed,
        partial_count=partial,
        failed_count=failed,
        blocked_count=blocked,
        notifications_sent_count=notif_sent,
        notifications_failed_count=notif_failed,
        stopped_reason=stopped_reason,
    )


__all__ = [
    "MonitoringSchedulerService",
    "NotificationDispatchItemOutcome",
    "NotificationDispatchOutcome",
    "RegressionEvaluationOutcome",
    "SMTPNotificationConfig",
    "SMTPTransport",
    "ScheduleRunCycleOutcome",
    "ScheduleRunItemOutcome",
    "SchedulerWorkerConfig",
    "SchedulerWorkerOutcome",
    "build_dedup_key",
    "redact_secret_text",
    "run_scheduler_worker",
]
