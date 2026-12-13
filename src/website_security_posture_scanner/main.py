"""FastAPI application entry point, FR-02 ownership verification, and Group 6A scan/history API."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import ipaddress
from pathlib import Path
import struct
import threading
from typing import Any, Literal
import zlib

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path as FastAPIPath, Query, Request, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from website_security_posture_scanner._compat import get_env
from website_security_posture_scanner import __version__
from website_security_posture_scanner.batch_scanner import (
    BatchExecutionConfig,
    BatchScanOutcome,
    BatchScanService,
)
from website_security_posture_scanner.ownership_verification import (
    ChallengeIssuance,
    DEFAULT_CHALLENGE_TTL_SECONDS,
    DEFAULT_MAX_ATTEMPTS,
    DEFAULT_MAX_CHALLENGES_PER_WINDOW,
    DEFAULT_WINDOW_SECONDS,
    DNSResolverConfig,
    DNS_TXT_RECORD_PREFIX,
    FILE_TOKEN_WELL_KNOWN_PATH,
    OwnershipVerificationService,
    VerificationAttemptOutcome,
)
from website_security_posture_scanner.reports import (
    build_printable_report_data,
    render_printable_scan_report_html,
)
from website_security_posture_scanner.safe_transport import (
    SafeResponse,
    TLSEndpointInspection,
    TransportConfig,
    inspect_tls_endpoint,
)
from website_security_posture_scanner.scan_engine import (
    CheckRunner,
    ScanExecutionConfig,
    ScanExecutionService,
    ScanOrchestrationError,
    ScanProfile,
    UnsupportedScanProfileError,
)
from website_security_posture_scanner.scheduler import (
    MonitoringSchedulerService,
    NotificationDispatchOutcome,
    RegressionEvaluationOutcome,
    SMTPNotificationConfig,
    SMTPTransport,
    ScheduleRunCycleOutcome,
)
from website_security_posture_scanner.scoring import PostureLabel, label_for_score
from website_security_posture_scanner.storage import (
    CHALLENGE_METHODS,
    FindingRecord,
    LIFECYCLE_STATES,
    MAX_BATCH_SITES,
    MAX_BATCH_WORKERS,
    NOTIFICATION_STATUSES,
    NotificationView,
    OwnershipChallengeRepository,
    OwnershipChallengeView,
    PersistenceValidationError,
    RegressionEventView,
    SCHEDULE_DEFAULT_INTERVAL_HOURS,
    SCHEDULE_MAX_INTERVAL_HOURS,
    SCHEDULE_MIN_INTERVAL_HOURS,
    SEVERITY_VALUES,
    ScanBatchItemView,
    ScanBatchRepository,
    ScanBatchView,
    ScanScheduleView,
    ScheduleRepository,
    TERMINAL_SCAN_STATUSES,
    create_sqlite_engine,
    init_db,
    run_read_tx,
)
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    CheckResultView,
    EntityNotFoundError,
    FindingLifecycleEventView,
    FindingObservationView,
    FindingSummaryView,
    InvalidStateTransitionError,
    RepositoryError,
    ScanRepository,
    ScanView,
    ScannerPolicyConfig,
    SiteRepository,
    SiteView,
)
from website_security_posture_scanner.target_safety import TargetValidationError

APP_TITLE = "Website Security Assessment Platform"
DATABASE_URL_ENV_VAR = "WSPS_DATABASE_URL"
_DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"
_DASHBOARD_INDEX_PATH = _DASHBOARD_DIR / "index.html"
_DASHBOARD_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def _build_dashboard_favicon_ico() -> bytes:
    """Build a minimal 16x16 dark-navy/steel-blue ICO icon without external assets."""
    size = 16
    raw_rows = bytearray()
    bg = (15, 23, 42, 255)
    border = (91, 130, 176, 255)
    accent = (147, 197, 253, 255)
    for y in range(size):
        raw_rows.append(0)
        for x in range(size):
            is_edge = x in (1, size - 2) or y in (1, size - 2)
            is_outer = x in (0, size - 1) or y in (0, size - 1)
            is_center = 5 <= x <= 10 and 5 <= y <= 10 and (x in (5, 10) or y in (5, 10))
            if is_outer:
                pixel = bg
            elif is_center:
                pixel = accent
            elif is_edge:
                pixel = border
            else:
                pixel = bg
            raw_rows.extend(pixel)

    def png_chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=9)
    png_bytes = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    ico_header = struct.pack("<HHH", 0, 1, 1)
    ico_entry = struct.pack("<BBBBHHII", size, size, 0, 0, 1, 32, len(png_bytes), 22)
    return ico_header + ico_entry + png_bytes


_DASHBOARD_FAVICON_ICO: bytes = _build_dashboard_favicon_ico()

_ALLOWED_LOCAL_HOSTNAMES: frozenset[str] = frozenset({"localhost", "127.0.0.1"})

_PROXY_FORWARDING_HEADERS: frozenset[str] = frozenset(
    {
        "forwarded",
        "forwarded-for",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "x-forwarded-server",
        "x-host",
        "x-original-host",
        "x-real-ip",
        "via",
    }
)

_VERIFICATION_ERROR_DETAILS: dict[str, str] = {
    "token_not_found": "Expected verification token was not found at the target location.",
    "dns_timeout": "DNS TXT lookup timed out while querying target nameservers.",
    "dns_nxdomain": "Verification DNS hostname does not exist (NXDOMAIN).",
    "dns_no_records": "No DNS TXT records were returned for the verification hostname.",
    "dns_malformed_response": "DNS resolver returned a malformed response packet.",
    "dns_invalid_txid": "DNS response transaction ID or question did not match the query.",
    "dns_response_truncated": "DNS response remained truncated even after TCP fallback.",
    "dns_lookup_error": "DNS TXT lookup failed due to a resolver or network error.",
    "http_timeout": "HTTPS verification request timed out.",
    "http_dns_error": "Target hostname failed safe DNS resolution or resolved to a prohibited IP.",
    "http_redirect_blocked": "HTTP verification endpoint returned a redirect, which is not permitted.",
    "http_size_limit": "HTTP verification response exceeded the maximum allowed size.",
    "http_transport_error": "HTTPS verification request failed due to a transport or TLS error.",
    "http_unexpected_status": "HTTP verification endpoint must return HTTP status 200.",
    "http_invalid_content_type": "HTTP verification endpoint must return Content-Type text/plain.",
    "http_invalid_encoding": "HTTP verification response body was not valid UTF-8 or contained NUL bytes.",
    "http_too_many_lines": "HTTP verification file exceeded the maximum number of permitted lines.",
    "invalid_expected_location": "Challenge verification location failed security normalization checks.",
    "verification_probe_error": "Verification probe failed unexpectedly while checking external proof.",
    "challenge_expired": "Ownership challenge has expired before verification completed.",
    "verification_attempts_exhausted": "Maximum verification attempts for this challenge have been exhausted.",
    "site_target_changed": "Challenge was superseded because the registered site changed or is inactive.",
}


class HealthResponse(BaseModel):
    """Typed response payload returned by the health check endpoint."""

    status: str
    service: str
    version: str


class RegisterSiteRequest(BaseModel):
    """Typed payload for registering a target site."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    target_url: str = Field(min_length=1, max_length=2048)
    request_local_lab: bool = False


class IssueChallengeRequest(BaseModel):
    """Typed payload for issuing an external ownership verification challenge."""

    model_config = ConfigDict(extra="forbid")

    method: Literal["dns_txt", "file_token"]
    ttl_seconds: int = Field(default=DEFAULT_CHALLENGE_TTL_SECONDS, ge=60, le=86_400)
    max_attempts: int = Field(default=DEFAULT_MAX_ATTEMPTS, ge=1, le=20)


class SiteResponse(BaseModel):
    """Sanitized site representation returned by the API."""

    id: int
    name: str
    normalized_origin: str
    target_path: str
    scheme: str
    hostname: str
    port: int
    is_local_lab: bool
    verification_status: str
    verification_method: str
    verified_at: datetime | None
    is_active: bool
    deleted_at: datetime | None
    created_at: datetime
    updated_at: datetime


class SiteListResponse(BaseModel):
    """Collection of registered sites."""

    sites: list[SiteResponse]


class ChallengeResponse(BaseModel):
    """Sanitized ownership challenge status representation without secrets."""

    id: int
    site_id: int
    method: str
    status: str
    target_origin_snapshot: str
    expected_hostname_snapshot: str
    expected_location: str
    attempt_count: int
    max_attempts: int
    last_error_code: str | None
    last_error_detail: str | None
    created_at: datetime
    expires_at: datetime
    last_attempted_at: datetime | None
    consumed_at: datetime | None


class ChallengeListResponse(BaseModel):
    """Collection of sanitized ownership challenges for a site."""

    challenges: list[ChallengeResponse]


class ChallengeInstructionsResponse(BaseModel):
    """Method-specific DNS TXT or HTTPS file placement instructions."""

    method: Literal["dns_txt", "file_token"]
    summary: str
    dns_record_type: Literal["TXT"] | None = None
    dns_record_name: str | None = None
    http_url: str | None = None
    http_content_type: str | None = None
    expected_token_location_note: str


class ChallengeIssuanceResponse(BaseModel):
    """One-time issuance payload containing the raw token and instructions."""

    challenge: ChallengeResponse
    raw_token: str
    instructions: ChallengeInstructionsResponse


class VerificationAttemptResponse(BaseModel):
    """Sanitized result returned when triggering ownership proof verification."""

    challenge: ChallengeResponse
    site: SiteResponse
    verified: bool
    error_code: str | None = None
    error_detail: str | None = None


class TriggerScanRequest(BaseModel):
    """Typed payload for triggering an individual scan against an authorized site."""

    model_config = ConfigDict(extra="forbid")

    profile: str = Field(default="basic", min_length=1, max_length=32)
    requested_checks: list[str] | None = None
    supersede_pending: bool = False


class CoverageSummaryResponse(BaseModel):
    """Explicit check coverage indicators ensuring failed/partial scans never appear clean."""

    total_requested_checks: int
    completed_checks_count: int
    failed_checks_count: int
    skipped_checks_count: int
    is_complete_coverage: bool
    incomplete_check_ids: list[str]
    failed_check_ids: list[str]
    skipped_check_ids: list[str]


class ScanResponse(BaseModel):
    """Sanitized scan summary including posture score, Unscored status fallback, and coverage."""

    id: int
    site_id: int
    trigger_source: str
    status: str
    abort_reason: str | None
    site_name_snapshot: str
    target_origin_snapshot: str
    target_path_snapshot: str
    target_url_snapshot: str
    is_local_lab_snapshot: bool
    verification_status_snapshot: str
    requested_checks: list[str]
    completed_checks_count: int
    failed_checks_count: int
    skipped_checks_count: int
    posture_score: int | None
    posture_status: str
    is_complete_coverage: bool
    critical_finding_count: int
    has_critical_findings: bool
    coverage: CoverageSummaryResponse
    error_code: str | None
    error_message: str | None
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class ScanListResponse(BaseModel):
    """Collection of historical scans ordered newest-first."""

    scans: list[ScanResponse]


class CheckResultResponse(BaseModel):
    """Sanitized per-check execution result."""

    id: int
    site_id: int
    scan_id: int
    check_id: str
    status: str
    is_complete: bool
    target_origin: str | None
    assessed_controls: dict[str, str]
    error_code: str | None
    error_message: str | None
    executed_at: datetime


class ScanExecutionResponse(BaseModel):
    """Combined scan summary and check-level results returned on individual scan execution."""

    scan: ScanResponse
    checks: list[CheckResultResponse]


class CheckResultListResponse(BaseModel):
    """Check-level execution results paired with scan coverage and score status."""

    scan_id: int
    status: str
    posture_score: int | None
    posture_status: str
    coverage: CoverageSummaryResponse
    checks: list[CheckResultResponse]


class FindingSummaryResponse(BaseModel):
    """Canonical per-site finding anchor with lifecycle state and recurrence metadata."""

    id: int
    site_id: int
    fingerprint_key: str
    check_id: str
    rule_id: str
    affected_resource: str
    lifecycle_state: str
    latest_severity: str
    latest_title: str
    first_seen_scan_id: int
    last_seen_scan_id: int
    last_resolved_scan_id: int | None
    occurrence_count: int
    reappearance_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    last_resolved_at: datetime | None
    updated_at: datetime


class FindingListResponse(BaseModel):
    """Collection of site findings."""

    findings: list[FindingSummaryResponse]


class FindingObservationResponse(BaseModel):
    """Immutable per-scan finding observation with sanitized evidence and remediation."""

    id: int
    site_id: int
    scan_id: int
    check_result_id: int
    finding_record_id: int
    fingerprint_key: str
    check_id: str
    rule_id: str
    title: str
    severity: str
    condition: str
    lifecycle_status: str
    affected_resource: str
    summary: str
    evidence: dict[str, Any]
    remediation: dict[str, Any]
    is_vulnerability: bool
    cvss_v4_vector: str | None
    cvss_v4_score: float | None
    observed_at: datetime


class FindingObservationListResponse(BaseModel):
    """Collection of finding observations for a scan."""

    observations: list[FindingObservationResponse]


class FindingLifecycleEventResponse(BaseModel):
    """Immutable finding lifecycle transition record."""

    id: int
    site_id: int
    scan_id: int
    check_result_id: int
    finding_record_id: int
    check_id: str
    fingerprint_key: str
    previous_state: str | None
    new_state: str
    created_at: datetime


class FindingLifecycleEventListResponse(BaseModel):
    """Collection of finding lifecycle transition events for a scan."""

    events: list[FindingLifecycleEventResponse]


class FindingDetailEventsResponse(BaseModel):
    """Canonical finding summary paired with its complete lifecycle transition history."""

    finding: FindingSummaryResponse
    events: list[FindingLifecycleEventResponse]


class CreateBatchScanRequest(BaseModel):
    """Typed payload for creating and running a bounded multi-site batch scan."""

    model_config = ConfigDict(extra="forbid")

    site_ids: list[StrictInt] = Field(min_length=1, max_length=MAX_BATCH_SITES)
    profile: str = Field(default="basic", min_length=1, max_length=32)
    requested_checks: list[str] | None = None
    supersede_pending: bool = False
    max_workers: StrictInt = Field(default=1, ge=1, le=MAX_BATCH_WORKERS)


class BatchSummaryResponse(BaseModel):
    """Sanitized parent scan batch summary."""

    id: int
    trigger_source: str
    profile: str
    status: str
    requested_checks: list[str]
    max_workers: int
    total_sites_count: int
    completed_sites_count: int
    partial_sites_count: int
    failed_sites_count: int
    blocked_sites_count: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class BatchItemResponse(BaseModel):
    """Sanitized per-site batch item outcome with embedded ScanResponse when queued."""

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
    scan: ScanResponse | None = None


class BatchDetailResponse(BaseModel):
    """Parent batch summary paired with ordered per-site scan outcomes."""

    batch: BatchSummaryResponse
    items: list[BatchItemResponse]


class BatchListResponse(BaseModel):
    """Collection of scan batches ordered newest-first."""

    batches: list[BatchSummaryResponse]


class ConfigureScheduleRequest(BaseModel):
    """Typed payload to configure or update a site's daily UTC scan schedule."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    schedule_hour_utc: StrictInt = Field(default=0, ge=0, le=23)
    schedule_minute_utc: StrictInt = Field(default=0, ge=0, le=59)
    interval_hours: StrictInt = Field(
        default=SCHEDULE_DEFAULT_INTERVAL_HOURS,
        ge=SCHEDULE_MIN_INTERVAL_HOURS,
        le=SCHEDULE_MAX_INTERVAL_HOURS,
    )
    requested_checks: list[str] | None = None
    alert_min_severity: Literal[
        "critical", "high", "medium", "low", "informational"
    ] = "medium"
    notify_on_reappeared: bool = True


class ScanScheduleResponse(BaseModel):
    """Persisted daily UTC scan schedule configuration and execution status."""

    id: int
    site_id: int
    enabled: bool
    profile: str
    requested_checks: list[str]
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


class ScanScheduleListResponse(BaseModel):
    """Collection of persisted scan schedules."""

    schedules: list[ScanScheduleResponse]


class RegressionEventResponse(BaseModel):
    """Persisted regression or notable finding lifecycle alert event."""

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


class RegressionEventListResponse(BaseModel):
    """Collection of persisted regression events newest-first."""

    regressions: list[RegressionEventResponse]


class NotificationResponse(BaseModel):
    """Sanitized notification outbox item without secret credentials or raw evidence."""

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


class NotificationListResponse(BaseModel):
    """Collection of persisted outbox notifications."""

    notifications: list[NotificationResponse]


class EvaluateScanRegressionsResponse(BaseModel):
    """Summary of regression detection and daily alert deduplication for one scan."""

    scan_id: int
    evaluated: bool
    regressions: list[RegressionEventResponse]
    notifications_created: list[NotificationResponse]
    notifications_suppressed_count: int


class NotificationDispatchItemResponse(BaseModel):
    """Per-notification dispatch result."""

    notification: NotificationResponse
    outcome: str
    error_code: str | None
    error_message: str | None


class NotificationDispatchResponse(BaseModel):
    """Aggregate result of bounded outbox dispatch."""

    skipped_disabled: bool
    attempted_count: int
    sent_count: int
    retry_scheduled_count: int
    failed_count: int
    items: list[NotificationDispatchItemResponse]


class RunDueSchedulesRequest(BaseModel):
    """Optional parameters for triggering a bounded due-schedule execution cycle."""

    model_config = ConfigDict(extra="forbid")

    limit: StrictInt = Field(default=20, ge=1, le=100)
    dispatch_notifications: bool = True


class ScheduleRunItemResponse(BaseModel):
    """Isolated per-site outcome inside a scheduler run cycle."""

    schedule: ScanScheduleResponse
    status: str
    scan: ScanResponse | None
    evaluation: EvaluateScanRegressionsResponse | None
    error_code: str | None
    error_message: str | None


class ScheduleRunCycleResponse(BaseModel):
    """Summary of due schedule execution and optional outbox dispatch."""

    executed_at: datetime
    due_count: int
    completed_count: int
    partial_count: int
    failed_count: int
    blocked_count: int
    items: list[ScheduleRunItemResponse]
    dispatch: NotificationDispatchResponse | None


@dataclass
class _ScannerServices:
    engine: Engine
    site_repo: SiteRepository
    challenge_repo: OwnershipChallengeRepository
    verification_service: OwnershipVerificationService
    scan_repo: ScanRepository
    scan_service: ScanExecutionService
    batch_repo: ScanBatchRepository
    batch_service: BatchScanService
    schedule_repo: ScheduleRepository
    scheduler_service: MonitoringSchedulerService


class _RuntimeState:
    """Thread-safe holder enabling lazy initialization from WSPS_DATABASE_URL."""

    def __init__(
        self,
        *,
        database_url: str | None,
        policy: ScannerPolicyConfig,
        dns_config: DNSResolverConfig | None,
        transport_config: TransportConfig | None,
        txt_resolver: Callable[[str], Sequence[str]] | None,
        http_fetcher: Callable[..., SafeResponse] | None,
        scan_config: ScanExecutionConfig | None,
        batch_config: BatchExecutionConfig | None,
        check_runners: Mapping[str, CheckRunner] | None,
        tls_inspector: Callable[..., TLSEndpointInspection],
        smtp_config: SMTPNotificationConfig | None,
        smtp_sender: SMTPTransport | None,
        now_fn: Callable[[], datetime] | None,
    ) -> None:
        self._explicit_database_url = database_url
        self._policy = policy
        self._dns_config = dns_config
        self._transport_config = transport_config
        self._txt_resolver = txt_resolver
        self._http_fetcher = http_fetcher
        self._scan_config = scan_config
        self._batch_config = batch_config
        self._check_runners = check_runners
        self._tls_inspector = tls_inspector
        self._smtp_config = smtp_config
        self._smtp_sender = smtp_sender
        self._now_fn = now_fn
        self._lock = threading.Lock()
        self._services: _ScannerServices | None = None
        if database_url is not None:
            self._services = self._build_services(database_url)

    def _build_services(self, database_url: str) -> _ScannerServices:
        engine = create_sqlite_engine(database_url)
        init_db(engine)
        site_repo = SiteRepository(engine, self._policy)
        challenge_repo = OwnershipChallengeRepository(engine, self._policy)
        verification_service = OwnershipVerificationService(
            challenge_repo,
            site_repo=site_repo,
            dns_config=self._dns_config,
            transport_config=self._transport_config,
            txt_resolver=self._txt_resolver,
            http_fetcher=self._http_fetcher,
        )
        effective_scan_config = self._scan_config
        if effective_scan_config is None and self._transport_config is not None:
            effective_scan_config = ScanExecutionConfig(transport_config=self._transport_config)
        scan_repo = ScanRepository(engine, self._policy)
        scan_service = ScanExecutionService(
            scan_repo,
            policy=self._policy,
            config=effective_scan_config,
            runners=self._check_runners,
            tls_inspector=self._tls_inspector,
        )
        batch_repo = ScanBatchRepository(engine)
        batch_service = BatchScanService(
            batch_repo=batch_repo,
            scan_repo=scan_repo,
            scan_service=scan_service,
            config=self._batch_config,
        )
        schedule_repo = ScheduleRepository(engine)
        effective_smtp_config = (
            self._smtp_config
            if self._smtp_config is not None
            else SMTPNotificationConfig.from_env()
        )
        scheduler_service = MonitoringSchedulerService(
            schedule_repo=schedule_repo,
            site_repo=site_repo,
            scan_repo=scan_repo,
            scan_service=scan_service,
            smtp_config=effective_smtp_config,
            smtp_sender=self._smtp_sender,
        )
        return _ScannerServices(
            engine=engine,
            site_repo=site_repo,
            challenge_repo=challenge_repo,
            verification_service=verification_service,
            scan_repo=scan_repo,
            scan_service=scan_service,
            batch_repo=batch_repo,
            batch_service=batch_service,
            schedule_repo=schedule_repo,
            scheduler_service=scheduler_service,
        )

    def get_services(self) -> _ScannerServices:
        if self._services is not None:
            return self._services
        with self._lock:
            if self._services is not None:
                return self._services
            resolved_url = self._explicit_database_url or get_env(DATABASE_URL_ENV_VAR)
            if not resolved_url:
                raise HTTPException(
                    status_code=503,
                    detail={
                        "error_code": "service_unconfigured",
                        "detail": "Database URL is not configured.",
                    },
                )
            self._services = self._build_services(resolved_url)
            return self._services

    def current_now(self) -> datetime | None:
        return self._now_fn() if self._now_fn is not None else None


def _error_detail_for_code(error_code: str | None) -> str | None:
    if error_code is None:
        return None
    return _VERIFICATION_ERROR_DETAILS.get(
        error_code,
        "Ownership verification failed. Check the challenge instructions and try again.",
    )


def _site_to_response(site: SiteView) -> SiteResponse:
    return SiteResponse(
        id=site.id,
        name=site.name,
        normalized_origin=site.normalized_origin,
        target_path=site.target_path,
        scheme=site.scheme,
        hostname=site.hostname,
        port=site.port,
        is_local_lab=site.is_local_lab,
        verification_status=site.verification_status,
        verification_method=site.verification_method,
        verified_at=site.verified_at,
        is_active=site.is_active,
        deleted_at=site.deleted_at,
        created_at=site.created_at,
        updated_at=site.updated_at,
    )


def _challenge_to_response(challenge: OwnershipChallengeView) -> ChallengeResponse:
    return ChallengeResponse(
        id=challenge.id,
        site_id=challenge.site_id,
        method=challenge.method,
        status=challenge.status,
        target_origin_snapshot=challenge.target_origin_snapshot,
        expected_hostname_snapshot=challenge.expected_hostname_snapshot,
        expected_location=challenge.expected_location,
        attempt_count=challenge.attempt_count,
        max_attempts=challenge.max_attempts,
        last_error_code=challenge.last_error_code,
        last_error_detail=_error_detail_for_code(challenge.last_error_code),
        created_at=challenge.created_at,
        expires_at=challenge.expires_at,
        last_attempted_at=challenge.last_attempted_at,
        consumed_at=challenge.consumed_at,
    )


def _build_instructions(challenge: OwnershipChallengeView) -> ChallengeInstructionsResponse:
    if challenge.method == "dns_txt":
        return ChallengeInstructionsResponse(
            method="dns_txt",
            summary=(
                f"Create a DNS TXT record at {challenge.expected_location} whose value "
                "contains the exact raw_token."
            ),
            dns_record_type="TXT",
            dns_record_name=challenge.expected_location,
            expected_token_location_note=(
                f"Publish the exact token as a TXT record under "
                f"{DNS_TXT_RECORD_PREFIX}.{challenge.expected_hostname_snapshot}."
            ),
        )
    return ChallengeInstructionsResponse(
        method="file_token",
        summary=(
            f"Serve the exact raw_token over HTTPS with HTTP 200 and Content-Type text/plain "
            f"at {challenge.expected_location}."
        ),
        http_url=challenge.expected_location,
        http_content_type="text/plain",
        expected_token_location_note=(
            f"Host the exact token on a line by itself at {FILE_TOKEN_WELL_KNOWN_PATH} "
            "without HTTP redirects."
        ),
    )


def _issuance_to_response(issuance: ChallengeIssuance) -> ChallengeIssuanceResponse:
    return ChallengeIssuanceResponse(
        challenge=_challenge_to_response(issuance.challenge),
        raw_token=issuance.raw_token,
        instructions=_build_instructions(issuance.challenge),
    )


def _outcome_to_response(outcome: VerificationAttemptOutcome) -> VerificationAttemptResponse:
    return VerificationAttemptResponse(
        challenge=_challenge_to_response(outcome.challenge),
        site=_site_to_response(outcome.site),
        verified=outcome.verified,
        error_code=outcome.error_code,
        error_detail=_error_detail_for_code(outcome.error_code),
    )


def _check_result_to_response(check: CheckResultView) -> CheckResultResponse:
    return CheckResultResponse(
        id=check.id,
        site_id=check.site_id,
        scan_id=check.scan_id,
        check_id=check.check_id,
        status=check.status,
        is_complete=check.is_complete,
        target_origin=check.target_origin,
        assessed_controls=dict(check.assessed_controls),
        error_code=check.error_code,
        error_message=check.error_message,
        executed_at=check.executed_at,
    )


def _finding_summary_to_response(finding: FindingSummaryView) -> FindingSummaryResponse:
    return FindingSummaryResponse(
        id=finding.id,
        site_id=finding.site_id,
        fingerprint_key=finding.fingerprint_key,
        check_id=finding.check_id,
        rule_id=finding.rule_id,
        affected_resource=finding.affected_resource,
        lifecycle_state=finding.lifecycle_state,
        latest_severity=finding.latest_severity,
        latest_title=finding.latest_title,
        first_seen_scan_id=finding.first_seen_scan_id,
        last_seen_scan_id=finding.last_seen_scan_id,
        last_resolved_scan_id=finding.last_resolved_scan_id,
        occurrence_count=finding.occurrence_count,
        reappearance_count=finding.reappearance_count,
        first_seen_at=finding.first_seen_at,
        last_seen_at=finding.last_seen_at,
        last_resolved_at=finding.last_resolved_at,
        updated_at=finding.updated_at,
    )


def _finding_record_to_response(row: FindingRecord) -> FindingSummaryResponse:
    return FindingSummaryResponse(
        id=row.id,
        site_id=row.site_id,
        fingerprint_key=row.fingerprint_key,
        check_id=row.check_id,
        rule_id=row.rule_id,
        affected_resource=row.affected_resource,
        lifecycle_state=row.lifecycle_state,
        latest_severity=row.latest_severity,
        latest_title=row.latest_title,
        first_seen_scan_id=row.first_seen_scan_id,
        last_seen_scan_id=row.last_seen_scan_id,
        last_resolved_scan_id=row.last_resolved_scan_id,
        occurrence_count=row.occurrence_count,
        reappearance_count=row.reappearance_count,
        first_seen_at=row.first_seen_at,
        last_seen_at=row.last_seen_at,
        last_resolved_at=row.last_resolved_at,
        updated_at=row.updated_at,
    )


def _observation_to_response(obs: FindingObservationView) -> FindingObservationResponse:
    return FindingObservationResponse(
        id=obs.id,
        site_id=obs.site_id,
        scan_id=obs.scan_id,
        check_result_id=obs.check_result_id,
        finding_record_id=obs.finding_record_id,
        fingerprint_key=obs.fingerprint_key,
        check_id=obs.check_id,
        rule_id=obs.rule_id,
        title=obs.title,
        severity=obs.severity,
        condition=obs.condition,
        lifecycle_status=obs.lifecycle_status,
        affected_resource=obs.affected_resource,
        summary=obs.summary,
        evidence=dict(obs.evidence),
        remediation=dict(obs.remediation),
        is_vulnerability=obs.is_vulnerability,
        cvss_v4_vector=obs.cvss_v4_vector,
        cvss_v4_score=obs.cvss_v4_score,
        observed_at=obs.observed_at,
    )


def _lifecycle_event_to_response(
    event: FindingLifecycleEventView,
) -> FindingLifecycleEventResponse:
    return FindingLifecycleEventResponse(
        id=event.id,
        site_id=event.site_id,
        scan_id=event.scan_id,
        check_result_id=event.check_result_id,
        finding_record_id=event.finding_record_id,
        check_id=event.check_id,
        fingerprint_key=event.fingerprint_key,
        previous_state=event.previous_state,
        new_state=event.new_state,
        created_at=event.created_at,
    )


def _build_scan_coverage(
    scan: ScanView,
    checks: Sequence[CheckResultView],
) -> CoverageSummaryResponse:
    checks_by_id = {check.check_id: check for check in checks}
    incomplete_ids: list[str] = []
    failed_ids: list[str] = []
    skipped_ids: list[str] = []

    for check_id in scan.requested_checks:
        check = checks_by_id.get(check_id)
        if check is None:
            incomplete_ids.append(check_id)
        elif check.status == "error":
            failed_ids.append(check_id)
            incomplete_ids.append(check_id)
        elif check.status == "skipped":
            skipped_ids.append(check_id)
            incomplete_ids.append(check_id)
        elif not check.is_complete or check.status not in ("passed", "finding"):
            incomplete_ids.append(check_id)

    total_requested = len(scan.requested_checks)
    is_complete_coverage = (
        scan.status == "completed"
        and total_requested > 0
        and scan.completed_checks_count == total_requested
        and scan.failed_checks_count == 0
        and scan.skipped_checks_count == 0
        and scan.posture_score is not None
        and not incomplete_ids
    )
    return CoverageSummaryResponse(
        total_requested_checks=total_requested,
        completed_checks_count=scan.completed_checks_count,
        failed_checks_count=scan.failed_checks_count,
        skipped_checks_count=scan.skipped_checks_count,
        is_complete_coverage=is_complete_coverage,
        incomplete_check_ids=incomplete_ids,
        failed_check_ids=failed_ids,
        skipped_check_ids=skipped_ids,
    )


def _scan_to_response(
    scan: ScanView,
    checks: Sequence[CheckResultView],
    observations: Sequence[FindingObservationView],
) -> ScanResponse:
    coverage = _build_scan_coverage(scan, checks)
    effective_score = scan.posture_score if coverage.is_complete_coverage else None
    posture_status = label_for_score(effective_score).value
    if not coverage.is_complete_coverage:
        posture_status = PostureLabel.UNSCORED.value

    critical_fps = {
        obs.fingerprint_key
        for obs in observations
        if obs.severity == "critical"
    }
    return ScanResponse(
        id=scan.id,
        site_id=scan.site_id,
        trigger_source=scan.trigger_source,
        status=scan.status,
        abort_reason=scan.abort_reason,
        site_name_snapshot=scan.site_name_snapshot,
        target_origin_snapshot=scan.target_origin_snapshot,
        target_path_snapshot=scan.target_path_snapshot,
        target_url_snapshot=scan.target_url_snapshot,
        is_local_lab_snapshot=scan.is_local_lab_snapshot,
        verification_status_snapshot=scan.verification_status_snapshot,
        requested_checks=list(scan.requested_checks),
        completed_checks_count=scan.completed_checks_count,
        failed_checks_count=scan.failed_checks_count,
        skipped_checks_count=scan.skipped_checks_count,
        posture_score=effective_score,
        posture_status=posture_status,
        is_complete_coverage=coverage.is_complete_coverage,
        critical_finding_count=len(critical_fps),
        has_critical_findings=bool(critical_fps),
        coverage=coverage,
        error_code=scan.error_code,
        error_message=scan.error_message,
        queued_at=scan.queued_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
    )


def _batch_to_response(batch: ScanBatchView) -> BatchSummaryResponse:
    return BatchSummaryResponse(
        id=batch.id,
        trigger_source=batch.trigger_source,
        profile=batch.profile,
        status=batch.status,
        requested_checks=list(batch.requested_checks),
        max_workers=batch.max_workers,
        total_sites_count=batch.total_sites_count,
        completed_sites_count=batch.completed_sites_count,
        partial_sites_count=batch.partial_sites_count,
        failed_sites_count=batch.failed_sites_count,
        blocked_sites_count=batch.blocked_sites_count,
        created_at=batch.created_at,
        started_at=batch.started_at,
        finished_at=batch.finished_at,
    )


def _batch_outcome_to_response(
    outcome: BatchScanOutcome,
    scan_repo: ScanRepository,
) -> BatchDetailResponse:
    items: list[BatchItemResponse] = []
    for item_outcome in outcome.items:
        item = item_outcome.item
        scan_payload: ScanResponse | None = None
        if item_outcome.scan is not None:
            checks = scan_repo.list_check_results(item_outcome.scan.id)
            observations = scan_repo.list_observations_for_scan(item_outcome.scan.id)
            scan_payload = _scan_to_response(item_outcome.scan, checks, observations)
        items.append(
            BatchItemResponse(
                id=item.id,
                batch_id=item.batch_id,
                position=item.position,
                site_id=item.site_id,
                scan_id=item.scan_id,
                status=item.status,
                error_code=item.error_code,
                error_message=item.error_message,
                started_at=item.started_at,
                finished_at=item.finished_at,
                scan=scan_payload,
            )
        )
    return BatchDetailResponse(
        batch=_batch_to_response(outcome.batch),
        items=items,
    )


def _has_proxy_forwarding_headers(request: Request) -> bool:
    for header_name in request.headers.keys():
        lowered = header_name.lower()
        if lowered in _PROXY_FORWARDING_HEADERS or lowered.startswith("x-forwarded-"):
            return True
    return False


def _is_valid_port_text(port_text: str) -> bool:
    if not port_text or len(port_text) > 5:
        return False
    if not port_text.isascii() or not port_text.isdigit():
        return False
    if len(port_text) > 1 and port_text.startswith("0"):
        return False
    return 1 <= int(port_text) <= 65535


def _is_allowed_local_host_header(request: Request) -> bool:
    """Validate a single unambiguous HTTP Host header against explicit local hosts."""
    host_headers = request.headers.getlist("host")
    if len(host_headers) != 1:
        return False
    raw_host = host_headers[0]
    if not raw_host or not raw_host.isascii():
        return False
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_host):
        return False
    if any(ch in raw_host for ch in (",", "@", "/", "\\", "?", "#", "%")):
        return False

    if raw_host.startswith("["):
        close_idx = raw_host.find("]")
        if close_idx == -1 or "[" in raw_host[1:] or "]" in raw_host[close_idx + 1 :]:
            return False
        ipv6_host = raw_host[1:close_idx]
        if ipv6_host != "::1":
            return False
        suffix = raw_host[close_idx + 1 :]
        if not suffix:
            return True
        if not suffix.startswith(":"):
            return False
        return _is_valid_port_text(suffix[1:])

    if "[" in raw_host or "]" in raw_host:
        return False

    colon_count = raw_host.count(":")
    if colon_count == 0:
        hostname = raw_host.lower()
    elif colon_count == 1:
        hostname_part, port_part = raw_host.split(":", 1)
        if not _is_valid_port_text(port_part):
            return False
        hostname = hostname_part.lower()
    else:
        return False

    return hostname in _ALLOWED_LOCAL_HOSTNAMES


def _is_loopback_client(request: Request) -> bool:
    if request.client is None or not request.client.host:
        return False
    host = request.client.host.strip().strip("[]").lower()
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return False
    return ip.is_loopback


def _require_local_operator(request: Request) -> None:
    """Enforce direct-loopback peer and local Host header checks until operator auth is added."""
    if (
        _has_proxy_forwarding_headers(request)
        or not _is_loopback_client(request)
        or not _is_allowed_local_host_header(request)
    ):
        raise HTTPException(
            status_code=403,
            detail={
                "error_code": "local_operator_required",
                "detail": (
                    "Administrative scanner API access is restricted to direct loopback "
                    "connections with an explicit local Host header."
                ),
            },
        )


def _http_error(status_code: int, error_code: str, detail: str) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"error_code": error_code, "detail": detail},
    )


def _schedule_to_response(schedule: ScanScheduleView) -> ScanScheduleResponse:
    return ScanScheduleResponse(
        id=schedule.id,
        site_id=schedule.site_id,
        enabled=schedule.enabled,
        profile=schedule.profile,
        requested_checks=list(schedule.requested_checks),
        schedule_hour_utc=schedule.schedule_hour_utc,
        schedule_minute_utc=schedule.schedule_minute_utc,
        interval_hours=schedule.interval_hours,
        alert_min_severity=schedule.alert_min_severity,
        notify_on_reappeared=schedule.notify_on_reappeared,
        next_run_at=schedule.next_run_at,
        last_run_at=schedule.last_run_at,
        last_scan_id=schedule.last_scan_id,
        last_run_status=schedule.last_run_status,
        last_error_code=schedule.last_error_code,
        last_error_message=schedule.last_error_message,
        created_at=schedule.created_at,
        updated_at=schedule.updated_at,
    )


def _regression_to_response(event: RegressionEventView) -> RegressionEventResponse:
    return RegressionEventResponse(
        id=event.id,
        site_id=event.site_id,
        scan_id=event.scan_id,
        schedule_id=event.schedule_id,
        finding_record_id=event.finding_record_id,
        lifecycle_event_id=event.lifecycle_event_id,
        notification_id=event.notification_id,
        check_id=event.check_id,
        fingerprint_key=event.fingerprint_key,
        event_type=event.event_type,
        severity=event.severity,
        title=event.title,
        affected_resource=event.affected_resource,
        reporting_day_utc=event.reporting_day_utc,
        dedup_key=event.dedup_key,
        dedup_suppressed=event.dedup_suppressed,
        created_at=event.created_at,
    )


def _notification_to_response(notif: NotificationView) -> NotificationResponse:
    return NotificationResponse(
        id=notif.id,
        dedup_key=notif.dedup_key,
        reporting_day_utc=notif.reporting_day_utc,
        site_id=notif.site_id,
        scan_id=notif.scan_id,
        channel=notif.channel,
        recipient=notif.recipient,
        subject=notif.subject,
        body_text=notif.body_text,
        status=notif.status,
        attempt_count=notif.attempt_count,
        max_attempts=notif.max_attempts,
        next_attempt_at=notif.next_attempt_at,
        sent_at=notif.sent_at,
        last_error_code=notif.last_error_code,
        last_error_message=notif.last_error_message,
        created_at=notif.created_at,
        updated_at=notif.updated_at,
    )


def _evaluation_to_response(
    evaluation: RegressionEvaluationOutcome,
) -> EvaluateScanRegressionsResponse:
    return EvaluateScanRegressionsResponse(
        scan_id=evaluation.scan_id,
        evaluated=evaluation.evaluated,
        regressions=[_regression_to_response(item) for item in evaluation.regressions],
        notifications_created=[
            _notification_to_response(item)
            for item in evaluation.notifications_created
        ],
        notifications_suppressed_count=evaluation.notifications_suppressed_count,
    )


def _dispatch_to_response(
    dispatch: NotificationDispatchOutcome,
) -> NotificationDispatchResponse:
    return NotificationDispatchResponse(
        skipped_disabled=dispatch.skipped_disabled,
        attempted_count=dispatch.attempted_count,
        sent_count=dispatch.sent_count,
        retry_scheduled_count=dispatch.retry_scheduled_count,
        failed_count=dispatch.failed_count,
        items=[
            NotificationDispatchItemResponse(
                notification=_notification_to_response(item.notification),
                outcome=item.outcome,
                error_code=item.error_code,
                error_message=item.error_message,
            )
            for item in dispatch.items
        ],
    )


def _cycle_outcome_to_response(
    cycle: ScheduleRunCycleOutcome,
    scan_repo: ScanRepository,
) -> ScheduleRunCycleResponse:
    response_items: list[ScheduleRunItemResponse] = []
    for item in cycle.items:
        scan_resp: ScanResponse | None = None
        if item.scan is not None:
            checks = scan_repo.list_check_results(item.scan.id)
            observations = scan_repo.list_observations_for_scan(item.scan.id)
            scan_resp = _scan_to_response(item.scan, checks, observations)
        response_items.append(
            ScheduleRunItemResponse(
                schedule=_schedule_to_response(item.schedule),
                status=item.status,
                scan=scan_resp,
                evaluation=(
                    _evaluation_to_response(item.evaluation)
                    if item.evaluation is not None
                    else None
                ),
                error_code=item.error_code,
                error_message=item.error_message,
            )
        )
    return ScheduleRunCycleResponse(
        executed_at=cycle.executed_at,
        due_count=cycle.due_count,
        completed_count=cycle.completed_count,
        partial_count=cycle.partial_count,
        failed_count=cycle.failed_count,
        blocked_count=cycle.blocked_count,
        items=response_items,
        dispatch=(
            _dispatch_to_response(cycle.dispatch)
            if cycle.dispatch is not None
            else None
        ),
    )


def _map_api_exception(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    if isinstance(exc, EntityNotFoundError):
        return _http_error(404, "not_found", "Requested resource was not found.")
    if isinstance(exc, AuthorizationPolicyError):
        return _http_error(403, "policy_forbidden", str(exc))
    if isinstance(exc, (UnsupportedScanProfileError, ScanOrchestrationError)):
        return _http_error(422, "scan_configuration_error", str(exc))
    if isinstance(exc, InvalidStateTransitionError):
        lowered = str(exc).lower()
        if "rate limit" in lowered:
            return _http_error(
                429,
                "verification_rate_limited",
                "Challenge issuance rate limit exceeded for this site. Wait before issuing another challenge.",
            )
        if "https://" in lowered or "domain hostname" in lowered or "unsupported challenge method" in lowered:
            return _http_error(422, "unsupported_challenge_method", str(exc))
        if (
            "requested_checks" in lowered
            or "trigger_source" in lowered
            or "lifecycle_state" in lowered
            or "duplicate site_id" in lowered
        ):
            return _http_error(422, "validation_error", str(exc))
        return _http_error(409, "invalid_state", str(exc))
    if isinstance(exc, (PersistenceValidationError, TargetValidationError, ValueError)):
        return _http_error(422, "validation_error", str(exc))
    if isinstance(exc, RepositoryError):
        return _http_error(409, "conflict", str(exc))
    if isinstance(exc, SQLAlchemyError):
        return _http_error(503, "storage_unavailable", "Database storage operation failed.")
    return _http_error(500, "internal_error", "Unexpected server error.")


def create_app(
    *,
    database_url: str | None = None,
    policy: ScannerPolicyConfig | None = None,
    dns_config: DNSResolverConfig | None = None,
    transport_config: TransportConfig | None = None,
    txt_resolver: Callable[[str], Sequence[str]] | None = None,
    http_fetcher: Callable[..., SafeResponse] | None = None,
    scan_config: ScanExecutionConfig | None = None,
    batch_config: BatchExecutionConfig | None = None,
    check_runners: Mapping[str, CheckRunner] | None = None,
    tls_inspector: Callable[..., TLSEndpointInspection] = inspect_tls_endpoint,
    smtp_config: SMTPNotificationConfig | None = None,
    smtp_sender: SMTPTransport | None = None,
    now_fn: Callable[[], datetime] | None = None,
) -> FastAPI:
    """Create the configured FastAPI application for local operator posture management."""
    effective_policy = policy if policy is not None else ScannerPolicyConfig(
        trusted_local_lab_origins=tuple(
            item.strip()
            for item in get_env("WSPS_TRUSTED_LOCAL_LAB_ORIGINS", "").split(",")
            if item.strip()
        )
    )
    runtime = _RuntimeState(
        database_url=database_url,
        policy=effective_policy,
        dns_config=dns_config,
        transport_config=transport_config,
        txt_resolver=txt_resolver,
        http_fetcher=http_fetcher,
        scan_config=scan_config,
        batch_config=batch_config,
        check_runners=check_runners,
        tls_inspector=tls_inspector,
        smtp_config=smtp_config,
        smtp_sender=smtp_sender,
        now_fn=now_fn,
    )

    fastapi_app = FastAPI(
        title=APP_TITLE,
        version=__version__,
    )
    fastapi_app.state.scanner_runtime = runtime

    class _DashboardStaticFiles(StaticFiles):
        """Serve packaged dashboard assets with local-operator guard and security headers."""

        async def get_response(self, path: str, scope: Any) -> Response:
            _require_local_operator(Request(scope))
            response = await super().get_response(path, scope)
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "DENY")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault("Cache-Control", "no-cache")
            if path.lower().endswith(".html"):
                response.headers.setdefault("Content-Security-Policy", _DASHBOARD_CSP)
            return response

    if _DASHBOARD_DIR.is_dir():
        fastapi_app.mount(
            "/static",
            _DashboardStaticFiles(directory=str(_DASHBOARD_DIR)),
            name="dashboard-static",
        )

    @fastapi_app.get(
        "/",
        response_class=Response,
        include_in_schema=False,
        dependencies=[Depends(_require_local_operator)],
    )
    def read_dashboard_index() -> Response:
        """Serve the local dashboard HTML foundation shell with strict CSP headers."""
        if not _DASHBOARD_INDEX_PATH.is_file():
            raise HTTPException(
                status_code=503,
                detail={
                    "error_code": "dashboard_unavailable",
                    "detail": "Dashboard entry point asset is not installed.",
                },
            )
        return Response(
            content=_DASHBOARD_INDEX_PATH.read_text(encoding="utf-8"),
            media_type="text/html; charset=utf-8",
            headers={
                "Content-Security-Policy": _DASHBOARD_CSP,
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
            },
        )

    @fastapi_app.get(
        "/favicon.ico",
        response_class=Response,
        include_in_schema=False,
        dependencies=[Depends(_require_local_operator)],
    )
    def read_dashboard_favicon() -> Response:
        """Serve the local dashboard favicon with strict local-operator security headers."""
        return Response(
            content=_DASHBOARD_FAVICON_ICO,
            media_type="image/x-icon",
            headers={
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
                "Referrer-Policy": "no-referrer",
                "Cache-Control": "no-store",
            },
        )

    @fastapi_app.get("/health", response_model=HealthResponse, tags=["health"])
    def read_health() -> HealthResponse:
        """Return service health metadata to confirm the backend is reachable."""
        return HealthResponse(
            status="ok",
            service=APP_TITLE,
            version=__version__,
        )

    api_router = APIRouter(
        prefix="/api",
        dependencies=[Depends(_require_local_operator)],
    )

    def get_services() -> _ScannerServices:
        return runtime.get_services()

    @api_router.post(
        "/sites",
        response_model=SiteResponse,
        status_code=201,
        tags=["sites"],
    )
    def register_site(
        payload: RegisterSiteRequest,
        services: _ScannerServices = Depends(get_services),
    ) -> SiteResponse:
        """Register an external target site or explicitly authorized local-lab site."""
        try:
            site = services.site_repo.register_site(
                name=payload.name,
                target_url=payload.target_url,
                request_local_lab=payload.request_local_lab,
                now=runtime.current_now(),
            )
            return _site_to_response(site)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites",
        response_model=SiteListResponse,
        tags=["sites"],
    )
    def list_sites(
        include_inactive: bool = False,
        services: _ScannerServices = Depends(get_services),
    ) -> SiteListResponse:
        """List registered sites."""
        try:
            sites = services.site_repo.list_sites(include_inactive=include_inactive)
            return SiteListResponse(sites=[_site_to_response(site) for site in sites])
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites/{site_id}",
        response_model=SiteResponse,
        tags=["sites"],
    )
    def get_site(
        site_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> SiteResponse:
        """Return a single registered site by ID."""
        try:
            site = services.site_repo.get_site(site_id)
            return _site_to_response(site)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.delete(
        "/sites/{site_id}",
        response_model=SiteResponse,
        tags=["sites"],
    )
    def soft_delete_site(
        site_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> SiteResponse:
        """Soft-delete a registered site while preserving historical scans and findings."""
        try:
            site = services.site_repo.soft_delete_site(site_id, now=runtime.current_now())
            return _site_to_response(site)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/sites/{site_id}/reactivate",
        response_model=SiteResponse,
        tags=["sites"],
    )
    def reactivate_site(
        site_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> SiteResponse:
        """Reactivate a soft-deleted site, resetting ownership verification for external sites."""
        try:
            site = services.site_repo.reactivate_site(site_id, now=runtime.current_now())
            return _site_to_response(site)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/sites/{site_id}/scans",
        response_model=ScanExecutionResponse,
        status_code=201,
        tags=["scans"],
    )
    def trigger_site_scan(
        site_id: int,
        payload: TriggerScanRequest | None = None,
        services: _ScannerServices = Depends(get_services),
    ) -> ScanExecutionResponse:
        """Execute an authorized sequential scan using ScanExecutionService."""
        request_payload = TriggerScanRequest() if payload is None else payload
        try:
            try:
                scan_profile = ScanProfile(request_payload.profile)
            except ValueError as exc:
                raise UnsupportedScanProfileError(
                    f"Unsupported scan profile: {request_payload.profile!r}."
                ) from exc

            current_now = runtime.current_now()
            if current_now is None:
                outcome = services.scan_service.trigger_and_run_scan(
                    site_id=site_id,
                    profile=scan_profile,
                    requested_checks=request_payload.requested_checks,
                    trigger_source="manual",
                    supersede_pending=request_payload.supersede_pending,
                )
            else:
                resolved_checks = services.scan_service.resolve_checks_for_profile(
                    scan_profile,
                    requested_checks=request_payload.requested_checks,
                )
                queued = services.scan_repo.enqueue_scan(
                    site_id=site_id,
                    requested_checks=resolved_checks,
                    trigger_source="manual",
                    supersede_pending=request_payload.supersede_pending,
                    now=current_now,
                )
                outcome = services.scan_service.run_queued_scan(
                    queued.id,
                    now=current_now,
                )

            checks = services.scan_repo.list_check_results(outcome.scan.id)
            observations = services.scan_repo.list_observations_for_scan(outcome.scan.id)
            if outcome.scan.status in ("completed", "partial"):
                services.scheduler_service.evaluate_scan_regressions(
                    outcome.scan.id,
                    now=current_now,
                )
                services.scheduler_service.dispatch_pending_notifications(now=current_now)
            return ScanExecutionResponse(
                scan=_scan_to_response(outcome.scan, checks, observations),
                checks=[_check_result_to_response(ch) for ch in checks],
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites/{site_id}/scans",
        response_model=ScanListResponse,
        tags=["scans"],
    )
    def list_site_scans(
        site_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> ScanListResponse:
        """Return historical scans for a site ordered newest-first."""
        try:
            services.site_repo.get_site(site_id)
            scans = services.scan_repo.list_scans_for_site(site_id)
            items = [
                _scan_to_response(
                    scan,
                    services.scan_repo.list_check_results(scan.id),
                    services.scan_repo.list_observations_for_scan(scan.id),
                )
                for scan in scans
            ]
            return ScanListResponse(scans=items)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/scans/{scan_id}",
        response_model=ScanResponse,
        tags=["scans"],
    )
    def get_scan(
        scan_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> ScanResponse:
        """Return one scan summary with check coverage and Unscored status handling."""
        try:
            scan = services.scan_repo.get_scan(scan_id)
            checks = services.scan_repo.list_check_results(scan_id)
            observations = services.scan_repo.list_observations_for_scan(scan_id)
            return _scan_to_response(scan, checks, observations)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/scans/{scan_id}/checks",
        response_model=CheckResultListResponse,
        tags=["scans"],
    )
    def list_scan_checks(
        scan_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> CheckResultListResponse:
        """Return persisted check results and explicit coverage indicators for a scan."""
        try:
            scan = services.scan_repo.get_scan(scan_id)
            checks = services.scan_repo.list_check_results(scan_id)
            observations = services.scan_repo.list_observations_for_scan(scan_id)
            scan_payload = _scan_to_response(scan, checks, observations)
            return CheckResultListResponse(
                scan_id=scan_payload.id,
                status=scan_payload.status,
                posture_score=scan_payload.posture_score,
                posture_status=scan_payload.posture_status,
                coverage=scan_payload.coverage,
                checks=[_check_result_to_response(ch) for ch in checks],
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/scans/{scan_id}/report",
        response_class=Response,
        tags=["reports"],
    )
    def get_printable_scan_report(
        scan_id: int = FastAPIPath(..., ge=1),
        services: _ScannerServices = Depends(get_services),
    ) -> Response:
        """Render a printable, client-ready HTML security posture report for one scan."""
        try:
            scan = services.scan_repo.get_scan(scan_id)
            if scan.status not in TERMINAL_SCAN_STATUSES:
                raise InvalidStateTransitionError(
                    f"Scan {scan_id} is currently {scan.status!r} and must reach a terminal "
                    "status before generating a report."
                )
            checks = services.scan_repo.list_check_results(scan_id)
            observations = services.scan_repo.list_observations_for_scan(scan_id)
            lifecycle_events = services.scan_repo.list_lifecycle_events_for_scan(scan_id)
            regression_events = services.scheduler_service.list_regressions(
                scan_id=scan_id,
                limit=200,
            )
            site_scans = services.scan_repo.list_scans_for_site(scan.site_id)
            report_data = build_printable_report_data(
                scan=scan,
                checks=checks,
                observations=observations,
                lifecycle_events=lifecycle_events,
                regression_events=regression_events,
                site_scans=site_scans,
                generated_at=runtime.current_now(),
            )
            html_doc = render_printable_scan_report_html(report_data)
            return Response(
                content=html_doc,
                media_type="text/html; charset=utf-8",
                headers={
                    "Content-Security-Policy": (
                        "default-src 'none'; style-src 'unsafe-inline'; "
                        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
                    ),
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store",
                },
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/scans/{scan_id}/observations",
        response_model=FindingObservationListResponse,
        tags=["findings"],
    )
    def list_scan_observations(
        scan_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> FindingObservationListResponse:
        """Return persisted finding observations for a scan."""
        try:
            services.scan_repo.get_scan(scan_id)
            observations = services.scan_repo.list_observations_for_scan(scan_id)
            return FindingObservationListResponse(
                observations=[_observation_to_response(obs) for obs in observations]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/scans/{scan_id}/lifecycle-events",
        response_model=FindingLifecycleEventListResponse,
        tags=["findings"],
    )
    def list_scan_lifecycle_events(
        scan_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> FindingLifecycleEventListResponse:
        """Return finding lifecycle transitions recorded during a scan."""
        try:
            services.scan_repo.get_scan(scan_id)
            events = services.scan_repo.list_lifecycle_events_for_scan(scan_id)
            return FindingLifecycleEventListResponse(
                events=[_lifecycle_event_to_response(event) for event in events]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites/{site_id}/findings",
        response_model=FindingListResponse,
        tags=["findings"],
    )
    def list_site_findings(
        site_id: int,
        lifecycle_state: str | None = None,
        severity: str | None = None,
        services: _ScannerServices = Depends(get_services),
    ) -> FindingListResponse:
        """Return canonical per-site finding summaries with optional state and severity filters."""
        if lifecycle_state is not None and lifecycle_state not in LIFECYCLE_STATES:
            raise _http_error(
                422,
                "validation_error",
                f"Unsupported lifecycle_state filter: {lifecycle_state!r}.",
            )
        if severity is not None and severity not in SEVERITY_VALUES:
            raise _http_error(
                422,
                "validation_error",
                f"Unsupported severity filter: {severity!r}.",
            )
        try:
            services.site_repo.get_site(site_id)
            findings = services.scan_repo.list_findings_for_site(
                site_id,
                lifecycle_state=lifecycle_state,
            )
            if severity is not None:
                findings = [item for item in findings if item.latest_severity == severity]
            return FindingListResponse(
                findings=[_finding_summary_to_response(item) for item in findings]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/findings/{finding_id}/events",
        response_model=FindingDetailEventsResponse,
        tags=["findings"],
    )
    def list_finding_lifecycle_history(
        finding_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> FindingDetailEventsResponse:
        """Return a finding anchor and its complete lifecycle transition history."""
        try:
            def _load_finding(session) -> FindingSummaryResponse:
                row = session.get(FindingRecord, finding_id)
                if row is None:
                    raise EntityNotFoundError(f"Finding {finding_id} does not exist.")
                return _finding_record_to_response(row)

            finding = run_read_tx(services.engine, _load_finding)
            events = services.scan_repo.list_lifecycle_events_for_finding(finding_id)
            return FindingDetailEventsResponse(
                finding=finding,
                events=[_lifecycle_event_to_response(event) for event in events],
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/sites/{site_id}/verification/challenges",
        response_model=ChallengeIssuanceResponse,
        status_code=201,
        tags=["ownership-verification"],
    )
    def issue_verification_challenge(
        site_id: int,
        payload: IssueChallengeRequest,
        response: Response,
        services: _ScannerServices = Depends(get_services),
    ) -> ChallengeIssuanceResponse:
        """Issue an ownership challenge for an external site and return raw_token once."""
        if payload.method not in CHALLENGE_METHODS:
            raise _http_error(422, "unsupported_challenge_method", "Unsupported challenge method.")
        try:
            issuance = services.verification_service.issue_challenge(
                site_id,
                method=payload.method,
                ttl_seconds=payload.ttl_seconds,
                max_attempts=payload.max_attempts,
                max_challenges_per_window=DEFAULT_MAX_CHALLENGES_PER_WINDOW,
                window_seconds=DEFAULT_WINDOW_SECONDS,
                now=runtime.current_now(),
            )
            response.headers["Cache-Control"] = "no-store"
            return _issuance_to_response(issuance)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites/{site_id}/verification/challenges",
        response_model=ChallengeListResponse,
        tags=["ownership-verification"],
    )
    def list_site_challenges(
        site_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> ChallengeListResponse:
        """List sanitized ownership challenges for a site without returning secret tokens."""
        try:
            services.site_repo.get_site(site_id)
            challenges = services.verification_service.list_challenges_for_site(site_id)
            return ChallengeListResponse(
                challenges=[_challenge_to_response(ch) for ch in challenges]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/verification/challenges/{challenge_id}",
        response_model=ChallengeResponse,
        tags=["ownership-verification"],
    )
    def get_challenge(
        challenge_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> ChallengeResponse:
        """Return sanitized status details for one ownership challenge."""
        try:
            challenge = services.verification_service.get_challenge(challenge_id)
            return _challenge_to_response(challenge)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/verification/challenges/{challenge_id}/verify",
        response_model=VerificationAttemptResponse,
        tags=["ownership-verification"],
    )
    def verify_challenge(
        challenge_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> VerificationAttemptResponse:
        """Execute DNS TXT or HTTPS well-known verification for a pending challenge."""
        try:
            outcome = services.verification_service.verify_challenge(
                challenge_id,
                now=runtime.current_now(),
            )
            return _outcome_to_response(outcome)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/batches",
        response_model=BatchDetailResponse,
        status_code=201,
        tags=["batches"],
    )
    def create_batch_scan(
        payload: CreateBatchScanRequest,
        services: _ScannerServices = Depends(get_services),
    ) -> BatchDetailResponse:
        """Create and execute a bounded, failure-isolated scan batch across sites."""
        try:
            try:
                scan_profile = ScanProfile(payload.profile)
            except ValueError as exc:
                raise UnsupportedScanProfileError(
                    f"Unsupported scan profile: {payload.profile!r}."
                ) from exc

            batch_now = runtime.current_now()
            outcome = services.batch_service.run_batch(
                site_ids=payload.site_ids,
                profile=scan_profile,
                requested_checks=payload.requested_checks,
                trigger_source="manual",
                supersede_pending=payload.supersede_pending,
                max_workers=payload.max_workers,
                now=batch_now,
            )
            evaluated_any = False
            for item in outcome.items:
                if item.scan is not None and item.scan.status in ("completed", "partial"):
                    services.scheduler_service.evaluate_scan_regressions(
                        item.scan.id,
                        now=batch_now,
                    )
                    evaluated_any = True
            if evaluated_any:
                services.scheduler_service.dispatch_pending_notifications(now=batch_now)
            return _batch_outcome_to_response(outcome, services.scan_repo)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/batches",
        response_model=BatchListResponse,
        tags=["batches"],
    )
    def list_batches(
        limit: int = Query(default=50, ge=1, le=200),
        services: _ScannerServices = Depends(get_services),
    ) -> BatchListResponse:
        """List persisted scan batches newest-first."""
        try:
            batches = services.batch_service.list_batches(limit=limit)
            return BatchListResponse(
                batches=[_batch_to_response(batch) for batch in batches]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/batches/{batch_id}",
        response_model=BatchDetailResponse,
        tags=["batches"],
    )
    def get_batch(
        batch_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> BatchDetailResponse:
        """Return parent batch summary and ordered per-site scan outcomes."""
        try:
            outcome = services.batch_service.get_batch(batch_id)
            return _batch_outcome_to_response(outcome, services.scan_repo)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.put(
        "/sites/{site_id}/schedule",
        response_model=ScanScheduleResponse,
        tags=["schedules"],
    )
    def configure_site_schedule(
        site_id: int,
        payload: ConfigureScheduleRequest,
        services: _ScannerServices = Depends(get_services),
    ) -> ScanScheduleResponse:
        """Create or update a site's persisted daily UTC scan schedule."""
        try:
            schedule = services.scheduler_service.configure_site_schedule(
                site_id=site_id,
                enabled=payload.enabled,
                requested_checks=payload.requested_checks,
                schedule_hour_utc=payload.schedule_hour_utc,
                schedule_minute_utc=payload.schedule_minute_utc,
                interval_hours=payload.interval_hours,
                alert_min_severity=payload.alert_min_severity,
                notify_on_reappeared=payload.notify_on_reappeared,
                now=runtime.current_now(),
            )
            return _schedule_to_response(schedule)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites/{site_id}/schedule",
        response_model=ScanScheduleResponse,
        tags=["schedules"],
    )
    def get_site_schedule(
        site_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> ScanScheduleResponse:
        """Return the persisted scan schedule configured for one site."""
        try:
            schedule = services.scheduler_service.get_site_schedule(site_id)
            return _schedule_to_response(schedule)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/schedules",
        response_model=ScanScheduleListResponse,
        tags=["schedules"],
    )
    def list_schedules(
        enabled_only: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=200),
        services: _ScannerServices = Depends(get_services),
    ) -> ScanScheduleListResponse:
        """List persisted site schedules ordered by next due UTC timestamp."""
        try:
            schedules = services.scheduler_service.list_schedules(
                enabled_only=enabled_only,
                limit=limit,
            )
            return ScanScheduleListResponse(
                schedules=[_schedule_to_response(item) for item in schedules]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/schedules/run-due",
        response_model=ScheduleRunCycleResponse,
        tags=["schedules"],
    )
    def run_due_schedules(
        payload: RunDueSchedulesRequest | None = None,
        services: _ScannerServices = Depends(get_services),
    ) -> ScheduleRunCycleResponse:
        """Execute due daily schedules safely and optionally dispatch outbox alerts."""
        try:
            effective = payload if payload is not None else RunDueSchedulesRequest()
            cycle = services.scheduler_service.run_due_schedules(
                now=runtime.current_now(),
                limit=effective.limit,
                dispatch_notifications=effective.dispatch_notifications,
            )
            return _cycle_outcome_to_response(cycle, services.scan_repo)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/scans/{scan_id}/evaluate-regressions",
        response_model=EvaluateScanRegressionsResponse,
        tags=["regressions"],
    )
    def evaluate_scan_regressions(
        scan_id: int,
        services: _ScannerServices = Depends(get_services),
    ) -> EvaluateScanRegressionsResponse:
        """Evaluate regression events and deduplicated alerts for one completed/partial scan."""
        try:
            evaluation = services.scheduler_service.evaluate_scan_regressions(
                scan_id,
                now=runtime.current_now(),
            )
            return _evaluation_to_response(evaluation)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/regressions",
        response_model=RegressionEventListResponse,
        tags=["regressions"],
    )
    def list_regressions(
        site_id: int | None = Query(default=None, ge=1),
        scan_id: int | None = Query(default=None, ge=1),
        limit: int = Query(default=100, ge=1, le=200),
        services: _ScannerServices = Depends(get_services),
    ) -> RegressionEventListResponse:
        """List persisted regression events newest-first."""
        try:
            events = services.scheduler_service.list_regressions(
                site_id=site_id,
                scan_id=scan_id,
                limit=limit,
            )
            return RegressionEventListResponse(
                regressions=[_regression_to_response(item) for item in events]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/sites/{site_id}/regressions",
        response_model=RegressionEventListResponse,
        tags=["regressions"],
    )
    def list_site_regressions(
        site_id: int,
        limit: int = Query(default=100, ge=1, le=200),
        services: _ScannerServices = Depends(get_services),
    ) -> RegressionEventListResponse:
        """List persisted regression events for a single registered site."""
        try:
            services.site_repo.get_site(site_id)
            events = services.scheduler_service.list_regressions(
                site_id=site_id,
                limit=limit,
            )
            return RegressionEventListResponse(
                regressions=[_regression_to_response(item) for item in events]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.get(
        "/notifications",
        response_model=NotificationListResponse,
        tags=["notifications"],
    )
    def list_notifications(
        site_id: int | None = Query(default=None, ge=1),
        status: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=200),
        services: _ScannerServices = Depends(get_services),
    ) -> NotificationListResponse:
        """List persisted outbox notifications newest-first."""
        try:
            if status is not None and status not in NOTIFICATION_STATUSES:
                raise ValueError(f"Unsupported notification status filter: {status!r}.")
            notifications = services.scheduler_service.list_notifications(
                site_id=site_id,
                status=status,
                limit=limit,
            )
            return NotificationListResponse(
                notifications=[_notification_to_response(item) for item in notifications]
            )
        except Exception as exc:
            raise _map_api_exception(exc) from None

    @api_router.post(
        "/notifications/dispatch",
        response_model=NotificationDispatchResponse,
        tags=["notifications"],
    )
    def dispatch_notifications(
        limit: int = Query(default=20, ge=1, le=100),
        services: _ScannerServices = Depends(get_services),
    ) -> NotificationDispatchResponse:
        """Dispatch due pending outbox notifications through configured local SMTP transport."""
        try:
            outcome = services.scheduler_service.dispatch_pending_notifications(
                now=runtime.current_now(),
                limit=limit,
            )
            return _dispatch_to_response(outcome)
        except Exception as exc:
            raise _map_api_exception(exc) from None

    fastapi_app.include_router(api_router)
    return fastapi_app


app = create_app()
