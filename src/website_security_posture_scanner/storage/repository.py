"""Transactional repositories enforcing policy, scan state machine, and finding lifecycle."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
import hmac
import ipaddress
import json
import re
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import asc, desc, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
)
from website_security_posture_scanner.storage.db import run_read_tx, run_write_tx
from website_security_posture_scanner.storage.models import (
    ABORT_REASONS,
    CHALLENGE_METHODS,
    CHALLENGE_STATUSES,
    CHECK_STATUS_VALUES,
    LIFECYCLE_STATES,
    TRIGGER_SOURCES,
    VERIFICATION_METHODS,
    VERIFICATION_STATUSES,
    CheckCatalogRecord,
    CheckResultRecord,
    FindingLifecycleEventRecord,
    FindingObservationRecord,
    FindingRecord,
    OwnershipChallengeRecord,
    ScanRecord,
    SiteRecord,
)
from website_security_posture_scanner.storage.sanitization import (
    MAX_ERROR_CODE_LEN,
    MAX_ERROR_MESSAGE_LEN,
    PersistenceValidationError,
    sanitize_controlled_text,
    sanitize_persisted_origin,
    sanitize_persisted_path,
    validate_check_result_for_persistence,
    validate_sanitized_finding,
)
from website_security_posture_scanner.target_safety import (
    TargetValidationError,
    ValidatedTarget,
    _build_local_lab_allowlist,
    normalize_origin,
    validate_target_url,
)

_OPEN_LIFECYCLE_STATES: frozenset[str] = frozenset({"new", "persistent", "reappeared"})
_SITE_NAME_MAX_LEN = 120
_CHALLENGE_HEX_SALT_RE = re.compile(r"^(?:[0-9a-f]{2}){16,32}$")
_CHALLENGE_HEX_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
_CHALLENGE_RAW_TOKEN_RE = re.compile(r"^[\x21-\x7e]{16,256}$")
_CHALLENGE_ERROR_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,63}$")
# FROZEN: part of the stored token-hash format. Changing this string invalidates every
# existing ownership challenge hash, so it intentionally keeps its original value.
_CHALLENGE_HASH_DOMAIN = b"cehpoint.fr02.ownership_challenge.v1\x00"


def compute_ownership_token_hash(*, token_salt: str, raw_token: str) -> str:
    """Compute an unambiguous domain-separated HMAC-SHA256 digest for an FR-02 token."""
    if not isinstance(token_salt, str) or not _CHALLENGE_HEX_SALT_RE.fullmatch(token_salt):
        raise ValueError(
            "Challenge token salt must be an even-length 32-to-64 character lowercase hex string."
        )
    if not isinstance(raw_token, str) or not _CHALLENGE_RAW_TOKEN_RE.fullmatch(raw_token):
        raise ValueError("Challenge token must be 16-to-256 printable non-whitespace ASCII characters.")
    salt_bytes = bytes.fromhex(token_salt)
    return hmac.new(
        salt_bytes,
        _CHALLENGE_HASH_DOMAIN + raw_token.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()


class RepositoryError(Exception):
    """Base error raised for persistence or repository invariant failures."""


class EntityNotFoundError(RepositoryError):
    """Raised when a requested site or scan record does not exist."""


class AuthorizationPolicyError(RepositoryError):
    """Raised when site verification, activation, or local-lab policy blocks an action."""


class InvalidStateTransitionError(RepositoryError):
    """Raised when a scan or verification state transition violates workflow invariants."""


@dataclass(frozen=True, slots=True)
class ScannerPolicyConfig:
    """Trusted startup-configured policy governing local-lab authorization boundaries.

    Database flags (such as ``sites.is_local_lab``) are strictly informational metadata.
    Local-lab scan authorization comes exclusively from ``trusted_local_lab_origins``.
    """

    trusted_local_lab_origins: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            normalized = tuple(
                sorted(_build_local_lab_allowlist(self.trusted_local_lab_origins))
            )
        except TargetValidationError as exc:
            raise AuthorizationPolicyError(str(exc)) from exc
        object.__setattr__(self, "trusted_local_lab_origins", normalized)

    def normalized_local_lab_origins(self) -> frozenset[str]:
        """Return canonical normalized origins permitted as local-lab targets."""
        return frozenset(self.trusted_local_lab_origins)

    def is_trusted_local_lab_origin(self, origin: str) -> bool:
        """Return True strictly when ``origin`` matches a trusted local-lab origin."""
        try:
            canonical = normalize_origin(origin)
        except TargetValidationError:
            return False
        return canonical in self.normalized_local_lab_origins()


@dataclass(frozen=True, slots=True)
class SiteView:
    """Immutable read-only snapshot of a persisted site record."""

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


@dataclass(frozen=True, slots=True)
class ScanView:
    """Immutable read-only snapshot of a persisted scan record."""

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
    requested_checks: tuple[str, ...]
    completed_checks_count: int
    failed_checks_count: int
    skipped_checks_count: int
    posture_score: int | None
    error_code: str | None
    error_message: str | None
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


@dataclass(frozen=True, slots=True)
class CheckResultView:
    """Immutable read-only snapshot of a persisted per-check execution result."""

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


@dataclass(frozen=True, slots=True)
class FindingSummaryView:
    """Immutable read-only snapshot of a canonical per-site finding anchor."""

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


@dataclass(frozen=True, slots=True)
class FindingObservationView:
    """Immutable read-only snapshot of a persisted per-scan finding observation."""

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


@dataclass(frozen=True, slots=True)
class FindingLifecycleEventView:
    """Immutable read-only snapshot of a persisted finding lifecycle transition event."""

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


@dataclass(frozen=True, slots=True)
class OwnershipChallengeView:
    """Immutable read-only snapshot of an FR-02 challenge without token secrets."""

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
    created_at: datetime
    expires_at: datetime
    last_attempted_at: datetime | None
    consumed_at: datetime | None


def _validate_optional_now(value: datetime | None) -> datetime | None:
    """Validate an optional caller-supplied timestamp without capturing a default early."""
    if value is None:
        return None
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("Timestamps passed to repository methods must be timezone-aware.")
    return value.astimezone(UTC)


def _resolve_tx_now(
    explicit_now: datetime | None,
    *,
    min_ts: datetime | None = None,
    error_message: str = "Timestamp cannot precede prior lifecycle timestamp.",
) -> datetime:
    """Resolve the transaction timestamp inside BEGIN IMMEDIATE and enforce monotonicity."""
    if explicit_now is not None:
        if min_ts is not None and explicit_now < min_ts:
            raise InvalidStateTransitionError(error_message)
        return explicit_now
    current = datetime.now(UTC)
    if min_ts is not None and current < min_ts:
        return min_ts
    return current


def _site_to_view(site: SiteRecord) -> SiteView:
    return SiteView(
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


def _scan_to_view(scan: ScanRecord) -> ScanView:
    return ScanView(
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
        requested_checks=tuple(json.loads(scan.requested_checks_json)),
        completed_checks_count=scan.completed_checks_count,
        failed_checks_count=scan.failed_checks_count,
        skipped_checks_count=scan.skipped_checks_count,
        posture_score=scan.posture_score,
        error_code=scan.error_code,
        error_message=scan.error_message,
        queued_at=scan.queued_at,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
    )


def _check_result_to_view(row: CheckResultRecord) -> CheckResultView:
    return CheckResultView(
        id=row.id,
        site_id=row.site_id,
        scan_id=row.scan_id,
        check_id=row.check_id,
        status=row.status,
        is_complete=row.is_complete,
        target_origin=row.target_origin,
        assessed_controls=json.loads(row.assessed_controls_json),
        error_code=row.error_code,
        error_message=row.error_message,
        executed_at=row.executed_at,
    )


def _finding_record_to_view(row: FindingRecord) -> FindingSummaryView:
    return FindingSummaryView(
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


def _observation_to_view(row: FindingObservationRecord) -> FindingObservationView:
    score = (
        row.cvss_v4_score_tenths / 10.0
        if row.cvss_v4_score_tenths is not None
        else None
    )
    return FindingObservationView(
        id=row.id,
        site_id=row.site_id,
        scan_id=row.scan_id,
        check_result_id=row.check_result_id,
        finding_record_id=row.finding_record_id,
        fingerprint_key=row.fingerprint_key,
        check_id=row.check_id,
        rule_id=row.rule_id,
        title=row.title,
        severity=row.severity,
        condition=row.condition,
        lifecycle_status=row.lifecycle_status,
        affected_resource=row.affected_resource,
        summary=row.summary,
        evidence=json.loads(row.evidence_json),
        remediation=json.loads(row.remediation_json),
        is_vulnerability=row.is_vulnerability,
        cvss_v4_vector=row.cvss_v4_vector,
        cvss_v4_score=score,
        observed_at=row.observed_at,
    )


def _lifecycle_event_to_view(row: FindingLifecycleEventRecord) -> FindingLifecycleEventView:
    return FindingLifecycleEventView(
        id=row.id,
        site_id=row.site_id,
        scan_id=row.scan_id,
        check_result_id=row.check_result_id,
        finding_record_id=row.finding_record_id,
        check_id=row.check_id,
        fingerprint_key=row.fingerprint_key,
        previous_state=row.previous_state,
        new_state=row.new_state,
        created_at=row.created_at,
    )


def _challenge_to_view(row: OwnershipChallengeRecord) -> OwnershipChallengeView:
    return OwnershipChallengeView(
        id=row.id,
        site_id=row.site_id,
        method=row.method,
        status=row.status,
        target_origin_snapshot=row.target_origin_snapshot,
        expected_hostname_snapshot=row.expected_hostname_snapshot,
        expected_location=row.expected_location,
        attempt_count=row.attempt_count,
        max_attempts=row.max_attempts,
        last_error_code=row.last_error_code,
        created_at=row.created_at,
        expires_at=row.expires_at,
        last_attempted_at=row.last_attempted_at,
        consumed_at=row.consumed_at,
    )


def _parse_registration_target(
    raw_url: str,
    *,
    request_local_lab: bool,
    policy: ScannerPolicyConfig,
) -> tuple[ValidatedTarget, str]:
    """Validate and canonicalize a candidate target URL against trusted policy."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise AuthorizationPolicyError("Target URL must be a non-empty string.")
    if "?" in raw_url or "#" in raw_url:
        raise AuthorizationPolicyError(
            "Registered target URL must not include a query string or fragment."
        )
    split = urlsplit(raw_url)
    if split.query or split.fragment:
        raise AuthorizationPolicyError(
            "Registered target URL must not include a query string or fragment."
        )
    try:
        clean_path = sanitize_persisted_path(split.path or "/")
        origin_input = normalize_origin(f"{split.scheme}://{split.netloc}")
        sanitize_persisted_origin(origin_input)
    except (TargetValidationError, PersistenceValidationError) as exc:
        raise AuthorizationPolicyError(str(exc)) from exc

    canonical_url = f"{origin_input}{clean_path}"
    trusted_labs = policy.normalized_local_lab_origins()

    if request_local_lab:
        if origin_input not in trusted_labs:
            raise AuthorizationPolicyError(
                "Local-lab origin is not present in trusted ScannerPolicyConfig.trusted_local_lab_origins."
            )
        try:
            validated = validate_target_url(
                canonical_url,
                allowed_origins=(),
                local_lab_origins=policy.trusted_local_lab_origins,
            )
        except TargetValidationError as exc:
            raise AuthorizationPolicyError(str(exc)) from exc
        return validated, clean_path

    if origin_input in trusted_labs:
        raise AuthorizationPolicyError(
            "Trusted local-lab origin must be registered explicitly with request_local_lab=True."
        )
    try:
        validated = validate_target_url(
            canonical_url,
            allowed_origins=(origin_input,),
            local_lab_origins=(),
        )
    except TargetValidationError as exc:
        raise AuthorizationPolicyError(str(exc)) from exc
    return validated, clean_path


def _authorize_persisted_site(
    site: SiteRecord,
    policy: ScannerPolicyConfig,
) -> ValidatedTarget:
    """Enforce live site activity, verification, and trusted local-lab policy."""
    if not site.is_active or site.deleted_at is not None:
        raise AuthorizationPolicyError(
            f"Site {site.id} is soft-deleted or inactive and cannot be scanned."
        )

    trusted_labs = policy.normalized_local_lab_origins()
    target_url = f"{site.normalized_origin}{site.target_path}"
    try:
        sanitize_persisted_origin(site.normalized_origin)
        sanitize_persisted_path(site.target_path)
    except PersistenceValidationError as exc:
        raise AuthorizationPolicyError(str(exc)) from exc

    # Database is_local_lab is metadata only; it can never grant local-lab access.
    if site.is_local_lab or site.normalized_origin in trusted_labs:
        if not site.is_local_lab:
            raise AuthorizationPolicyError(
                f"Site {site.id} matches a local-lab origin without explicit local-lab registration."
            )
        if site.normalized_origin not in trusted_labs:
            raise AuthorizationPolicyError(
                f"Site {site.id} origin {site.normalized_origin!r} is not authorized in ScannerPolicyConfig.trusted_local_lab_origins."
            )
        try:
            return validate_target_url(
                target_url,
                allowed_origins=(),
                local_lab_origins=policy.trusted_local_lab_origins,
            )
        except TargetValidationError as exc:
            raise AuthorizationPolicyError(str(exc)) from exc

    if site.verification_status != "verified":
        raise AuthorizationPolicyError(
            f"External site {site.id} has verification_status={site.verification_status!r}; verified ownership is required."
        )
    try:
        return validate_target_url(
            target_url,
            allowed_origins=(site.normalized_origin,),
            local_lab_origins=(),
        )
    except TargetValidationError as exc:
        raise AuthorizationPolicyError(str(exc)) from exc


def _sanitize_error_pair(
    error_code: str,
    error_message: str,
) -> tuple[str, str]:
    """Validate error_code/error_message against persistence sanitization bounds."""
    if not error_code or not error_message:
        raise InvalidStateTransitionError(
            "Both error_code and error_message must be non-empty for failed scans."
        )
    stub = CheckResult(
        check_id="scan_error_check",
        status=CheckStatus.ERROR,
        target_origin=None,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code=error_code,
        error_message=error_message,
    )
    _, _, clean_code, clean_message = validate_check_result_for_persistence(stub)
    assert clean_code is not None and clean_message is not None
    return clean_code, clean_message


def _validate_unique_batch_check_ids(check_results: Sequence[CheckResult]) -> set[str]:
    """Validate that a batch of CheckResult objects contains at most one result per check_id."""
    seen_new_check_ids: set[str] = set()
    for result in check_results:
        if result.check_id in seen_new_check_ids:
            raise InvalidStateTransitionError(
                f"Duplicate CheckResult provided for check_id={result.check_id!r}."
            )
        seen_new_check_ids.add(result.check_id)
    return seen_new_check_ids


def _validate_check_result_for_scan(
    result: CheckResult,
    *,
    expected_origin: str,
) -> tuple[str | None, str, str | None, str | None, list[tuple[FindingObservation, str, str, str]]]:
    """Validate CheckResult status/findings/origin invariants and serialize payloads safely."""
    if result.status in (CheckStatus.PASSED, CheckStatus.ERROR, CheckStatus.SKIPPED):
        if result.findings:
            raise PersistenceValidationError(
                f"{result.status.value} CheckResult must not carry FindingObservation items."
            )
    elif result.status == CheckStatus.FINDING:
        if not result.findings:
            raise PersistenceValidationError(
                "FINDING CheckResult must carry at least one FindingObservation."
            )

    target_origin, assessed_json, err_code, err_msg = validate_check_result_for_persistence(
        result
    )
    if result.status in (CheckStatus.PASSED, CheckStatus.FINDING):
        if target_origin != expected_origin:
            raise PersistenceValidationError(
                f"CheckResult.target_origin {target_origin!r} does not match scan snapshot {expected_origin!r}."
            )
    elif target_origin is not None and target_origin != expected_origin:
        raise PersistenceValidationError(
            f"CheckResult.target_origin {target_origin!r} does not match scan snapshot {expected_origin!r}."
        )

    validated_findings: list[tuple[FindingObservation, str, str, str]] = []
    for finding in result.findings:
        resource, ev_json, rem_json = validate_sanitized_finding(finding)
        parsed_res = urlsplit(resource)
        res_origin = sanitize_persisted_origin(
            f"{parsed_res.scheme}://{parsed_res.netloc}" if parsed_res.netloc else resource
        )
        if res_origin != expected_origin:
            raise PersistenceValidationError(
                f"Finding affected_resource origin {res_origin!r} does not match scan snapshot {expected_origin!r}."
            )
        validated_findings.append((finding, resource, ev_json, rem_json))

    return target_origin, assessed_json, err_code, err_msg, validated_findings


def _min_terminal_scan_ts(
    scan: ScanRecord, persisted_rows: Sequence[CheckResultRecord]
) -> datetime:
    """Return the minimum valid terminal timestamp across scan and persisted check results."""
    base = scan.started_at if scan.started_at is not None else scan.queued_at
    return max([base, *(row.executed_at for row in persisted_rows)])


def _check_counts_from_records(rows: Sequence[CheckResultRecord]) -> tuple[int, int, int]:
    """Compute exact (completed, failed, skipped) counts matching DB triggers."""
    completed = 0
    failed = 0
    skipped = 0
    for row in rows:
        if row.status in ("passed", "finding") and row.is_complete:
            completed += 1
        elif row.status == "error" or (row.status == "finding" and not row.is_complete):
            failed += 1
        elif row.status == "skipped":
            skipped += 1
    return completed, failed, skipped


def _min_site_lifecycle_ts(
    session: Session,
    site: SiteRecord,
    *,
    challenges: Sequence[OwnershipChallengeRecord] | None = None,
) -> datetime:
    """Return the minimum monotonic timestamp across site and ownership challenge history."""
    challenge_rows = (
        challenges
        if challenges is not None
        else session.scalars(
            select(OwnershipChallengeRecord).where(
                OwnershipChallengeRecord.site_id == site.id,
            )
        ).all()
    )
    return max(
        site.created_at,
        site.updated_at,
        site.verified_at or site.created_at,
        site.deleted_at or site.created_at,
        *(
            max(
                ch.created_at,
                ch.last_attempted_at or ch.created_at,
                ch.consumed_at or ch.created_at,
            )
            for ch in challenge_rows
        ),
    )


class SiteRepository:
    """Repository managing registered sites, soft deletes, and verification state."""

    def __init__(self, engine: Engine, policy: ScannerPolicyConfig) -> None:
        self._engine = engine
        self._policy = policy

    @property
    def policy(self) -> ScannerPolicyConfig:
        """Return the trusted scanner policy bound to this repository."""
        return self._policy

    def register_site(
        self,
        *,
        name: str,
        target_url: str,
        request_local_lab: bool = False,
        now: datetime | None = None,
    ) -> SiteView:
        """Register a new site or reactivate an existing soft-deleted site."""
        clean_name = sanitize_controlled_text(
            name, field_name="site.name", max_len=_SITE_NAME_MAX_LEN
        )
        validated, clean_path = _parse_registration_target(
            target_url, request_local_lab=request_local_lab, policy=self._policy
        )
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> SiteView:
            existing = session.scalar(
                select(SiteRecord).where(SiteRecord.normalized_origin == validated.origin)
            )
            if existing is not None:
                if existing.is_active and existing.deleted_at is None:
                    raise RepositoryError(
                        f"Active site already exists for origin {validated.origin!r}."
                    )
                min_ts = _min_site_lifecycle_ts(session, existing)
                ts = _resolve_tx_now(
                    explicit_now,
                    min_ts=min_ts,
                    error_message="Site reactivation timestamp cannot precede prior site or challenge lifecycle timestamps.",
                )
                existing.name = clean_name
                existing.target_path = clean_path
                existing.scheme = validated.scheme
                existing.hostname = validated.hostname
                existing.port = validated.port
                existing.is_local_lab = validated.is_local_lab
                existing.is_active = True
                existing.deleted_at = None
                existing.updated_at = ts
                if validated.is_local_lab:
                    existing.verification_status = "verified"
                    existing.verification_method = "local_lab"
                    existing.verified_at = ts
                else:
                    # External-site reactivation must reset ownership verification.
                    existing.verification_status = "unverified"
                    existing.verification_method = "none"
                    existing.verified_at = None
                session.flush()
                return _site_to_view(existing)

            ts = _resolve_tx_now(explicit_now)
            record = SiteRecord(
                name=clean_name,
                normalized_origin=validated.origin,
                target_path=clean_path,
                scheme=validated.scheme,
                hostname=validated.hostname,
                port=validated.port,
                is_local_lab=validated.is_local_lab,
                verification_status="verified" if validated.is_local_lab else "unverified",
                verification_method="local_lab" if validated.is_local_lab else "none",
                verified_at=ts if validated.is_local_lab else None,
                is_active=True,
                deleted_at=None,
                created_at=ts,
                updated_at=ts,
            )
            session.add(record)
            session.flush()
            return _site_to_view(record)

        return run_write_tx(self._engine, _op)

    def get_site(self, site_id: int) -> SiteView:
        """Return a site snapshot by ID or raise EntityNotFoundError."""

        def _op(session: Session) -> SiteView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            return _site_to_view(site)

        return run_read_tx(self._engine, _op)

    def list_sites(self, *, include_inactive: bool = False) -> list[SiteView]:
        """List registered sites ordered by ID."""

        def _op(session: Session) -> list[SiteView]:
            stmt = select(SiteRecord).order_by(asc(SiteRecord.id))
            if not include_inactive:
                stmt = stmt.where(SiteRecord.is_active.is_(True), SiteRecord.deleted_at.is_(None))
            return [_site_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)

    def set_verification_status(
        self,
        site_id: int,
        *,
        status: str,
        method: str,
        now: datetime | None = None,
    ) -> SiteView:
        """Update ownership verification status and method for an active site."""
        if status not in VERIFICATION_STATUSES:
            raise InvalidStateTransitionError(f"Unsupported verification_status: {status!r}.")
        if method not in VERIFICATION_METHODS:
            raise InvalidStateTransitionError(f"Unsupported verification_method: {method!r}.")
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> SiteView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            if not site.is_active or site.deleted_at is not None:
                raise InvalidStateTransitionError(
                    f"Cannot update verification on soft-deleted site {site_id}."
                )
            # Clamp rather than reject stale explicit timestamps here so existing Group 5A/5B
            # callers passing a fixed test timestamp after register_site() keep working
            # without moving site.updated_at or site.verified_at backwards.
            ts = max(_resolve_tx_now(explicit_now), _min_site_lifecycle_ts(session, site))
            if site.is_local_lab:
                if not self._policy.is_trusted_local_lab_origin(site.normalized_origin):
                    raise AuthorizationPolicyError(
                        f"Site {site_id} origin {site.normalized_origin!r} is not trusted for local-lab authorization."
                    )
                if status != "verified" or method != "local_lab":
                    raise InvalidStateTransitionError(
                        "Local-lab sites are governed by ScannerPolicyConfig and must keep status='verified' and method='local_lab'."
                    )
            else:
                if method == "local_lab":
                    raise AuthorizationPolicyError(
                        "External sites cannot claim verification_method='local_lab'."
                    )
                if status == "verified" and method == "none":
                    raise InvalidStateTransitionError(
                        "Verified external sites require an explicit verification method."
                    )

            site.verification_status = status
            site.verification_method = method
            site.verified_at = ts if status == "verified" else None
            site.updated_at = ts
            session.flush()
            return _site_to_view(site)

        return run_write_tx(self._engine, _op)

    def soft_delete_site(self, site_id: int, *, now: datetime | None = None) -> SiteView:
        """Soft-delete a site while preserving all historical scans and findings."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> SiteView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            if not site.is_active and site.deleted_at is not None:
                return _site_to_view(site)
            all_challenges = list(
                session.scalars(
                    select(OwnershipChallengeRecord).where(
                        OwnershipChallengeRecord.site_id == site.id,
                    )
                )
            )
            pending_challenges = [ch for ch in all_challenges if ch.status == "pending"]
            min_ts = _min_site_lifecycle_ts(session, site, challenges=all_challenges)
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Soft-delete timestamp cannot precede prior site or challenge lifecycle timestamps.",
            )
            site.is_active = False
            site.deleted_at = ts
            site.updated_at = ts
            if not site.is_local_lab:
                site.verification_status = "unverified"
                site.verification_method = "none"
                site.verified_at = None
            for challenge in pending_challenges:
                challenge.status = "superseded"
                challenge.consumed_at = ts
                challenge.last_error_code = "site_deleted"
            session.flush()
            return _site_to_view(site)

        return run_write_tx(self._engine, _op)

    def reactivate_site(self, site_id: int, *, now: datetime | None = None) -> SiteView:
        """Reactivate a soft-deleted site, resetting verification for external sites."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> SiteView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            if site.is_local_lab and not self._policy.is_trusted_local_lab_origin(
                site.normalized_origin
            ):
                raise AuthorizationPolicyError(
                    f"Cannot reactivate local-lab site {site_id}; origin is not in ScannerPolicyConfig."
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=_min_site_lifecycle_ts(session, site),
                error_message="Site reactivation timestamp cannot precede prior site or challenge lifecycle timestamps.",
            )
            site.is_active = True
            site.deleted_at = None
            site.updated_at = ts
            if not site.is_local_lab:
                # External-site reactivation must always require fresh ownership proof.
                site.verification_status = "unverified"
                site.verification_method = "none"
                site.verified_at = None
            session.flush()
            return _site_to_view(site)

        return run_write_tx(self._engine, _op)

    def resolve_scan_target(self, site_id: int) -> ValidatedTarget:
        """Authorize a persisted site against ScannerPolicyConfig and return ValidatedTarget."""

        def _op(session: Session) -> ValidatedTarget:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            return _authorize_persisted_site(site, self._policy)

        return run_read_tx(self._engine, _op)


def _is_ip_literal_host(hostname: str) -> bool:
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def _sanitize_challenge_error_code(error_code: str) -> str:
    cleaned = sanitize_controlled_text(
        error_code, field_name="challenge.error_code", max_len=MAX_ERROR_CODE_LEN
    )
    if not _CHALLENGE_ERROR_CODE_RE.fullmatch(cleaned):
        raise PersistenceValidationError("Invalid sanitized challenge error_code.")
    return cleaned


class OwnershipChallengeRepository:
    """Transactional repository managing FR-02 ownership challenges and atomic claim resolution."""

    def __init__(self, engine: Engine, policy: ScannerPolicyConfig) -> None:
        self._engine = engine
        self._policy = policy

    @property
    def policy(self) -> ScannerPolicyConfig:
        """Return the trusted scanner policy bound to this repository."""
        return self._policy

    def issue_challenge(
        self,
        site_id: int,
        *,
        method: str,
        expected_location: str,
        token_salt: str,
        token_hash: str,
        ttl_seconds: int = 900,
        max_attempts: int = 5,
        max_challenges_per_window: int = 10,
        window_seconds: int = 3600,
        now: datetime | None = None,
    ) -> OwnershipChallengeView:
        """Issue a new pending ownership challenge while preserving any existing verified site status."""
        if method not in CHALLENGE_METHODS:
            raise InvalidStateTransitionError(f"Unsupported challenge method: {method!r}.")
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds < 1:
            raise ValueError("ttl_seconds must be a positive integer.")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer.")
        if (
            isinstance(max_challenges_per_window, bool)
            or not isinstance(max_challenges_per_window, int)
            or max_challenges_per_window < 1
        ):
            raise ValueError("max_challenges_per_window must be a positive integer.")
        if isinstance(window_seconds, bool) or not isinstance(window_seconds, int) or window_seconds < 1:
            raise ValueError("window_seconds must be a positive integer.")
        if not isinstance(token_salt, str) or not _CHALLENGE_HEX_SALT_RE.fullmatch(token_salt):
            raise PersistenceValidationError(
                "Challenge token_salt must be an even-length 32-to-64 character lowercase hex string."
            )
        if not isinstance(token_hash, str) or not _CHALLENGE_HEX_HASH_RE.fullmatch(token_hash):
            raise PersistenceValidationError(
                "Challenge token_hash must be a 64-character lowercase hex SHA-256 digest."
            )
        clean_location = sanitize_controlled_text(
            expected_location, field_name="challenge.expected_location", max_len=512
        )
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> OwnershipChallengeView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            if not site.is_active or site.deleted_at is not None:
                raise InvalidStateTransitionError(
                    f"Cannot issue ownership challenge for soft-deleted site {site_id}."
                )
            if site.is_local_lab or self._policy.is_trusted_local_lab_origin(
                site.normalized_origin
            ):
                raise AuthorizationPolicyError(
                    f"Local-lab site {site_id} does not use external ownership challenges."
                )
            if method == "dns_txt" and _is_ip_literal_host(site.hostname):
                raise InvalidStateTransitionError(
                    "DNS TXT ownership verification requires a domain hostname, not an IP address."
                )

            latest_challenge = session.scalar(
                select(OwnershipChallengeRecord)
                .where(OwnershipChallengeRecord.site_id == site.id)
                .order_by(desc(OwnershipChallengeRecord.created_at), desc(OwnershipChallengeRecord.id))
                .limit(1)
            )
            min_ts = max(
                site.created_at,
                site.updated_at,
                site.verified_at or site.created_at,
            )
            if latest_challenge is not None:
                min_ts = max(
                    min_ts,
                    latest_challenge.created_at,
                    latest_challenge.last_attempted_at or latest_challenge.created_at,
                    latest_challenge.consumed_at or latest_challenge.created_at,
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Challenge timestamp cannot precede prior site or challenge lifecycle timestamps.",
            )

            window_start = ts - timedelta(seconds=window_seconds)
            recent_count = len(
                session.scalars(
                    select(OwnershipChallengeRecord.id).where(
                        OwnershipChallengeRecord.site_id == site.id,
                        OwnershipChallengeRecord.created_at >= window_start,
                    )
                ).all()
            )
            if recent_count >= max_challenges_per_window:
                raise InvalidStateTransitionError(
                    f"Ownership challenge issuance rate limit exceeded for site {site_id}."
                )

            pending_rows = list(
                session.scalars(
                    select(OwnershipChallengeRecord).where(
                        OwnershipChallengeRecord.site_id == site.id,
                        OwnershipChallengeRecord.status == "pending",
                    )
                )
            )
            for old_pending in pending_rows:
                old_pending.status = "superseded"
                old_pending.consumed_at = ts
                old_pending.last_error_code = "challenge_superseded"
            if pending_rows:
                session.flush()

            record = OwnershipChallengeRecord(
                site_id=site.id,
                method=method,
                status="pending",
                target_origin_snapshot=site.normalized_origin,
                expected_hostname_snapshot=site.hostname,
                expected_location=clean_location,
                token_salt=token_salt,
                token_hash=token_hash,
                attempt_count=0,
                max_attempts=max_attempts,
                resolved_attempts_json="[]",
                last_error_code=None,
                created_at=ts,
                expires_at=ts + timedelta(seconds=ttl_seconds),
                last_attempted_at=None,
                consumed_at=None,
            )
            session.add(record)
            session.flush()
            return _challenge_to_view(record)

        return run_write_tx(self._engine, _op)

    def claim_attempt(
        self,
        challenge_id: int,
        *,
        now: datetime | None = None,
    ) -> OwnershipChallengeView:
        """Atomically claim one verification attempt slot prior to external proof checks."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> OwnershipChallengeView:
            challenge = session.get(OwnershipChallengeRecord, challenge_id)
            if challenge is None:
                raise EntityNotFoundError(f"Challenge {challenge_id} does not exist.")
            if challenge.status != "pending":
                raise InvalidStateTransitionError(
                    f"Challenge {challenge_id} is {challenge.status!r} and cannot accept attempts."
                )

            site = session.get(SiteRecord, challenge.site_id)
            min_ts = max(
                challenge.created_at,
                challenge.last_attempted_at or challenge.created_at,
            )
            if site is not None:
                min_ts = max(
                    min_ts,
                    site.created_at,
                    site.updated_at,
                    site.verified_at or site.created_at,
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Challenge attempt timestamp cannot precede prior site or challenge timestamps.",
            )

            if (
                site is None
                or not site.is_active
                or site.deleted_at is not None
                or site.is_local_lab
                or self._policy.is_trusted_local_lab_origin(site.normalized_origin)
                or site.normalized_origin != challenge.target_origin_snapshot
                or site.hostname != challenge.expected_hostname_snapshot
            ):
                challenge.status = "superseded"
                challenge.consumed_at = ts
                challenge.last_error_code = "site_target_changed"
                session.flush()
                return _challenge_to_view(challenge)

            if ts >= challenge.expires_at:
                challenge.status = "expired"
                challenge.consumed_at = ts
                challenge.last_error_code = "challenge_expired"
                session.flush()
                return _challenge_to_view(challenge)

            resolved = json.loads(challenge.resolved_attempts_json)
            if challenge.attempt_count >= challenge.max_attempts:
                if len(resolved) >= challenge.max_attempts:
                    challenge.status = "exhausted"
                    challenge.consumed_at = ts
                    challenge.last_error_code = "verification_attempts_exhausted"
                    session.flush()
                    return _challenge_to_view(challenge)
                raise InvalidStateTransitionError(
                    f"Maximum verification attempts already claimed for challenge {challenge_id}."
                )

            challenge.attempt_count += 1
            challenge.last_attempted_at = ts
            session.flush()
            return _challenge_to_view(challenge)

        return run_write_tx(self._engine, _op)

    def resolve_attempt(
        self,
        challenge_id: int,
        *,
        claimed_attempt: int,
        candidate_tokens: Sequence[str] | None = None,
        failure_error_code: str | None = None,
        now: datetime | None = None,
    ) -> tuple[OwnershipChallengeView, SiteView]:
        """Atomically verify candidate proof tokens against one claimed attempt."""
        if (
            isinstance(claimed_attempt, bool)
            or not isinstance(claimed_attempt, int)
            or claimed_attempt < 1
        ):
            raise InvalidStateTransitionError("claimed_attempt must be a positive integer.")
        if candidate_tokens is not None and isinstance(candidate_tokens, (str, bytes, bytearray)):
            raise TypeError("candidate_tokens must be a sequence of strings, not str or bytes.")
        clean_failure_code = (
            _sanitize_challenge_error_code(failure_error_code)
            if failure_error_code is not None
            else "token_not_found"
        )
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> tuple[OwnershipChallengeView, SiteView]:
            challenge = session.get(OwnershipChallengeRecord, challenge_id)
            if challenge is None:
                raise EntityNotFoundError(f"Challenge {challenge_id} does not exist.")
            if challenge.status != "pending":
                raise InvalidStateTransitionError(
                    f"Challenge {challenge_id} is {challenge.status!r} and cannot resolve attempts."
                )
            if claimed_attempt > challenge.attempt_count:
                raise InvalidStateTransitionError(
                    f"Attempt {claimed_attempt} has not been claimed for challenge {challenge_id}."
                )

            resolved: list[int] = list(json.loads(challenge.resolved_attempts_json))
            if claimed_attempt in resolved:
                raise InvalidStateTransitionError(
                    f"Claimed attempt {claimed_attempt} has already been resolved."
                )

            site = session.get(SiteRecord, challenge.site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {challenge.site_id} does not exist.")
            min_ts = max(
                challenge.created_at,
                challenge.last_attempted_at or challenge.created_at,
                site.created_at,
                site.updated_at,
                site.verified_at or site.created_at,
            )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Challenge resolution timestamp cannot precede prior site or challenge timestamps.",
            )

            if (
                not site.is_active
                or site.deleted_at is not None
                or site.is_local_lab
                or self._policy.is_trusted_local_lab_origin(site.normalized_origin)
                or site.normalized_origin != challenge.target_origin_snapshot
                or site.hostname != challenge.expected_hostname_snapshot
            ):
                challenge.status = "superseded"
                challenge.consumed_at = ts
                challenge.last_error_code = "site_target_changed"
                session.flush()
                return _challenge_to_view(challenge), _site_to_view(site)

            if ts >= challenge.expires_at:
                challenge.status = "expired"
                challenge.consumed_at = ts
                challenge.last_error_code = "challenge_expired"
                session.flush()
                return _challenge_to_view(challenge), _site_to_view(site)

            resolved.append(claimed_attempt)
            challenge.resolved_attempts_json = json.dumps(resolved, separators=(",", ":"))

            matched = False
            if candidate_tokens:
                for raw_candidate in candidate_tokens:
                    if not isinstance(raw_candidate, str):
                        continue
                    if not _CHALLENGE_RAW_TOKEN_RE.fullmatch(raw_candidate):
                        continue
                    candidate_hash = compute_ownership_token_hash(
                        token_salt=challenge.token_salt,
                        raw_token=raw_candidate,
                    )
                    if hmac.compare_digest(candidate_hash, challenge.token_hash):
                        matched = True
                        break

            if matched:
                challenge.status = "verified"
                challenge.consumed_at = ts
                challenge.last_error_code = None
                site.verification_status = "verified"
                site.verification_method = challenge.method
                site.verified_at = ts
                site.updated_at = ts
            else:
                challenge.last_error_code = clean_failure_code
                if (
                    len(resolved) >= challenge.max_attempts
                    and challenge.attempt_count >= challenge.max_attempts
                ):
                    challenge.status = "exhausted"
                    challenge.consumed_at = ts

            session.flush()
            return _challenge_to_view(challenge), _site_to_view(site)

        return run_write_tx(self._engine, _op)

    def fail_challenge(
        self,
        challenge_id: int,
        *,
        error_code: str,
        now: datetime | None = None,
    ) -> OwnershipChallengeView:
        """Mark a pending challenge as failed without downgrading an already-verified site."""
        clean_error_code = _sanitize_challenge_error_code(error_code)
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> OwnershipChallengeView:
            challenge = session.get(OwnershipChallengeRecord, challenge_id)
            if challenge is None:
                raise EntityNotFoundError(f"Challenge {challenge_id} does not exist.")
            if challenge.status != "pending":
                raise InvalidStateTransitionError(
                    f"Only pending challenges can fail; challenge {challenge_id} is {challenge.status!r}."
                )
            site = session.get(SiteRecord, challenge.site_id)
            min_ts = max(
                challenge.created_at,
                challenge.last_attempted_at or challenge.created_at,
            )
            if site is not None:
                min_ts = max(
                    min_ts,
                    site.created_at,
                    site.updated_at,
                    site.verified_at or site.created_at,
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=min_ts,
                error_message="Challenge failure timestamp cannot precede prior site or challenge timestamps.",
            )
            challenge.status = "failed"
            challenge.consumed_at = ts
            challenge.last_error_code = clean_error_code
            session.flush()
            return _challenge_to_view(challenge)

        return run_write_tx(self._engine, _op)

    def get_challenge(self, challenge_id: int) -> OwnershipChallengeView:
        """Return an immutable sanitized challenge view by ID."""

        def _op(session: Session) -> OwnershipChallengeView:
            row = session.get(OwnershipChallengeRecord, challenge_id)
            if row is None:
                raise EntityNotFoundError(f"Challenge {challenge_id} does not exist.")
            return _challenge_to_view(row)

        return run_read_tx(self._engine, _op)

    def list_challenges_for_site(self, site_id: int) -> list[OwnershipChallengeView]:
        """Return all ownership challenges for a site ordered newest-first."""

        def _op(session: Session) -> list[OwnershipChallengeView]:
            stmt = (
                select(OwnershipChallengeRecord)
                .where(OwnershipChallengeRecord.site_id == site_id)
                .order_by(desc(OwnershipChallengeRecord.id))
            )
            return [_challenge_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)


class ScanRepository:
    """Repository managing scan state machine, check results, and finding lifecycle."""

    def __init__(self, engine: Engine, policy: ScannerPolicyConfig) -> None:
        self._engine = engine
        self._policy = policy

    @property
    def policy(self) -> ScannerPolicyConfig:
        """Return the trusted scanner policy bound to this repository."""
        return self._policy

    def _choose_pending_abort_reason(
        self,
        session: Session,
        scan: ScanRecord,
        *,
        default_reason: str,
    ) -> str:
        """Select all_checks_skipped when a running scan already skipped every check."""
        if scan.status != "running":
            return default_reason
        requested = tuple(json.loads(scan.requested_checks_json))
        persisted_skipped = session.scalars(
            select(CheckResultRecord.id).where(
                CheckResultRecord.scan_id == scan.id,
                CheckResultRecord.status == "skipped",
            )
        ).all()
        if len(persisted_skipped) == len(requested):
            return "all_checks_skipped"
        return default_reason

    def _upsert_findings_and_observations(
        self,
        session: Session,
        *,
        scan: ScanRecord,
        validated_checks: Sequence[tuple[CheckResultRecord, Sequence[tuple[FindingObservation, str, str, str]]]],
        anchors_by_fp: dict[str, FindingRecord],
        emitted_fps_by_check: dict[str, set[str]],
        seen_scan_fps: set[str],
        ts: datetime,
    ) -> list[tuple[CheckResultRecord, FindingRecord, str | None, str]]:
        """Upsert FindingRecords and flush FindingObservations; return active lifecycle event specs."""
        pending_obs_specs: list[
            tuple[FindingObservation, CheckResultRecord, FindingRecord, str, str, str, str]
        ] = []
        pending_events: list[tuple[CheckResultRecord, FindingRecord, str | None, str]] = []

        for cr, findings_specs in validated_checks:
            for finding, resource, ev_json, rem_json in findings_specs:
                if finding.fingerprint_key in seen_scan_fps:
                    raise PersistenceValidationError(
                        f"Duplicate finding fingerprint in single scan: {finding.fingerprint_key!r}."
                    )
                seen_scan_fps.add(finding.fingerprint_key)
                emitted_fps_by_check.setdefault(finding.check_id, set()).add(
                    finding.fingerprint_key
                )
                anchor = anchors_by_fp.get(finding.fingerprint_key)
                if anchor is None:
                    anchor = FindingRecord(
                        site_id=scan.site_id,
                        fingerprint_key=finding.fingerprint_key,
                        check_id=finding.check_id,
                        rule_id=finding.rule_id,
                        affected_resource=resource,
                        lifecycle_state="new",
                        latest_severity=finding.severity.value,
                        latest_title=finding.title,
                        first_seen_scan_id=scan.id,
                        last_seen_scan_id=scan.id,
                        last_resolved_scan_id=None,
                        occurrence_count=1,
                        reappearance_count=0,
                        first_seen_at=ts,
                        last_seen_at=ts,
                        last_resolved_at=None,
                        updated_at=ts,
                    )
                    session.add(anchor)
                    anchors_by_fp[finding.fingerprint_key] = anchor
                    prev_state: str | None = None
                    new_state = "new"
                else:
                    prev_state = anchor.lifecycle_state
                    if prev_state == "resolved":
                        new_state = "reappeared"
                        anchor.reappearance_count += 1
                    else:
                        new_state = "persistent"
                    anchor.lifecycle_state = new_state
                    anchor.latest_severity = finding.severity.value
                    anchor.latest_title = finding.title
                    anchor.last_seen_scan_id = scan.id
                    anchor.last_seen_at = ts
                    anchor.occurrence_count += 1
                    anchor.updated_at = ts

                pending_obs_specs.append(
                    (finding, cr, anchor, resource, ev_json, rem_json, new_state)
                )
                pending_events.append((cr, anchor, prev_state, new_state))

        if pending_obs_specs:
            session.flush()
            for (
                finding,
                cr,
                anchor,
                resource,
                ev_json,
                rem_json,
                obs_state,
            ) in pending_obs_specs:
                session.add(
                    FindingObservationRecord(
                        site_id=scan.site_id,
                        scan_id=scan.id,
                        check_result_id=cr.id,
                        finding_record_id=anchor.id,
                        fingerprint_key=finding.fingerprint_key,
                        check_id=finding.check_id,
                        rule_id=finding.rule_id,
                        title=finding.title,
                        severity=finding.severity.value,
                        condition=finding.condition.value,
                        lifecycle_status=obs_state,
                        affected_resource=resource,
                        summary=finding.summary,
                        evidence_json=ev_json,
                        remediation_json=rem_json,
                        is_vulnerability=False,
                        cvss_v4_vector=None,
                        cvss_v4_score_tenths=None,
                        observed_at=ts,
                    )
                )
            session.flush()

        return pending_events

    def enqueue_scan(
        self,
        *,
        site_id: int,
        requested_checks: Sequence[str],
        trigger_source: str = "manual",
        supersede_pending: bool = False,
        now: datetime | None = None,
    ) -> ScanView:
        """Create a queued scan with immutable site snapshots and optionally supersede older active scans."""
        if trigger_source not in TRIGGER_SOURCES:
            raise InvalidStateTransitionError(f"Unsupported trigger_source: {trigger_source!r}.")
        checks = tuple(requested_checks)
        if not checks or len(set(checks)) != len(checks):
            raise InvalidStateTransitionError(
                "requested_checks must be a non-empty sequence of distinct check IDs."
            )
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanView:
            site = session.get(SiteRecord, site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {site_id} does not exist.")
            validated = _authorize_persisted_site(site, self._policy)

            catalog_rows = {
                row.check_id: row
                for row in session.scalars(
                    select(CheckCatalogRecord).where(
                        CheckCatalogRecord.check_id.in_(checks)
                    )
                )
            }
            for cid in checks:
                cat = catalog_rows.get(cid)
                if cat is None or not cat.is_active:
                    raise InvalidStateTransitionError(
                        f"Check {cid!r} is unknown or inactive in check_catalog."
                    )

            older_scans: list[ScanRecord] = []
            max_existing_ts: datetime | None = None
            if supersede_pending:
                older_scans = list(
                    session.scalars(
                        select(ScanRecord)
                        .where(
                            ScanRecord.site_id == site.id,
                            ScanRecord.status.in_(("queued", "running")),
                        )
                        .order_by(asc(ScanRecord.id))
                    )
                )
                if older_scans:
                    max_existing_ts = max(
                        old.started_at if old.started_at is not None else old.queued_at
                        for old in older_scans
                    )

            ts = _resolve_tx_now(
                explicit_now,
                min_ts=max_existing_ts,
                error_message="Superseding scan timestamp cannot precede active scan lifecycle timestamps.",
            )

            target_url = f"{validated.origin}{site.target_path}"
            new_scan = ScanRecord(
                site_id=site.id,
                trigger_source=trigger_source,
                status="queued",
                abort_reason=None,
                site_name_snapshot=site.name,
                target_origin_snapshot=validated.origin,
                target_path_snapshot=site.target_path,
                target_url_snapshot=target_url,
                is_local_lab_snapshot=validated.is_local_lab,
                verification_status_snapshot=site.verification_status,
                requested_checks_json=json.dumps(list(checks), separators=(",", ":")),
                completed_checks_count=0,
                failed_checks_count=0,
                skipped_checks_count=0,
                posture_score=None,
                error_code=None,
                error_message=None,
                queued_at=ts,
                started_at=None,
                finished_at=None,
            )
            session.add(new_scan)
            session.flush()

            for old_scan in older_scans:
                reason = self._choose_pending_abort_reason(
                    session, old_scan, default_reason="superseded"
                )
                self._abort_scan_in_session(
                    session,
                    old_scan,
                    abort_reason=reason,
                    explicit_now=explicit_now,
                )
            if older_scans:
                session.flush()

            return _scan_to_view(new_scan)

        return run_write_tx(self._engine, _op)

    def start_scan(
        self,
        scan_id: int,
        *,
        now: datetime | None = None,
    ) -> tuple[ScanView, ValidatedTarget | None]:
        """Transition a queued scan to running, or abort with policy_disabled if a check became inactive.

        Once ``queued -> running`` commits, the scan retains its ``requested_checks``
        snapshot even if a check catalog entry is subsequently deactivated.
        """
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> tuple[ScanView, ValidatedTarget | None]:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            if scan.status != "queued":
                raise InvalidStateTransitionError(
                    f"Only queued scans can start; scan {scan_id} is {scan.status!r}."
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=scan.queued_at,
                error_message="Scan started_at timestamp cannot precede queued_at.",
            )

            site = session.get(SiteRecord, scan.site_id)
            if site is None:
                raise EntityNotFoundError(f"Site {scan.site_id} does not exist.")
            validated = _authorize_persisted_site(site, self._policy)
            if (
                validated.origin != scan.target_origin_snapshot
                or site.target_path != scan.target_path_snapshot
                or validated.url != scan.target_url_snapshot
                or validated.is_local_lab != scan.is_local_lab_snapshot
            ):
                raise AuthorizationPolicyError(
                    f"Site {site.id} target changed after scan {scan_id} was queued; refusing execution against drifted snapshot."
                )

            requested = tuple(json.loads(scan.requested_checks_json))
            active_checks = set(
                session.scalars(
                    select(CheckCatalogRecord.check_id).where(
                        CheckCatalogRecord.check_id.in_(requested),
                        CheckCatalogRecord.is_active.is_(True),
                    )
                )
            )
            inactive = [cid for cid in requested if cid not in active_checks]
            if inactive:
                self._abort_scan_in_session(
                    session,
                    scan,
                    abort_reason="policy_disabled",
                    explicit_now=explicit_now,
                )
                session.flush()
                return _scan_to_view(scan), None

            scan.status = "running"
            scan.started_at = ts
            session.flush()
            return _scan_to_view(scan), validated

        return run_write_tx(self._engine, _op)

    def record_check_result(
        self,
        scan_id: int,
        result: CheckResult,
        *,
        executed_at: datetime | None = None,
    ) -> CheckResultView:
        """Persist a single CheckResult and any FindingObservations incrementally on a running scan."""
        explicit_now = _validate_optional_now(executed_at)

        def _op(session: Session) -> CheckResultView:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            if scan.status != "running" or scan.started_at is None:
                raise InvalidStateTransitionError(
                    f"Cannot record check result for non-running scan {scan_id} ({scan.status!r})."
                )
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=scan.started_at,
                error_message="Check executed_at timestamp cannot precede scan started_at.",
            )
            requested = set(json.loads(scan.requested_checks_json))
            if result.check_id not in requested:
                raise InvalidStateTransitionError(
                    f"Check {result.check_id!r} was not requested by scan {scan_id}."
                )
            existing = session.scalar(
                select(CheckResultRecord).where(
                    CheckResultRecord.scan_id == scan.id,
                    CheckResultRecord.check_id == result.check_id,
                )
            )
            if existing is not None:
                raise InvalidStateTransitionError(
                    f"CheckResult for {result.check_id!r} is already recorded on scan {scan_id}."
                )

            target_origin, assessed_json, error_code, error_message, findings_specs = (
                _validate_check_result_for_scan(
                    result, expected_origin=scan.target_origin_snapshot
                )
            )

            seen_scan_fps = set(
                session.scalars(
                    select(FindingObservationRecord.fingerprint_key).where(
                        FindingObservationRecord.scan_id == scan.id
                    )
                )
            )
            anchors_by_fp = {
                rec.fingerprint_key: rec
                for rec in session.scalars(
                    select(FindingRecord).where(FindingRecord.site_id == scan.site_id)
                )
            }
            emitted_fps_by_check: dict[str, set[str]] = {}

            cr = CheckResultRecord(
                site_id=scan.site_id,
                scan_id=scan.id,
                check_id=result.check_id,
                status=result.status.value,
                is_complete=result.is_complete,
                target_origin=target_origin,
                assessed_controls_json=assessed_json,
                error_code=error_code,
                error_message=error_message,
                executed_at=ts,
            )
            session.add(cr)
            session.flush()

            active_events = self._upsert_findings_and_observations(
                session,
                scan=scan,
                validated_checks=((cr, findings_specs),),
                anchors_by_fp=anchors_by_fp,
                emitted_fps_by_check=emitted_fps_by_check,
                seen_scan_fps=seen_scan_fps,
                ts=ts,
            )
            for evt_cr, anchor, prev_state, new_state in active_events:
                session.add(
                    FindingLifecycleEventRecord(
                        site_id=scan.site_id,
                        scan_id=scan.id,
                        check_result_id=evt_cr.id,
                        finding_record_id=anchor.id,
                        check_id=anchor.check_id,
                        fingerprint_key=anchor.fingerprint_key,
                        previous_state=prev_state,
                        new_state=new_state,
                        created_at=ts,
                    )
                )
            if active_events:
                session.flush()
            return _check_result_to_view(cr)

        return run_write_tx(self._engine, _op)

    def _persist_check_results_batch_in_session(
        self,
        session: Session,
        scan: ScanRecord,
        check_results: Sequence[CheckResult],
        *,
        seen_new_check_ids: set[str],
        explicit_now: datetime | None,
        require_complete_coverage: bool,
    ) -> tuple[
        datetime,
        tuple[CheckResultRecord, ...],
        list[FindingRecord],
        dict[str, set[str]],
        list[tuple[CheckResultRecord, FindingRecord, str | None, str]],
    ]:
        """Validate a batch of CheckResults upfront and flush rows/findings atomically inside an open session."""
        requested = tuple(json.loads(scan.requested_checks_json))
        requested_set = set(requested)
        existing_cr_rows = list(
            session.scalars(
                select(CheckResultRecord).where(CheckResultRecord.scan_id == scan.id)
            )
        )
        cr_by_check_id: dict[str, CheckResultRecord] = {
            row.check_id: row for row in existing_cr_rows
        }
        for result in check_results:
            if result.check_id not in requested_set:
                raise InvalidStateTransitionError(
                    f"Check {result.check_id!r} was not requested by scan {scan.id}."
                )
            if result.check_id in cr_by_check_id:
                raise InvalidStateTransitionError(
                    f"CheckResult for {result.check_id!r} is already persisted on scan {scan.id}."
                )

        if require_complete_coverage:
            combined_check_ids = set(cr_by_check_id) | seen_new_check_ids
            if combined_check_ids != requested_set:
                raise InvalidStateTransitionError(
                    f"Finalization requires 1-to-1 coverage of requested checks {requested!r}; got {sorted(combined_check_ids)!r}."
                )

        min_ref = _min_terminal_scan_ts(scan, existing_cr_rows)
        ts = _resolve_tx_now(
            explicit_now,
            min_ts=min_ref,
            error_message="Scan finished_at timestamp cannot precede started_at or persisted check execution times.",
        )

        # Validate every CheckResult (sanitization, origin, findings) before inserting/flushing any rows.
        validated_new: list[
            tuple[
                CheckResult,
                str | None,
                str,
                str | None,
                str | None,
                list[tuple[FindingObservation, str, str, str]],
            ]
        ] = []
        for result in check_results:
            target_origin, assessed_json, err_code, err_msg, findings_specs = (
                _validate_check_result_for_scan(
                    result, expected_origin=scan.target_origin_snapshot
                )
            )
            validated_new.append(
                (result, target_origin, assessed_json, err_code, err_msg, findings_specs)
            )

        new_cr_findings: list[
            tuple[CheckResultRecord, list[tuple[FindingObservation, str, str, str]]]
        ] = []
        for (
            result,
            target_origin,
            assessed_json,
            err_code,
            err_msg,
            findings_specs,
        ) in validated_new:
            cr = CheckResultRecord(
                site_id=scan.site_id,
                scan_id=scan.id,
                check_id=result.check_id,
                status=result.status.value,
                is_complete=result.is_complete,
                target_origin=target_origin,
                assessed_controls_json=assessed_json,
                error_code=err_code,
                error_message=err_msg,
                executed_at=ts,
            )
            session.add(cr)
            cr_by_check_id[result.check_id] = cr
            new_cr_findings.append((cr, findings_specs))
        if new_cr_findings:
            session.flush()

        all_cr_rows = tuple(cr_by_check_id.values())
        existing_site_findings: list[FindingRecord] = []
        emitted_fps_by_check: dict[str, set[str]] = {}
        pending_events: list[tuple[CheckResultRecord, FindingRecord, str | None, str]] = []
        if new_cr_findings or require_complete_coverage:
            existing_site_findings = list(
                session.scalars(
                    select(FindingRecord).where(FindingRecord.site_id == scan.site_id)
                )
            )
            anchors_by_fp: dict[str, FindingRecord] = {
                rec.fingerprint_key: rec for rec in existing_site_findings
            }
            existing_obs_rows = list(
                session.scalars(
                    select(FindingObservationRecord).where(
                        FindingObservationRecord.scan_id == scan.id
                    )
                )
            )
            seen_scan_fps: set[str] = set()
            for obs_row in existing_obs_rows:
                seen_scan_fps.add(obs_row.fingerprint_key)
                emitted_fps_by_check.setdefault(obs_row.check_id, set()).add(
                    obs_row.fingerprint_key
                )

            pending_events = self._upsert_findings_and_observations(
                session,
                scan=scan,
                validated_checks=new_cr_findings,
                anchors_by_fp=anchors_by_fp,
                emitted_fps_by_check=emitted_fps_by_check,
                seen_scan_fps=seen_scan_fps,
                ts=ts,
            )

        return ts, all_cr_rows, existing_site_findings, emitted_fps_by_check, pending_events

    @staticmethod
    def _add_lifecycle_events_in_session(
        session: Session,
        *,
        scan: ScanRecord,
        pending_events: Sequence[tuple[CheckResultRecord, FindingRecord, str | None, str]],
        ts: datetime,
    ) -> None:
        """Append FindingLifecycleEventRecord rows and flush if any were queued."""
        if not pending_events:
            return
        for cr, anchor, prev_state, new_state in pending_events:
            session.add(
                FindingLifecycleEventRecord(
                    site_id=scan.site_id,
                    scan_id=scan.id,
                    check_result_id=cr.id,
                    finding_record_id=anchor.id,
                    check_id=anchor.check_id,
                    fingerprint_key=anchor.fingerprint_key,
                    previous_state=prev_state,
                    new_state=new_state,
                    created_at=ts,
                )
            )
        session.flush()

    def finalize_scan(
        self,
        scan_id: int,
        check_results: Sequence[CheckResult] = (),
        *,
        posture_score: int | None = None,
        now: datetime | None = None,
    ) -> ScanView:
        """Atomically persist remaining results, reconcile prior incremental results, finalize scan, and resolve eligible findings."""
        if posture_score is not None and not (
            isinstance(posture_score, int)
            and not isinstance(posture_score, bool)
            and 0 <= posture_score <= 100
        ):
            raise ValueError("posture_score must be an integer between 0 and 100.")
        explicit_now = _validate_optional_now(now)
        seen_new_check_ids = _validate_unique_batch_check_ids(check_results)

        def _op(session: Session) -> ScanView:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            if scan.status != "running" or scan.started_at is None:
                raise InvalidStateTransitionError(
                    f"Only running scans can be finalized; scan {scan_id} is {scan.status!r}."
                )

            requested = tuple(json.loads(scan.requested_checks_json))
            (
                ts,
                all_cr_rows,
                existing_site_findings,
                emitted_fps_by_check,
                pending_events,
            ) = self._persist_check_results_batch_in_session(
                session,
                scan,
                check_results,
                seen_new_check_ids=seen_new_check_ids,
                explicit_now=explicit_now,
                require_complete_coverage=True,
            )

            completed_count, failed_count, skipped_count = _check_counts_from_records(
                all_cr_rows
            )
            errored_rows = [
                (row.error_code, row.error_message)
                for row in sorted(all_cr_rows, key=lambda r: r.id)
                if row.status == "error"
            ]
            incomplete_finding_rows = [
                row for row in all_cr_rows if row.status == "finding" and not row.is_complete
            ]
            total_requested = len(requested)

            if skipped_count == total_requested:
                terminal_status = "aborted"
                abort_reason: str | None = "all_checks_skipped"
                final_err_code: str | None = None
                final_err_msg: str | None = None
                if posture_score is not None:
                    raise InvalidStateTransitionError(
                        "Cannot assign posture_score to an all-skipped aborted scan."
                    )
                final_score: int | None = None
            elif completed_count == total_requested:
                terminal_status = "completed"
                abort_reason = None
                final_err_code = None
                final_err_msg = None
                final_score = posture_score
            elif completed_count >= 1 or incomplete_finding_rows:
                terminal_status = "partial"
                abort_reason = None
                final_score = posture_score
                if errored_rows:
                    final_err_code, final_err_msg = errored_rows[0]
                else:
                    final_err_code = None
                    final_err_msg = None
            else:
                terminal_status = "failed"
                abort_reason = None
                if posture_score is not None:
                    raise InvalidStateTransitionError(
                        "Cannot assign posture_score to a failed scan."
                    )
                final_score = None
                raw_code = (
                    errored_rows[0][0]
                    if errored_rows and errored_rows[0][0]
                    else "scan_checks_failed"
                )
                raw_msg = (
                    errored_rows[0][1]
                    if errored_rows and errored_rows[0][1]
                    else "All executed posture checks failed."
                )
                final_err_code, final_err_msg = _sanitize_error_pair(raw_code, raw_msg)

            # FR-15: Only complete PASSED or FINDING checks in a completed/partial scan resolve findings.
            if terminal_status in ("completed", "partial"):
                eligible_complete_checks = {
                    cr.check_id: cr
                    for cr in all_cr_rows
                    if cr.status in ("passed", "finding") and cr.is_complete
                }
                for anchor in existing_site_findings:
                    if anchor.lifecycle_state not in _OPEN_LIFECYCLE_STATES:
                        continue
                    complete_cr = eligible_complete_checks.get(anchor.check_id)
                    if complete_cr is None:
                        continue
                    seen_in_check = emitted_fps_by_check.get(anchor.check_id, set())
                    if anchor.fingerprint_key in seen_in_check:
                        continue
                    prev_state = anchor.lifecycle_state
                    anchor.lifecycle_state = "resolved"
                    anchor.last_resolved_scan_id = scan.id
                    anchor.last_resolved_at = ts
                    anchor.updated_at = ts
                    pending_events.append((complete_cr, anchor, prev_state, "resolved"))

            session.flush()

            # Flush Step 4: terminal scan state (required before resolved lifecycle events)
            scan.status = terminal_status
            scan.abort_reason = abort_reason
            scan.completed_checks_count = completed_count
            scan.failed_checks_count = failed_count
            scan.skipped_checks_count = skipped_count
            scan.posture_score = final_score
            scan.error_code = final_err_code
            scan.error_message = final_err_msg
            scan.finished_at = ts
            session.flush()

            # Flush Step 5: finding_lifecycle_events (after observations AND terminal scan status)
            self._add_lifecycle_events_in_session(
                session, scan=scan, pending_events=pending_events, ts=ts
            )

            return _scan_to_view(scan)

        return run_write_tx(self._engine, _op)

    def fail_scan(
        self,
        scan_id: int,
        *,
        error_code: str,
        error_message: str,
        check_results: Sequence[CheckResult] = (),
        now: datetime | None = None,
    ) -> ScanView:
        """Transition a queued or running scan to failed while preserving any errored/skipped checks."""
        clean_code, clean_message = _sanitize_error_pair(error_code, error_message)
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanView:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            if scan.status not in ("queued", "running"):
                raise InvalidStateTransitionError(
                    f"Cannot fail scan {scan_id} in terminal state {scan.status!r}."
                )
            if scan.status == "queued":
                if check_results:
                    raise InvalidStateTransitionError(
                        "Queued scan failure cannot attach check_results."
                    )
                ts = _resolve_tx_now(
                    explicit_now,
                    min_ts=scan.queued_at,
                    error_message="Scan finished_at timestamp cannot precede started_at/queued_at or persisted check execution times.",
                )
                scan.status = "failed"
                scan.abort_reason = None
                scan.completed_checks_count = 0
                scan.failed_checks_count = 0
                scan.skipped_checks_count = 0
                scan.posture_score = None
                scan.error_code = clean_code
                scan.error_message = clean_message
                scan.finished_at = ts
                session.flush()
                return _scan_to_view(scan)

            requested = tuple(json.loads(scan.requested_checks_json))
            existing_cr_rows = list(
                session.scalars(
                    select(CheckResultRecord).where(CheckResultRecord.scan_id == scan.id)
                )
            )
            ref_ts = _min_terminal_scan_ts(scan, existing_cr_rows)
            ts = _resolve_tx_now(
                explicit_now,
                min_ts=ref_ts,
                error_message="Scan finished_at timestamp cannot precede started_at/queued_at or persisted check execution times.",
            )

            if check_results:
                existing_ids = {row.check_id for row in existing_cr_rows}
                for result in check_results:
                    if result.check_id in existing_ids or result.check_id not in requested:
                        raise InvalidStateTransitionError(
                            f"Invalid CheckResult {result.check_id!r} for scan {scan_id}."
                        )
                    target_origin, assessed_json, c_err, c_msg, _ = (
                        _validate_check_result_for_scan(
                            result, expected_origin=scan.target_origin_snapshot
                        )
                    )
                    new_cr = CheckResultRecord(
                        site_id=scan.site_id,
                        scan_id=scan.id,
                        check_id=result.check_id,
                        status=result.status.value,
                        is_complete=result.is_complete,
                        target_origin=target_origin,
                        assessed_controls_json=assessed_json,
                        error_code=c_err,
                        error_message=c_msg,
                        executed_at=ts,
                    )
                    session.add(new_cr)
                    existing_cr_rows.append(new_cr)
                    existing_ids.add(result.check_id)
                session.flush()

            persisted = existing_cr_rows
            if len(persisted) != len(requested):
                raise InvalidStateTransitionError(
                    "Running->failed requires a check_result for every requested check."
                )
            completed, failed, skipped = _check_counts_from_records(persisted)
            incomplete_finding_count = sum(
                1 for row in persisted if row.status == "finding" and not row.is_complete
            )
            errored_count = sum(1 for row in persisted if row.status == "error")
            if completed != 0 or incomplete_finding_count != 0 or errored_count == 0:
                raise InvalidStateTransitionError(
                    "Running->failed requires zero completed/finding checks and at least one errored check."
                )

            scan.status = "failed"
            scan.abort_reason = None
            scan.completed_checks_count = completed
            scan.failed_checks_count = failed
            scan.skipped_checks_count = skipped
            scan.posture_score = None
            scan.error_code = clean_code
            scan.error_message = clean_message
            scan.finished_at = ts
            session.flush()
            return _scan_to_view(scan)

        return run_write_tx(self._engine, _op)

    def _abort_scan_in_session(
        self,
        session: Session,
        scan: ScanRecord,
        *,
        abort_reason: str,
        explicit_now: datetime | None,
    ) -> None:
        if abort_reason not in ABORT_REASONS:
            raise InvalidStateTransitionError(f"Unsupported abort_reason: {abort_reason!r}.")
        if scan.status not in ("queued", "running"):
            raise InvalidStateTransitionError(
                f"Cannot abort scan {scan.id} in state {scan.status!r}."
            )

        requested = tuple(json.loads(scan.requested_checks_json))
        persisted = list(
            session.scalars(
                select(CheckResultRecord).where(CheckResultRecord.scan_id == scan.id)
            )
        )
        completed, failed, skipped = _check_counts_from_records(persisted)

        ref_ts = _min_terminal_scan_ts(scan, persisted)
        now_utc = _resolve_tx_now(
            explicit_now,
            min_ts=ref_ts,
            error_message="Abort finished_at timestamp cannot precede started_at/queued_at.",
        )

        if scan.status == "queued" and persisted:
            raise InvalidStateTransitionError(
                "Queued scan cannot have persisted check_results."
            )

        if abort_reason == "policy_disabled":
            if scan.status != "queued":
                raise InvalidStateTransitionError(
                    "abort_reason='policy_disabled' is valid only for queued -> aborted."
                )
            active_checks = set(
                session.scalars(
                    select(CheckCatalogRecord.check_id).where(
                        CheckCatalogRecord.check_id.in_(requested),
                        CheckCatalogRecord.is_active.is_(True),
                    )
                )
            )
            if len(active_checks) == len(requested):
                raise InvalidStateTransitionError(
                    "abort_reason='policy_disabled' requires an inactive requested check."
                )

        if abort_reason == "all_checks_skipped":
            if scan.status != "running" or skipped != len(requested):
                raise InvalidStateTransitionError(
                    "abort_reason='all_checks_skipped' requires running->aborted with all checks skipped."
                )
        elif scan.status == "running" and skipped == len(requested):
            raise InvalidStateTransitionError(
                "All-skipped running->aborted scan must use abort_reason='all_checks_skipped'."
            )

        if abort_reason == "superseded":
            newer = session.scalar(
                select(ScanRecord.id).where(
                    ScanRecord.site_id == scan.site_id,
                    ScanRecord.id != scan.id,
                    (
                        (ScanRecord.queued_at > scan.queued_at)
                        | (
                            (ScanRecord.queued_at == scan.queued_at)
                            & (ScanRecord.id > scan.id)
                        )
                    ),
                )
            )
            if newer is None:
                raise InvalidStateTransitionError(
                    "abort_reason='superseded' requires a newer scan on the same site."
                )

        scan.status = "aborted"
        scan.abort_reason = abort_reason
        scan.completed_checks_count = completed
        scan.failed_checks_count = failed
        scan.skipped_checks_count = skipped
        scan.posture_score = None
        scan.error_code = None
        scan.error_message = None
        scan.finished_at = now_utc

    def abort_scan(
        self,
        scan_id: int,
        *,
        abort_reason: str,
        now: datetime | None = None,
    ) -> ScanView:
        """Abort a queued or running scan according to the approved abort_reason matrix."""
        explicit_now = _validate_optional_now(now)

        def _op(session: Session) -> ScanView:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            self._abort_scan_in_session(
                session, scan, abort_reason=abort_reason, explicit_now=explicit_now
            )
            session.flush()
            return _scan_to_view(scan)

        return run_write_tx(self._engine, _op)

    def cancel_scan(
        self,
        scan_id: int,
        check_results: Sequence[CheckResult] = (),
        *,
        now: datetime | None = None,
    ) -> ScanView:
        """Abort a queued or running scan atomically, optionally persisting collected check results."""
        explicit_now = _validate_optional_now(now)
        seen_new_check_ids = _validate_unique_batch_check_ids(check_results)

        def _op(session: Session) -> ScanView:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            if scan.status not in ("queued", "running"):
                raise InvalidStateTransitionError(
                    f"Cannot abort scan {scan.id} in state {scan.status!r}."
                )

            pending_events: list[
                tuple[CheckResultRecord, FindingRecord, str | None, str]
            ] = []
            abort_ts: datetime | None = explicit_now
            if scan.status == "queued":
                if check_results:
                    raise InvalidStateTransitionError(
                        "Queued scan cancellation cannot attach check_results."
                    )
            else:
                if scan.started_at is None:
                    raise InvalidStateTransitionError(
                        f"Cannot cancel running scan {scan_id} without started_at."
                    )
                (
                    abort_ts,
                    _all_cr_rows,
                    _existing_site_findings,
                    _emitted_fps_by_check,
                    pending_events,
                ) = self._persist_check_results_batch_in_session(
                    session,
                    scan,
                    check_results,
                    seen_new_check_ids=seen_new_check_ids,
                    explicit_now=explicit_now,
                    require_complete_coverage=False,
                )
                session.flush()

            reason = self._choose_pending_abort_reason(
                session, scan, default_reason="user_cancelled"
            )
            self._abort_scan_in_session(
                session,
                scan,
                abort_reason=reason,
                explicit_now=abort_ts,
            )
            session.flush()

            if abort_ts is not None:
                # Cancellation never resolves open findings; emit only active observation events.
                self._add_lifecycle_events_in_session(
                    session, scan=scan, pending_events=pending_events, ts=abort_ts
                )

            return _scan_to_view(scan)

        return run_write_tx(self._engine, _op)

    def abort_interrupted_scans(
        self,
        *,
        include_queued: bool = False,
        now: datetime | None = None,
    ) -> list[ScanView]:
        """Recover unfinished running (and optionally queued) scans as shutdown_interrupted."""
        explicit_now = _validate_optional_now(now)
        target_statuses = ("queued", "running") if include_queued else ("running",)

        def _op(session: Session) -> list[ScanView]:
            scans = list(
                session.scalars(
                    select(ScanRecord)
                    .where(ScanRecord.status.in_(target_statuses))
                    .order_by(asc(ScanRecord.id))
                )
            )
            aborted_views: list[ScanView] = []
            for scan in scans:
                reason = self._choose_pending_abort_reason(
                    session, scan, default_reason="shutdown_interrupted"
                )
                ref_ts = scan.started_at if scan.started_at is not None else scan.queued_at
                finish_ts = (
                    explicit_now
                    if explicit_now is not None and explicit_now >= ref_ts
                    else (ref_ts if explicit_now is not None else None)
                )
                self._abort_scan_in_session(
                    session, scan, abort_reason=reason, explicit_now=finish_ts
                )
                aborted_views.append(_scan_to_view(scan))
            session.flush()
            return aborted_views

        return run_write_tx(self._engine, _op)

    def get_scan(self, scan_id: int) -> ScanView:
        """Return an immutable snapshot of a scan record."""

        def _op(session: Session) -> ScanView:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                raise EntityNotFoundError(f"Scan {scan_id} does not exist.")
            return _scan_to_view(scan)

        return run_read_tx(self._engine, _op)

    def list_scans_for_site(self, site_id: int) -> list[ScanView]:
        """Return all scans belonging to a site ordered newest-first by id."""

        def _op(session: Session) -> list[ScanView]:
            stmt = (
                select(ScanRecord)
                .where(ScanRecord.site_id == site_id)
                .order_by(desc(ScanRecord.id))
            )
            return [_scan_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)

    def list_check_results(self, scan_id: int) -> list[CheckResultView]:
        """Return persisted per-check results for a scan."""

        def _op(session: Session) -> list[CheckResultView]:
            stmt = (
                select(CheckResultRecord)
                .where(CheckResultRecord.scan_id == scan_id)
                .order_by(asc(CheckResultRecord.id))
            )
            return [_check_result_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)

    def list_findings_for_site(
        self,
        site_id: int,
        *,
        lifecycle_state: str | None = None,
    ) -> list[FindingSummaryView]:
        """Return per-site finding anchors optionally filtered by lifecycle_state."""
        if lifecycle_state is not None and lifecycle_state not in LIFECYCLE_STATES:
            raise ValueError(f"Unsupported lifecycle_state filter: {lifecycle_state!r}.")

        def _op(session: Session) -> list[FindingSummaryView]:
            stmt = select(FindingRecord).where(FindingRecord.site_id == site_id)
            if lifecycle_state is not None:
                stmt = stmt.where(FindingRecord.lifecycle_state == lifecycle_state)
            stmt = stmt.order_by(asc(FindingRecord.id))
            return [_finding_record_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)

    def list_observations_for_scan(self, scan_id: int) -> list[FindingObservationView]:
        """Return immutable finding observations recorded for a scan."""

        def _op(session: Session) -> list[FindingObservationView]:
            stmt = (
                select(FindingObservationRecord)
                .where(FindingObservationRecord.scan_id == scan_id)
                .order_by(asc(FindingObservationRecord.id))
            )
            return [_observation_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)

    def list_lifecycle_events_for_scan(
        self, scan_id: int
    ) -> list[FindingLifecycleEventView]:
        """Return immutable finding lifecycle transition events emitted by a scan."""

        def _op(session: Session) -> list[FindingLifecycleEventView]:
            stmt = (
                select(FindingLifecycleEventRecord)
                .where(FindingLifecycleEventRecord.scan_id == scan_id)
                .order_by(asc(FindingLifecycleEventRecord.id))
            )
            return [_lifecycle_event_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)

    def list_lifecycle_events_for_finding(
        self, finding_record_id: int
    ) -> list[FindingLifecycleEventView]:
        """Return full immutable lifecycle transition history for one finding anchor."""

        def _op(session: Session) -> list[FindingLifecycleEventView]:
            stmt = (
                select(FindingLifecycleEventRecord)
                .where(
                    FindingLifecycleEventRecord.finding_record_id == finding_record_id
                )
                .order_by(asc(FindingLifecycleEventRecord.id))
            )
            return [_lifecycle_event_to_view(row) for row in session.scalars(stmt)]

        return run_read_tx(self._engine, _op)
