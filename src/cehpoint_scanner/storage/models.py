"""SQLAlchemy 2.x ORM models, SQLite CHECK constraints, and integrity triggers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import re

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    TypeDecorator,
    UniqueConstraint,
    text,
)
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

_UTC_TS_REGEX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
_UTC_TS_GLOB = (
    "[0-9][0-9][0-9][0-9]-[0-1][0-9]-[0-3][0-9]"
    "T[0-2][0-9]:[0-5][0-9]:[0-5][0-9][.][0-9][0-9][0-9][0-9][0-9][0-9]Z"
)

SCAN_STATUSES: tuple[str, ...] = (
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
    "aborted",
)
TERMINAL_SCAN_STATUSES: frozenset[str] = frozenset(
    {"completed", "partial", "failed", "aborted"}
)
ABORT_REASONS: tuple[str, ...] = (
    "user_cancelled",
    "all_checks_skipped",
    "policy_disabled",
    "superseded",
    "shutdown_interrupted",
)
CHECK_STATUS_VALUES: tuple[str, ...] = ("passed", "finding", "error", "skipped")
LIFECYCLE_STATES: tuple[str, ...] = ("new", "persistent", "resolved", "reappeared")
OBSERVATION_LIFECYCLE_STATES: tuple[str, ...] = ("new", "persistent", "reappeared")
SEVERITY_VALUES: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
)
CONDITION_VALUES: tuple[str, ...] = (
    "pass",
    "missing",
    "weak",
    "malformed",
    "not_applicable",
)
VERIFICATION_STATUSES: tuple[str, ...] = (
    "unverified",
    "verified",
    "failed",
    "expired",
)
VERIFICATION_METHODS: tuple[str, ...] = (
    "none",
    "dns_txt",
    "file_token",
    "local_lab",
)
CHALLENGE_METHODS: tuple[str, ...] = ("dns_txt", "file_token")
CHALLENGE_STATUSES: tuple[str, ...] = (
    "pending",
    "verified",
    "failed",
    "expired",
    "superseded",
    "exhausted",
)
TERMINAL_CHALLENGE_STATUSES: frozenset[str] = frozenset(
    {"verified", "failed", "expired", "superseded", "exhausted"}
)
OWNERSHIP_CHALLENGE_TRIGGER_NAMES: tuple[str, ...] = (
    "trg_ownership_challenges_insert_guard",
    "trg_ownership_challenges_state_machine",
    "trg_ownership_challenges_no_delete",
)
TRIGGER_SOURCES: tuple[str, ...] = ("manual", "cli", "batch", "scheduled")


def _utc_ts_check_sql(column: str, *, nullable: bool = False) -> str:
    """Return a SQLite CHECK predicate enforcing canonical Gregorian UTC timestamps."""
    yr = f"CAST(substr({column}, 1, 4) AS INTEGER)"
    mo = f"substr({column}, 6, 2)"
    dy = f"substr({column}, 9, 2)"
    hr = f"substr({column}, 12, 2)"
    is_leap = f"(({yr} % 4 = 0 AND {yr} % 100 != 0) OR ({yr} % 400 = 0))"
    core = (
        f"(typeof({column}) = 'text' "
        f"AND {column} GLOB '{_UTC_TS_GLOB}' "
        f"AND {yr} BETWEEN 1 AND 9999 "
        f"AND {hr} BETWEEN '00' AND '23' "
        f"AND ("
        f"({mo} IN ('01','03','05','07','08','10','12') AND {dy} BETWEEN '01' AND '31') "
        f"OR ({mo} IN ('04','06','09','11') AND {dy} BETWEEN '01' AND '30') "
        f"OR ({mo} = '02' AND {is_leap} AND {dy} BETWEEN '01' AND '29') "
        f"OR ({mo} = '02' AND NOT {is_leap} AND {dy} BETWEEN '01' AND '28')"
        f"))"
    )
    if nullable:
        return f"({column} IS NULL OR {core})"
    return core


class UTCDateTime(TypeDecorator[datetime]):
    """Strict canonical ``YYYY-MM-DDTHH:MM:SS.ffffffZ`` UTC timestamp type."""

    impl = String(27)
    cache_ok = True

    def process_bind_param(
        self, value: datetime | None, dialect: Dialect
    ) -> str | None:
        if value is None:
            return None
        if not isinstance(value, datetime):
            raise TypeError(f"Expected datetime or None, got {type(value).__name__}.")
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError(
                "Naive datetime values are not allowed; provide an aware UTC datetime."
            )
        if value.utcoffset() != timedelta(0):
            raise ValueError(
                "Non-UTC datetime values are not allowed; convert to UTC before binding."
            )
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    def process_result_value(
        self, value: str | None, dialect: Dialect
    ) -> datetime | None:
        if value is None:
            return None
        if not isinstance(value, str) or not _UTC_TS_REGEX.fullmatch(value):
            raise ValueError(
                f"Stored timestamp {value!r} violates canonical UTC format."
            )
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)


class Base(DeclarativeBase):
    """Declarative base for all scanner persistence models."""


class SchemaMigrationRecord(Base):
    """Tracks applied schema migration versions for idempotent initialization."""

    __tablename__ = "schema_migrations"
    __table_args__ = (
        CheckConstraint(
            "typeof(version) = 'integer' AND version >= 1",
            name="ck_schema_migrations_version",
        ),
        CheckConstraint(
            _utc_ts_check_sql("applied_at"),
            name="ck_schema_migrations_applied_at_utc",
        ),
    )

    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    description: Mapped[str] = mapped_column(String(255), nullable=False)
    applied_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class CheckCatalogRecord(Base):
    """Database catalog of registered posture check IDs."""

    __tablename__ = "check_catalog"
    __table_args__ = (
        CheckConstraint("length(check_id) BETWEEN 1 AND 64", name="ck_check_catalog_id_len"),
        CheckConstraint(
            "typeof(is_active) = 'integer' AND is_active IN (0, 1)",
            name="ck_check_catalog_is_active_bool",
        ),
        CheckConstraint(
            "typeof(introduced_in_version) = 'integer' AND introduced_in_version >= 1",
            name="ck_check_catalog_version_int",
        ),
    )

    check_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    title: Mapped[str] = mapped_column(String(120), nullable=False)
    is_active: Mapped[bool] = mapped_column(
        Boolean(create_constraint=False), nullable=False, default=True
    )
    introduced_in_version: Mapped[int] = mapped_column(Integer, nullable=False)


class SiteRecord(Base):
    """Registered target origin and verification metadata."""

    __tablename__ = "sites"
    __table_args__ = (
        CheckConstraint("scheme IN ('http', 'https')", name="ck_sites_scheme"),
        CheckConstraint(
            "typeof(port) = 'integer' AND port BETWEEN 1 AND 65535",
            name="ck_sites_port",
        ),
        CheckConstraint(
            "typeof(is_local_lab) = 'integer' AND is_local_lab IN (0, 1)",
            name="ck_sites_is_local_lab_bool",
        ),
        CheckConstraint(
            "typeof(is_active) = 'integer' AND is_active IN (0, 1)",
            name="ck_sites_is_active_bool",
        ),
        CheckConstraint(
            f"verification_status IN {VERIFICATION_STATUSES!r}",
            name="ck_sites_verification_status",
        ),
        CheckConstraint(
            f"verification_method IN {VERIFICATION_METHODS!r}",
            name="ck_sites_verification_method",
        ),
        CheckConstraint(
            "(is_active = 1 AND deleted_at IS NULL) OR (is_active = 0)",
            name="ck_sites_active_deleted_consistency",
        ),
        CheckConstraint(_utc_ts_check_sql("verified_at", nullable=True), name="ck_sites_verified_at_utc"),
        CheckConstraint(_utc_ts_check_sql("deleted_at", nullable=True), name="ck_sites_deleted_at_utc"),
        CheckConstraint(_utc_ts_check_sql("created_at"), name="ck_sites_created_at_utc"),
        CheckConstraint(_utc_ts_check_sql("updated_at"), name="ck_sites_updated_at_utc"),
        Index("ix_sites_active_deleted_local", "is_active", "deleted_at", "is_local_lab"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    normalized_origin: Mapped[str] = mapped_column(
        String(512), nullable=False, unique=True
    )
    target_path: Mapped[str] = mapped_column(String(1024), nullable=False, default="/")
    scheme: Mapped[str] = mapped_column(String(8), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    is_local_lab: Mapped[bool] = mapped_column(
        Boolean(create_constraint=False), nullable=False, default=False
    )
    verification_status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="unverified"
    )
    verification_method: Mapped[str] = mapped_column(
        String(16), nullable=False, default="none"
    )
    verified_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    is_active: Mapped[bool] = mapped_column(
        Boolean(create_constraint=False), nullable=False, default=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class ScanRecord(Base):
    """Per-site scan execution record with immutable target snapshot and state checks."""

    __tablename__ = "scans"
    __table_args__ = (
        UniqueConstraint("site_id", "id", name="uq_scans_site_id_id"),
        CheckConstraint(f"trigger_source IN {TRIGGER_SOURCES!r}", name="ck_scans_trigger_source"),
        CheckConstraint(f"status IN {SCAN_STATUSES!r}", name="ck_scans_status"),
        CheckConstraint(
            f"(abort_reason IS NULL OR abort_reason IN {ABORT_REASONS!r})",
            name="ck_scans_abort_reason",
        ),
        CheckConstraint(
            "typeof(is_local_lab_snapshot) = 'integer' AND is_local_lab_snapshot IN (0, 1)",
            name="ck_scans_is_local_lab_snapshot_bool",
        ),
        CheckConstraint(
            f"verification_status_snapshot IN {VERIFICATION_STATUSES!r}",
            name="ck_scans_verif_status_snapshot",
        ),
        CheckConstraint(
            "json_valid(requested_checks_json) "
            "AND json_type(requested_checks_json) = 'array' "
            "AND json_array_length(requested_checks_json) >= 1",
            name="ck_scans_requested_checks_array",
        ),
        CheckConstraint(
            "typeof(completed_checks_count) = 'integer' AND completed_checks_count >= 0",
            name="ck_scans_completed_count_int",
        ),
        CheckConstraint(
            "typeof(failed_checks_count) = 'integer' AND failed_checks_count >= 0",
            name="ck_scans_failed_count_int",
        ),
        CheckConstraint(
            "typeof(skipped_checks_count) = 'integer' AND skipped_checks_count >= 0",
            name="ck_scans_skipped_count_int",
        ),
        CheckConstraint(
            "posture_score IS NULL OR (typeof(posture_score) = 'integer' AND posture_score BETWEEN 0 AND 100)",
            name="ck_scans_posture_score_int",
        ),
        CheckConstraint(_utc_ts_check_sql("queued_at"), name="ck_scans_queued_at_utc"),
        CheckConstraint(_utc_ts_check_sql("started_at", nullable=True), name="ck_scans_started_at_utc"),
        CheckConstraint(_utc_ts_check_sql("finished_at", nullable=True), name="ck_scans_finished_at_utc"),
        CheckConstraint(
            "("
            "(status = 'queued' AND started_at IS NULL AND finished_at IS NULL "
            "AND posture_score IS NULL AND abort_reason IS NULL "
            "AND error_code IS NULL AND error_message IS NULL "
            "AND completed_checks_count = 0 AND failed_checks_count = 0 AND skipped_checks_count = 0)"
            " OR "
            "(status = 'running' AND started_at IS NOT NULL AND started_at >= queued_at "
            "AND finished_at IS NULL AND posture_score IS NULL AND abort_reason IS NULL "
            "AND error_code IS NULL AND error_message IS NULL "
            "AND completed_checks_count = 0 AND failed_checks_count = 0 AND skipped_checks_count = 0)"
            " OR "
            "(status = 'completed' AND started_at IS NOT NULL AND finished_at IS NOT NULL "
            "AND started_at >= queued_at AND finished_at >= started_at "
            "AND abort_reason IS NULL AND error_code IS NULL AND error_message IS NULL "
            "AND completed_checks_count = json_array_length(requested_checks_json) "
            "AND failed_checks_count = 0 AND skipped_checks_count = 0)"
            " OR "
            "(status = 'partial' AND started_at IS NOT NULL AND finished_at IS NOT NULL "
            "AND started_at >= queued_at AND finished_at >= started_at "
            "AND abort_reason IS NULL "
            "AND (completed_checks_count + failed_checks_count + skipped_checks_count) = json_array_length(requested_checks_json) "
            "AND (failed_checks_count >= 1 OR skipped_checks_count >= 1))"
            " OR "
            "(status = 'failed' AND finished_at IS NOT NULL AND finished_at >= queued_at "
            "AND posture_score IS NULL AND abort_reason IS NULL "
            "AND error_code IS NOT NULL AND error_message IS NOT NULL "
            "AND completed_checks_count = 0 "
            "AND ("
            "(started_at IS NULL AND failed_checks_count = 0 AND skipped_checks_count = 0) "
            "OR (started_at IS NOT NULL AND started_at >= queued_at AND finished_at >= started_at "
            "AND failed_checks_count >= 1 "
            "AND (failed_checks_count + skipped_checks_count) = json_array_length(requested_checks_json))"
            "))"
            " OR "
            "(status = 'aborted' AND finished_at IS NOT NULL AND finished_at >= queued_at "
            "AND posture_score IS NULL AND abort_reason IS NOT NULL "
            "AND error_code IS NULL AND error_message IS NULL "
            "AND ("
            "(started_at IS NULL AND completed_checks_count = 0 AND failed_checks_count = 0 AND skipped_checks_count = 0) "
            "OR (started_at IS NOT NULL AND started_at >= queued_at AND finished_at >= started_at "
            "AND (completed_checks_count + failed_checks_count + skipped_checks_count) <= json_array_length(requested_checks_json))"
            "))"
            ")",
            name="ck_scans_status_invariants",
        ),
        Index("ix_scans_site_queued", "site_id", "queued_at"),
        Index("ix_scans_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("sites.id", ondelete="RESTRICT"), nullable=False
    )
    trigger_source: Mapped[str] = mapped_column(String(16), nullable=False, default="manual")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="queued")
    abort_reason: Mapped[str | None] = mapped_column(String(32), nullable=True)

    site_name_snapshot: Mapped[str] = mapped_column(String(120), nullable=False)
    target_origin_snapshot: Mapped[str] = mapped_column(String(512), nullable=False)
    target_path_snapshot: Mapped[str] = mapped_column(String(1024), nullable=False)
    target_url_snapshot: Mapped[str] = mapped_column(String(1536), nullable=False)
    is_local_lab_snapshot: Mapped[bool] = mapped_column(
        Boolean(create_constraint=False), nullable=False
    )
    verification_status_snapshot: Mapped[str] = mapped_column(String(16), nullable=False)

    requested_checks_json: Mapped[str] = mapped_column(Text, nullable=False)
    completed_checks_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_checks_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    skipped_checks_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    posture_score: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(512), nullable=True)

    queued_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


class CheckResultRecord(Base):
    """Per-check execution outcome belonging to one scan and site."""

    __tablename__ = "check_results"
    __table_args__ = (
        ForeignKeyConstraint(
            ["site_id", "scan_id"],
            ["scans.site_id", "scans.id"],
            ondelete="RESTRICT",
            name="fk_check_results_site_scan",
        ),
        UniqueConstraint("scan_id", "check_id", name="uq_check_results_scan_check"),
        UniqueConstraint(
            "site_id",
            "scan_id",
            "id",
            "check_id",
            name="uq_check_results_composite_ref",
        ),
        CheckConstraint(f"status IN {CHECK_STATUS_VALUES!r}", name="ck_check_results_status"),
        CheckConstraint(
            "typeof(is_complete) = 'integer' AND is_complete IN (0, 1)",
            name="ck_check_results_is_complete_bool",
        ),
        CheckConstraint(
            "json_valid(assessed_controls_json) AND json_type(assessed_controls_json) = 'object'",
            name="ck_check_results_assessed_controls_obj",
        ),
        CheckConstraint(
            "("
            "(status IN ('error', 'skipped') AND is_complete = 0) "
            "OR (status = 'passed' AND is_complete = 1 AND error_code IS NULL AND error_message IS NULL) "
            "OR (status = 'finding' AND (error_code IS NULL OR is_complete = 0))"
            ")",
            name="ck_check_results_completeness",
        ),
        CheckConstraint(_utc_ts_check_sql("executed_at"), name="ck_check_results_executed_at_utc"),
        Index("ix_check_results_scan_status", "scan_id", "status", "is_complete"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    check_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("check_catalog.check_id", ondelete="RESTRICT"), nullable=False
    )
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    is_complete: Mapped[bool] = mapped_column(
        Boolean(create_constraint=False), nullable=False
    )
    target_origin: Mapped[str | None] = mapped_column(String(512), nullable=True)
    assessed_controls_json: Mapped[str] = mapped_column(Text, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(512), nullable=True)
    executed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class FindingRecord(Base):
    """Canonical per-site fingerprint anchor tracking current finding lifecycle state."""

    __tablename__ = "finding_records"
    __table_args__ = (
        UniqueConstraint(
            "site_id", "fingerprint_key", name="uq_finding_records_site_fp"
        ),
        UniqueConstraint(
            "site_id",
            "id",
            "check_id",
            "fingerprint_key",
            name="uq_finding_records_composite_ref",
        ),
        ForeignKeyConstraint(
            ["site_id", "first_seen_scan_id"],
            ["scans.site_id", "scans.id"],
            ondelete="RESTRICT",
            name="fk_finding_records_first_seen_scan",
        ),
        ForeignKeyConstraint(
            ["site_id", "last_seen_scan_id"],
            ["scans.site_id", "scans.id"],
            ondelete="RESTRICT",
            name="fk_finding_records_last_seen_scan",
        ),
        ForeignKeyConstraint(
            ["site_id", "last_resolved_scan_id"],
            ["scans.site_id", "scans.id"],
            ondelete="RESTRICT",
            name="fk_finding_records_last_resolved_scan",
        ),
        CheckConstraint(f"lifecycle_state IN {LIFECYCLE_STATES!r}", name="ck_finding_records_state"),
        CheckConstraint(f"latest_severity IN {SEVERITY_VALUES!r}", name="ck_finding_records_severity"),
        CheckConstraint(
            "typeof(occurrence_count) = 'integer' AND occurrence_count >= 1",
            name="ck_finding_records_occ_count",
        ),
        CheckConstraint(
            "typeof(reappearance_count) = 'integer' AND reappearance_count >= 0",
            name="ck_finding_records_reapp_count",
        ),
        CheckConstraint(_utc_ts_check_sql("first_seen_at"), name="ck_finding_records_first_seen_utc"),
        CheckConstraint(_utc_ts_check_sql("last_seen_at"), name="ck_finding_records_last_seen_utc"),
        CheckConstraint(_utc_ts_check_sql("last_resolved_at", nullable=True), name="ck_finding_records_last_resolved_utc"),
        CheckConstraint(_utc_ts_check_sql("updated_at"), name="ck_finding_records_updated_at_utc"),
        Index("ix_finding_records_site_state", "site_id", "lifecycle_state"),
        Index("ix_finding_records_site_check", "site_id", "check_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("sites.id", ondelete="RESTRICT"), nullable=False
    )
    fingerprint_key: Mapped[str] = mapped_column(String(512), nullable=False)
    check_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("check_catalog.check_id", ondelete="RESTRICT"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    affected_resource: Mapped[str] = mapped_column(String(512), nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(String(16), nullable=False)
    latest_severity: Mapped[str] = mapped_column(String(16), nullable=False)
    latest_title: Mapped[str] = mapped_column(String(255), nullable=False)
    first_seen_scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    last_seen_scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    last_resolved_scan_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    reappearance_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_resolved_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class FindingObservationRecord(Base):
    """Immutable per-scan snapshot of an emitted FindingObservation."""

    __tablename__ = "finding_observations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["site_id", "scan_id", "check_result_id", "check_id"],
            [
                "check_results.site_id",
                "check_results.scan_id",
                "check_results.id",
                "check_results.check_id",
            ],
            ondelete="RESTRICT",
            name="fk_finding_obs_check_result",
        ),
        ForeignKeyConstraint(
            ["site_id", "finding_record_id", "check_id", "fingerprint_key"],
            [
                "finding_records.site_id",
                "finding_records.id",
                "finding_records.check_id",
                "finding_records.fingerprint_key",
            ],
            ondelete="RESTRICT",
            name="fk_finding_obs_finding_record",
        ),
        UniqueConstraint("scan_id", "fingerprint_key", name="uq_finding_obs_scan_fp"),
        CheckConstraint(f"severity IN {SEVERITY_VALUES!r}", name="ck_finding_obs_severity"),
        CheckConstraint(f"condition IN {CONDITION_VALUES!r}", name="ck_finding_obs_condition"),
        CheckConstraint(
            f"lifecycle_status IN {OBSERVATION_LIFECYCLE_STATES!r}",
            name="ck_finding_obs_lifecycle_status",
        ),
        CheckConstraint(
            "json_valid(evidence_json) AND json_type(evidence_json) = 'object'",
            name="ck_finding_obs_evidence_obj",
        ),
        CheckConstraint(
            "json_valid(remediation_json) AND json_type(remediation_json) = 'object'",
            name="ck_finding_obs_remediation_obj",
        ),
        CheckConstraint(
            "typeof(is_vulnerability) = 'integer' AND is_vulnerability IN (0, 1)",
            name="ck_finding_observations_is_vuln_bool",
        ),
        CheckConstraint(
            "cvss_v4_score_tenths IS NULL OR (typeof(cvss_v4_score_tenths) = 'integer' AND cvss_v4_score_tenths BETWEEN 0 AND 100)",
            name="ck_finding_observations_cvss_tenths_range",
        ),
        CheckConstraint(
            "(cvss_v4_vector IS NULL AND cvss_v4_score_tenths IS NULL) "
            "OR (cvss_v4_vector IS NOT NULL AND cvss_v4_score_tenths IS NOT NULL)",
            name="ck_finding_observations_cvss_pair_null",
        ),
        CheckConstraint(
            "is_vulnerability = 0 AND cvss_v4_vector IS NULL AND cvss_v4_score_tenths IS NULL",
            name="ck_finding_observations_v1_no_vuln",
        ),
        CheckConstraint(_utc_ts_check_sql("observed_at"), name="ck_finding_obs_observed_at_utc"),
        Index("ix_finding_obs_record_time", "finding_record_id", "observed_at"),
        Index("ix_finding_obs_scan_sev", "scan_id", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    check_result_id: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_record_id: Mapped[int] = mapped_column(Integer, nullable=False)
    fingerprint_key: Mapped[str] = mapped_column(String(512), nullable=False)
    check_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("check_catalog.check_id", ondelete="RESTRICT"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    condition: Mapped[str] = mapped_column(String(16), nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(String(16), nullable=False)
    affected_resource: Mapped[str] = mapped_column(String(512), nullable=False)
    summary: Mapped[str] = mapped_column(String(1024), nullable=False)
    evidence_json: Mapped[str] = mapped_column(Text, nullable=False)
    remediation_json: Mapped[str] = mapped_column(Text, nullable=False)
    is_vulnerability: Mapped[bool] = mapped_column(
        Boolean(create_constraint=False), nullable=False, default=False
    )
    cvss_v4_vector: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cvss_v4_score_tenths: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class FindingLifecycleEventRecord(Base):
    """Append-only transition log tying finding lifecycle changes to scan & check result."""

    __tablename__ = "finding_lifecycle_events"
    __table_args__ = (
        ForeignKeyConstraint(
            ["site_id", "scan_id", "check_result_id", "check_id"],
            [
                "check_results.site_id",
                "check_results.scan_id",
                "check_results.id",
                "check_results.check_id",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_events_check_result",
        ),
        ForeignKeyConstraint(
            ["site_id", "finding_record_id", "check_id", "fingerprint_key"],
            [
                "finding_records.site_id",
                "finding_records.id",
                "finding_records.check_id",
                "finding_records.fingerprint_key",
            ],
            ondelete="RESTRICT",
            name="fk_lifecycle_events_finding_record",
        ),
        UniqueConstraint(
            "scan_id", "finding_record_id", name="uq_lifecycle_events_scan_finding"
        ),
        CheckConstraint(
            f"(previous_state IS NULL OR previous_state IN {LIFECYCLE_STATES!r})",
            name="ck_lifecycle_events_prev_state",
        ),
        CheckConstraint(
            f"new_state IN {LIFECYCLE_STATES!r}",
            name="ck_lifecycle_events_new_state",
        ),
        CheckConstraint(_utc_ts_check_sql("created_at"), name="ck_lifecycle_events_created_at_utc"),
        Index("ix_lifecycle_events_scan_state", "scan_id", "new_state"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scan_id: Mapped[int] = mapped_column(Integer, nullable=False)
    check_result_id: Mapped[int] = mapped_column(Integer, nullable=False)
    finding_record_id: Mapped[int] = mapped_column(Integer, nullable=False)
    check_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("check_catalog.check_id", ondelete="RESTRICT"), nullable=False
    )
    fingerprint_key: Mapped[str] = mapped_column(String(512), nullable=False)
    previous_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    new_state: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)


class OwnershipChallengeRecord(Base):
    """Hashed FR-02 ownership verification challenge with strict attempt/expiry bounds."""

    __tablename__ = "ownership_challenges"
    __table_args__ = (
        CheckConstraint(
            f"method IN {CHALLENGE_METHODS!r}",
            name="ck_ownership_challenges_method",
        ),
        CheckConstraint(
            f"status IN {CHALLENGE_STATUSES!r}",
            name="ck_ownership_challenges_status",
        ),
        CheckConstraint(
            "length(target_origin_snapshot) >= 1",
            name="ck_ownership_challenges_origin_len",
        ),
        CheckConstraint(
            "length(expected_hostname_snapshot) >= 1",
            name="ck_ownership_challenges_hostname_len",
        ),
        CheckConstraint(
            "length(expected_location) >= 1",
            name="ck_ownership_challenges_location_len",
        ),
        CheckConstraint(
            "typeof(token_salt) = 'text' AND length(token_salt) BETWEEN 32 AND 64 "
            "AND (length(token_salt) % 2) = 0 "
            "AND token_salt NOT GLOB '*[^0-9a-f]*'",
            name="ck_ownership_challenges_token_salt_hex",
        ),
        CheckConstraint(
            "typeof(token_hash) = 'text' AND length(token_hash) = 64 "
            "AND token_hash NOT GLOB '*[^0-9a-f]*'",
            name="ck_ownership_challenges_token_hash_hex",
        ),
        CheckConstraint(
            "typeof(max_attempts) = 'integer' AND max_attempts >= 1",
            name="ck_ownership_challenges_max_attempts",
        ),
        CheckConstraint(
            "typeof(attempt_count) = 'integer' AND attempt_count BETWEEN 0 AND max_attempts",
            name="ck_ownership_challenges_attempt_count",
        ),
        CheckConstraint(
            "json_valid(resolved_attempts_json) = 1 "
            "AND json_type(resolved_attempts_json) = 'array' "
            "AND json_array_length(resolved_attempts_json) BETWEEN 0 AND attempt_count",
            name="ck_ownership_challenges_resolved_attempts_json",
        ),
        CheckConstraint(
            _utc_ts_check_sql("created_at"),
            name="ck_ownership_challenges_created_at_utc",
        ),
        CheckConstraint(
            _utc_ts_check_sql("expires_at"),
            name="ck_ownership_challenges_expires_at_utc",
        ),
        CheckConstraint(
            "expires_at > created_at",
            name="ck_ownership_challenges_expires_after_created",
        ),
        CheckConstraint(
            _utc_ts_check_sql("last_attempted_at", nullable=True),
            name="ck_ownership_challenges_last_attempted_at_utc",
        ),
        CheckConstraint(
            _utc_ts_check_sql("consumed_at", nullable=True),
            name="ck_ownership_challenges_consumed_at_utc",
        ),
        CheckConstraint(
            "(last_attempted_at IS NULL AND attempt_count = 0) "
            "OR (last_attempted_at IS NOT NULL AND attempt_count >= 1 AND last_attempted_at >= created_at)",
            name="ck_ownership_challenges_attempt_ts_consistency",
        ),
        CheckConstraint(
            "(status = 'pending' AND consumed_at IS NULL) "
            "OR (status != 'pending' AND consumed_at IS NOT NULL AND consumed_at >= created_at)",
            name="ck_ownership_challenges_consumed_consistency",
        ),
        CheckConstraint(
            "(status != 'exhausted') "
            "OR (attempt_count = max_attempts AND json_array_length(resolved_attempts_json) = max_attempts)",
            name="ck_ownership_challenges_exhausted_consistency",
        ),
        Index(
            "ux_ownership_challenges_one_pending_per_site",
            "site_id",
            unique=True,
            sqlite_where=text("status = 'pending'"),
        ),
        Index(
            "ix_ownership_challenges_site_created",
            "site_id",
            "created_at",
            "id",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    site_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("sites.id", ondelete="RESTRICT"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    target_origin_snapshot: Mapped[str] = mapped_column(String(512), nullable=False)
    expected_hostname_snapshot: Mapped[str] = mapped_column(String(255), nullable=False)
    expected_location: Mapped[str] = mapped_column(String(512), nullable=False)
    token_salt: Mapped[str] = mapped_column(String(64), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    resolved_attempts_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    last_error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False)
    last_attempted_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)


SQLITE_SCHEMA_TRIGGERS: tuple[str, ...] = (
    # 1. check_catalog immutability (ID cannot mutate via UPDATE; rows cannot be deleted).
    """
    CREATE TRIGGER IF NOT EXISTS trg_check_catalog_immutable_id
    BEFORE UPDATE ON check_catalog
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NEW.check_id IS NOT OLD.check_id
              THEN RAISE(ABORT, 'check_catalog.check_id is immutable')
        END;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_check_catalog_no_delete
    BEFORE DELETE ON check_catalog
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'check_catalog rows cannot be deleted; set is_active = 0');
    END;
    """,
    # 2. Every scan must be inserted as queued with unique, active catalog check IDs.
    """
    CREATE TRIGGER IF NOT EXISTS trg_scans_insert_must_be_queued
    BEFORE INSERT ON scans
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NEW.status IS NOT 'queued'
              THEN RAISE(ABORT, 'new scans must start in queued status')
            WHEN (
                SELECT COUNT(*)
                FROM json_each(NEW.requested_checks_json) req
                WHERE req.type = 'text' AND length(req.value) BETWEEN 1 AND 64
            ) != json_array_length(NEW.requested_checks_json)
              OR (
                SELECT COUNT(DISTINCT value) FROM json_each(NEW.requested_checks_json)
            ) != json_array_length(NEW.requested_checks_json)
              THEN RAISE(ABORT, 'requested_checks_json must contain unique check_id strings')
            WHEN EXISTS (
                SELECT 1
                FROM json_each(NEW.requested_checks_json) req
                WHERE NOT EXISTS (
                    SELECT 1 FROM check_catalog cc
                    WHERE cc.check_id = req.value AND cc.is_active = 1
                )
            )
              THEN RAISE(ABORT, 'requested_checks_json contains unknown or inactive check_id')
        END;
    END;
    """,
    # 3. Scan state machine, snapshot freeze, counter-to-result consistency, and abort_reason matrix.
    """
    CREATE TRIGGER IF NOT EXISTS trg_scans_state_machine
    BEFORE UPDATE ON scans
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NEW.id IS NOT OLD.id
              OR NEW.site_id IS NOT OLD.site_id
              OR NEW.trigger_source IS NOT OLD.trigger_source
              OR NEW.site_name_snapshot IS NOT OLD.site_name_snapshot
              OR NEW.target_origin_snapshot IS NOT OLD.target_origin_snapshot
              OR NEW.target_path_snapshot IS NOT OLD.target_path_snapshot
              OR NEW.target_url_snapshot IS NOT OLD.target_url_snapshot
              OR NEW.is_local_lab_snapshot IS NOT OLD.is_local_lab_snapshot
              OR NEW.verification_status_snapshot IS NOT OLD.verification_status_snapshot
              OR NEW.requested_checks_json IS NOT OLD.requested_checks_json
              OR NEW.queued_at IS NOT OLD.queued_at
              THEN RAISE(ABORT, 'scan snapshot and creation fields are immutable')
            WHEN OLD.started_at IS NOT NULL AND NEW.started_at IS NOT OLD.started_at
              THEN RAISE(ABORT, 'started_at is immutable once set')
            WHEN OLD.status IN ('completed', 'partial', 'failed', 'aborted')
              THEN RAISE(ABORT, 'terminal scan row is immutable')
            WHEN NEW.status IS OLD.status
              THEN RAISE(ABORT, 'same-state scan updates are disallowed')
            WHEN OLD.status IS 'queued' AND NEW.status NOT IN ('running', 'aborted', 'failed')
              THEN RAISE(ABORT, 'disallowed transition from queued')
            WHEN OLD.status IS 'queued' AND NEW.status IS 'running' AND EXISTS (
                SELECT 1
                FROM json_each(NEW.requested_checks_json) req
                WHERE NOT EXISTS (
                    SELECT 1 FROM check_catalog cc
                    WHERE cc.check_id = req.value AND cc.is_active = 1
                )
            )
              THEN RAISE(ABORT, 'cannot start queued scan with inactive check_id')
            WHEN OLD.status IS 'queued' AND NEW.status IN ('aborted', 'failed')
              AND (SELECT COUNT(*) FROM check_results WHERE scan_id = NEW.id AND site_id = NEW.site_id) != 0
              THEN RAISE(ABORT, 'queued termination cannot have check_results')
            WHEN OLD.status IS 'running' AND NEW.status NOT IN ('completed', 'partial', 'failed', 'aborted')
              THEN RAISE(ABORT, 'disallowed transition from running')
            WHEN OLD.status IS 'running' AND (NEW.finished_at IS NULL OR NEW.finished_at < OLD.started_at)
              THEN RAISE(ABORT, 'running transition requires finished_at >= started_at')
            WHEN (
                SELECT COUNT(*)
                FROM check_results cr
                WHERE cr.scan_id = NEW.id AND cr.site_id = NEW.site_id
                  AND NOT EXISTS (
                      SELECT 1 FROM json_each(NEW.requested_checks_json) req
                      WHERE req.value = cr.check_id
                  )
            ) > 0
              THEN RAISE(ABORT, 'unrequested check_result exists for scan')
            WHEN NEW.status IN ('completed', 'partial', 'failed', 'aborted') AND (
                NEW.completed_checks_count != (
                    SELECT COUNT(*) FROM check_results
                    WHERE scan_id = NEW.id AND site_id = NEW.site_id
                      AND status IN ('passed', 'finding') AND is_complete = 1
                )
                OR NEW.failed_checks_count != (
                    SELECT COUNT(*) FROM check_results
                    WHERE scan_id = NEW.id AND site_id = NEW.site_id
                      AND (status = 'error' OR (status = 'finding' AND is_complete = 0))
                )
                OR NEW.skipped_checks_count != (
                    SELECT COUNT(*) FROM check_results
                    WHERE scan_id = NEW.id AND site_id = NEW.site_id
                      AND status = 'skipped'
                )
            )
              THEN RAISE(ABORT, 'scan check counters do not match persisted check_results')
            WHEN NEW.status IN ('completed', 'partial')
              AND (SELECT COUNT(*) FROM check_results WHERE scan_id = NEW.id AND site_id = NEW.site_id)
                  != json_array_length(NEW.requested_checks_json)
              THEN RAISE(ABORT, 'completed/partial scan missing requested check_result')
            WHEN OLD.status IS 'running' AND NEW.status IS 'failed'
              AND (SELECT COUNT(*) FROM check_results WHERE scan_id = NEW.id AND site_id = NEW.site_id)
                  != json_array_length(NEW.requested_checks_json)
              THEN RAISE(ABORT, 'running->failed scan missing requested check_result')
            WHEN NEW.status IS 'partial'
              AND (
                  (NEW.completed_checks_count = 0 AND (
                      SELECT COUNT(*) FROM check_results
                      WHERE scan_id = NEW.id AND site_id = NEW.site_id
                        AND status = 'finding' AND is_complete = 0
                  ) = 0)
                  OR (NEW.failed_checks_count = 0 AND NEW.skipped_checks_count = 0)
              )
              THEN RAISE(ABORT, 'partial scan requires >=1 passed/finding check and >=1 failed/skipped check')
            WHEN OLD.status IS 'running' AND NEW.status IS 'failed' AND (
                NEW.completed_checks_count != 0
                OR (
                    SELECT COUNT(*) FROM check_results
                    WHERE scan_id = NEW.id AND site_id = NEW.site_id
                      AND status = 'finding' AND is_complete = 0
                ) != 0
                OR (
                    SELECT COUNT(*) FROM check_results
                    WHERE scan_id = NEW.id AND site_id = NEW.site_id AND status = 'error'
                ) = 0
            )
              THEN RAISE(ABORT, 'running->failed requires zero completed/finding checks and >=1 errored check')
            WHEN NEW.status IS 'aborted' AND NEW.abort_reason IS 'all_checks_skipped' AND (
                OLD.status IS NOT 'running'
                OR (
                    SELECT COUNT(*) FROM check_results
                    WHERE scan_id = NEW.id AND site_id = NEW.site_id AND status = 'skipped'
                ) != json_array_length(NEW.requested_checks_json)
            )
              THEN RAISE(ABORT, 'all_checks_skipped requires running->aborted with all checks skipped')
            WHEN NEW.status IS 'aborted' AND OLD.status IS 'running'
              AND (
                  SELECT COUNT(*) FROM check_results
                  WHERE scan_id = NEW.id AND site_id = NEW.site_id AND status = 'skipped'
              ) = json_array_length(NEW.requested_checks_json)
              AND NEW.abort_reason IS NOT 'all_checks_skipped'
              THEN RAISE(ABORT, 'all-skipped running->aborted scan must use abort_reason=all_checks_skipped')
            WHEN NEW.status IS 'aborted' AND NEW.abort_reason IS 'policy_disabled' AND (
                OLD.status IS NOT 'queued'
                OR NOT EXISTS (
                    SELECT 1
                    FROM json_each(NEW.requested_checks_json) req
                    WHERE NOT EXISTS (
                        SELECT 1 FROM check_catalog cc
                        WHERE cc.check_id = req.value AND cc.is_active = 1
                    )
                )
            )
              THEN RAISE(ABORT, 'policy_disabled requires queued->aborted with an inactive requested check')
            WHEN NEW.status IS 'aborted' AND NEW.abort_reason IS 'superseded' AND NOT EXISTS (
                SELECT 1
                FROM scans s2
                WHERE s2.site_id = NEW.site_id
                  AND s2.id != NEW.id
                  AND (s2.queued_at > NEW.queued_at OR (s2.queued_at = NEW.queued_at AND s2.id > NEW.id))
            )
              THEN RAISE(ABORT, 'superseded requires a newer scan on the same site')
        END;
    END;
    """,
    # 4. check_results insertion guard (scan running & check in snapshotted requested_checks_json) + immutability.
    """
    CREATE TRIGGER IF NOT EXISTS trg_check_results_insert_guard
    BEFORE INSERT ON check_results
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NOT EXISTS (
                SELECT 1
                FROM scans s
                WHERE s.id = NEW.scan_id
                  AND s.site_id = NEW.site_id
                  AND s.status = 'running'
                  AND EXISTS (
                      SELECT 1 FROM json_each(s.requested_checks_json) req
                      WHERE req.value = NEW.check_id
                  )
            )
              THEN RAISE(ABORT, 'check_result requires running parent scan with check_id in requested_checks_json')
        END;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_check_results_no_update
    BEFORE UPDATE ON check_results
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'check_results are immutable');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_check_results_no_delete
    BEFORE DELETE ON check_results
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'check_results cannot be deleted');
    END;
    """,
    # 5. Historical finding_observations immutability.
    """
    CREATE TRIGGER IF NOT EXISTS trg_finding_observations_no_update
    BEFORE UPDATE ON finding_observations
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'finding_observations are immutable');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_finding_observations_no_delete
    BEFORE DELETE ON finding_observations
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'finding_observations cannot be deleted');
    END;
    """,
    # 6. Historical finding_lifecycle_events integrity & append-only immutability.
    """
    CREATE TRIGGER IF NOT EXISTS trg_finding_lifecycle_events_insert_guard
    BEFORE INSERT ON finding_lifecycle_events
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NEW.new_state = 'resolved' AND NOT EXISTS (
                SELECT 1
                FROM scans s
                JOIN check_results cr
                  ON cr.site_id = s.site_id AND cr.scan_id = s.id
                WHERE s.id = NEW.scan_id
                  AND s.site_id = NEW.site_id
                  AND s.status IN ('completed', 'partial')
                  AND cr.id = NEW.check_result_id
                  AND cr.check_id = NEW.check_id
                  AND cr.status IN ('passed', 'finding')
                  AND cr.is_complete = 1
            )
              THEN RAISE(ABORT, 'resolved lifecycle event requires completed/partial scan and complete check_result')
            WHEN NEW.new_state IN ('new', 'persistent', 'reappeared') AND NOT EXISTS (
                SELECT 1
                FROM finding_observations fo
                WHERE fo.site_id = NEW.site_id
                  AND fo.scan_id = NEW.scan_id
                  AND fo.check_result_id = NEW.check_result_id
                  AND fo.finding_record_id = NEW.finding_record_id
                  AND fo.check_id = NEW.check_id
                  AND fo.fingerprint_key = NEW.fingerprint_key
                  AND fo.lifecycle_status = NEW.new_state
            )
              THEN RAISE(ABORT, 'active lifecycle event requires matching finding_observation in same scan')
        END;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_finding_lifecycle_events_no_update
    BEFORE UPDATE ON finding_lifecycle_events
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'finding_lifecycle_events are immutable');
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_finding_lifecycle_events_no_delete
    BEFORE DELETE ON finding_lifecycle_events
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'finding_lifecycle_events cannot be deleted');
    END;
    """,
    # 7. ownership_challenges insertion guard, terminal-state machine, and delete prevention.
    """
    CREATE TRIGGER IF NOT EXISTS trg_ownership_challenges_insert_guard
    BEFORE INSERT ON ownership_challenges
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NEW.status IS NOT 'pending'
              OR NEW.attempt_count != 0
              OR NEW.resolved_attempts_json IS NOT '[]'
              OR NEW.last_attempted_at IS NOT NULL
              OR NEW.consumed_at IS NOT NULL
              THEN RAISE(ABORT, 'new ownership_challenges must start pending with zero attempts')
            WHEN typeof(NEW.token_salt) != 'text'
              OR length(NEW.token_salt) < 32
              OR length(NEW.token_salt) > 64
              OR (length(NEW.token_salt) % 2) != 0
              OR NEW.token_salt GLOB '*[^0-9a-f]*'
              THEN RAISE(ABORT, 'ownership_challenge token_salt must be an even-length 32-to-64 char lowercase hex string')
            WHEN NOT EXISTS (
                SELECT 1
                FROM sites s
                WHERE s.id = NEW.site_id
                  AND s.is_active = 1
                  AND s.deleted_at IS NULL
                  AND s.is_local_lab = 0
                  AND s.normalized_origin = NEW.target_origin_snapshot
                  AND s.hostname = NEW.expected_hostname_snapshot
            )
              THEN RAISE(ABORT, 'ownership_challenge requires active external site matching target snapshots')
        END;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_ownership_challenges_state_machine
    BEFORE UPDATE ON ownership_challenges
    FOR EACH ROW BEGIN
        SELECT CASE
            WHEN NEW.id IS NOT OLD.id
              OR NEW.site_id IS NOT OLD.site_id
              OR NEW.method IS NOT OLD.method
              OR NEW.target_origin_snapshot IS NOT OLD.target_origin_snapshot
              OR NEW.expected_hostname_snapshot IS NOT OLD.expected_hostname_snapshot
              OR NEW.expected_location IS NOT OLD.expected_location
              OR NEW.token_salt IS NOT OLD.token_salt
              OR NEW.token_hash IS NOT OLD.token_hash
              OR NEW.max_attempts IS NOT OLD.max_attempts
              OR NEW.created_at IS NOT OLD.created_at
              OR NEW.expires_at IS NOT OLD.expires_at
              THEN RAISE(ABORT, 'ownership_challenge immutable fields cannot change')
            WHEN OLD.status IN ('verified', 'failed', 'expired', 'superseded', 'exhausted')
              THEN RAISE(ABORT, 'terminal ownership_challenge row is immutable')
            WHEN NEW.attempt_count < OLD.attempt_count
              OR NEW.attempt_count > OLD.attempt_count + 1
              THEN RAISE(ABORT, 'ownership_challenge attempt_count can only advance by 1')
            WHEN json_valid(NEW.resolved_attempts_json) != 1
              OR json_type(NEW.resolved_attempts_json) != 'array'
              THEN RAISE(ABORT, 'ownership_challenge resolved_attempts_json must be a JSON array')
            WHEN json_array_length(NEW.resolved_attempts_json) < json_array_length(OLD.resolved_attempts_json)
              OR json_array_length(NEW.resolved_attempts_json) > json_array_length(OLD.resolved_attempts_json) + 1
              THEN RAISE(ABORT, 'ownership_challenge resolved_attempts_json can only append one attempt')
            WHEN EXISTS (
                SELECT 1
                FROM json_each(NEW.resolved_attempts_json) elem
                WHERE elem.type != 'integer'
                   OR elem.value < 1
                   OR elem.value > NEW.attempt_count
            )
              OR (
                SELECT COUNT(DISTINCT elem.value)
                FROM json_each(NEW.resolved_attempts_json) elem
            ) != json_array_length(NEW.resolved_attempts_json)
              THEN RAISE(ABORT, 'ownership_challenge resolved_attempts_json must contain distinct valid attempt numbers')
            WHEN OLD.last_attempted_at IS NOT NULL
              AND (NEW.last_attempted_at IS NULL OR NEW.last_attempted_at < OLD.last_attempted_at)
              THEN RAISE(ABORT, 'ownership_challenge last_attempted_at cannot move backwards')
            WHEN NEW.status IS 'verified' AND (
                json_array_length(NEW.resolved_attempts_json) != json_array_length(OLD.resolved_attempts_json) + 1
                OR NOT EXISTS (
                    SELECT 1
                    FROM sites s
                    WHERE s.id = NEW.site_id
                      AND s.is_active = 1
                      AND s.deleted_at IS NULL
                      AND s.is_local_lab = 0
                      AND s.normalized_origin = NEW.target_origin_snapshot
                      AND s.hostname = NEW.expected_hostname_snapshot
                )
            )
              THEN RAISE(ABORT, 'verified ownership_challenge requires resolved attempt and matching active external site')
        END;
    END;
    """,
    """
    CREATE TRIGGER IF NOT EXISTS trg_ownership_challenges_no_delete
    BEFORE DELETE ON ownership_challenges
    FOR EACH ROW BEGIN
        SELECT RAISE(ABORT, 'ownership_challenges cannot be deleted');
    END;
    """,
)
