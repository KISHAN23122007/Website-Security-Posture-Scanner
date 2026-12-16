"""Command-line interface and CI exit codes for Website Security Posture Scanner."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime
import json
import math
from pathlib import Path
import signal
import sqlite3
import sys
import threading
from typing import Any, NoReturn, TextIO

from sqlalchemy.exc import SQLAlchemyError

from website_security_posture_scanner._compat import get_env
from website_security_posture_scanner import __version__
from website_security_posture_scanner.batch_scanner import (
    BatchExecutionConfig,
    BatchScanOutcome,
    BatchScanService,
)
from website_security_posture_scanner.safe_transport import TLSEndpointInspection, inspect_tls_endpoint
from website_security_posture_scanner.scan_engine import (
    BASIC_SCAN_CHECKS,
    CheckRunner,
    ScanExecutionConfig,
    ScanExecutionService,
    ScanOrchestrationError,
    ScanProfile,
    UnsupportedScanProfileError,
)
from website_security_posture_scanner.scheduler import (
    MonitoringSchedulerService,
    SMTPNotificationConfig,
    SMTPTransport,
    SchedulerWorkerConfig,
    run_scheduler_worker,
)
from website_security_posture_scanner.scoring import PostureLabel, label_for_score
from website_security_posture_scanner.storage import (
    MAX_BATCH_SITES,
    MAX_BATCH_WORKERS,
    PersistenceValidationError,
    SEVERITY_VALUES,
    ScanBatchRepository,
    ScheduleRepository,
    create_sqlite_engine,
    init_db,
)
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    CheckResultView,
    EntityNotFoundError,
    FindingObservationView,
    InvalidStateTransitionError,
    RepositoryError,
    ScanRepository,
    ScanView,
    ScannerPolicyConfig,
    SiteRepository,
    SiteView,
)
from website_security_posture_scanner.target_safety import TargetValidationError

DATABASE_URL_ENV_VAR = "WSPS_DATABASE_URL"
TRUSTED_LOCAL_LAB_ENV_VAR = "WSPS_TRUSTED_LOCAL_LAB_ORIGINS"

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_OPERATIONAL_OR_INCOMPLETE = 2

_SEVERITY_ORDER: dict[str, int] = {
    "informational": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class _ArgumentParseError(Exception):
    """Raised cleanly instead of terminating the interpreter on invalid CLI flags."""

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class _StrictArgumentParser(argparse.ArgumentParser):
    """ArgumentParser converting CLI syntax failures into structured exit-code 2 errors."""

    def error(self, message: str) -> NoReturn:
        raise _ArgumentParseError(message)


def _positive_int(raw: str) -> int:
    try:
        value = int(raw, 10)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected positive integer, got {raw!r}.") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(f"Expected integer >= 1, got {raw!r}.")
    return value


def _non_negative_float(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected finite number >= 0, got {raw!r}.") from exc
    if value < 0.0 or value != value or value in (float("inf"), float("-inf")):
        raise argparse.ArgumentTypeError(f"Expected finite number >= 0, got {raw!r}.")
    return value


def _bounded_poll_interval(raw: str) -> float:
    try:
        value = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Expected finite number between 0.01 and 3600.0, got {raw!r}."
        ) from exc
    if not math.isfinite(value) or value < 0.01 or value > 3600.0:
        raise argparse.ArgumentTypeError(
            f"Expected poll interval between 0.01 and 3600.0 seconds, got {raw!r}."
        )
    return value


def _bounded_schedule_limit(raw: str) -> int:
    value = _positive_int(raw)
    if value > 100:
        raise argparse.ArgumentTypeError("limit must be between 1 and 100.")
    return value


def _build_parser() -> _StrictArgumentParser:
    parser = _StrictArgumentParser(
        prog="wsps-scanner",
        description=(
            "Run safe, ownership-gated security posture scans, batch scans, and "
            "scheduled monitoring against registered websites or authorized local lab targets."
        ),
        epilog=(
            "CI Exit Codes:\n"
            "  0  Clean complete scan with no findings meeting or exceeding --fail-on.\n"
            "  1  Complete scan where findings meet or exceed --fail-on severity.\n"
            "  2  Incomplete/failed scan, authorization failure, invalid input, or operational error."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--db",
        "--database-url",
        dest="database_url",
        default=None,
        help=(
            f"SQLite file path or sqlite:/// URL (defaults to {DATABASE_URL_ENV_VAR})."
        ),
    )
    common.add_argument(
        "--local-lab-origin",
        dest="local_lab_origins",
        action="append",
        default=None,
        metavar="ORIGIN",
        help=(
            "Explicitly trusted local-lab origin (repeatable; site must still be registered "
            "as local-lab; defaults also include WSPS_TRUSTED_LOCAL_LAB_ORIGINS)."
        ),
    )
    common.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit machine-readable JSON summary to stdout.",
    )

    shared = argparse.ArgumentParser(add_help=False, parents=[common])
    shared.add_argument(
        "--check",
        dest="requested_checks",
        action="append",
        choices=BASIC_SCAN_CHECKS,
        default=None,
        metavar="CHECK_ID",
        help=(
            "Specific Basic Scan check ID to execute (repeatable; choices: "
            + ", ".join(BASIC_SCAN_CHECKS)
            + ")."
        ),
    )
    shared.add_argument(
        "--supersede-pending",
        action="store_true",
        help="Supersede older queued or running scans for the target site(s).",
    )
    shared.add_argument(
        "--fail-on",
        choices=tuple(reversed(SEVERITY_VALUES)),
        default="low",
        help="Minimum finding severity triggering CI exit code 1 (default: low).",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        title="commands",
        metavar="<command>",
    )

    scan_parser = subparsers.add_parser(
        "scan",
        parents=[shared],
        help="Execute a one-off Basic Scan for a single registered site.",
        description="Execute a sequential Basic Scan for an existing verified or local-lab site.",
    )
    scan_parser.add_argument(
        "--site-id",
        type=_positive_int,
        required=True,
        help="Registered site ID to scan.",
    )

    batch_parser = subparsers.add_parser(
        "batch",
        parents=[shared],
        help="Execute a failure-isolated Batch Scan across multiple registered sites.",
        description="Execute a bounded Batch Scan across multiple registered site IDs.",
    )
    batch_parser.add_argument(
        "--site-ids",
        type=_positive_int,
        nargs="+",
        required=True,
        metavar="SITE_ID",
        help=f"Distinct registered site IDs to scan (1 to {MAX_BATCH_SITES} sites).",
    )
    batch_parser.add_argument(
        "--max-workers",
        type=_positive_int,
        default=1,
        help=f"Bounded worker limit across distinct sites (1..{MAX_BATCH_WORKERS}, default: 1).",
    )
    batch_parser.add_argument(
        "--delay-seconds",
        type=_non_negative_float,
        default=0.0,
        help="Polite delay in seconds between site scans (default: 0.0).",
    )

    scheduler_parser = subparsers.add_parser(
        "scheduler",
        parents=[common],
        help="Run the automatic bounded daily scan scheduler and outbox dispatcher.",
        description=(
            "Poll due persisted UTC site schedules, run scans safely via ScanExecutionService, "
            "evaluate regressions, and dispatch pending SMTP notifications."
        ),
    )
    scheduler_parser.add_argument(
        "--poll-interval-seconds",
        type=_bounded_poll_interval,
        default=60.0,
        help="Seconds between scheduler polling ticks (0.01..3600.0, default: 60.0).",
    )
    scheduler_parser.add_argument(
        "--limit",
        type=_bounded_schedule_limit,
        default=20,
        help="Maximum due schedules processed per tick (1..100, default: 20).",
    )
    scheduler_parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scheduler and notification dispatch tick, then exit.",
    )
    scheduler_parser.add_argument(
        "--max-ticks",
        type=_positive_int,
        default=None,
        help="Stop after N bounded polling ticks (default: run until SIGINT/SIGTERM).",
    )
    scheduler_parser.add_argument(
        "--no-dispatch",
        action="store_true",
        help="Evaluate regressions and enqueue notifications without dispatching SMTP.",
    )

    return parser


def _resolve_database_url(raw_value: str | None) -> str:
    candidate = raw_value.strip() if isinstance(raw_value, str) else ""
    if not candidate:
        candidate = get_env(DATABASE_URL_ENV_VAR, "").strip()
    if not candidate:
        raise ValueError(
            f"Database path or sqlite URL is required via --db or {DATABASE_URL_ENV_VAR}."
        )
    if "://" in candidate:
        if not candidate.startswith("sqlite"):
            raise ValueError("Only sqlite database URLs are supported.")
        return candidate
    if candidate == ":memory:":
        return "sqlite:///:memory:"
    resolved = Path(candidate).expanduser().resolve()
    return f"sqlite:///{resolved}"


def _resolve_trusted_local_labs(explicit: Sequence[str] | None) -> tuple[str, ...]:
    env_raw = get_env(TRUSTED_LOCAL_LAB_ENV_VAR, "")
    env_items = [item.strip() for item in env_raw.split(",") if item.strip()]
    cli_items = [item.strip() for item in (explicit or ()) if item.strip()]
    combined = tuple(dict.fromkeys([*env_items, *cli_items]))
    return combined


def _compute_scan_coverage(
    scan: ScanView,
    checks: Sequence[CheckResultView],
) -> dict[str, Any]:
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
    is_complete = (
        scan.status == "completed"
        and total_requested > 0
        and scan.completed_checks_count == total_requested
        and scan.failed_checks_count == 0
        and scan.skipped_checks_count == 0
        and scan.posture_score is not None
        and not incomplete_ids
    )
    score = scan.posture_score if is_complete else None
    posture_status = label_for_score(score).value if is_complete else PostureLabel.UNSCORED.value
    return {
        "is_complete_coverage": is_complete,
        "posture_score": score,
        "posture_status": posture_status,
        "total_requested_checks": total_requested,
        "incomplete_check_ids": incomplete_ids,
        "failed_check_ids": failed_ids,
        "skipped_check_ids": skipped_ids,
    }


def _matching_threshold_findings(
    observations: Sequence[FindingObservationView],
    threshold: str,
) -> list[FindingObservationView]:
    min_rank = _SEVERITY_ORDER[threshold]
    return [obs for obs in observations if _SEVERITY_ORDER[obs.severity] >= min_rank]


def _serialize_finding(obs: FindingObservationView) -> dict[str, Any]:
    return {
        "id": obs.id,
        "finding_record_id": obs.finding_record_id,
        "check_id": obs.check_id,
        "rule_id": obs.rule_id,
        "title": obs.title,
        "severity": obs.severity,
        "condition": obs.condition,
        "lifecycle_status": obs.lifecycle_status,
        "affected_resource": obs.affected_resource,
        "summary": obs.summary,
        "evidence": dict(obs.evidence),
        "remediation": dict(obs.remediation),
        "is_vulnerability": obs.is_vulnerability,
        "cvss_v4_vector": obs.cvss_v4_vector,
        "cvss_v4_score": obs.cvss_v4_score,
    }


def _serialize_check(check: CheckResultView) -> dict[str, Any]:
    return {
        "check_id": check.check_id,
        "status": check.status,
        "is_complete": check.is_complete,
        "assessed_controls": dict(check.assessed_controls),
        "error_code": check.error_code,
        "error_message": check.error_message,
    }


def _build_scan_payload(
    *,
    site: SiteView,
    scan: ScanView,
    checks: Sequence[CheckResultView],
    observations: Sequence[FindingObservationView],
    threshold: str,
) -> tuple[int, dict[str, Any]]:
    cov = _compute_scan_coverage(scan, checks)
    matched = _matching_threshold_findings(observations, threshold)
    critical_fps = {obs.fingerprint_key for obs in observations if obs.severity == "critical"}

    if not cov["is_complete_coverage"]:
        exit_code = EXIT_OPERATIONAL_OR_INCOMPLETE
    elif matched:
        exit_code = EXIT_FINDINGS
    else:
        exit_code = EXIT_CLEAN

    ordered_obs = sorted(
        observations,
        key=lambda o: (-_SEVERITY_ORDER[o.severity], o.check_id, o.id),
    )
    payload = {
        "mode": "scan",
        "exit_code": exit_code,
        "threshold": threshold,
        "site": {
            "id": site.id,
            "name": site.name,
            "normalized_origin": site.normalized_origin,
            "is_local_lab": site.is_local_lab,
            "verification_status": site.verification_status,
        },
        "scan": {
            "id": scan.id,
            "status": scan.status,
            "abort_reason": scan.abort_reason,
            "trigger_source": scan.trigger_source,
            "requested_checks": list(scan.requested_checks),
            "completed_checks_count": scan.completed_checks_count,
            "failed_checks_count": scan.failed_checks_count,
            "skipped_checks_count": scan.skipped_checks_count,
            "posture_score": cov["posture_score"],
            "posture_status": cov["posture_status"],
            "is_complete_coverage": cov["is_complete_coverage"],
            "incomplete_check_ids": cov["incomplete_check_ids"],
            "failed_check_ids": cov["failed_check_ids"],
            "skipped_check_ids": cov["skipped_check_ids"],
            "critical_finding_count": len(critical_fps),
            "has_critical_findings": bool(critical_fps),
            "error_code": scan.error_code,
            "error_message": scan.error_message,
        },
        "checks": [_serialize_check(ch) for ch in checks],
        "findings": [_serialize_finding(obs) for obs in ordered_obs],
        "threshold_matches": {"count": len(matched)},
    }
    return exit_code, payload


def _build_batch_payload(
    *,
    outcome: BatchScanOutcome,
    scan_repo: ScanRepository,
    threshold: str,
) -> tuple[int, dict[str, Any]]:
    batch = outcome.batch
    item_entries: list[dict[str, Any]] = []
    any_incomplete_or_failed = batch.status != "completed"
    total_threshold_matches = 0

    for item_outcome in outcome.items:
        item = item_outcome.item
        scan = item_outcome.scan
        if scan is None:
            any_incomplete_or_failed = True
            item_entries.append(
                {
                    "position": item.position,
                    "site_id": item.site_id,
                    "scan_id": None,
                    "status": item.status,
                    "error_code": item.error_code,
                    "error_message": item.error_message,
                    "posture_score": None,
                    "posture_status": PostureLabel.UNSCORED.value,
                    "is_complete_coverage": False,
                    "incomplete_check_ids": [],
                    "failed_check_ids": [],
                    "skipped_check_ids": [],
                    "threshold_match_count": 0,
                    "findings": [],
                }
            )
            continue

        checks = scan_repo.list_check_results(scan.id)
        observations = scan_repo.list_observations_for_scan(scan.id)
        cov = _compute_scan_coverage(scan, checks)
        matched = _matching_threshold_findings(observations, threshold)
        total_threshold_matches += len(matched)
        if not cov["is_complete_coverage"] or item.status != "completed":
            any_incomplete_or_failed = True

        ordered_obs = sorted(
            observations,
            key=lambda o: (-_SEVERITY_ORDER[o.severity], o.check_id, o.id),
        )
        item_entries.append(
            {
                "position": item.position,
                "site_id": item.site_id,
                "scan_id": scan.id,
                "status": item.status,
                "error_code": item.error_code,
                "error_message": item.error_message,
                "posture_score": cov["posture_score"],
                "posture_status": cov["posture_status"],
                "is_complete_coverage": cov["is_complete_coverage"],
                "incomplete_check_ids": cov["incomplete_check_ids"],
                "failed_check_ids": cov["failed_check_ids"],
                "skipped_check_ids": cov["skipped_check_ids"],
                "threshold_match_count": len(matched),
                "findings": [_serialize_finding(obs) for obs in ordered_obs],
            }
        )

    if any_incomplete_or_failed:
        exit_code = EXIT_OPERATIONAL_OR_INCOMPLETE
    elif total_threshold_matches > 0:
        exit_code = EXIT_FINDINGS
    else:
        exit_code = EXIT_CLEAN

    payload = {
        "mode": "batch",
        "exit_code": exit_code,
        "threshold": threshold,
        "batch": {
            "id": batch.id,
            "status": batch.status,
            "trigger_source": batch.trigger_source,
            "profile": batch.profile,
            "max_workers": batch.max_workers,
            "total_sites_count": batch.total_sites_count,
            "completed_sites_count": batch.completed_sites_count,
            "partial_sites_count": batch.partial_sites_count,
            "failed_sites_count": batch.failed_sites_count,
            "blocked_sites_count": batch.blocked_sites_count,
        },
        "items": item_entries,
        "threshold_matches": {"count": total_threshold_matches},
    }
    return exit_code, payload


def _render_scan_text(payload: dict[str, Any]) -> str:
    site = payload["site"]
    scan = payload["scan"]
    findings = payload["findings"]
    checks = payload["checks"]

    score_text = (
        f"{scan['posture_score']}/100 ({scan['posture_status']})"
        if scan["posture_score"] is not None
        else f"null ({scan['posture_status']})"
    )
    lines = [
        f"Site [{site['id']}] {site['name']} ({site['normalized_origin']})",
        f"Scan #{scan['id']} | Status: {scan['status']} | Posture Score: {score_text}",
        (
            f"Coverage: {scan['completed_checks_count']}/{len(scan['requested_checks'])} completed, "
            f"{scan['failed_checks_count']} failed, {scan['skipped_checks_count']} skipped"
        ),
    ]
    if scan["incomplete_check_ids"]:
        lines.append("Incomplete checks: " + ", ".join(scan["incomplete_check_ids"]))
    for ch in checks:
        if ch["status"] in ("error", "skipped") or not ch["is_complete"]:
            lines.append(
                f"  - Check {ch['check_id']}: {ch['status']} "
                f"({ch['error_code'] or 'incomplete'}: {ch['error_message'] or 'incomplete coverage'})"
            )
    if findings:
        lines.append(f"Findings ({len(findings)} total, threshold '{payload['threshold']}' matched {payload['threshold_matches']['count']}):")
        for f in findings:
            lines.append(
                f"  - [{f['severity'].upper()}] {f['title']} ({f['rule_id']}) "
                f"at {f['affected_resource']} [{f['lifecycle_status']}]"
            )
    elif scan["is_complete_coverage"]:
        lines.append("Findings: 0 within implemented Basic Scan scope.")
    else:
        lines.append("Findings: scan coverage incomplete; result cannot be reported clean.")
    return "\n".join(lines)


def _render_batch_text(payload: dict[str, Any]) -> str:
    batch = payload["batch"]
    lines = [
        (
            f"Batch #{batch['id']} | Status: {batch['status']} | Workers: {batch['max_workers']} | "
            f"Sites: {batch['completed_sites_count']}/{batch['total_sites_count']} completed, "
            f"{batch['partial_sites_count']} partial, {batch['failed_sites_count']} failed, "
            f"{batch['blocked_sites_count']} blocked"
        )
    ]
    for item in payload["items"]:
        score_text = (
            f"{item['posture_score']}/100 ({item['posture_status']})"
            if item["posture_score"] is not None
            else f"null ({item['posture_status']})"
        )
        detail = f" | {item['error_code']}: {item['error_message']}" if item["error_code"] else ""
        lines.append(
            f"  - Site {item['site_id']} (scan={item['scan_id']}) | Status: {item['status']} | "
            f"Score: {score_text} | Findings: {len(item['findings'])}{detail}"
        )
        for f in item["findings"]:
            lines.append(
                f"      * [{f['severity'].upper()}] {f['title']} ({f['rule_id']}) at {f['affected_resource']}"
            )
    return "\n".join(lines)


def _emit_error(
    *,
    code: str,
    message: str,
    json_output: bool,
    mode: str | None,
    stdout: TextIO,
    stderr: TextIO,
) -> int:
    if json_output:
        payload = {
            "mode": mode,
            "ok": False,
            "exit_code": EXIT_OPERATIONAL_OR_INCOMPLETE,
            "error": {"code": code, "message": message},
        }
        stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        stderr.write(f"Error [{code}]: {message}\n")
    return EXIT_OPERATIONAL_OR_INCOMPLETE


def _map_cli_exception(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, _ArgumentParseError):
        return "invalid_arguments", exc.message
    if isinstance(exc, EntityNotFoundError):
        return "not_found", str(exc)
    if isinstance(exc, AuthorizationPolicyError):
        return "authorization_error", str(exc)
    if isinstance(exc, (UnsupportedScanProfileError, ScanOrchestrationError)):
        return "invalid_scan_request", str(exc)
    if isinstance(exc, (InvalidStateTransitionError, PersistenceValidationError, TargetValidationError, ValueError)):
        return "validation_error", str(exc)
    if isinstance(exc, RepositoryError):
        return "repository_error", str(exc)
    if isinstance(exc, (SQLAlchemyError, sqlite3.Error)):
        return "storage_error", "Database storage operation failed."
    return "operational_error", "Unexpected operational failure while running scanner CLI."


def _render_scheduler_text(payload: dict[str, Any]) -> str:
    lines = [
        f"Scheduler Worker: ticks={payload['ticks_executed']} | stopped_reason={payload['stopped_reason']}",
        (
            "Schedules: "
            f"due={payload['total_due_schedules']} "
            f"completed={payload['completed_count']} "
            f"partial={payload['partial_count']} "
            f"failed={payload['failed_count']} "
            f"blocked={payload['blocked_count']}"
        ),
        (
            "Notifications: "
            f"sent={payload['notifications_sent_count']} "
            f"failed={payload['notifications_failed_count']}"
        ),
    ]
    return "\n".join(lines)


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    check_runners: Mapping[str, CheckRunner] | None = None,
    tls_inspector: Callable[..., TLSEndpointInspection] = inspect_tls_endpoint,
    smtp_config: SMTPNotificationConfig | None = None,
    smtp_sender: SMTPTransport | None = None,
    stop_event: threading.Event | None = None,
    now_fn: Callable[[], datetime] | None = None,
) -> int:
    """Execute the CLI and return deterministic CI exit code 0, 1, or 2."""
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    raw_args = list(sys.argv[1:] if argv is None else argv)
    wants_json = "--json" in raw_args

    parser = _build_parser()
    try:
        args = parser.parse_args(raw_args)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_OPERATIONAL_OR_INCOMPLETE
    except _ArgumentParseError as exc:
        return _emit_error(
            code="invalid_arguments",
            message=exc.message,
            json_output=wants_json,
            mode=None,
            stdout=out,
            stderr=err,
        )

    if args.command is None:
        return _emit_error(
            code="invalid_arguments",
            message="A subcommand ('scan', 'batch', or 'scheduler') is required. Run with --help for usage.",
            json_output=wants_json,
            mode=None,
            stdout=out,
            stderr=err,
        )

    mode = str(args.command)
    json_mode = bool(getattr(args, "json_output", False))

    try:
        db_url = _resolve_database_url(args.database_url)
        trusted_labs = _resolve_trusted_local_labs(args.local_lab_origins)
        policy = ScannerPolicyConfig(trusted_local_lab_origins=trusted_labs)
        engine = create_sqlite_engine(db_url)
        init_db(engine)
        site_repo = SiteRepository(engine, policy)
        scan_repo = ScanRepository(engine, policy)
        scan_service = ScanExecutionService(
            scan_repo,
            policy=policy,
            config=ScanExecutionConfig(),
            runners=check_runners,
            tls_inspector=tls_inspector,
        )
        schedule_repo = ScheduleRepository(engine)
        effective_smtp = (
            smtp_config if smtp_config is not None else SMTPNotificationConfig.from_env()
        )
        scheduler_service = MonitoringSchedulerService(
            schedule_repo=schedule_repo,
            site_repo=site_repo,
            scan_repo=scan_repo,
            scan_service=scan_service,
            smtp_config=effective_smtp,
            smtp_sender=smtp_sender,
        )
        current_now = now_fn() if now_fn is not None else None

        if mode == "scan":
            resolved_checks = scan_service.resolve_checks_for_profile(
                ScanProfile.BASIC,
                requested_checks=args.requested_checks,
            )
            site = site_repo.get_site(args.site_id)
            if current_now is None:
                outcome = scan_service.trigger_and_run_scan(
                    site_id=args.site_id,
                    profile=ScanProfile.BASIC,
                    requested_checks=resolved_checks,
                    trigger_source="cli",
                    supersede_pending=bool(args.supersede_pending),
                )
            else:
                queued = scan_repo.enqueue_scan(
                    site_id=args.site_id,
                    requested_checks=resolved_checks,
                    trigger_source="cli",
                    supersede_pending=bool(args.supersede_pending),
                    now=current_now,
                )
                outcome = scan_service.run_queued_scan(queued.id, now=current_now)

            if outcome.scan.status in ("completed", "partial"):
                scheduler_service.evaluate_scan_regressions(
                    outcome.scan.id,
                    now=current_now,
                )
                scheduler_service.dispatch_pending_notifications(now=current_now)

            checks = scan_repo.list_check_results(outcome.scan.id)
            observations = scan_repo.list_observations_for_scan(outcome.scan.id)
            exit_code, payload = _build_scan_payload(
                site=site,
                scan=outcome.scan,
                checks=checks,
                observations=observations,
                threshold=args.fail_on,
            )
            if json_mode:
                out.write(json.dumps(payload, indent=2) + "\n")
            else:
                out.write(_render_scan_text(payload) + "\n")
            return exit_code

        if mode == "batch":
            if len(args.site_ids) > MAX_BATCH_SITES:
                raise ValueError(f"site_ids cannot exceed {MAX_BATCH_SITES} sites per batch.")
            if args.max_workers > MAX_BATCH_WORKERS:
                raise ValueError(f"max_workers cannot exceed {MAX_BATCH_WORKERS}.")
            batch_repo = ScanBatchRepository(engine)
            batch_service = BatchScanService(
                batch_repo=batch_repo,
                scan_repo=scan_repo,
                scan_service=scan_service,
                config=BatchExecutionConfig(
                    max_workers=args.max_workers,
                    inter_site_delay_seconds=args.delay_seconds,
                ),
            )
            batch_outcome = batch_service.run_batch(
                site_ids=args.site_ids,
                profile=ScanProfile.BASIC,
                requested_checks=args.requested_checks,
                trigger_source="cli",
                supersede_pending=bool(args.supersede_pending),
                max_workers=args.max_workers,
                now=current_now,
            )
            evaluated_any = False
            for item in batch_outcome.items:
                if item.scan is not None and item.scan.status in ("completed", "partial"):
                    scheduler_service.evaluate_scan_regressions(
                        item.scan.id,
                        now=current_now,
                    )
                    evaluated_any = True
            if evaluated_any:
                scheduler_service.dispatch_pending_notifications(now=current_now)

            exit_code, payload = _build_batch_payload(
                outcome=batch_outcome,
                scan_repo=scan_repo,
                threshold=args.fail_on,
            )
            if json_mode:
                out.write(json.dumps(payload, indent=2) + "\n")
            else:
                out.write(_render_batch_text(payload) + "\n")
            return exit_code

        if mode == "scheduler":
            max_ticks = 1 if args.once else args.max_ticks
            worker_config = SchedulerWorkerConfig(
                poll_interval_seconds=args.poll_interval_seconds,
                max_schedules_per_tick=args.limit,
                max_ticks=max_ticks,
                dispatch_notifications=not args.no_dispatch,
            )
            stopper = stop_event if stop_event is not None else threading.Event()
            previous_handlers: dict[int, Any] = {}
            is_main_thread = threading.current_thread() is threading.main_thread()
            if stop_event is None and is_main_thread:
                def _handle_signal(signum: int, frame: Any) -> None:
                    stopper.set()

                for sig in (signal.SIGINT, signal.SIGTERM):
                    previous_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _handle_signal)
            try:
                worker_outcome = run_scheduler_worker(
                    scheduler_service=scheduler_service,
                    config=worker_config,
                    stop_event=stopper,
                    now_fn=now_fn,
                )
            finally:
                for sig, prev in previous_handlers.items():
                    signal.signal(sig, prev)

            payload = {
                "mode": "scheduler",
                "exit_code": EXIT_CLEAN,
                "ticks_executed": worker_outcome.ticks_executed,
                "total_due_schedules": worker_outcome.total_due_schedules,
                "completed_count": worker_outcome.completed_count,
                "partial_count": worker_outcome.partial_count,
                "failed_count": worker_outcome.failed_count,
                "blocked_count": worker_outcome.blocked_count,
                "notifications_sent_count": worker_outcome.notifications_sent_count,
                "notifications_failed_count": worker_outcome.notifications_failed_count,
                "stopped_reason": worker_outcome.stopped_reason,
            }
            if json_mode:
                out.write(json.dumps(payload, indent=2) + "\n")
            else:
                out.write(_render_scheduler_text(payload) + "\n")
            return EXIT_CLEAN

        raise ValueError(f"Unsupported command: {mode!r}.")
    except Exception as exc:
        code, message = _map_cli_exception(exc)
        return _emit_error(
            code=code,
            message=message,
            json_output=json_mode,
            mode=mode,
            stdout=out,
            stderr=err,
        )


def main(argv: Sequence[str] | None = None) -> int:
    """Standard entrypoint returning exit status int."""
    return run_cli(argv)


def entrypoint() -> NoReturn:
    """Console-script wrapper exiting with deterministic CLI status code."""
    raise SystemExit(main())


def legacy_entrypoint() -> NoReturn:
    """Deprecated console-script alias for the previous CLI command name."""
    print(
        "warning: this command name is deprecated and will be removed in a future "
        "release; use 'wsps-scanner' instead.",
        file=sys.stderr,
    )
    raise SystemExit(main())
