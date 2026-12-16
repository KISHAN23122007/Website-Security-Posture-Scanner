"""Sequential Basic Scan execution engine integrating checks, safe transport, scoring, and persistence."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
import math
import time
from typing import Protocol

import httpx

from website_security_posture_scanner.checks import (
    CERTIFICATE_CHECK_ID,
    COOKIES_CHECK_ID,
    EXPOSED_PATHS_CHECK_ID,
    HTTPS_REDIRECT_CHECK_ID,
    MIXED_CONTENT_CHECK_ID,
    SECURITY_HEADERS_CHECK_ID,
    TLS_CHECK_ID,
    CheckResult,
    CheckStatus,
    check_cookies,
    check_exposed_paths,
    check_https_redirect,
    check_mixed_content,
    check_security_headers,
    evaluate_certificate,
    evaluate_tls_posture,
)
from website_security_posture_scanner.safe_transport import (
    DNSValidationError,
    RedirectValidationError,
    ResponseSizeLimitError,
    SafeTransportError,
    TLSEndpointInspection,
    TransportConfig,
    inspect_tls_endpoint,
)
from website_security_posture_scanner.scoring import PostureScoreSummary, compute_posture_score
from website_security_posture_scanner.storage.models import TERMINAL_SCAN_STATUSES
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    InvalidStateTransitionError,
    ScanRepository,
    ScanView,
    ScannerPolicyConfig,
)
from website_security_posture_scanner.target_safety import TargetValidationError, ValidatedTarget

BASIC_SCAN_CHECKS: tuple[str, ...] = (
    SECURITY_HEADERS_CHECK_ID,
    TLS_CHECK_ID,
    CERTIFICATE_CHECK_ID,
    COOKIES_CHECK_ID,
    HTTPS_REDIRECT_CHECK_ID,
    MIXED_CONTENT_CHECK_ID,
    EXPOSED_PATHS_CHECK_ID,
)


class ScanOrchestrationError(Exception):
    """Base error raised for orchestration configuration or profile violations."""


class UnsupportedScanProfileError(ScanOrchestrationError):
    """Raised when an unsupported or deferred scan profile is requested."""


class ScanProfile(StrEnum):
    """Execution profile controlling the set of checks run by the scan engine."""

    BASIC = "basic"
    DEEP = "deep"


@dataclass(frozen=True, slots=True)
class ScanExecutionConfig:
    """Bounded runtime controls for sequential scan orchestration.

    Group 4 restricts ``max_concurrency`` strictly to ``1`` (sequential execution).
    """

    transport_config: TransportConfig = TransportConfig()
    request_delay_seconds: float = 0.0
    max_concurrency: int = 1

    def __post_init__(self) -> None:
        if isinstance(self.max_concurrency, bool) or self.max_concurrency != 1:
            raise ValueError(
                "Only bounded sequential execution (max_concurrency=1) is supported in v1 Basic Scan."
            )
        if (
            isinstance(self.request_delay_seconds, bool)
            or not isinstance(self.request_delay_seconds, (int, float))
            or math.isnan(self.request_delay_seconds)
            or math.isinf(self.request_delay_seconds)
            or self.request_delay_seconds < 0.0
        ):
            raise ValueError("request_delay_seconds must be a finite non-negative number.")


@dataclass(frozen=True, slots=True)
class ScanExecutionOutcome:
    """Immutable result summary returned by a single orchestrated scan run."""

    scan: ScanView
    check_results: tuple[CheckResult, ...]
    score_summary: PostureScoreSummary | None


class CheckRunner(Protocol):
    """Callable boundary executing a single check within one scan context."""

    def __call__(self, context: CheckExecutionContext) -> CheckResult: ...


class CheckExecutionContext:
    """Per-scan execution context enforcing single-target scope and shared TLS inspection."""

    def __init__(
        self,
        *,
        scan_id: int,
        validated_target: ValidatedTarget,
        allowed_origins: tuple[str, ...],
        local_lab_origins: tuple[str, ...],
        transport_config: TransportConfig,
        tls_inspector: Callable[..., TLSEndpointInspection] = inspect_tls_endpoint,
    ) -> None:
        self._scan_id = scan_id
        self._validated_target = validated_target
        self._allowed_origins = allowed_origins
        self._local_lab_origins = local_lab_origins
        self._transport_config = transport_config
        self._tls_inspector = tls_inspector
        self._tls_inspection: TLSEndpointInspection | None = None
        self._tls_inspection_failed = False

    @property
    def scan_id(self) -> int:
        return self._scan_id

    @property
    def validated_target(self) -> ValidatedTarget:
        return self._validated_target

    @property
    def allowed_origins(self) -> tuple[str, ...]:
        return self._allowed_origins

    @property
    def local_lab_origins(self) -> tuple[str, ...]:
        return self._local_lab_origins

    @property
    def transport_config(self) -> TransportConfig:
        return self._transport_config

    def get_tls_inspection(self) -> TLSEndpointInspection | None:
        """Fetch TLS endpoint posture once for this exact scan and target."""
        if self._tls_inspection is not None:
            return self._tls_inspection
        if self._tls_inspection_failed:
            return None
        try:
            self._tls_inspection = self._tls_inspector(
                self._validated_target.url,
                allowed_origins=self._allowed_origins,
                local_lab_origins=self._local_lab_origins,
                config=self._transport_config,
            )
            return self._tls_inspection
        except Exception:
            self._tls_inspection_failed = True
            return None


def _static_error_for_exception(exc: Exception) -> tuple[str, str]:
    """Map exceptions strictly to static, sanitized error_code/error_message pairs."""
    if isinstance(exc, TargetValidationError):
        return "target_validation_error", "Target URL failed safety validation."
    if isinstance(exc, DNSValidationError):
        return "dns_validation_error", "DNS resolution failed target-safety validation."
    if isinstance(exc, RedirectValidationError):
        return "redirect_validation_error", "Redirect hop failed target-safety validation."
    if isinstance(exc, ResponseSizeLimitError):
        return "response_size_limit_error", "Response exceeded configured size limits."
    if isinstance(exc, SafeTransportError):
        return "safe_transport_error", "Request blocked by transport safety controls."
    if isinstance(exc, httpx.TimeoutException):
        return "timeout_error", "Network request timed out."
    if isinstance(exc, httpx.ConnectError):
        return "connection_error", "Failed to establish a verified network connection."
    if isinstance(exc, httpx.HTTPError):
        return "http_error", "HTTP transport error occurred while fetching target."
    return (
        "check_execution_error",
        "Check execution failed cleanly due to an internal error.",
    )


def _error_check_result(
    *,
    check_id: str,
    target_origin: str | None,
    error_code: str,
    error_message: str,
) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        status=CheckStatus.ERROR,
        target_origin=target_origin,
        assessed_controls={},
        is_complete=False,
        findings=(),
        error_code=error_code,
        error_message=error_message,
    )


def _run_http_target_check(
    check_fn: Callable[..., CheckResult],
    context: CheckExecutionContext,
) -> CheckResult:
    return check_fn(
        context.validated_target.url,
        allowed_origins=context.allowed_origins,
        local_lab_origins=context.local_lab_origins,
        config=context.transport_config,
    )


def _run_security_headers_check(context: CheckExecutionContext) -> CheckResult:
    return _run_http_target_check(check_security_headers, context)


def _run_tls_check(context: CheckExecutionContext) -> CheckResult:
    inspection = context.get_tls_inspection()
    if inspection is None:
        return _error_check_result(
            check_id=TLS_CHECK_ID,
            target_origin=context.validated_target.origin,
            error_code="tls_inspection_error",
            error_message="TLS endpoint inspection failed cleanly.",
        )
    return evaluate_tls_posture(inspection)


def _run_certificate_check(context: CheckExecutionContext) -> CheckResult:
    inspection = context.get_tls_inspection()
    if inspection is None:
        return _error_check_result(
            check_id=CERTIFICATE_CHECK_ID,
            target_origin=context.validated_target.origin,
            error_code="certificate_inspection_error",
            error_message="TLS certificate inspection failed cleanly.",
        )
    return evaluate_certificate(inspection)


def _run_cookies_check(context: CheckExecutionContext) -> CheckResult:
    return _run_http_target_check(check_cookies, context)


def _run_https_redirect_check(context: CheckExecutionContext) -> CheckResult:
    return _run_http_target_check(check_https_redirect, context)


def _run_mixed_content_check(context: CheckExecutionContext) -> CheckResult:
    return _run_http_target_check(check_mixed_content, context)


def _run_exposed_paths_check(context: CheckExecutionContext) -> CheckResult:
    return _run_http_target_check(check_exposed_paths, context)


DEFAULT_BASIC_RUNNERS: dict[str, CheckRunner] = {
    SECURITY_HEADERS_CHECK_ID: _run_security_headers_check,
    TLS_CHECK_ID: _run_tls_check,
    CERTIFICATE_CHECK_ID: _run_certificate_check,
    COOKIES_CHECK_ID: _run_cookies_check,
    HTTPS_REDIRECT_CHECK_ID: _run_https_redirect_check,
    MIXED_CONTENT_CHECK_ID: _run_mixed_content_check,
    EXPOSED_PATHS_CHECK_ID: _run_exposed_paths_check,
}


class ScanExecutionService:
    """Coordinates authorized sequential Basic Scan runs over safe transport and ScanRepository."""

    def __init__(
        self,
        repository: ScanRepository,
        *,
        policy: ScannerPolicyConfig,
        config: ScanExecutionConfig | None = None,
        runners: Mapping[str, CheckRunner] | None = None,
        tls_inspector: Callable[..., TLSEndpointInspection] = inspect_tls_endpoint,
    ) -> None:
        if repository.policy != policy:
            raise AuthorizationPolicyError(
                "ScanExecutionService policy must match ScanRepository policy."
            )
        self._repository = repository
        self._policy = policy
        self._config = ScanExecutionConfig() if config is None else config
        self._runners: dict[str, CheckRunner] = dict(
            DEFAULT_BASIC_RUNNERS if runners is None else runners
        )
        self._tls_inspector = tls_inspector

    @property
    def policy(self) -> ScannerPolicyConfig:
        """Return the trusted policy bound to this execution service."""
        return self._policy

    @property
    def config(self) -> ScanExecutionConfig:
        """Return the active execution configuration."""
        return self._config

    def resolve_checks_for_profile(
        self,
        profile: ScanProfile,
        *,
        requested_checks: Sequence[str] | None = None,
    ) -> tuple[str, ...]:
        """Resolve and validate check IDs for the requested scan profile."""
        if profile == ScanProfile.DEEP:
            raise UnsupportedScanProfileError(
                "Deep Scan profile is deferred and not supported in v1 Basic Scan orchestration."
            )
        if profile != ScanProfile.BASIC:
            raise UnsupportedScanProfileError(f"Unsupported scan profile: {profile!r}.")

        if requested_checks is None:
            return BASIC_SCAN_CHECKS

        checks = tuple(dict.fromkeys(requested_checks))
        if not checks or len(checks) != len(requested_checks):
            raise InvalidStateTransitionError(
                "requested_checks must be a non-empty sequence of distinct check IDs."
            )
        unsupported = [cid for cid in checks if cid not in BASIC_SCAN_CHECKS]
        if unsupported:
            raise UnsupportedScanProfileError(
                f"Checks {unsupported!r} are outside the Basic Scan profile."
            )
        return checks

    def _derive_single_target_allowlists(
        self, validated: ValidatedTarget
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Derive single-target origin allowlists without expanding trusted policy boundaries."""
        if validated.is_local_lab:
            if not self._policy.is_trusted_local_lab_origin(validated.origin):
                raise AuthorizationPolicyError(
                    f"Target origin {validated.origin!r} is not authorized in trusted ScannerPolicyConfig."
                )
            return (), (validated.origin,)
        return (validated.origin,), ()

    def _execute_single_check(
        self,
        check_id: str,
        context: CheckExecutionContext,
    ) -> CheckResult:
        runner = self._runners.get(check_id)
        if runner is None:
            return _error_check_result(
                check_id=check_id,
                target_origin=context.validated_target.origin,
                error_code="check_runner_unavailable",
                error_message="Requested posture check runner is not available.",
            )
        try:
            result = runner(context)
        except Exception as exc:
            error_code, error_message = _static_error_for_exception(exc)
            return _error_check_result(
                check_id=check_id,
                target_origin=context.validated_target.origin,
                error_code=error_code,
                error_message=error_message,
            )
        if not isinstance(result, CheckResult) or result.check_id != check_id:
            return _error_check_result(
                check_id=check_id,
                target_origin=context.validated_target.origin,
                error_code="invalid_check_result",
                error_message="Check runner returned an invalid CheckResult.",
            )
        return result

    def _abort_cancelled_scan(
        self,
        scan_id: int,
        collected_results: Sequence[CheckResult],
        *,
        now: datetime | None,
    ) -> ScanExecutionOutcome:
        """Atomically persist collected check audit rows and cancel a running scan."""
        try:
            aborted_scan = self._repository.cancel_scan(
                scan_id, collected_results, now=now
            )
        except InvalidStateTransitionError:
            current = self._repository.get_scan(scan_id)
            if current.status in TERMINAL_SCAN_STATUSES:
                return ScanExecutionOutcome(
                    scan=current,
                    check_results=tuple(collected_results),
                    score_summary=None,
                )
            self._attempt_defensive_cancel_scan(scan_id, now=now)
            raise
        except Exception:
            self._attempt_defensive_cancel_scan(scan_id, now=now)
            raise
        return ScanExecutionOutcome(
            scan=aborted_scan,
            check_results=tuple(collected_results),
            score_summary=None,
        )

    def _attempt_defensive_cancel_scan(
        self,
        scan_id: int,
        *,
        now: datetime | None,
    ) -> None:
        """Transition a cancelled scan still in running state to aborted without masking errors."""
        try:
            current = self._repository.get_scan(scan_id)
            if current.status != "running":
                return
            self._repository.cancel_scan(scan_id, now=now)
        except Exception:
            # Never mask the original persistence exception.
            return

    def _attempt_defensive_fail_scan(
        self,
        scan_id: int,
        *,
        collected_results: Sequence[CheckResult],
        requested_checks: tuple[str, ...],
        target_origin: str,
        now: datetime | None,
    ) -> None:
        """Transition a scan still in running state to failed without overwriting terminal states."""
        try:
            current = self._repository.get_scan(scan_id)
            if current.status != "running":
                return

            persisted = self._repository.list_check_results(scan_id)
            if any(row.status in ("passed", "finding") for row in persisted):
                return

            persisted_ids = {row.check_id for row in persisted}
            fallback_results: list[CheckResult] = []
            for check_id in requested_checks:
                if check_id in persisted_ids:
                    continue
                fallback_results.append(
                    _error_check_result(
                        check_id=check_id,
                        target_origin=target_origin,
                        error_code="persistence_error",
                        error_message="Scan results could not be persisted cleanly.",
                    )
                )
            self._repository.fail_scan(
                scan_id,
                error_code="persistence_error",
                error_message="Scan execution failed during result persistence.",
                check_results=fallback_results,
                now=now,
            )
        except Exception:
            # Never mask the original persistence exception.
            return

    def run_queued_scan(
        self,
        scan_id: int,
        *,
        cancel_check: Callable[[], bool] | None = None,
        now: datetime | None = None,
    ) -> ScanExecutionOutcome:
        """Start a queued scan, run checks outside DB transactions, score eligible results, and finalize."""
        scan_view, validated_target = self._repository.start_scan(scan_id, now=now)
        if validated_target is None or scan_view.status in TERMINAL_SCAN_STATUSES:
            return ScanExecutionOutcome(
                scan=scan_view,
                check_results=(),
                score_summary=None,
            )

        allowed_origins, local_lab_origins = self._derive_single_target_allowlists(
            validated_target
        )
        context = CheckExecutionContext(
            scan_id=scan_view.id,
            validated_target=validated_target,
            allowed_origins=allowed_origins,
            local_lab_origins=local_lab_origins,
            transport_config=self._config.transport_config,
            tls_inspector=self._tls_inspector,
        )

        collected_results: list[CheckResult] = []
        for index, check_id in enumerate(scan_view.requested_checks):
            if cancel_check is not None and cancel_check():
                return self._abort_cancelled_scan(
                    scan_view.id, collected_results, now=now
                )

            if index > 0 and self._config.request_delay_seconds > 0.0:
                time.sleep(self._config.request_delay_seconds)
                if cancel_check is not None and cancel_check():
                    return self._abort_cancelled_scan(
                        scan_view.id, collected_results, now=now
                    )

            collected_results.append(self._execute_single_check(check_id, context))

        if cancel_check is not None and cancel_check():
            return self._abort_cancelled_scan(
                scan_view.id, collected_results, now=now
            )

        score_summary = compute_posture_score(
            collected_results,
            expected_check_ids=scan_view.requested_checks,
        )
        # Only persist scans.posture_score for completed scans with full coverage.
        persisted_score = (
            score_summary.score if score_summary.is_complete_coverage else None
        )

        try:
            finalized = self._repository.finalize_scan(
                scan_view.id,
                collected_results,
                posture_score=persisted_score,
                now=now,
            )
        except InvalidStateTransitionError:
            current = self._repository.get_scan(scan_view.id)
            if current.status in TERMINAL_SCAN_STATUSES:
                return ScanExecutionOutcome(
                    scan=current,
                    check_results=tuple(collected_results),
                    score_summary=None,
                )
            raise
        except Exception:
            self._attempt_defensive_fail_scan(
                scan_view.id,
                collected_results=collected_results,
                requested_checks=scan_view.requested_checks,
                target_origin=validated_target.origin,
                now=now,
            )
            raise

        returned_summary = score_summary if finalized.status == "completed" else (
            score_summary if finalized.status == "partial" else None
        )
        return ScanExecutionOutcome(
            scan=finalized,
            check_results=tuple(collected_results),
            score_summary=returned_summary,
        )

    def trigger_and_run_scan(
        self,
        *,
        site_id: int,
        profile: ScanProfile = ScanProfile.BASIC,
        requested_checks: Sequence[str] | None = None,
        trigger_source: str = "manual",
        supersede_pending: bool = False,
        cancel_check: Callable[[], bool] | None = None,
    ) -> ScanExecutionOutcome:
        """Enqueue a Basic Scan for an authorized site and execute it end-to-end."""
        resolved_checks = self.resolve_checks_for_profile(
            profile, requested_checks=requested_checks
        )
        queued = self._repository.enqueue_scan(
            site_id=site_id,
            requested_checks=resolved_checks,
            trigger_source=trigger_source,
            supersede_pending=supersede_pending,
        )
        return self.run_queued_scan(queued.id, cancel_check=cancel_check)
