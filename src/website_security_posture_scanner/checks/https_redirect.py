"""Reusable HTTP-to-HTTPS redirect posture check (FR-08).

Evaluates HTTP-to-HTTPS upgrade behavior using :class:`~website_security_posture_scanner.safe_transport.SafeHTTPTransport`
and strict per-hop target validation via :func:`~website_security_posture_scanner.safe_transport.resolve_and_validate_target`:
  - Detects plaintext HTTP endpoints that fail to redirect to HTTPS.
  - Detects HTTPS-to-HTTP downgrades, redirect loops, excessive redirect chains,
    malformed ``Location`` headers, and unapproved redirect targets without ever
    connecting to unapproved or prohibited destinations.
  - External probes from an ``https://`` target are restricted strictly to port 80
    on the same verified hostname; local-lab HTTP probes require explicit
    configuration in ``local_lab_origins``.

Pure evaluation lives in :func:`evaluate_https_redirect`; safe network tracing
lives in :func:`check_https_redirect`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
import ipaddress
from urllib.parse import urljoin, urlsplit

import httpx

from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.safe_transport import (
    DNSValidationError,
    REDIRECT_STATUS_CODES,
    ResponseSizeLimitError,
    ResolvedTarget,
    SafeHTTPTransport,
    SafeTransportError,
    TransportConfig,
    resolve_and_validate_target,
)
from website_security_posture_scanner.target_safety import (
    TargetValidationError,
    ValidatedTarget,
    validate_target_url,
)

CHECK_ID = "https_redirect"

_REDIRECT_REMEDIATION = RemediationGuidance(
    summary=(
        "Configure the HTTP (port 80) virtual host to respond with a permanent "
        "301/308 redirect directly to the canonical https:// origin on the same host, "
        "avoiding redirect loops, downgrades, and external redirects."
    ),
    nginx=(
        "server {\n"
        "    listen 80;\n"
        "    server_name example.com;\n"
        "    return 301 https://example.com$request_uri;\n"
        "}"
    ),
    apache=(
        "<VirtualHost *:80>\n"
        "    ServerName example.com\n"
        "    Redirect permanent / https://example.com/\n"
        "</VirtualHost>"
    ),
)


class RedirectTerminationReason(StrEnum):
    """Sanitized outcome of tracing an HTTP-to-HTTPS redirect chain."""

    UPGRADED_TO_HTTPS = "upgraded_to_https"
    NO_HTTPS_REDIRECT = "no_https_redirect"
    DOWNGRADE = "downgrade"
    LOOP = "loop"
    UNAPPROVED_TARGET = "unapproved_target"
    EXCESSIVE_REDIRECTS = "excessive_redirects"
    MALFORMED_LOCATION = "malformed_location"
    NOT_APPLICABLE = "not_applicable"


@dataclass(frozen=True, slots=True)
class RedirectTrace:
    """Sanitized redirect chain trace excluding raw queries, tokens, and private IPs."""

    initial_scheme: str
    final_origin: str
    final_scheme: str
    hop_count: int
    status_codes: tuple[str, ...]
    termination: RedirectTerminationReason
    blocked_scheme: str = "none"


def _make_redirect_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    condition: ObservationStatus,
    affected_origin: str,
    summary: str,
    trace: RedirectTrace,
) -> FindingObservation:
    return FindingObservation(
        check_id=CHECK_ID,
        rule_id=rule_id,
        fingerprint_key=f"{CHECK_ID}:{rule_id}:{affected_origin}",
        title=title,
        severity=severity,
        condition=condition,
        affected_resource=affected_origin,
        summary=summary,
        evidence={
            "initial_scheme": trace.initial_scheme,
            "final_scheme": trace.final_scheme,
            "final_origin": trace.final_origin,
            "hop_count": trace.hop_count,
            "status_codes": trace.status_codes,
            "termination": trace.termination.value,
            "blocked_scheme": trace.blocked_scheme,
        },
        remediation=_REDIRECT_REMEDIATION,
    )


def evaluate_https_redirect(
    trace: RedirectTrace,
    *,
    target_origin: str,
) -> CheckResult:
    """Purely evaluate HTTP-to-HTTPS redirect posture from a sanitized RedirectTrace."""
    if trace.termination == RedirectTerminationReason.NOT_APPLICABLE:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=target_origin,
            assessed_controls={"https_redirect": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            findings=(),
        )

    if trace.termination == RedirectTerminationReason.UPGRADED_TO_HTTPS:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=target_origin,
            assessed_controls={"https_redirect": ObservationStatus.PASS},
            is_complete=True,
            findings=(),
        )

    spec_by_reason: dict[
        RedirectTerminationReason, tuple[str, str, Severity, ObservationStatus, str]
    ] = {
        RedirectTerminationReason.NO_HTTPS_REDIRECT: (
            "https_redirect.no_https_redirect",
            "HTTP endpoint does not redirect to HTTPS",
            Severity.HIGH,
            ObservationStatus.MISSING,
            "The plaintext HTTP endpoint responded without redirecting the client to HTTPS.",
        ),
        RedirectTerminationReason.DOWNGRADE: (
            "https_redirect.downgrade",
            "HTTPS-to-HTTP redirect downgrade detected",
            Severity.HIGH,
            ObservationStatus.WEAK,
            "A redirect hop attempted to downgrade an HTTPS connection back to plaintext HTTP.",
        ),
        RedirectTerminationReason.LOOP: (
            "https_redirect.redirect_loop",
            "HTTP redirect loop detected",
            Severity.HIGH,
            ObservationStatus.MALFORMED,
            "Following the target's Location redirects encountered a repeating URL loop.",
        ),
        RedirectTerminationReason.UNAPPROVED_TARGET: (
            "https_redirect.unapproved_redirect_target",
            "Redirect target points outside verified target host",
            Severity.HIGH,
            ObservationStatus.WEAK,
            "A redirect Location targeted an unapproved external host or prohibited network destination.",
        ),
        RedirectTerminationReason.EXCESSIVE_REDIRECTS: (
            "https_redirect.excessive_redirects",
            "Redirect chain exceeds bounded hop limit",
            Severity.MEDIUM,
            ObservationStatus.WEAK,
            "The redirect chain exceeded the configured maximum redirect limit before settling.",
        ),
        RedirectTerminationReason.MALFORMED_LOCATION: (
            "https_redirect.malformed_redirect",
            "Malformed redirect Location header",
            Severity.MEDIUM,
            ObservationStatus.MALFORMED,
            "The server returned a redirect status with an empty or syntactically malformed Location header.",
        ),
    }

    rule_id, title, severity, condition, summary = spec_by_reason[trace.termination]
    finding = _make_redirect_finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        condition=condition,
        affected_origin=target_origin,
        summary=summary,
        trace=trace,
    )
    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.FINDING,
        target_origin=target_origin,
        assessed_controls={"https_redirect": condition},
        is_complete=True,
        findings=(finding,),
    )


def _format_http_origin_for_host(target: ValidatedTarget) -> str:
    host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
    return f"http://{host}"


def _format_https_origin_for_host(target: ValidatedTarget) -> str:
    host = f"[{target.hostname}]" if ":" in target.hostname else target.hostname
    return f"https://{host}"


def _derive_redirect_probe_scope(
    validated: ValidatedTarget,
    *,
    local_lab_origins: tuple[str, ...],
) -> tuple[str | None, tuple[str, ...], tuple[str, ...]]:
    """Derive bounded HTTP-to-HTTPS probe target and allowlists strictly on the same verified host."""
    if validated.scheme == "http":
        if validated.is_local_lab:
            same_host_https: list[str] = []
            for candidate_origin in local_lab_origins:
                parsed = validate_target_url(
                    candidate_origin,
                    allowed_origins=(),
                    local_lab_origins=local_lab_origins,
                )
                if parsed.scheme == "https" and parsed.hostname == validated.hostname:
                    same_host_https.append(parsed.origin)
            scoped_labs = tuple(dict.fromkeys((validated.origin, *same_host_https)))
            return validated.url, (), scoped_labs
        same_host_https_origin = _format_https_origin_for_host(validated)
        scoped_external = tuple(dict.fromkeys((validated.origin, same_host_https_origin)))
        return validated.url, scoped_external, ()

    # Target starts on HTTPS.
    if validated.is_local_lab:
        # Local-lab HTTP probes require explicit matching-host configuration in local_lab_origins.
        for candidate_origin in local_lab_origins:
            parsed = validate_target_url(
                candidate_origin,
                allowed_origins=(),
                local_lab_origins=local_lab_origins,
            )
            if parsed.scheme == "http" and parsed.hostname == validated.hostname:
                scoped_labs = tuple(dict.fromkeys((parsed.origin, validated.origin)))
                return f"{parsed.origin}/", (), scoped_labs
        return None, (), (validated.origin,)

    if validated.port != 443:
        return None, (validated.origin,), ()

    same_host_http = _format_http_origin_for_host(validated)
    scoped_external = tuple(dict.fromkeys((same_host_http, validated.origin)))
    return f"{same_host_http}/", scoped_external, ()


def _verify_connected_peer(response: httpx.Response, resolved: ResolvedTarget) -> None:
    network_stream = response.extensions.get("network_stream")
    if network_stream is None or not hasattr(network_stream, "get_extra_info"):
        raise SafeTransportError(
            "Connected peer address could not be verified: missing network stream."
        )
    try:
        server_addr = network_stream.get_extra_info("server_addr")
    except OSError as exc:
        raise SafeTransportError(
            "Connected peer address could not be verified: socket unavailable."
        ) from exc
    if not isinstance(server_addr, tuple) or not server_addr or not isinstance(server_addr[0], str):
        raise SafeTransportError("Connected peer address could not be verified.")
    try:
        peer_ip = ipaddress.ip_address(server_addr[0])
    except ValueError as exc:
        raise SafeTransportError("Malformed connected peer IP address.") from exc
    if peer_ip != resolved.pinned_ip:
        raise SafeTransportError("Connected peer IP does not match pinned target IP.")


def _classify_blocked_scheme(next_raw_url: str) -> str:
    try:
        scheme = urlsplit(next_raw_url).scheme.lower()
    except ValueError:
        return "other"
    if scheme in ("http", "https"):
        return scheme
    return "other"


def _trace_http_to_https_redirects(
    probe_url: str,
    *,
    registered_scheme: str,
    allowed_origins: tuple[str, ...],
    local_lab_origins: tuple[str, ...],
    config: TransportConfig,
) -> RedirectTrace:
    """Step through bounded hops via SafeHTTPTransport without connecting to unapproved targets."""
    current_resolved = resolve_and_validate_target(
        probe_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
    )
    initial_scheme = current_resolved.target.scheme
    visited_urls: set[str] = {current_resolved.target.url}
    status_codes: list[str] = []
    hop_count = 0
    timeout = httpx.Timeout(
        connect=config.connect_timeout,
        read=config.read_timeout,
        write=config.write_timeout,
        pool=config.pool_timeout,
    )

    while True:
        try:
            with SafeHTTPTransport(current_resolved, config=config) as transport:
                with httpx.Client(
                    transport=transport,
                    follow_redirects=False,
                    trust_env=False,
                    cookies=None,
                    auth=None,
                    timeout=timeout,
                ) as client:
                    with client.stream(
                        "GET",
                        current_resolved.target.url,
                        headers={"Accept-Encoding": "identity"},
                    ) as response:
                        _verify_connected_peer(response, current_resolved)
                        status_code = response.status_code
                        location = response.headers.get("location")
        except httpx.ConnectError:
            # Only classify an unreachable initial HTTP port-80 probe for an https:// target
            # as NOT_APPLICABLE; a failed HTTPS connection after a redirect is an ERROR.
            if (
                hop_count == 0
                and registered_scheme == "https"
                and current_resolved.target.scheme == "http"
            ):
                return RedirectTrace(
                    initial_scheme=initial_scheme,
                    final_origin=current_resolved.target.origin,
                    final_scheme=current_resolved.target.scheme,
                    hop_count=0,
                    status_codes=(),
                    termination=RedirectTerminationReason.NOT_APPLICABLE,
                )
            raise

        status_codes.append(str(status_code))

        if status_code not in REDIRECT_STATUS_CODES:
            if current_resolved.target.scheme == "https" and hop_count >= 1:
                reason = RedirectTerminationReason.UPGRADED_TO_HTTPS
            elif current_resolved.target.scheme == "https":
                reason = RedirectTerminationReason.NOT_APPLICABLE
            else:
                reason = RedirectTerminationReason.NO_HTTPS_REDIRECT
            return RedirectTrace(
                initial_scheme=initial_scheme,
                final_origin=current_resolved.target.origin,
                final_scheme=current_resolved.target.scheme,
                hop_count=hop_count,
                status_codes=tuple(status_codes),
                termination=reason,
            )

        if (
            location is None
            or not location.strip()
            or any(ch in location for ch in ("\r", "\n", "\x00"))
        ):
            return RedirectTrace(
                initial_scheme=initial_scheme,
                final_origin=current_resolved.target.origin,
                final_scheme=current_resolved.target.scheme,
                hop_count=hop_count,
                status_codes=tuple(status_codes),
                termination=RedirectTerminationReason.MALFORMED_LOCATION,
            )

        if hop_count >= config.max_redirects:
            return RedirectTrace(
                initial_scheme=initial_scheme,
                final_origin=current_resolved.target.origin,
                final_scheme=current_resolved.target.scheme,
                hop_count=hop_count,
                status_codes=tuple(status_codes),
                termination=RedirectTerminationReason.EXCESSIVE_REDIRECTS,
            )

        next_raw_url = urljoin(current_resolved.target.url, location)
        try:
            next_resolved = resolve_and_validate_target(
                next_raw_url,
                allowed_origins=allowed_origins,
                local_lab_origins=local_lab_origins,
            )
        except Exception:
            return RedirectTrace(
                initial_scheme=initial_scheme,
                final_origin=current_resolved.target.origin,
                final_scheme=current_resolved.target.scheme,
                hop_count=hop_count + 1,
                status_codes=tuple(status_codes),
                termination=RedirectTerminationReason.UNAPPROVED_TARGET,
                blocked_scheme=_classify_blocked_scheme(next_raw_url),
            )

        if current_resolved.target.scheme == "https" and next_resolved.target.scheme == "http":
            return RedirectTrace(
                initial_scheme=initial_scheme,
                final_origin=current_resolved.target.origin,
                final_scheme=current_resolved.target.scheme,
                hop_count=hop_count + 1,
                status_codes=tuple(status_codes),
                termination=RedirectTerminationReason.DOWNGRADE,
                blocked_scheme="http",
            )

        if next_resolved.target.url in visited_urls:
            return RedirectTrace(
                initial_scheme=initial_scheme,
                final_origin=current_resolved.target.origin,
                final_scheme=current_resolved.target.scheme,
                hop_count=hop_count + 1,
                status_codes=tuple(status_codes),
                termination=RedirectTerminationReason.LOOP,
            )

        visited_urls.add(next_resolved.target.url)
        current_resolved = next_resolved
        hop_count += 1


def _sanitized_error_details(exc: Exception) -> tuple[str, str]:
    if isinstance(exc, TargetValidationError):
        return "target_validation_error", "Target URL failed safety validation."
    if isinstance(exc, DNSValidationError):
        return "dns_validation_error", "DNS resolution failed target-safety validation."
    if isinstance(exc, ResponseSizeLimitError):
        return "response_size_limit_error", "Response exceeded configured size limits."
    if isinstance(exc, SafeTransportError):
        return "safe_transport_error", "Request blocked by transport safety controls."
    if isinstance(exc, httpx.TimeoutException):
        return "timeout_error", "Network request timed out."
    if isinstance(exc, httpx.ConnectError):
        return "connection_error", "Failed to establish a verified network connection."
    return "http_error", "HTTP transport error occurred while fetching target."


def check_https_redirect(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Safely evaluate HTTP-to-HTTPS redirect posture via SafeHTTPTransport."""
    allowed_tuple = tuple(allowed_origins)
    lab_tuple = tuple(local_lab_origins)
    effective_config = TransportConfig() if config is None else config

    target_origin: str | None = None
    try:
        validated = validate_target_url(
            raw_url,
            allowed_origins=allowed_tuple,
            local_lab_origins=lab_tuple,
        )
        target_origin = validated.origin
        probe_url, probe_allowed, probe_labs = _derive_redirect_probe_scope(
            validated,
            local_lab_origins=lab_tuple,
        )
        if probe_url is None:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.PASSED,
                target_origin=target_origin,
                assessed_controls={"https_redirect": ObservationStatus.NOT_APPLICABLE},
                is_complete=True,
                findings=(),
            )
        trace = _trace_http_to_https_redirects(
            probe_url,
            registered_scheme=validated.scheme,
            allowed_origins=probe_allowed,
            local_lab_origins=probe_labs,
            config=effective_config,
        )
    except (TargetValidationError, SafeTransportError, httpx.HTTPError) as exc:
        error_code, error_message = _sanitized_error_details(exc)
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=target_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code=error_code,
            error_message=error_message,
        )

    return evaluate_https_redirect(trace, target_origin=target_origin)
