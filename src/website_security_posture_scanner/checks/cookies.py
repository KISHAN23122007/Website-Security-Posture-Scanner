"""Reusable HTTP cookie security posture check (FR-05).

Evaluates ``Set-Cookie`` and ``Set-Cookie2`` response headers for ``Secure``,
``HttpOnly``, ``SameSite``, and cookie-prefix invariants grouped by cookie name
sensitivity, without ever storing or returning cookie values.

Pure evaluation lives in :func:`evaluate_cookies`; network fetching using
:class:`~website_security_posture_scanner.safe_transport.SafeHTTPTransport` and per-hop redirect
validation lives in :func:`check_cookies`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
import ipaddress
import re
from urllib.parse import urljoin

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
    RedirectValidationError,
    ResponseSizeLimitError,
    ResolvedTarget,
    SafeHTTPTransport,
    SafeTransportError,
    TransportConfig,
    resolve_and_validate_target,
)
from website_security_posture_scanner.target_safety import TargetValidationError, validate_target_url

CHECK_ID = "cookies"

MAX_COOKIE_EVIDENCE_COUNT = 256
MAX_FETCHED_COOKIES = 1_024
_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")
_MALFORMED_COOKIE_PLACEHOLDER = "<malformed_cookie>"
_MAX_EVIDENCE_COOKIE_NAMES = 32

_CSRF_NAME_MARKERS: tuple[str, ...] = ("csrf", "xsrf")
_HIGH_SENSITIVITY_MARKERS: tuple[str, ...] = (
    "__host-",
    "__secure-",
    "session",
    "sess",
    "jsessionid",
    "phpsessid",
    "aspsessionid",
    "auth",
    "token",
    "jwt",
    "bearer",
    "oauth",
    "sso",
    "login",
    "remember",
    "id_token",
    "access_token",
    "refresh_token",
)
_HIGH_SENSITIVITY_EXACT: frozenset[str] = frozenset({"sid", "uid", "sessionid"})

_COOKIE_REMEDIATION = RemediationGuidance(
    summary=(
        "Set Secure, HttpOnly (for non-JS session/auth cookies), and explicit "
        "SameSite=Lax or SameSite=Strict attributes on all cookies; pair "
        "SameSite=None strictly with Secure and retire obsolete Set-Cookie2."
    ),
    nginx=(
        "proxy_cookie_flags ~ secure httponly samesite=lax;\n"
        "# Or set attributes directly when the application emits Set-Cookie."
    ),
    apache=(
        'Header edit Set-Cookie "^(.*)$" "$1; HttpOnly; Secure; SameSite=Lax"'
    ),
)


@dataclass(frozen=True, slots=True)
class ParsedSetCookie:
    """Sanitized metadata for one parsed Set-Cookie header (value discarded)."""

    name: str
    sensitivity: str  # "high_sensitivity" | "csrf" | "standard"
    has_secure: bool
    has_httponly: bool
    samesite: str | None  # None | "strict" | "lax" | "none" | "invalid"
    has_domain: bool
    path_is_root: bool
    prefix_violation: bool
    malformed: bool
    origin: str = ""
    scheme: str = "https"


@dataclass(frozen=True, slots=True)
class ParsedSetCookie2:
    """Sanitized metadata for one legacy Set-Cookie2 header (value discarded)."""

    name: str
    sensitivity: str
    origin: str
    scheme: str


def _classify_cookie_sensitivity(name: str) -> str:
    lowered = name.lower()
    if any(marker in lowered for marker in _CSRF_NAME_MARKERS):
        return "csrf"
    if lowered in _HIGH_SENSITIVITY_EXACT or any(
        marker in lowered for marker in _HIGH_SENSITIVITY_MARKERS
    ):
        return "high_sensitivity"
    return "standard"


def _parse_set_cookie_metadata(
    raw_header: str,
    *,
    origin: str = "",
    scheme: str = "https",
) -> ParsedSetCookie:
    """Parse cookie name and security attributes while immediately discarding value."""
    normalized_scheme = scheme.lower()
    if not isinstance(raw_header, str) or not raw_header.strip():
        return ParsedSetCookie(
            name=_MALFORMED_COOKIE_PLACEHOLDER,
            sensitivity="standard",
            has_secure=False,
            has_httponly=False,
            samesite=None,
            has_domain=False,
            path_is_root=False,
            prefix_violation=False,
            malformed=True,
            origin=origin,
            scheme=normalized_scheme,
        )

    segments = raw_header.split(";")
    name_val = segments[0]
    if "=" not in name_val:
        return ParsedSetCookie(
            name=_MALFORMED_COOKIE_PLACEHOLDER,
            sensitivity="standard",
            has_secure=False,
            has_httponly=False,
            samesite=None,
            has_domain=False,
            path_is_root=False,
            prefix_violation=False,
            malformed=True,
            origin=origin,
            scheme=normalized_scheme,
        )

    raw_name, _, _discarded_value = name_val.partition("=")
    del _discarded_value  # Explicitly ensure cookie values are never retained.
    cookie_name = raw_name.strip()
    if not _COOKIE_NAME_RE.fullmatch(cookie_name):
        return ParsedSetCookie(
            name=_MALFORMED_COOKIE_PLACEHOLDER,
            sensitivity="standard",
            has_secure=False,
            has_httponly=False,
            samesite=None,
            has_domain=False,
            path_is_root=False,
            prefix_violation=False,
            malformed=True,
            origin=origin,
            scheme=normalized_scheme,
        )

    has_secure = False
    has_httponly = False
    samesite: str | None = None
    has_domain = False
    path_is_root = False
    malformed = False

    for attr in segments[1:]:
        cleaned = attr.strip()
        if not cleaned:
            continue
        if "=" in cleaned:
            attr_name, _, attr_val = cleaned.partition("=")
            key = attr_name.strip().lower()
            val = attr_val.strip()
            if key == "samesite":
                val_lower = val.lower()
                if val_lower in ("strict", "lax", "none"):
                    samesite = val_lower
                else:
                    samesite = "invalid"
                    malformed = True
            elif key == "domain":
                if not val:
                    malformed = True
                else:
                    has_domain = True
            elif key == "path":
                path_is_root = val == "/"
            elif key in ("secure", "httponly"):
                malformed = True
        else:
            key = cleaned.lower()
            if key == "secure":
                has_secure = True
            elif key == "httponly":
                has_httponly = True
            elif key == "samesite":
                samesite = "invalid"
                malformed = True
            elif key in ("domain", "path", "expires", "max-age"):
                malformed = True

    prefix_violation = False
    if cookie_name.startswith("__Host-"):
        if not has_secure or has_domain or not path_is_root:
            prefix_violation = True
    elif cookie_name.startswith("__Secure-"):
        if not has_secure:
            prefix_violation = True

    return ParsedSetCookie(
        name=cookie_name,
        sensitivity=_classify_cookie_sensitivity(cookie_name),
        has_secure=has_secure,
        has_httponly=has_httponly,
        samesite=samesite,
        has_domain=has_domain,
        path_is_root=path_is_root,
        prefix_violation=prefix_violation,
        malformed=malformed,
        origin=origin,
        scheme=normalized_scheme,
    )


def _parse_set_cookie2_metadata(
    raw_header: str,
    *,
    origin: str,
    scheme: str,
) -> ParsedSetCookie2:
    """Extract only cookie name from a legacy Set-Cookie2 header, discarding value."""
    first = raw_header.split(";", 1)[0]
    name = _MALFORMED_COOKIE_PLACEHOLDER
    if "=" in first:
        candidate, _, _discarded_value = first.partition("=")
        del _discarded_value
        stripped = candidate.strip()
        if _COOKIE_NAME_RE.fullmatch(stripped):
            name = stripped
    return ParsedSetCookie2(
        name=name,
        sensitivity=_classify_cookie_sensitivity(name),
        origin=origin,
        scheme=scheme.lower(),
    )


@dataclass(slots=True)
class _CookieBucketAccumulator:
    """Bounded per-rule, per-origin cookie evidence accumulator."""

    cookie_names: dict[str, None] = field(default_factory=dict)
    count: int = 0
    count_truncated: bool = False
    has_high_sensitivity: bool = False

    def record(self, name: str, sensitivity: str) -> None:
        if sensitivity == "high_sensitivity":
            self.has_high_sensitivity = True
        if self.count >= MAX_COOKIE_EVIDENCE_COUNT:
            self.count_truncated = True
            return
        self.count += 1
        if name not in self.cookie_names and len(self.cookie_names) < _MAX_EVIDENCE_COOKIE_NAMES:
            self.cookie_names[name] = None


def _make_cookie_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    condition: ObservationStatus,
    affected_origin: str,
    summary: str,
    bucket: _CookieBucketAccumulator,
    scheme: str,
    header_name: str = "Set-Cookie",
) -> FindingObservation:
    dedup_names = tuple(sorted(bucket.cookie_names))
    evidence: dict[str, str | int | bool | tuple[str, ...]] = {
        "header": header_name,
        "cookie_names": dedup_names,
        "cookie_count": bucket.count,
        "has_high_sensitivity_cookie": bucket.has_high_sensitivity,
        "scheme": scheme,
    }
    if bucket.count_truncated:
        evidence["count_truncated"] = True
    return FindingObservation(
        check_id=CHECK_ID,
        rule_id=rule_id,
        fingerprint_key=f"{CHECK_ID}:{rule_id}:{affected_origin}",
        title=title,
        severity=severity,
        condition=condition,
        affected_resource=affected_origin,
        summary=summary,
        evidence=evidence,
        remediation=_COOKIE_REMEDIATION,
    )


def evaluate_cookie_metadata(
    parsed_cookies: Iterable[ParsedSetCookie],
    *,
    target_origin: str,
    parsed_set_cookie2: Iterable[ParsedSetCookie2] = (),
    collection_limit_exceeded: bool = False,
) -> CheckResult:
    """Evaluate sanitized, origin-attributed cookie metadata without cookie values."""
    buckets: dict[str, dict[tuple[str, str], _CookieBucketAccumulator]] = {
        "samesite_none_insecure": {},
        "missing_secure": {},
        "missing_httponly": {},
        "missing_samesite": {},
        "prefix": {},
        "malformed": {},
    }

    def _add_to_bucket(bucket_key: str, cookie: ParsedSetCookie) -> None:
        item_origin = cookie.origin or target_origin
        item_scheme = cookie.scheme or ("https" if item_origin.startswith("https://") else "http")
        bucket = buckets[bucket_key].get((item_origin, item_scheme))
        if bucket is None:
            bucket = _CookieBucketAccumulator()
            buckets[bucket_key][(item_origin, item_scheme)] = bucket
        bucket.record(cookie.name, cookie.sensitivity)

    seen_any = False
    for cookie in parsed_cookies:
        seen_any = True
        if cookie.name == _MALFORMED_COOKIE_PLACEHOLDER:
            _add_to_bucket("malformed", cookie)
            continue
        if cookie.malformed:
            _add_to_bucket("malformed", cookie)
        if cookie.prefix_violation:
            _add_to_bucket("prefix", cookie)
        if cookie.samesite == "none" and not cookie.has_secure:
            _add_to_bucket("samesite_none_insecure", cookie)
        if not cookie.has_secure:
            _add_to_bucket("missing_secure", cookie)
        if not cookie.has_httponly and cookie.sensitivity != "csrf":
            _add_to_bucket("missing_httponly", cookie)
        if cookie.samesite is None:
            _add_to_bucket("missing_samesite", cookie)

    sc2_by_origin: dict[tuple[str, str], _CookieBucketAccumulator] = {}
    for item in parsed_set_cookie2:
        seen_any = True
        sc2_origin = item.origin or target_origin
        sc2_scheme = item.scheme or ("https" if sc2_origin.startswith("https://") else "http")
        bucket = sc2_by_origin.get((sc2_origin, sc2_scheme))
        if bucket is None:
            bucket = _CookieBucketAccumulator()
            sc2_by_origin[(sc2_origin, sc2_scheme)] = bucket
        bucket.record(item.name, item.sensitivity)

    if not seen_any:
        if collection_limit_exceeded:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.ERROR,
                target_origin=target_origin,
                assessed_controls={},
                is_complete=False,
                findings=(),
                error_code="cookie_evidence_limit_exceeded",
                error_message=(
                    "Cookie metadata collection exceeded safe limits before complete "
                    "inspection could be verified."
                ),
            )
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=target_origin,
            assessed_controls={"cookies": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            findings=(),
        )

    findings: list[FindingObservation] = []
    any_bucket_truncated = False

    def _emit_bucket_findings(
        bucket_key: str,
        *,
        rule_id: str,
        title: str,
        summary: str,
        condition: ObservationStatus,
        high_sev: Severity,
        default_sev: Severity,
    ) -> None:
        nonlocal any_bucket_truncated
        for (item_origin, item_scheme), bucket in buckets[bucket_key].items():
            if bucket.count_truncated:
                any_bucket_truncated = True
            findings.append(
                _make_cookie_finding(
                    rule_id=rule_id,
                    title=title,
                    severity=high_sev if bucket.has_high_sensitivity else default_sev,
                    condition=condition,
                    affected_origin=item_origin,
                    summary=summary,
                    bucket=bucket,
                    scheme=item_scheme,
                )
            )

    _emit_bucket_findings(
        "samesite_none_insecure",
        rule_id="cookies.samesite_none_without_secure",
        title="SameSite=None cookie missing Secure flag",
        summary=(
            "One or more cookies specify SameSite=None without the Secure attribute, "
            "which modern browsers reject or expose to downgrade."
        ),
        condition=ObservationStatus.WEAK,
        high_sev=Severity.HIGH,
        default_sev=Severity.HIGH,
    )
    _emit_bucket_findings(
        "missing_secure",
        rule_id="cookies.missing_secure",
        title="Cookie missing Secure flag",
        summary=(
            "One or more cookies omit the Secure attribute, allowing transmission "
            "over unencrypted HTTP connections."
        ),
        condition=ObservationStatus.MISSING,
        high_sev=Severity.HIGH,
        default_sev=Severity.MEDIUM,
    )
    _emit_bucket_findings(
        "missing_httponly",
        rule_id="cookies.missing_httponly",
        title="Cookie missing HttpOnly flag",
        summary=(
            "One or more non-CSRF cookies omit the HttpOnly attribute, exposing them "
            "to client-side JavaScript access if XSS occurs."
        ),
        condition=ObservationStatus.MISSING,
        high_sev=Severity.HIGH,
        default_sev=Severity.LOW,
    )
    _emit_bucket_findings(
        "missing_samesite",
        rule_id="cookies.missing_samesite",
        title="Cookie missing SameSite attribute",
        summary=(
            "One or more cookies omit an explicit SameSite attribute, relying on "
            "implicit browser defaults rather than explicit CSRF protection."
        ),
        condition=ObservationStatus.MISSING,
        high_sev=Severity.MEDIUM,
        default_sev=Severity.LOW,
    )
    _emit_bucket_findings(
        "prefix",
        rule_id="cookies.prefix_policy_violation",
        title="Cookie prefix security constraint violated",
        summary=(
            "One or more cookies using the __Host- or __Secure- naming prefix do "
            "not satisfy required Secure, Path=/, and host-only invariants."
        ),
        condition=ObservationStatus.WEAK,
        high_sev=Severity.MEDIUM,
        default_sev=Severity.MEDIUM,
    )
    _emit_bucket_findings(
        "malformed",
        rule_id="cookies.malformed_attribute",
        title="Malformed Set-Cookie header or attribute",
        summary=(
            "One or more Set-Cookie headers contain malformed syntax or invalid "
            "attribute values (such as an unrecognized SameSite token)."
        ),
        condition=ObservationStatus.MALFORMED,
        high_sev=Severity.MEDIUM,
        default_sev=Severity.MEDIUM,
    )

    for (sc2_origin, sc2_scheme), bucket in sc2_by_origin.items():
        if bucket.count_truncated:
            any_bucket_truncated = True
        findings.append(
            _make_cookie_finding(
                rule_id="cookies.obsolete_set_cookie2",
                title="Obsolete Set-Cookie2 header emitted",
                severity=Severity.LOW,
                condition=ObservationStatus.WEAK,
                affected_origin=sc2_origin,
                summary=(
                    "The server emitted the obsolete Set-Cookie2 header (deprecated by "
                    "RFC 6265), which lacks modern SameSite semantics."
                ),
                bucket=bucket,
                scheme=sc2_scheme,
                header_name="Set-Cookie2",
            )
        )

    limit_reached = any_bucket_truncated or collection_limit_exceeded

    if findings:
        has_weak_or_malformed = any(
            f.condition in (ObservationStatus.WEAK, ObservationStatus.MALFORMED)
            for f in findings
        )
        control_status = (
            ObservationStatus.WEAK if has_weak_or_malformed else ObservationStatus.MISSING
        )
        if limit_reached:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=target_origin,
                assessed_controls={"cookies": control_status},
                is_complete=False,
                findings=tuple(findings),
                error_code="cookie_evidence_limit_exceeded",
                error_message=(
                    "Cookie metadata collection or per-finding count exceeded safe evidence "
                    "limits; confirmed findings are reported, but full inspection was not completed."
                ),
            )
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=target_origin,
            assessed_controls={"cookies": control_status},
            is_complete=True,
            findings=tuple(findings),
        )

    if limit_reached:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=target_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="cookie_evidence_limit_exceeded",
            error_message=(
                "Cookie metadata collection exceeded safe limits before complete "
                "inspection could be verified."
            ),
        )

    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.PASSED,
        target_origin=target_origin,
        assessed_controls={"cookies": ObservationStatus.PASS},
        is_complete=True,
        findings=(),
    )


def evaluate_cookies(
    set_cookie_headers: Iterable[str],
    *,
    target_origin: str,
    scheme: str,
    set_cookie2_headers: Iterable[str] = (),
) -> CheckResult:
    """Purely evaluate Set-Cookie / Set-Cookie2 security attributes without cookie values."""
    normalized_scheme = scheme.lower()
    parsed_sc = (
        _parse_set_cookie_metadata(item, origin=target_origin, scheme=normalized_scheme)
        for item in set_cookie_headers
    )
    parsed_sc2 = (
        _parse_set_cookie2_metadata(item, origin=target_origin, scheme=normalized_scheme)
        for item in set_cookie2_headers
    )
    return evaluate_cookie_metadata(
        parsed_sc,
        target_origin=target_origin,
        parsed_set_cookie2=parsed_sc2,
    )


def _verify_connected_peer(response: httpx.Response, resolved: ResolvedTarget) -> None:
    """Fail closed unless the connected stream peer IP matches resolved.pinned_ip."""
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


@dataclass(frozen=True, slots=True)
class _CookieFetchCollection:
    """Bounded cross-hop cookie metadata collection result."""

    initial_origin: str
    parsed_sc: list[ParsedSetCookie]
    parsed_sc2: list[ParsedSetCookie2]
    limit_exceeded: bool


def _fetch_cookie_collection(
    raw_url: str,
    *,
    allowed_origins: tuple[str, ...],
    local_lab_origins: tuple[str, ...],
    config: TransportConfig,
) -> _CookieFetchCollection:
    """Fetch and immediately parse bounded Set-Cookie metadata per hop without retaining values."""
    current_resolved = resolve_and_validate_target(
        raw_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
    )
    initial_origin = current_resolved.target.origin
    visited_urls: set[str] = {current_resolved.target.url}
    hops_followed = 0
    parsed_sc: list[ParsedSetCookie] = []
    parsed_sc2: list[ParsedSetCookie2] = []
    total_collected = 0
    limit_exceeded = False
    timeout = httpx.Timeout(
        connect=config.connect_timeout,
        read=config.read_timeout,
        write=config.write_timeout,
        pool=config.pool_timeout,
    )

    while True:
        hop_origin = current_resolved.target.origin
        hop_scheme = current_resolved.target.scheme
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
                    for raw_hdr in response.headers.get_list("set-cookie"):
                        if total_collected >= MAX_FETCHED_COOKIES:
                            limit_exceeded = True
                            break
                        parsed_sc.append(
                            _parse_set_cookie_metadata(
                                raw_hdr, origin=hop_origin, scheme=hop_scheme
                            )
                        )
                        total_collected += 1
                    if not limit_exceeded:
                        for raw_hdr2 in response.headers.get_list("set-cookie2"):
                            if total_collected >= MAX_FETCHED_COOKIES:
                                limit_exceeded = True
                                break
                            parsed_sc2.append(
                                _parse_set_cookie2_metadata(
                                    raw_hdr2, origin=hop_origin, scheme=hop_scheme
                                )
                            )
                            total_collected += 1
                    location = response.headers.get("location")
                    status_code = response.status_code

        if limit_exceeded:
            return _CookieFetchCollection(
                initial_origin=initial_origin,
                parsed_sc=parsed_sc,
                parsed_sc2=parsed_sc2,
                limit_exceeded=True,
            )

        if status_code not in REDIRECT_STATUS_CODES or location is None:
            return _CookieFetchCollection(
                initial_origin=initial_origin,
                parsed_sc=parsed_sc,
                parsed_sc2=parsed_sc2,
                limit_exceeded=False,
            )

        if hops_followed >= config.max_redirects:
            raise RedirectValidationError(
                f"Exceeded maximum redirect limit ({config.max_redirects})."
            )
        if not location or any(ch in location for ch in ("\r", "\n", "\x00")):
            raise RedirectValidationError("Malformed redirect Location header.")

        next_raw_url = urljoin(current_resolved.target.url, location)
        try:
            next_resolved = resolve_and_validate_target(
                next_raw_url,
                allowed_origins=allowed_origins,
                local_lab_origins=local_lab_origins,
            )
        except Exception as exc:
            raise RedirectValidationError(f"Redirect target rejected: {exc}") from exc

        if current_resolved.target.scheme == "https" and next_resolved.target.scheme == "http":
            raise RedirectValidationError("HTTPS-to-HTTP redirect downgrade is not allowed.")
        if next_resolved.target.url in visited_urls:
            raise RedirectValidationError("Redirect loop detected.")

        visited_urls.add(next_resolved.target.url)
        current_resolved = next_resolved
        hops_followed += 1


def _fetch_cookie_metadata_safely(
    raw_url: str,
    *,
    allowed_origins: tuple[str, ...],
    local_lab_origins: tuple[str, ...],
    config: TransportConfig,
) -> tuple[str, list[ParsedSetCookie], list[ParsedSetCookie2]]:
    """Fetch and immediately parse Set-Cookie metadata per hop without retaining values."""
    collection = _fetch_cookie_collection(
        raw_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
        config=config,
    )
    return collection.initial_origin, collection.parsed_sc, collection.parsed_sc2


def _sanitized_error_details(exc: Exception) -> tuple[str, str]:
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
    return "http_error", "HTTP transport error occurred while fetching target."


def check_cookies(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Safely inspect Set-Cookie attributes using SafeHTTPTransport without storing values."""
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
        collection = _fetch_cookie_collection(
            raw_url,
            allowed_origins=allowed_tuple,
            local_lab_origins=lab_tuple,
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

    return evaluate_cookie_metadata(
        collection.parsed_sc,
        target_origin=collection.initial_origin,
        parsed_set_cookie2=collection.parsed_sc2,
        collection_limit_exceeded=collection.limit_exceeded,
    )
