"""Reusable fixed-path exposed sensitive-file check (FR-10).

Probes ONLY a small, fixed list of sensitive paths:
  - ``/.env``
  - ``/.git/HEAD``
  - ``/backup.zip``
  - ``/backup.sql``
  - ``/config.php.bak``

Security guarantees:
  - No directory brute-forcing or crawling.
  - Uses :class:`~website_security_posture_scanner.safe_transport.SafeHTTPTransport` with
    ``follow_redirects=False`` and reads at most a small bounded initial prefix
    (<= 4 KiB) to verify path-specific indicators before immediately discarding bytes.
  - HTTP ``200`` alone never produces a finding; non-HTML ``Content-Type`` and a
    path-specific structural/magic indicator are required so HTML soft-404 / SPA
    fallbacks do not trigger false positives.
  - Never retains or persists exposed file contents.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import ipaddress
import re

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
    ResponseSizeLimitError,
    ResolvedTarget,
    SafeHTTPTransport,
    SafeTransportError,
    TransportConfig,
    resolve_and_validate_target,
)
from website_security_posture_scanner.target_safety import TargetValidationError, validate_target_url

CHECK_ID = "exposed_paths"

_MAX_INDICATOR_SNIPPET_BYTES = 4096
_MEDIA_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9.+_-]{0,31}/[a-z0-9][a-z0-9.+_-]{0,63}$")
_HTML_MEDIA_TYPES: frozenset[str] = frozenset({"text/html", "application/xhtml+xml"})

_DOTENV_LINE_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]{0,63}[ \t]*=.*$",
    re.MULTILINE,
)
_GIT_HEAD_REF_RE = re.compile(r"^ref:\s+refs/(?:heads|tags|remotes)/[A-Za-z0-9._/-]+$")
_GIT_HEAD_OID_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_SQL_MARKER_RE = re.compile(
    r"(?:--\s*(?:mysql|postgresql|pg_dump|sqlite)|create\s+table\s+|insert\s+into\s+|drop\s+table\s+if\s+exists\s+)",
    re.IGNORECASE,
)
_PHP_MARKER_RE = re.compile(
    r"(?:<\?php|\<\?=|\$[A-Za-z_][A-Za-z0-9_]*\s*=|\bdefine\s*\()",
)

_EXPOSED_REMEDIATION = RemediationGuidance(
    summary=(
        "Remove sensitive configuration files, VCS metadata, and backup archives "
        "from the web root immediately and block public access to dotfiles and backups."
    ),
    nginx=(
        "location ~* (^/\\.(?!well-known/)|\\.(?:bak|sql|zip)$) {\n"
        "    deny all;\n"
        "    return 404;\n"
        "}"
    ),
    apache=(
        '<FilesMatch "^(\\.(?!well-known)|.*\\.(bak|sql|zip)$)">\n'
        "    Require all denied\n"
        "</FilesMatch>"
    ),
)


@dataclass(frozen=True, slots=True)
class FixedExposedPathSpec:
    """Metadata and severity mapping for one allowed fixed sensitive path."""

    path: str
    path_kind: str
    indicator_name: str
    severity: Severity
    title: str
    summary: str


EXPOSED_PATH_SPECS: tuple[FixedExposedPathSpec, ...] = (
    FixedExposedPathSpec(
        path="/.env",
        path_kind="dotenv",
        indicator_name="dotenv_assignment_syntax",
        severity=Severity.CRITICAL,
        title="Exposed .env configuration file",
        summary=(
            "The /.env path responded with HTTP 200 and environment-assignment "
            "indicators consistent with an exposed dotenv configuration file."
        ),
    ),
    FixedExposedPathSpec(
        path="/.git/HEAD",
        path_kind="git_head",
        indicator_name="git_head_ref_or_oid",
        severity=Severity.HIGH,
        title="Exposed Git repository HEAD metadata",
        summary=(
            "The /.git/HEAD path responded with HTTP 200 and valid Git HEAD "
            "reference indicators."
        ),
    ),
    FixedExposedPathSpec(
        path="/backup.zip",
        path_kind="archive_backup",
        indicator_name="zip_magic_bytes",
        severity=Severity.CRITICAL,
        title="Exposed backup.zip archive",
        summary=(
            "The /backup.zip path responded with HTTP 200 and ZIP archive magic bytes."
        ),
    ),
    FixedExposedPathSpec(
        path="/backup.sql",
        path_kind="sql_dump",
        indicator_name="sql_dump_markers",
        severity=Severity.CRITICAL,
        title="Exposed backup.sql database dump",
        summary=(
            "The /backup.sql path responded with HTTP 200 and SQL dump syntax markers."
        ),
    ),
    FixedExposedPathSpec(
        path="/config.php.bak",
        path_kind="php_backup",
        indicator_name="php_source_markers",
        severity=Severity.CRITICAL,
        title="Exposed config.php.bak backup file",
        summary=(
            "The /config.php.bak path responded with HTTP 200 and PHP source markers."
        ),
    ),
)
EXPOSED_PATHS: tuple[str, ...] = tuple(spec.path for spec in EXPOSED_PATH_SPECS)
_SPEC_BY_PATH: dict[str, FixedExposedPathSpec] = {
    spec.path: spec for spec in EXPOSED_PATH_SPECS
}


def _sanitize_media_type(content_type: str | None) -> str:
    if not content_type or not isinstance(content_type, str):
        return "unspecified"
    candidate = content_type.split(";", 1)[0].strip().lower()
    if _MEDIA_TYPE_RE.fullmatch(candidate):
        return candidate
    return "unspecified"


def _is_identity_content_encoding(headers: httpx.Headers) -> bool:
    """Return True strictly when Content-Encoding is absent or a single valid 'identity' value."""
    raw_values = headers.get_list("content-encoding", split_commas=False)
    if not raw_values:
        return True
    if len(raw_values) != 1:
        return False
    value = raw_values[0]
    if "," in value:
        return False
    return value.strip().lower() == "identity"


def _looks_like_html_fallback(snippet: bytes) -> bool:
    stripped = snippet.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return stripped.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))


def _matches_path_indicator(spec: FixedExposedPathSpec, snippet: bytes) -> bool:
    if not snippet:
        return False

    if spec.path == "/backup.zip":
        return snippet.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"))

    if _looks_like_html_fallback(snippet):
        return False

    # Reject binary blobs for text-based config/VCS/SQL/PHP files.
    if b"\x00" in snippet:
        return False

    text = snippet.decode("utf-8", errors="ignore").lstrip("\ufeff")
    stripped = text.strip()
    if not stripped:
        return False

    if spec.path == "/.env":
        return bool(_DOTENV_LINE_RE.search(text))
    if spec.path == "/.git/HEAD":
        first_line = stripped.splitlines()[0].strip()
        return bool(
            _GIT_HEAD_REF_RE.fullmatch(first_line)
            or _GIT_HEAD_OID_RE.fullmatch(first_line)
        )
    if spec.path == "/backup.sql":
        return bool(_SQL_MARKER_RE.search(text))
    if spec.path == "/config.php.bak":
        return bool(_PHP_MARKER_RE.search(text))
    return False


def evaluate_exposed_path_probe(
    path: str,
    *,
    target_origin: str,
    status_code: int,
    content_type: str | None,
    snippet: bytes,
) -> FindingObservation | None:
    """Evaluate one bounded fixed-path response without retaining file contents."""
    spec = _SPEC_BY_PATH.get(path)
    if spec is None:
        raise ValueError(f"Path {path!r} is outside the fixed exposed-paths allowlist.")

    if status_code != 200:
        return None

    media_type = _sanitize_media_type(content_type)
    if media_type in _HTML_MEDIA_TYPES:
        return None

    if not _matches_path_indicator(spec, snippet):
        return None

    affected_resource = f"{target_origin}{spec.path}"
    rule_id = "exposed_paths.sensitive_file_exposed"
    return FindingObservation(
        check_id=CHECK_ID,
        rule_id=rule_id,
        fingerprint_key=f"{CHECK_ID}:{rule_id}:{affected_resource}",
        title=spec.title,
        severity=spec.severity,
        condition=ObservationStatus.WEAK,
        affected_resource=affected_resource,
        summary=spec.summary,
        evidence={
            "fixed_path": spec.path,
            "path_kind": spec.path_kind,
            "http_status": 200,
            "content_type": media_type,
            "indicator_matched": spec.indicator_name,
            "content_retained": False,
        },
        remediation=_EXPOSED_REMEDIATION,
    )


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


def _probe_single_fixed_path(
    spec: FixedExposedPathSpec,
    *,
    target_origin: str,
    allowed_origins: tuple[str, ...],
    local_lab_origins: tuple[str, ...],
    config: TransportConfig,
) -> FindingObservation | None:
    """Fetch headers and at most _MAX_INDICATOR_SNIPPET_BYTES of body, discarding bytes."""
    probe_url = f"{target_origin}{spec.path}"
    resolved = resolve_and_validate_target(
        probe_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
    )
    timeout = httpx.Timeout(
        connect=config.connect_timeout,
        read=config.read_timeout,
        write=config.write_timeout,
        pool=config.pool_timeout,
    )
    max_snippet = min(_MAX_INDICATOR_SNIPPET_BYTES, config.max_raw_bytes)
    snippet = b""
    content_type: str | None = None
    status_code = 0

    with SafeHTTPTransport(resolved, config=config) as transport:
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
                resolved.target.url,
                headers={"Accept-Encoding": "identity"},
            ) as response:
                _verify_connected_peer(response, resolved)
                status_code = response.status_code
                content_type = response.headers.get("content-type")
                media_type = _sanitize_media_type(content_type)
                if status_code == 200 and media_type not in _HTML_MEDIA_TYPES:
                    if not _is_identity_content_encoding(response.headers):
                        raise SafeTransportError(
                            "Unsupported Content-Encoding in exposed-path probe response."
                        )
                    if max_snippet > 0:
                        chunks = bytearray()
                        for chunk in response.iter_raw(chunk_size=1024):
                            needed = max_snippet - len(chunks)
                            if needed <= 0:
                                break
                            chunks.extend(chunk[:needed])
                            if len(chunks) >= max_snippet:
                                break
                        snippet = bytes(chunks)

    finding = evaluate_exposed_path_probe(
        spec.path,
        target_origin=target_origin,
        status_code=status_code,
        content_type=content_type,
        snippet=snippet,
    )
    del snippet
    return finding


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


def check_exposed_paths(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Safely check the fixed sensitive-path list without downloading/retaining contents."""
    allowed_tuple = tuple(allowed_origins)
    lab_tuple = tuple(local_lab_origins)
    effective_config = TransportConfig() if config is None else config

    target_origin: str | None = None
    findings: list[FindingObservation] = []
    first_error: tuple[str, str] | None = None

    try:
        validated = validate_target_url(
            raw_url,
            allowed_origins=allowed_tuple,
            local_lab_origins=lab_tuple,
        )
        target_origin = validated.origin
    except TargetValidationError as exc:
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

    for spec in EXPOSED_PATH_SPECS:
        try:
            finding = _probe_single_fixed_path(
                spec,
                target_origin=target_origin,
                allowed_origins=allowed_tuple,
                local_lab_origins=lab_tuple,
                config=effective_config,
            )
            if finding is not None:
                findings.append(finding)
        except (TargetValidationError, DNSValidationError) as exc:
            if first_error is None:
                first_error = _sanitized_error_details(exc)
            # Fail closed without continuing if target/DNS safety validation rejects the host.
            break
        except (SafeTransportError, httpx.HTTPError) as exc:
            if first_error is None:
                first_error = _sanitized_error_details(exc)

    if findings:
        if first_error is not None:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=target_origin,
                assessed_controls={"exposed_paths": ObservationStatus.WEAK},
                is_complete=False,
                findings=tuple(findings),
                error_code=first_error[0],
                error_message=first_error[1],
            )
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=target_origin,
            assessed_controls={"exposed_paths": ObservationStatus.WEAK},
            is_complete=True,
            findings=tuple(findings),
        )

    if first_error is not None:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=target_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code=first_error[0],
            error_message=first_error[1],
        )

    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.PASSED,
        target_origin=target_origin,
        assessed_controls={"exposed_paths": ObservationStatus.PASS},
        is_complete=True,
        findings=(),
    )
