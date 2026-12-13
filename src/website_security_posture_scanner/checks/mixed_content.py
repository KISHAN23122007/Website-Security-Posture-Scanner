"""Reusable landing-page mixed-content posture check (FR-09).

Inspects ONLY the registered landing page fetched safely via :func:`safe_request`
without crawling other pages or fetching referenced external resources.

Scope and limitations:
  - Evaluates HTML element attributes, inline ``style="..."`` attributes, and
    ``<style>...</style>`` blocks (including CSS ``@import`` and ``url(...)``).
  - Does NOT fetch or parse external linked ``.css`` stylesheets, execute
    JavaScript, or detect runtime-injected DOM URLs; therefore it does not
    claim comprehensive CSS or dynamic mixed-content coverage.

Pure HTML evaluation lives in :func:`evaluate_mixed_content`; bounded transport
fetching lives in :func:`check_mixed_content`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit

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
    RedirectValidationError,
    ResponseSizeLimitError,
    SafeTransportError,
    TransportConfig,
    safe_request,
)
from website_security_posture_scanner.target_safety import (
    TargetValidationError,
    normalize_origin,
    validate_target_url,
)

CHECK_ID = "mixed_content"

MAX_MIXED_CONTENT_OCCURRENCE_COUNT = 10_000
_MAX_EVIDENCE_ORIGINS = 32
_MAX_CSS_SCAN_CHARS = 262_144
_MALFORMED_ORIGIN_PLACEHOLDER = "malformed://invalid"
_HTML_MEDIA_TYPES: frozenset[str] = frozenset({"text/html", "application/xhtml+xml"})
_ACTIVE_LINK_RELS: frozenset[str] = frozenset({"stylesheet", "preload", "modulepreload", "import"})
_PASSIVE_LINK_RELS: frozenset[str] = frozenset({"icon", "shortcut"})
_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_IMPORT_RE = re.compile(
    r"""@import[ \t]+(?:url\(\s*(?:'([^'\r\n]{1,2048})'|"([^"\r\n]{1,2048})"|([^'"()\s\r\n]{1,2048}))\s*\)|'([^'\r\n]{1,2048})'|"([^"\r\n]{1,2048})")""",
    re.IGNORECASE,
)
_CSS_URL_RE = re.compile(
    r"""url\(\s*(?:'([^'\r\n]{1,2048})'|"([^"\r\n]{1,2048})"|([^'"()\s\r\n]{1,2048}))\s*\)""",
    re.IGNORECASE,
)

_MIXED_CONTENT_REMEDIATION = RemediationGuidance(
    summary=(
        "Update all subresource URLs (scripts, stylesheets, frames, forms, images, "
        "and media) on HTTPS pages to load exclusively over https:// or relative paths."
    ),
    nginx=(
        'add_header Content-Security-Policy "upgrade-insecure-requests" always;'
    ),
    apache=(
        'Header always set Content-Security-Policy "upgrade-insecure-requests"'
    ),
)


@dataclass(slots=True)
class _MixedCategoryAccumulator:
    """Bounded per-category mixed-content evidence accumulator."""

    tag_names: set[str] = field(default_factory=set)
    origins: dict[str, None] = field(default_factory=dict)
    count: int = 0
    count_truncated: bool = False

    def record(self, tag_name: str, origin: str) -> None:
        if self.count >= MAX_MIXED_CONTENT_OCCURRENCE_COUNT:
            self.count_truncated = True
            return
        self.count += 1
        self.tag_names.add(tag_name)
        if origin not in self.origins and len(self.origins) < _MAX_EVIDENCE_ORIGINS:
            self.origins[origin] = None


class _MixedContentHTMLParser(HTMLParser):
    """Collect active, passive, and insecure-form HTTP resource references."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.active = _MixedCategoryAccumulator()
        self.passive = _MixedCategoryAccumulator()
        self.form = _MixedCategoryAccumulator()
        self.css_truncated = False
        self._in_style = False
        self._style_chunks: list[str] = []
        self._style_char_count = 0

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        tag_lower = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs:
            if k is not None and v is not None:
                key_lower = k.lower()
                if key_lower not in attr_map:
                    attr_map[key_lower] = v

        if "style" in attr_map:
            self._scan_css_text(attr_map["style"], tag_name="style_attr")

        if tag_lower == "style":
            self._in_style = True
            self._style_chunks.clear()
            self._style_char_count = 0
        elif tag_lower in ("script", "iframe", "frame", "embed"):
            self._record_if_http(attr_map.get("src"), tag_lower, self.active)
        elif tag_lower == "object":
            self._record_if_http(attr_map.get("data"), tag_lower, self.active)
        elif tag_lower == "base":
            self._record_if_http(attr_map.get("href"), tag_lower, self.active)
        elif tag_lower == "link":
            rel_tokens = {
                tok.strip().lower() for tok in attr_map.get("rel", "").split() if tok.strip()
            }
            if rel_tokens & _ACTIVE_LINK_RELS:
                self._record_if_http(attr_map.get("href"), "link", self.active)
            elif rel_tokens & _PASSIVE_LINK_RELS:
                self._record_if_http(attr_map.get("href"), "link", self.passive)
        elif tag_lower == "form":
            self._record_if_http(attr_map.get("action"), "form", self.form)
        elif tag_lower == "img":
            self._record_if_http(attr_map.get("src"), "img", self.passive)
            self._record_srcset(attr_map.get("srcset"), "img", self.passive)
        elif tag_lower in ("audio", "video", "source", "track"):
            self._record_if_http(attr_map.get("src"), tag_lower, self.passive)
            self._record_srcset(attr_map.get("srcset"), tag_lower, self.passive)
            if tag_lower == "video":
                self._record_if_http(attr_map.get("poster"), "video", self.passive)

    def handle_data(self, data: str) -> None:
        if not self._in_style or not data:
            return
        remaining = _MAX_CSS_SCAN_CHARS - self._style_char_count
        if len(data) > remaining:
            self.css_truncated = True
        if remaining <= 0:
            return
        chunk = data[:remaining]
        self._style_chunks.append(chunk)
        self._style_char_count += len(chunk)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "style" and self._in_style:
            self._flush_style_block()

    def close(self) -> None:
        super().close()
        if self._in_style:
            self._flush_style_block()

    def _flush_style_block(self) -> None:
        css_text = "".join(self._style_chunks)
        self._style_chunks.clear()
        self._style_char_count = 0
        self._in_style = False
        if css_text:
            self._scan_css_text(css_text, tag_name="style")

    def _scan_css_text(self, raw_css: str, *, tag_name: str) -> None:
        """Scan bounded inline CSS or <style> block for @import and url() http:// refs."""
        if not raw_css:
            return
        if len(raw_css) > _MAX_CSS_SCAN_CHARS:
            self.css_truncated = True
            bounded = raw_css[:_MAX_CSS_SCAN_CHARS]
        else:
            bounded = raw_css
        cleaned = _CSS_COMMENT_RE.sub(" ", bounded)

        def _capture_import(match: re.Match[str]) -> str:
            target = next((g for g in match.groups() if g is not None), None)
            if target is not None:
                self._record_if_http(target, tag_name, self.active)
            return " "

        without_imports = (
            _CSS_IMPORT_RE.sub(_capture_import, cleaned)
            if tag_name == "style"
            else cleaned
        )
        for match in _CSS_URL_RE.finditer(without_imports):
            target = next((g for g in match.groups() if g is not None), None)
            if target is not None:
                self._record_if_http(target, tag_name, self.passive)

    def _record_if_http(
        self,
        raw_url: str | None,
        tag_name: str,
        bucket: _MixedCategoryAccumulator,
    ) -> None:
        if not raw_url:
            return
        candidate = raw_url.strip()
        if not candidate or candidate.startswith("//"):
            return
        try:
            parsed = urlsplit(candidate)
        except ValueError:
            return
        if parsed.scheme.lower() != "http":
            return
        origin = _sanitize_subresource_origin(parsed.netloc)
        bucket.record(tag_name, origin)

    def _record_srcset(
        self,
        raw_srcset: str | None,
        tag_name: str,
        bucket: _MixedCategoryAccumulator,
    ) -> None:
        if not raw_srcset:
            return
        for candidate_part in raw_srcset.split(","):
            tokens = candidate_part.strip().split()
            if tokens:
                self._record_if_http(tokens[0], tag_name, bucket)


def _sanitize_subresource_origin(netloc: str) -> str:
    """Extract only scheme://host[:port] without paths, queries, or credentials."""
    if not netloc:
        return _MALFORMED_ORIGIN_PLACEHOLDER
    try:
        return normalize_origin(f"http://{netloc}")
    except TargetValidationError:
        return _MALFORMED_ORIGIN_PLACEHOLDER


def _extract_media_type(content_type: str | None) -> str | None:
    if not content_type or not isinstance(content_type, str):
        return None
    media = content_type.split(";", 1)[0].strip().lower()
    return media or None


def _make_mixed_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    page_origin: str,
    summary: str,
    accumulator: _MixedCategoryAccumulator,
) -> FindingObservation:
    tags = tuple(sorted(accumulator.tag_names))
    origins = tuple(sorted(accumulator.origins))
    evidence: dict[str, str | int | bool | tuple[str, ...]] = {
        "page_scheme": "https",
        "tag_names": tags,
        "resource_origins": origins,
        "occurrence_count": accumulator.count,
    }
    if accumulator.count_truncated:
        evidence["count_truncated"] = True
    return FindingObservation(
        check_id=CHECK_ID,
        rule_id=rule_id,
        fingerprint_key=f"{CHECK_ID}:{rule_id}:{page_origin}",
        title=title,
        severity=severity,
        condition=ObservationStatus.WEAK,
        affected_resource=page_origin,
        summary=summary,
        evidence=evidence,
        remediation=_MIXED_CONTENT_REMEDIATION,
    )


def evaluate_mixed_content(
    html_content: bytes | str,
    *,
    page_origin: str,
    content_type: str | None = None,
) -> CheckResult:
    """Purely evaluate landing-page HTML and inline CSS for insecure http:// references.

    Does not fetch external stylesheets or execute JavaScript; results cover
    landing-page HTML attributes, inline ``style`` attributes, and ``<style>`` blocks.
    """
    if page_origin.lower().startswith("http://"):
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=page_origin,
            assessed_controls={"mixed_content": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            findings=(),
        )

    media_type = _extract_media_type(content_type)
    if media_type is not None and media_type not in _HTML_MEDIA_TYPES:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=page_origin,
            assessed_controls={"mixed_content": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            findings=(),
        )

    if isinstance(html_content, bytes):
        text = html_content.decode("utf-8", errors="replace")
    elif isinstance(html_content, str):
        text = html_content
    else:
        raise TypeError("html_content must be bytes or str.")

    parser = _MixedContentHTMLParser()
    parser.feed(text)
    parser.close()

    findings: list[FindingObservation] = []
    if parser.active.count > 0:
        findings.append(
            _make_mixed_finding(
                rule_id="mixed_content.active_resource",
                title="Active mixed content referenced on HTTPS landing page",
                severity=Severity.HIGH,
                page_origin=page_origin,
                summary=(
                    "The HTTPS landing page references active subresources (scripts, "
                    "stylesheets, frames, objects, or base URLs) over unencrypted HTTP."
                ),
                accumulator=parser.active,
            )
        )
    if parser.form.count > 0:
        findings.append(
            _make_mixed_finding(
                rule_id="mixed_content.insecure_form_action",
                title="HTML form submits over plaintext HTTP from HTTPS page",
                severity=Severity.HIGH,
                page_origin=page_origin,
                summary=(
                    "The HTTPS landing page includes an HTML form whose action attribute "
                    "targets an unencrypted http:// URL."
                ),
                accumulator=parser.form,
            )
        )
    if parser.passive.count > 0:
        findings.append(
            _make_mixed_finding(
                rule_id="mixed_content.passive_resource",
                title="Passive mixed content referenced on HTTPS landing page",
                severity=Severity.MEDIUM,
                page_origin=page_origin,
                summary=(
                    "The HTTPS landing page references passive media resources (images, "
                    "audio, video, or tracks) over unencrypted HTTP."
                ),
                accumulator=parser.passive,
            )
        )

    any_truncated = (
        parser.active.count_truncated
        or parser.form.count_truncated
        or parser.passive.count_truncated
    )

    if findings:
        if any_truncated:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=page_origin,
                assessed_controls={"mixed_content": ObservationStatus.WEAK},
                is_complete=False,
                findings=tuple(findings),
                error_code="mixed_content_evidence_limit_exceeded",
                error_message=(
                    "Mixed-content reference count exceeded the safe evidence limit; "
                    "confirmed findings are reported, but full enumeration was not completed."
                ),
            )
        if parser.css_truncated:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=page_origin,
                assessed_controls={"mixed_content": ObservationStatus.WEAK},
                is_complete=False,
                findings=tuple(findings),
                error_code="mixed_content_css_scan_limit_exceeded",
                error_message=(
                    "Inline CSS or style block exceeded the safe scan character limit; "
                    "confirmed findings are reported, but full CSS coverage was not completed."
                ),
            )
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=page_origin,
            assessed_controls={"mixed_content": ObservationStatus.WEAK},
            is_complete=True,
            findings=tuple(findings),
        )

    if parser.css_truncated:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=page_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="mixed_content_css_scan_limit_exceeded",
            error_message=(
                "Inline CSS or style block exceeded the safe scan character limit; "
                "complete mixed-content coverage could not be verified."
            ),
        )

    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.PASSED,
        target_origin=page_origin,
        assessed_controls={"mixed_content": ObservationStatus.PASS},
        is_complete=True,
        findings=(),
    )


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


def check_mixed_content(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Fetch only the registered landing page via safe_request and inspect mixed content."""
    allowed_tuple = tuple(allowed_origins)
    lab_tuple = tuple(local_lab_origins)

    target_origin: str | None = None
    try:
        validated = validate_target_url(
            raw_url,
            allowed_origins=allowed_tuple,
            local_lab_origins=lab_tuple,
        )
        target_origin = validated.origin
        if validated.scheme == "http":
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.PASSED,
                target_origin=target_origin,
                assessed_controls={"mixed_content": ObservationStatus.NOT_APPLICABLE},
                is_complete=True,
                findings=(),
            )
        response = safe_request(
            raw_url,
            allowed_origins=allowed_tuple,
            local_lab_origins=lab_tuple,
            method="GET",
            read_body=True,
            config=config,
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

    return evaluate_mixed_content(
        response.body or b"",
        page_origin=response.origin,
        content_type=response.headers.get("content-type"),
    )
