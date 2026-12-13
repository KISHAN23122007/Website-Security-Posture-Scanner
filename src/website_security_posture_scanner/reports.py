"""Printable client-ready HTML security posture reports (FR-18)."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
import html
import re
from typing import Any

from website_security_posture_scanner.checks import REGISTERED_CHECK_SPECS
from website_security_posture_scanner.scoring import PostureLabel, label_for_score
from website_security_posture_scanner.storage.models import SEVERITY_VALUES
from website_security_posture_scanner.storage.repository import (
    CheckResultView,
    FindingLifecycleEventView,
    FindingObservationView,
    ScanView,
)
from website_security_posture_scanner.storage.schedule_repository import RegressionEventView

_CHECK_TITLES: dict[str, str] = {spec.check_id: spec.title for spec in REGISTERED_CHECK_SPECS}
_SEVERITY_LABELS: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
}
_USERINFO_URL_RE = re.compile(r"(https?://)[^/@\s\"'<>]+@")
_VERIFY_TOKEN_RE = re.compile(r"cehpoint-verify=[^\s,;\"'<>]+", re.IGNORECASE)
_SECRET_KEY_PATTERN = (
    r"(?:password|passwd|pwd|[a-z0-9_-]*secret|[a-z0-9_-]*token|"
    r"api[-_]?key|apikey|private[-_]?key|access[-_]?key|"
    r"credentials?|authorization|session[-_]?id|sessionid|"
    r"jsessionid|phpsessid|sid|set[-_]?cookie|cookie)"
)
_QUOTED_JSON_SECRET_RE = re.compile(
    rf"""(["']{_SECRET_KEY_PATTERN}["']\s*[:=]\s*)(["'])(?:\\.|(?!\2).)*\2""",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)\b(authorization)\s*([:=])\s*(?:(?:Basic|Bearer|Token|Digest|Negotiate)\s+[^\r\n,;\"'<>]+|[^\s,;&\"'<>]+)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_BASIC_RE = re.compile(r"\bBasic\s+([A-Za-z0-9+/=_-]{4,})(?=$|[\s,;&\"'<>|])")
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(set[-_]?cookie|cookie)\s*:\s*[^\r\n|\"'<>]+")
_QUOTED_VAL_ASSIGN_RE = re.compile(
    rf"""(?i)\b({_SECRET_KEY_PATTERN})\s*([:=])\s*(["'])(?:\\.|(?!\3).)*\3"""
)
_KEY_SECRET_RE = re.compile(
    rf"""(?i)\b({_SECRET_KEY_PATTERN})\s*([:=])\s*([^\s,;&\"'<>]+)"""
)
_SQLITE_URL_RE = re.compile(r"sqlite:///[^\s\"'<>]+", re.IGNORECASE)
_FS_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s'\"=(]))"
    r"(?:/(?:home|Users|tmp|var|etc|opt|srv|root|usr|mnt)/[^\s\"'<>]+"
    r"|[A-Za-z]:\\\\[^\s\"'<>]+|[A-Za-z]:\\[^\s\"'<>]+)"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SAFE_EVIDENCE_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "cookie_names",
        "cookie_count",
        "has_high_sensitivity_cookie",
    }
)
_SENSITIVE_EVIDENCE_KEY_PARTS: tuple[str, ...] = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "session_id",
    "sessionid",
    "authorization",
    "credential",
    "api_key",
    "apikey",
    "private_key",
    "private-key",
    "privatekey",
    "access_key",
    "access-key",
    "accesskey",
    "raw_body",
    "raw_response",
    "file_content",
)
_MAX_VALUE_DISPLAY_LEN = 600


@dataclass(frozen=True, slots=True)
class PrintableReportData:
    """Immutable historical snapshot assembled for one scan's printable report."""

    report_title: str
    generated_at: datetime
    scan: ScanView
    effective_score: int | None
    posture_label: str
    is_complete_coverage: bool
    incomplete_check_ids: tuple[str, ...]
    failed_check_ids: tuple[str, ...]
    skipped_check_ids: tuple[str, ...]
    checks_by_id: dict[str, CheckResultView]
    observations: tuple[FindingObservationView, ...]
    lifecycle_events: tuple[FindingLifecycleEventView, ...]
    regression_events: tuple[RegressionEventView, ...]
    historical_scans: tuple[ScanView, ...]


def _redact_standalone_basic(match: re.Match[str]) -> str:
    """Redact standalone 'Basic <token>' only if token is valid Base64 credential data."""
    token = match.group(1)
    std_token = token.replace("-", "+").replace("_", "/")
    if len(std_token) % 4 != 0:
        return match.group(0)
    try:
        raw = base64.b64decode(std_token, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return match.group(0)

    if (
        len(decoded) >= 3
        and ":" in decoded
        and all(ch.isprintable() and ord(ch) >= 32 and ord(ch) != 127 for ch in decoded)
    ):
        return "Basic [REDACTED]"
    return match.group(0)


def redact_report_text(value: str, *, max_length: int = 2000) -> str:
    """Scrub secrets, auth headers, tokens, credentials, cookies, and paths from report text."""
    cleaned = _CONTROL_CHARS_RE.sub(" ", str(value))
    cleaned = _USERINFO_URL_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _VERIFY_TOKEN_RE.sub("cehpoint-verify=[REDACTED]", cleaned)
    cleaned = _QUOTED_JSON_SECRET_RE.sub(r"\1\2[REDACTED]\2", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1\2 [REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _BASIC_RE.sub(_redact_standalone_basic, cleaned)
    cleaned = _COOKIE_HEADER_RE.sub(r"\1: [REDACTED]", cleaned)
    cleaned = _QUOTED_VAL_ASSIGN_RE.sub(r"\1\2\3[REDACTED]\3", cleaned)
    cleaned = _KEY_SECRET_RE.sub(r"\1\2[REDACTED]", cleaned)
    cleaned = _SQLITE_URL_RE.sub("sqlite:///[REDACTED]", cleaned)
    cleaned = _FS_PATH_RE.sub("[REDACTED_PATH]", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[: max(1, max_length - 3)].rstrip() + "..."
    return cleaned


def _esc(value: Any, *, max_length: int = 2000) -> str:
    """Escape text for safe HTML content and attribute interpolation."""
    return html.escape(redact_report_text(str(value), max_length=max_length), quote=True)


def _format_utc(value: datetime | None) -> str:
    if value is None:
        return "N/A"
    return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _compute_scan_coverage_summary(
    scan: ScanView,
    checks: Sequence[CheckResultView],
) -> tuple[int | None, PostureLabel, bool, tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    checks_by_id = {ch.check_id: ch for ch in checks}
    incomplete_ids: list[str] = []
    failed_ids: list[str] = []
    skipped_ids: list[str] = []

    for check_id in scan.requested_checks:
        ch = checks_by_id.get(check_id)
        if ch is None:
            incomplete_ids.append(check_id)
        elif ch.status == "error":
            failed_ids.append(check_id)
            incomplete_ids.append(check_id)
        elif ch.status == "skipped":
            skipped_ids.append(check_id)
            incomplete_ids.append(check_id)
        elif not ch.is_complete or ch.status not in ("passed", "finding"):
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
    effective_score = scan.posture_score if is_complete_coverage else None
    posture_label = (
        label_for_score(effective_score)
        if is_complete_coverage
        else PostureLabel.UNSCORED
    )
    return (
        effective_score,
        posture_label,
        is_complete_coverage,
        tuple(incomplete_ids),
        tuple(failed_ids),
        tuple(skipped_ids),
    )


def _format_evidence_items(evidence: dict[str, Any]) -> list[tuple[str, str]]:
    items: list[tuple[str, str]] = []
    for key in sorted(evidence.keys()):
        key_lower = key.lower()
        if key_lower not in _SAFE_EVIDENCE_METADATA_KEYS and any(
            part in key_lower for part in _SENSITIVE_EVIDENCE_KEY_PARTS
        ):
            items.append((key, "[REDACTED]"))
            continue
        raw_val = evidence[key]
        if isinstance(raw_val, list):
            formatted = ", ".join(str(v) for v in raw_val)
        elif isinstance(raw_val, bool):
            formatted = "true" if raw_val else "false"
        else:
            formatted = str(raw_val)
        items.append((key, redact_report_text(formatted, max_length=_MAX_VALUE_DISPLAY_LEN)))
    return items


def build_printable_report_data(
    *,
    scan: ScanView,
    checks: Sequence[CheckResultView],
    observations: Sequence[FindingObservationView],
    lifecycle_events: Sequence[FindingLifecycleEventView],
    regression_events: Sequence[RegressionEventView],
    site_scans: Sequence[ScanView],
    generated_at: datetime | None = None,
) -> PrintableReportData:
    """Assemble an immutable historical report snapshot strictly scoped up to ``scan.id``."""
    ts = (generated_at or datetime.now(UTC)).astimezone(UTC)
    (
        effective_score,
        posture_label,
        is_complete_coverage,
        incomplete_ids,
        failed_ids,
        skipped_ids,
    ) = _compute_scan_coverage_summary(scan, checks)

    # Preserve strict historical immutability: include only scans up to and including scan.id.
    historical_scans = tuple(
        sorted(
            (s for s in site_scans if s.id <= scan.id),
            key=lambda s: s.id,
            reverse=True,
        )[:10]
    )

    return PrintableReportData(
        report_title=f"Website Security Posture Report — {scan.site_name_snapshot}",
        generated_at=ts,
        scan=scan,
        effective_score=effective_score,
        posture_label=posture_label.value,
        is_complete_coverage=is_complete_coverage,
        incomplete_check_ids=incomplete_ids,
        failed_check_ids=failed_ids,
        skipped_check_ids=skipped_ids,
        checks_by_id={ch.check_id: ch for ch in checks},
        observations=tuple(observations),
        lifecycle_events=tuple(lifecycle_events),
        regression_events=tuple(regression_events),
        historical_scans=historical_scans,
    )


def _render_check_row(check_id: str, check: CheckResultView | None) -> str:
    title = _CHECK_TITLES.get(check_id, check_id)
    if check is None:
        badge_cls = "status-incomplete"
        status_label = "Incomplete (Not Recorded)"
        details = "No persisted check result was recorded for this requested check."
    elif check.status == "error":
        badge_cls = "status-failed"
        status_label = "Failed (Error)"
        code_part = f"[{check.error_code}] " if check.error_code else ""
        msg_part = check.error_message or "Check execution failed before completion."
        details = f"{code_part}{msg_part}"
    elif check.status == "skipped":
        badge_cls = "status-skipped"
        status_label = "Skipped"
        code_part = f"[{check.error_code}] " if check.error_code else ""
        msg_part = check.error_message or "Check skipped due to target or policy boundary."
        details = f"{code_part}{msg_part}"
    elif not check.is_complete:
        badge_cls = "status-incomplete"
        status_label = f"Incomplete ({check.status})"
        details = check.error_message or "Check finished with partial or incomplete coverage."
    elif check.status == "passed":
        badge_cls = "status-passed"
        status_label = "Passed"
        controls = len(check.assessed_controls)
        details = (
            f"All assessed controls passed ({controls} evaluated)."
            if controls
            else "All assessed controls passed."
        )
    else:
        badge_cls = "status-finding"
        status_label = "Completed (Findings Detected)"
        controls = len(check.assessed_controls)
        details = f"Completed assessment ({controls} controls recorded)."

    executed_display = _format_utc(check.executed_at) if check is not None else "N/A"
    return (
        "<tr>"
        f"<td><strong>{_esc(title)}</strong><div class='muted mono'>{_esc(check_id)}</div></td>"
        f"<td><span class='badge {badge_cls}'>{_esc(status_label)}</span></td>"
        f"<td>{_esc(details)}</td>"
        f"<td class='mono nowrap'>{_esc(executed_display)}</td>"
        "</tr>"
    )


def _render_finding_card(obs: FindingObservationView) -> str:
    sev_cls = f"sev-{obs.severity}"
    sev_label = _SEVERITY_LABELS.get(obs.severity, obs.severity.title())
    check_title = _CHECK_TITLES.get(obs.check_id, obs.check_id)
    evidence_items = _format_evidence_items(obs.evidence)
    if evidence_items:
        evidence_html = (
            "<dl class='evidence-list'>"
            + "".join(
                f"<dt>{_esc(k)}</dt><dd class='mono'>{_esc(v)}</dd>"
                for k, v in evidence_items
            )
            + "</dl>"
        )
    else:
        evidence_html = "<p class='muted'>Minimal indicator finding (no additional evidence items).</p>"

    rem_summary = obs.remediation.get("summary") or "Review target web server configuration."
    nginx_snip = obs.remediation.get("nginx")
    apache_snip = obs.remediation.get("apache")
    snippets_html = ""
    if nginx_snip:
        snippets_html += (
            "<div class='snippet-block'>"
            "<div class='snippet-label'>Nginx Remediation</div>"
            f"<pre><code>{_esc(nginx_snip, max_length=1500)}</code></pre>"
            "</div>"
        )
    if apache_snip:
        snippets_html += (
            "<div class='snippet-block'>"
            "<div class='snippet-label'>Apache Remediation</div>"
            f"<pre><code>{_esc(apache_snip, max_length=1500)}</code></pre>"
            "</div>"
        )

    if obs.is_vulnerability and obs.cvss_v4_vector:
        score_text = (
            f" | Score: {obs.cvss_v4_score}" if obs.cvss_v4_score is not None else ""
        )
        cvss_line = (
            f"<div class='finding-meta-row'><strong>CVSS v4.0:</strong> "
            f"<span class='mono'>{_esc(obs.cvss_v4_vector)}</span>{_esc(score_text)}</div>"
        )
    else:
        cvss_line = (
            "<div class='finding-meta-row muted'>Classification: Configuration posture observation "
            "(separate from CVSS v4.0 vulnerability scoring)</div>"
        )

    return (
        "<article class='finding-card'>"
        "<div class='finding-header'>"
        "<div>"
        f"<span class='badge {sev_cls}'>{_esc(sev_label)}</span> "
        f"<span class='badge lifecycle-badge'>Lifecycle: {_esc(obs.lifecycle_status)}</span> "
        f"<span class='muted mono'>{_esc(check_title)} / {_esc(obs.rule_id)}</span>"
        "</div>"
        f"<div class='muted mono'>Fingerprint: {_esc(obs.fingerprint_key[:16])}</div>"
        "</div>"
        f"<h4>{_esc(obs.title)}</h4>"
        f"<p>{_esc(obs.summary)}</p>"
        f"<div class='finding-meta-row'><strong>Affected Location:</strong> "
        f"<span class='mono'>{_esc(obs.affected_resource)}</span></div>"
        f"{cvss_line}"
        "<div class='finding-subsection'><strong>Evidence</strong>"
        f"{evidence_html}</div>"
        "<div class='finding-subsection'><strong>Remediation Guidance</strong>"
        f"<p>{_esc(rem_summary)}</p>{snippets_html}</div>"
        "</article>"
    )


def render_printable_scan_report_html(report: PrintableReportData) -> str:
    """Render a self-contained, XSS-safe, print-ready HTML client security posture report."""
    scan = report.scan
    checks_total = len(scan.requested_checks)
    score_value = (
        f"{report.effective_score}/100"
        if report.effective_score is not None
        else "Unscored"
    )
    score_band_cls = (
        "score-unscored"
        if not report.is_complete_coverage
        else ("score-strong" if (report.effective_score or 0) >= 75 else "score-warn")
    )

    obs_by_sev: dict[str, list[FindingObservationView]] = {sev: [] for sev in SEVERITY_VALUES}
    for obs in report.observations:
        if obs.severity in obs_by_sev:
            obs_by_sev[obs.severity].append(obs)
        else:
            obs_by_sev.setdefault(obs.severity, []).append(obs)

    sev_counts_summary = " | ".join(
        f"{_SEVERITY_LABELS.get(sev, sev.title())}: {len(obs_by_sev[sev])}"
        for sev in SEVERITY_VALUES
    )

    critical_count = len(obs_by_sev["critical"])
    critical_banner = ""
    if critical_count > 0:
        critical_banner = (
            "<div class='alert alert-critical'>"
            f"<strong>Immediate Attention Required:</strong> {critical_count} Critical-severity "
            "finding(s) were detected in this scan and require prioritized remediation regardless "
            "of the aggregate posture score."
            "</div>"
        )

    incomplete_banner = ""
    if not report.is_complete_coverage:
        gaps: list[str] = []
        if report.failed_check_ids:
            gaps.append(f"failed: {', '.join(report.failed_check_ids)}")
        if report.skipped_check_ids:
            gaps.append(f"skipped: {', '.join(report.skipped_check_ids)}")
        other_incomplete = [
            cid
            for cid in report.incomplete_check_ids
            if cid not in report.failed_check_ids and cid not in report.skipped_check_ids
        ]
        if other_incomplete:
            gaps.append(f"incomplete: {', '.join(other_incomplete)}")
        gap_detail = f" ({'; '.join(gaps)})" if gaps else ""
        incomplete_banner = (
            "<div class='alert alert-warning'>"
            "<strong>Unscored / Incomplete Scan Coverage:</strong> One or more requested checks "
            f"failed, were skipped, or did not complete{ _esc(gap_detail) }. "
            "This scan must not be interpreted as a clean or passing assessment."
            "</div>"
        )

    check_rows_html = "".join(
        _render_check_row(cid, report.checks_by_id.get(cid))
        for cid in scan.requested_checks
    )

    findings_sections: list[str] = []
    if not report.observations:
        if report.is_complete_coverage:
            findings_sections.append(
                "<div class='empty-state'>No security configuration findings were observed across "
                "completed checks for this scan.</div>"
            )
        else:
            findings_sections.append(
                "<div class='alert alert-warning'>No findings were recorded in completed checks, "
                "but scan coverage was incomplete. Unassessed checks remain inconclusive.</div>"
            )
    else:
        for sev in SEVERITY_VALUES:
            sev_list = obs_by_sev.get(sev, [])
            if not sev_list:
                continue
            label = _SEVERITY_LABELS.get(sev, sev.title())
            cards = "".join(_render_finding_card(item) for item in sev_list)
            findings_sections.append(
                "<section class='severity-group'>"
                f"<h3><span class='badge sev-{_esc(sev)}'>{_esc(label)}</span> "
                f"Severity ({len(sev_list)})</h3>"
                f"{cards}"
                "</section>"
            )

    lifecycle_counts = {"new": 0, "persistent": 0, "resolved": 0, "reappeared": 0}
    for ev in report.lifecycle_events:
        if ev.new_state in lifecycle_counts:
            lifecycle_counts[ev.new_state] += 1

    lifecycle_rows_html = "".join(
        "<tr>"
        f"<td>{_esc(_CHECK_TITLES.get(ev.check_id, ev.check_id))}</td>"
        f"<td class='mono'>{_esc(ev.fingerprint_key[:16])}</td>"
        f"<td>{_esc(ev.previous_state or 'none')}</td>"
        f"<td><strong>{_esc(ev.new_state)}</strong></td>"
        f"<td class='mono nowrap'>{_esc(_format_utc(ev.created_at))}</td>"
        "</tr>"
        for ev in report.lifecycle_events
    )
    lifecycle_section_html = (
        "<table><thead><tr>"
        "<th>Check</th><th>Fingerprint Prefix</th><th>Previous State</th>"
        "<th>Current State</th><th>Recorded (UTC)</th>"
        f"</tr></thead><tbody>{lifecycle_rows_html}</tbody></table>"
        if report.lifecycle_events
        else "<p class='muted'>No lifecycle state transition events were recorded for this scan.</p>"
    )

    regression_rows_html = "".join(
        "<tr>"
        f"<td><strong>{_esc(reg.event_type)}</strong></td>"
        f"<td><span class='badge sev-{_esc(reg.severity)}'>{_esc(reg.severity.title())}</span></td>"
        f"<td>{_esc(reg.title)}</td>"
        f"<td class='mono'>{_esc(reg.affected_resource)}</td>"
        f"<td>{_esc('Suppressed (same-day duplicate)' if reg.dedup_suppressed else 'Alert queued')}</td>"
        f"<td class='mono nowrap'>{_esc(reg.reporting_day_utc)}</td>"
        "</tr>"
        for reg in report.regression_events
    )
    regression_section_html = (
        "<h3>Alertable Regression Events Detected</h3>"
        "<table><thead><tr>"
        "<th>Event Type</th><th>Severity</th><th>Finding</th>"
        "<th>Affected Resource</th><th>Alert State</th><th>Reporting Day</th>"
        f"</tr></thead><tbody>{regression_rows_html}</tbody></table>"
        if report.regression_events
        else "<p class='muted'>No alertable regression events were triggered for this scan.</p>"
    )

    history_rows_html = "".join(
        "<tr class='"
        + ("current-scan-row" if hist.id == scan.id else "")
        + "'>"
        f"<td class='mono'>#{hist.id}{' (this report)' if hist.id == scan.id else ''}</td>"
        f"<td class='mono nowrap'>{_esc(_format_utc(hist.finished_at or hist.queued_at))}</td>"
        f"<td>{_esc(hist.status)}</td>"
        f"<td>{_esc(f'{hist.posture_score}/100 ({label_for_score(hist.posture_score).value})' if hist.status == 'completed' and hist.posture_score is not None and hist.failed_checks_count == 0 and hist.skipped_checks_count == 0 else 'Unscored')}</td>"
        f"<td>{hist.completed_checks_count}/{len(hist.requested_checks)} completed, "
        f"{hist.failed_checks_count} failed, {hist.skipped_checks_count} skipped</td>"
        "</tr>"
        for hist in report.historical_scans
    )

    abort_row = (
        f"<tr><th>Abort / Error Detail</th><td>{_esc(scan.abort_reason or '')} "
        f"{_esc(scan.error_code or '')}: {_esc(scan.error_message or '')}</td></tr>"
        if (scan.abort_reason or scan.error_code or scan.error_message)
        else ""
    )

    prior_comparison_html = ""
    if len(report.historical_scans) >= 2:
        prev_scan = report.historical_scans[1]
        prev_complete = (
            prev_scan.status == "completed"
            and prev_scan.posture_score is not None
            and prev_scan.failed_checks_count == 0
            and prev_scan.skipped_checks_count == 0
        )
        if report.effective_score is not None and prev_complete and prev_scan.posture_score is not None:
            delta = report.effective_score - prev_scan.posture_score
            delta_label = f"+{delta}" if delta > 0 else str(delta)
            prior_comparison_html = (
                f"<p class='muted'>Comparison vs prior Scan #{prev_scan.id}: "
                f"{prev_scan.posture_score}/100 &rarr; {report.effective_score}/100 "
                f"(score change: {delta_label}).</p>"
            )
        else:
            prior_comparison_html = (
                f"<p class='muted'>Comparison vs prior Scan #{prev_scan.id}: "
                f"prior status '{_esc(prev_scan.status)}' "
                f"({'scored ' + str(prev_scan.posture_score) + '/100' if prev_complete else 'Unscored'}) "
                f"&rarr; current Scan #{scan.id} '{_esc(scan.status)}' "
                f"({'scored ' + str(report.effective_score) + '/100' if report.effective_score is not None else 'Unscored'}).</p>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{_esc(report.report_title)}</title>
  <style>
    :root {{
      --navy: #172B4D;
      --blue: #2563EB;
      --teal: #0D9488;
      --surface: #F5F7FA;
      --border: #D8E0EB;
      --text: #1E293B;
      --muted: #526075;
      --critical: #B91C1C;
      --high: #C2410C;
      --medium: #B45309;
      --low: #0369A1;
      --info: #475569;
    }}
    @page {{
      size: A4;
      margin: 14mm 12mm;
    }}
    * {{
      box-sizing: border-box;
    }}
    body {{
      margin: 0;
      padding: 24px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
      color: var(--text);
      background: #FFFFFF;
      line-height: 1.45;
      font-size: 13px;
    }}
    .container {{
      max-width: 960px;
      margin: 0 auto;
    }}
    .no-print {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px 14px;
      margin-bottom: 18px;
      font-size: 12px;
      color: var(--muted);
    }}
    header.report-header {{
      border-bottom: 3px solid var(--navy);
      padding-bottom: 14px;
      margin-bottom: 18px;
      display: flex;
      justify-content: space-between;
      align-items: flex-end;
      gap: 16px;
      flex-wrap: wrap;
    }}
    .brand-tag {{
      color: var(--blue);
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      margin-bottom: 4px;
    }}
    h1 {{
      margin: 0;
      color: var(--navy);
      font-size: 21px;
      line-height: 1.25;
    }}
    h2 {{
      color: var(--navy);
      font-size: 16px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 5px;
      margin: 22px 0 10px;
      break-after: avoid;
      page-break-after: avoid;
    }}
    h3 {{
      color: var(--navy);
      font-size: 14px;
      margin: 16px 0 8px;
      break-after: avoid;
      page-break-after: avoid;
    }}
    h4 {{
      margin: 6px 0;
      font-size: 14px;
      color: var(--navy);
    }}
    .header-meta {{
      text-align: right;
      font-size: 12px;
      color: var(--muted);
    }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 16px;
      break-inside: avoid;
      page-break-inside: avoid;
    }}
    .summary-card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px;
    }}
    .summary-label {{
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--muted);
      margin-bottom: 4px;
    }}
    .summary-value {{
      font-size: 18px;
      font-weight: 700;
      color: var(--navy);
    }}
    .score-strong .summary-value {{
      color: var(--teal);
    }}
    .score-warn .summary-value {{
      color: var(--high);
    }}
    .score-unscored .summary-value {{
      color: var(--critical);
    }}
    .alert {{
      border-radius: 6px;
      padding: 10px 14px;
      margin-bottom: 14px;
      font-size: 12.5px;
      break-inside: avoid;
      page-break-inside: avoid;
    }}
    .alert-warning {{
      background: #FFFBEB;
      border: 1px solid #F59E0B;
      color: #78350F;
    }}
    .alert-critical {{
      background: #FEF2F2;
      border: 1px solid #EF4444;
      color: #7F1D1D;
    }}
    .empty-state {{
      background: #F0FDFA;
      border: 1px solid #99F6E4;
      color: #115E59;
      border-radius: 6px;
      padding: 12px 14px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-bottom: 14px;
      font-size: 12px;
    }}
    th, td {{
      border: 1px solid var(--border);
      padding: 7px 9px;
      text-align: left;
      vertical-align: top;
      overflow-wrap: anywhere;
    }}
    th {{
      background: var(--surface);
      color: var(--navy);
      font-weight: 600;
    }}
    tr.current-scan-row {{
      background: #EFF6FF;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 7px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 700;
      color: #FFFFFF;
      vertical-align: middle;
    }}
    .sev-critical {{ background: var(--critical); }}
    .sev-high {{ background: var(--high); }}
    .sev-medium {{ background: var(--medium); }}
    .sev-low {{ background: var(--low); }}
    .sev-informational {{ background: var(--info); }}
    .status-passed {{ background: var(--teal); }}
    .status-finding {{ background: var(--blue); }}
    .status-failed {{ background: var(--critical); }}
    .status-skipped {{ background: #64748B; }}
    .status-incomplete {{ background: var(--medium); }}
    .lifecycle-badge {{
      background: #E2E8F0;
      color: var(--navy);
    }}
    .finding-card {{
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 12px 14px;
      margin-bottom: 12px;
      break-inside: avoid;
      page-break-inside: avoid;
    }}
    .finding-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 6px;
    }}
    .finding-meta-row, .finding-subsection {{
      margin-top: 8px;
      overflow-wrap: anywhere;
    }}
    dl.evidence-list {{
      display: grid;
      grid-template-columns: max-content 1fr;
      gap: 4px 12px;
      margin: 4px 0 0;
      background: var(--surface);
      padding: 8px 10px;
      border-radius: 4px;
    }}
    dl.evidence-list dt {{
      font-weight: 600;
      color: var(--navy);
    }}
    dl.evidence-list dd {{
      margin: 0;
      overflow-wrap: anywhere;
    }}
    .snippet-block {{
      margin-top: 6px;
      break-inside: avoid;
      page-break-inside: avoid;
    }}
    .snippet-label {{
      font-size: 11px;
      font-weight: 700;
      color: var(--muted);
      margin-bottom: 2px;
    }}
    pre {{
      margin: 0;
      padding: 8px 10px;
      background: #F8FAFC;
      border: 1px solid var(--border);
      border-radius: 4px;
      white-space: pre-wrap;
      overflow-wrap: anywhere;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11.5px;
    }}
    .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    }}
    .nowrap {{
      white-space: nowrap;
    }}
    .muted {{
      color: var(--muted);
      font-size: 11.5px;
    }}
    .page-break-before {{
      break-before: page;
      page-break-before: always;
    }}
    @media print {{
      body {{
        padding: 0;
        print-color-adjust: exact;
        -webkit-print-color-adjust: exact;
      }}
      .no-print {{
        display: none !important;
      }}
      .finding-card, .summary-grid, .alert, .snippet-block {{
        break-inside: avoid;
        page-break-inside: avoid;
      }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <div class="no-print">
      Print-ready report view. Use your browser's <strong>Print</strong> or <strong>Save as PDF</strong> function to export.
    </div>

    <header class="report-header">
      <div>
        <div class="brand-tag">Cehpoint Website Security Posture Scanner</div>
        <h1>{_esc(report.report_title)}</h1>
      </div>
      <div class="header-meta">
        <div><strong>Generated (UTC):</strong> <span class="mono">{_esc(_format_utc(report.generated_at))}</span></div>
        <div><strong>Scan ID:</strong> <span class="mono">#{scan.id}</span></div>
      </div>
    </header>

    {critical_banner}
    {incomplete_banner}

    <section class="summary-grid">
      <div class="summary-card {score_band_cls}">
        <div class="summary-label">Posture Score</div>
        <div class="summary-value">{_esc(score_value)}</div>
        <div class="muted">{_esc(report.posture_label)}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">Scan Status</div>
        <div class="summary-value">{_esc(scan.status.title())}</div>
        <div class="muted">Trigger: {_esc(scan.trigger_source)}</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">Check Coverage</div>
        <div class="summary-value">{scan.completed_checks_count} / {checks_total}</div>
        <div class="muted">{scan.failed_checks_count} failed, {scan.skipped_checks_count} skipped</div>
      </div>
      <div class="summary-card">
        <div class="summary-label">Findings Recorded</div>
        <div class="summary-value">{len(report.observations)}</div>
        <div class="muted">{_esc(sev_counts_summary)}</div>
      </div>
    </section>

    <h2>Target &amp; Scan Snapshot Metadata</h2>
    <table>
      <tbody>
        <tr><th>Target Website</th><td>{_esc(scan.site_name_snapshot)}</td></tr>
        <tr><th>Target URL</th><td class="mono">{_esc(scan.target_url_snapshot)}</td></tr>
        <tr><th>Target Origin</th><td class="mono">{_esc(scan.target_origin_snapshot)}</td></tr>
        <tr><th>Authorization Snapshot</th><td>{_esc('Local Lab Target' if scan.is_local_lab_snapshot else 'External Verified Target')} ({_esc(scan.verification_status_snapshot)})</td></tr>
        <tr><th>Queued / Started / Finished (UTC)</th><td class="mono">{_esc(_format_utc(scan.queued_at))} / {_esc(_format_utc(scan.started_at))} / {_esc(_format_utc(scan.finished_at))}</td></tr>
        {abort_row}
      </tbody>
    </table>

    <h2>Check Coverage Breakdown</h2>
    <table>
      <thead>
        <tr>
          <th>Check Module</th>
          <th>Execution Status</th>
          <th>Outcome Details</th>
          <th>Executed (UTC)</th>
        </tr>
      </thead>
      <tbody>
        {check_rows_html}
      </tbody>
    </table>

    <h2>Security Findings by Severity</h2>
    {''.join(findings_sections)}

    <h2 class="page-break-before">Lifecycle &amp; Regression History</h2>
    <p class="muted">
      Lifecycle transitions in Scan #{scan.id}:
      New: {lifecycle_counts['new']} |
      Persistent: {lifecycle_counts['persistent']} |
      Resolved: {lifecycle_counts['resolved']} |
      Reappeared (Regression): {lifecycle_counts['reappeared']}
    </p>
    {lifecycle_section_html}
    {regression_section_html}

    <h3>Scan History Trend (Up to Scan #{scan.id})</h3>
    {prior_comparison_html}
    <table>
      <thead>
        <tr>
          <th>Scan ID</th>
          <th>Timestamp (UTC)</th>
          <th>Status</th>
          <th>Posture Score</th>
          <th>Coverage</th>
        </tr>
      </thead>
      <tbody>
        {history_rows_html}
      </tbody>
    </table>
  </div>
</body>
</html>
"""


__all__ = [
    "PrintableReportData",
    "build_printable_report_data",
    "redact_report_text",
    "render_printable_scan_report_html",
]
