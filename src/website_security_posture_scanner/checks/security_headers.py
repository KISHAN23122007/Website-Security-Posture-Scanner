"""Reusable HTTP security-header posture check (FR-04).

Evaluates five response security controls from a ``SafeResponse``:
  1. Content-Security-Policy (enforced policies only; combined script policy)
  2. Strict-Transport-Security (HTTPS responses only; 180-day provisional floor)
  3. Frame protection (CSP ``frame-ancestors`` or ``X-Frame-Options``, unified)
  4. Referrer-Policy
  5. Permissions-Policy (conservative subset parser; does not claim full RFC 8941)

Pure evaluation lives in :func:`evaluate_security_headers`; network fetching via
``safe_request`` lives separately in :func:`check_security_headers`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import ipaddress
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
    SafeResponse,
    SafeTransportError,
    TransportConfig,
    safe_request,
)
from website_security_posture_scanner.target_safety import TargetValidationError, validate_target_url

CHECK_ID = "security_headers"

# Provisional minimum HSTS lifetime: 180 days (pending lab calibration).
HSTS_MIN_MAX_AGE_SECONDS = 15_552_000

_KNOWN_CSP_DIRECTIVES: frozenset[str] = frozenset(
    {
        "default-src",
        "script-src",
        "script-src-elem",
        "script-src-attr",
        "style-src",
        "style-src-elem",
        "style-src-attr",
        "img-src",
        "font-src",
        "connect-src",
        "media-src",
        "object-src",
        "frame-src",
        "child-src",
        "worker-src",
        "manifest-src",
        "prefetch-src",
        "base-uri",
        "form-action",
        "frame-ancestors",
        "sandbox",
        "report-uri",
        "report-to",
        "upgrade-insecure-requests",
        "block-all-mixed-content",
        "require-trusted-types-for",
        "trusted-types",
        "navigate-to",
    }
)
_CSP_DIRECTIVE_NAME_RE = re.compile(r"^[a-z0-9-]+$")
_CSP_NONCE_OR_HASH_RE = re.compile(
    r"^'(?:nonce|sha256|sha384|sha512)-[A-Za-z0-9+/=_-]+'$",
    re.IGNORECASE,
)
_CSP_SCHEME_SOURCE_RE = re.compile(r"^[a-z][a-z0-9+-]*:$")
_CSP_SCHEME_NAME_RE = re.compile(r"^[a-z][a-z0-9+-]*$")
_CSP_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_CSP_PATH_RE = re.compile(r"^/(?:[A-Za-z0-9._~!$&()+=:@/-]|%[0-9A-Fa-f]{2})*$")
_CSP_TOKEN_ALLOWED_RE = re.compile(r"^[\x21-\x7e]+$")
_FRAME_ANCESTOR_KEYWORDS: frozenset[str] = frozenset({"'none'", "'self'"})
_SCRIPT_SOURCE_KEYWORDS: frozenset[str] = frozenset(
    {
        "'none'",
        "'self'",
        "'unsafe-inline'",
        "'unsafe-eval'",
        "'strict-dynamic'",
        "'unsafe-hashes'",
        "'wasm-unsafe-eval'",
        "'report-sample'",
    }
)
_FRAME_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_SCRIPT_ALLOWED_SCHEMES: frozenset[str] = frozenset(
    {"http", "https", "ws", "wss", "ftp"}
)
_CSP_SCHEME_NAMES: frozenset[str] = frozenset(
    {
        "http",
        "https",
        "data",
        "blob",
        "filesystem",
        "mediastream",
        "ws",
        "wss",
        "ftp",
        "javascript",
        "about",
    }
)
_PERMISSION_KEY_RE = re.compile(r"^[a-z][a-z0-9-]*$")
_SENSITIVE_PERMISSION_FEATURES: frozenset[str] = frozenset(
    {
        "camera",
        "microphone",
        "geolocation",
        "payment",
        "usb",
        "display-capture",
    }
)
_STRONG_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "no-referrer",
        "same-origin",
        "strict-origin",
        "strict-origin-when-cross-origin",
        "origin",
        "origin-when-cross-origin",
    }
)
_WEAK_REFERRER_POLICIES: frozenset[str] = frozenset(
    {
        "unsafe-url",
        "no-referrer-when-downgrade",
    }
)
_ALL_REFERRER_POLICIES: frozenset[str] = (
    _STRONG_REFERRER_POLICIES | _WEAK_REFERRER_POLICIES
)


@dataclass(frozen=True, slots=True)
class _ParsedCSPPolicy:
    directives: dict[str, tuple[str, ...]]
    ignored_duplicates: tuple[str, ...]
    is_malformed: bool


@dataclass(frozen=True, slots=True)
class _ScriptPolicyFlags:
    allows_inline: bool
    allows_eval: bool
    allows_broad_or_insecure: bool
    lacks_strict_dynamic_anchor: bool
    is_malformed: bool


def _make_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    condition: ObservationStatus,
    affected_origin: str,
    summary: str,
    evidence: dict[str, str | int | bool | tuple[str, ...]],
    remediation: RemediationGuidance,
) -> FindingObservation:
    """Construct an immutable posture FindingObservation without CVSS scores."""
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
        remediation=remediation,
        is_vulnerability=False,
        cvss_v4_vector=None,
        cvss_v4_score=None,
    )


def _parse_csp_policy(raw_policy: str) -> _ParsedCSPPolicy:
    """Parse one enforced CSP policy using first-directive-wins semantics."""
    if any(ord(ch) < 32 and ch != "\t" or ord(ch) == 127 for ch in raw_policy):
        return _ParsedCSPPolicy(directives={}, ignored_duplicates=(), is_malformed=True)

    stripped = raw_policy.strip()
    if not stripped:
        return _ParsedCSPPolicy(directives={}, ignored_duplicates=(), is_malformed=True)

    directives: dict[str, tuple[str, ...]] = {}
    ignored_duplicates: list[str] = []

    for segment in stripped.split(";"):
        part = segment.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        if not _CSP_DIRECTIVE_NAME_RE.fullmatch(name):
            return _ParsedCSPPolicy(
                directives={}, ignored_duplicates=(), is_malformed=True
            )
        values = tuple(tokens[1:])
        for val in values:
            if not _CSP_TOKEN_ALLOWED_RE.fullmatch(val):
                return _ParsedCSPPolicy(
                    directives={}, ignored_duplicates=(), is_malformed=True
                )
        if name in directives:
            # Per W3C CSP Level 3, subsequent duplicate directives in a policy are ignored.
            if name in _KNOWN_CSP_DIRECTIVES:
                ignored_duplicates.append(name)
            continue
        directives[name] = values

    if not directives:
        return _ParsedCSPPolicy(directives={}, ignored_duplicates=(), is_malformed=True)

    return _ParsedCSPPolicy(
        directives=directives,
        ignored_duplicates=tuple(dict.fromkeys(ignored_duplicates)),
        is_malformed=False,
    )


def _classify_csp_source_token(
    tok: str,
    *,
    valid_keywords: frozenset[str],
    allow_nonce_or_hash: bool,
    allowed_schemes: frozenset[str],
) -> tuple[bool, bool, bool]:
    """Return ``(is_restrictive, is_weak, is_malformed)`` for one CSP source token."""
    tok = tok.lower()
    if tok in valid_keywords:
        return True, False, False
    if allow_nonce_or_hash and _CSP_NONCE_OR_HASH_RE.fullmatch(tok):
        return True, False, False
    if "'" in tok or "?" in tok or "#" in tok or "@" in tok or "\\" in tok:
        return False, False, True

    # Scheme-only source (e.g. https:, http:, data:, blob:, ws:, ftp:)
    if "://" not in tok and tok.endswith(":"):
        if tok != "localhost:" and _CSP_SCHEME_SOURCE_RE.fullmatch(tok):
            return False, True, False
        return False, False, True

    scheme: str | None = None
    rest = tok
    if "://" in tok:
        scheme, rest = tok.split("://", 1)
        if (
            not _CSP_SCHEME_NAME_RE.fullmatch(scheme)
            or scheme not in allowed_schemes
            or not rest
        ):
            return False, False, True

    if "/" in rest:
        authority, path_tail = rest.split("/", 1)
        if not _CSP_PATH_RE.fullmatch(f"/{path_tail}"):
            return False, False, True
    else:
        authority = rest

    ok, host, is_ipv6 = _split_csp_host_port(authority)
    if not ok:
        return False, False, True

    # Reject malformed scheme-like tokens with a port/wildcard (e.g. http:*, https:*, data:*)
    # instead of treating the scheme name as a valid single-label DNS hostname.
    if scheme is None and ":" in authority and host in _CSP_SCHEME_NAMES:
        return False, False, True

    if not is_ipv6:
        if host == "*":
            return False, True, False
        if host.startswith("*."):
            sub_host = host[2:]
            if "*" in sub_host or not _is_valid_csp_hostname(
                sub_host, allow_ipv4=False
            ):
                return False, False, True
            # Reject single-label TLD wildcards such as *.com as overly broad.
            # Without a Public Suffix List, multi-label public suffixes (e.g. *.co.uk)
            # are treated as domain-scoped.
            if "." not in sub_host:
                return False, True, False
        else:
            if "*" in host or not _is_valid_csp_hostname(host, allow_ipv4=True):
                return False, False, True

    if scheme is not None and scheme != "https":
        return False, True, False

    return True, False, False


def _analyze_script_sources(
    sources: tuple[str, ...],
    *,
    allow_nonce_inline_mitigation: bool = True,
) -> _ScriptPolicyFlags:
    """Classify unsafe script capabilities and malformed syntax for one directive."""
    lowered = [token.lower() for token in sources]
    if not lowered or lowered == ["'none'"]:
        return _ScriptPolicyFlags(
            allows_inline=False,
            allows_eval=False,
            allows_broad_or_insecure=False,
            lacks_strict_dynamic_anchor=False,
            is_malformed=False,
        )

    if "'none'" in lowered:
        return _ScriptPolicyFlags(
            allows_inline=False,
            allows_eval=False,
            allows_broad_or_insecure=False,
            lacks_strict_dynamic_anchor=False,
            is_malformed=True,
        )

    allows_broad = False
    for tok in lowered:
        restrictive, weak, malformed = _classify_csp_source_token(
            tok,
            valid_keywords=_SCRIPT_SOURCE_KEYWORDS,
            allow_nonce_or_hash=True,
            allowed_schemes=_SCRIPT_ALLOWED_SCHEMES,
        )
        if malformed:
            return _ScriptPolicyFlags(
                allows_inline=False,
                allows_eval=False,
                allows_broad_or_insecure=False,
                lacks_strict_dynamic_anchor=False,
                is_malformed=True,
            )
        if weak:
            # Conservative compatibility posture: unrestricted HTTPS fallbacks such as
            # https: and https://* remain weak even alongside 'strict-dynamic' and a
            # nonce/hash, because legacy CSP2 implementations ignore 'strict-dynamic'
            # and still honor host/scheme sources.
            allows_broad = True
        elif not restrictive:
            return _ScriptPolicyFlags(
                allows_inline=False,
                allows_eval=False,
                allows_broad_or_insecure=False,
                lacks_strict_dynamic_anchor=False,
                is_malformed=True,
            )

    has_nonce_or_hash = any(_CSP_NONCE_OR_HASH_RE.fullmatch(tok) for tok in lowered)
    has_strict_dynamic = "'strict-dynamic'" in lowered
    allows_inline = "'unsafe-inline'" in lowered and (
        not allow_nonce_inline_mitigation or not has_nonce_or_hash
    )
    allows_eval = "'unsafe-eval'" in lowered
    lacks_strict_dynamic_anchor = has_strict_dynamic and not has_nonce_or_hash
    return _ScriptPolicyFlags(
        allows_inline=allows_inline,
        allows_eval=allows_eval,
        allows_broad_or_insecure=allows_broad,
        lacks_strict_dynamic_anchor=lacks_strict_dynamic_anchor,
        is_malformed=False,
    )


_CSP_REMEDIATION = RemediationGuidance(
    summary=(
        "Configure an enforcing Content-Security-Policy header that constrains "
        "script execution without unmitigated 'unsafe-inline', 'unsafe-eval', "
        "wildcards, or insecure HTTP/data script sources."
    ),
    nginx=(
        "add_header Content-Security-Policy "
        "\"default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'\" always;"
    ),
    apache=(
        "Header always set Content-Security-Policy "
        "\"default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'\""
    ),
)


def _evaluate_csp(
    headers: httpx.Headers,
    *,
    affected_origin: str,
) -> tuple[ObservationStatus, list[_ParsedCSPPolicy], FindingObservation | None]:
    """Evaluate enforced Content-Security-Policy headers and combined script enforcement."""
    raw_policies = headers.get_list("content-security-policy", split_commas=True)
    report_only_present = bool(
        headers.get_list("content-security-policy-report-only", split_commas=True)
    )

    if not raw_policies:
        evidence: dict[str, str | int | bool | tuple[str, ...]] = {
            "header": "Content-Security-Policy",
            "report_only_present": report_only_present,
        }
        return (
            ObservationStatus.MISSING,
            [],
            _make_finding(
                rule_id="headers.csp.missing",
                title="Missing Content-Security-Policy header",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.MISSING,
                affected_origin=affected_origin,
                summary=(
                    "No active Content-Security-Policy header was present on the "
                    "response, leaving script and resource loading unrestricted by CSP."
                ),
                evidence=evidence,
                remediation=_CSP_REMEDIATION,
            ),
        )

    parsed_policies = [_parse_csp_policy(raw) for raw in raw_policies]
    if any(policy.is_malformed for policy in parsed_policies):
        return (
            ObservationStatus.MALFORMED,
            parsed_policies,
            _make_finding(
                rule_id="headers.csp.malformed",
                title="Malformed Content-Security-Policy header",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.MALFORMED,
                affected_origin=affected_origin,
                summary=(
                    "An active Content-Security-Policy header was empty or "
                    "contained invalid directive syntax."
                ),
                evidence={
                    "header": "Content-Security-Policy",
                    "policy_count": len(parsed_policies),
                },
                remediation=_CSP_REMEDIATION,
            ),
        )

    all_ignored_dupes = tuple(
        dict.fromkeys(
            dup
            for policy in parsed_policies
            for dup in policy.ignored_duplicates
        )
    )

    for policy in parsed_policies:
        for directive_name in (
            "script-src",
            "script-src-elem",
            "script-src-attr",
            "default-src",
        ):
            if directive_name in policy.directives:
                flags = _analyze_script_sources(policy.directives[directive_name])
                if flags.is_malformed:
                    return (
                        ObservationStatus.MALFORMED,
                        parsed_policies,
                        _make_finding(
                            rule_id="headers.csp.malformed",
                            title="Malformed Content-Security-Policy header",
                            severity=Severity.MEDIUM,
                            condition=ObservationStatus.MALFORMED,
                            affected_origin=affected_origin,
                            summary=(
                                "An active Content-Security-Policy header contained "
                                f"malformed {directive_name} source syntax."
                            ),
                            evidence={
                                "header": "Content-Security-Policy",
                                "policy_count": len(parsed_policies),
                                "directive": directive_name,
                            },
                            remediation=_CSP_REMEDIATION,
                        ),
                    )

    # Resolve CSP3 effective directives per script execution plane:
    # - <script> elements: script-src-elem -> script-src -> default-src
    # - inline event handlers: script-src-attr -> script-src -> default-src
    # - eval() / Function(): script-src -> default-src
    elem_flags: list[_ScriptPolicyFlags] = []
    attr_flags: list[_ScriptPolicyFlags] = []
    eval_flags: list[_ScriptPolicyFlags] = []
    for policy in parsed_policies:
        if "script-src" in policy.directives:
            base_directive: tuple[str, ...] | None = policy.directives["script-src"]
        elif "default-src" in policy.directives:
            base_directive = policy.directives["default-src"]
        else:
            base_directive = None

        elem_directive = (
            policy.directives["script-src-elem"]
            if "script-src-elem" in policy.directives
            else base_directive
        )
        attr_directive = (
            policy.directives["script-src-attr"]
            if "script-src-attr" in policy.directives
            else base_directive
        )

        if elem_directive is not None:
            elem_flags.append(_analyze_script_sources(elem_directive))
        if attr_directive is not None:
            # Nonces and hashes in an explicit script-src-attr directive do not suppress
            # 'unsafe-inline' for inline event-handler attributes.
            attr_flags.append(
                _analyze_script_sources(
                    attr_directive,
                    allow_nonce_inline_mitigation=(
                        "script-src-attr" not in policy.directives
                    ),
                )
            )
        if base_directive is not None:
            eval_flags.append(_analyze_script_sources(base_directive))

    if not elem_flags and not attr_flags and not eval_flags:
        return (
            ObservationStatus.WEAK,
            parsed_policies,
            _make_finding(
                rule_id="headers.csp.missing_script_directive",
                title="Content-Security-Policy does not constrain scripts",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "Active Content-Security-Policy policies were present, but none "
                    "defined a script-src or default-src directive."
                ),
                evidence={
                    "header": "Content-Security-Policy",
                    "policy_count": len(parsed_policies),
                    "ignored_duplicate_directives": all_ignored_dupes,
                },
                remediation=_CSP_REMEDIATION,
            ),
        )

    # Multiple enforced policies intersect independently per execution plane:
    # a weakness remains only if every policy constraining that plane permits it.
    weak_reasons: list[str] = []
    if (elem_flags and all(flag.allows_inline for flag in elem_flags)) or (
        attr_flags and all(flag.allows_inline for flag in attr_flags)
    ):
        weak_reasons.append("unmitigated_unsafe_inline")
    if eval_flags and all(flag.allows_eval for flag in eval_flags):
        weak_reasons.append("unsafe_eval")
    if (
        elem_flags and all(flag.allows_broad_or_insecure for flag in elem_flags)
    ) or (
        attr_flags and all(flag.allows_broad_or_insecure for flag in attr_flags)
    ):
        weak_reasons.append("wildcard_or_insecure_script_source")
    if elem_flags and all(flag.lacks_strict_dynamic_anchor for flag in elem_flags):
        weak_reasons.append("strict_dynamic_without_nonce_or_hash")

    if not weak_reasons and (not elem_flags or not attr_flags or not eval_flags):
        return (
            ObservationStatus.WEAK,
            parsed_policies,
            _make_finding(
                rule_id="headers.csp.missing_script_directive",
                title="Content-Security-Policy does not constrain all script execution paths",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "Active Content-Security-Policy policies constrained only a subset "
                    "of script elements, inline attributes, or eval() execution."
                ),
                evidence={
                    "header": "Content-Security-Policy",
                    "policy_count": len(parsed_policies),
                    "ignored_duplicate_directives": all_ignored_dupes,
                },
                remediation=_CSP_REMEDIATION,
            ),
        )

    if weak_reasons:
        return (
            ObservationStatus.WEAK,
            parsed_policies,
            _make_finding(
                rule_id="headers.csp.weak_script_policy",
                title="Weak Content-Security-Policy script execution rules",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "The combined enforced Content-Security-Policy allows overly "
                    "permissive script execution sources."
                ),
                evidence={
                    "header": "Content-Security-Policy",
                    "policy_count": len(parsed_policies),
                    "weak_reasons": tuple(weak_reasons),
                    "ignored_duplicate_directives": all_ignored_dupes,
                },
                remediation=_CSP_REMEDIATION,
            ),
        )

    return ObservationStatus.PASS, parsed_policies, None


_HSTS_REMEDIATION = RemediationGuidance(
    summary=(
        "Configure Strict-Transport-Security on HTTPS responses with a max-age "
        "of at least 15552000 seconds (180 days; 31536000 recommended)."
    ),
    nginx=(
        "add_header Strict-Transport-Security "
        "\"max-age=31536000; includeSubDomains\" always;"
    ),
    apache=(
        "Header always set Strict-Transport-Security "
        "\"max-age=31536000; includeSubDomains\""
    ),
)


def _evaluate_hsts(
    headers: httpx.Headers,
    *,
    scheme: str,
    affected_origin: str,
) -> tuple[ObservationStatus, FindingObservation | None]:
    """Evaluate Strict-Transport-Security on HTTPS responses only."""
    if scheme != "https":
        return ObservationStatus.NOT_APPLICABLE, None

    hsts_values = headers.get_list("strict-transport-security", split_commas=False)
    if not hsts_values:
        return (
            ObservationStatus.MISSING,
            _make_finding(
                rule_id="headers.hsts.missing",
                title="Missing Strict-Transport-Security header",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.MISSING,
                affected_origin=affected_origin,
                summary=(
                    "The HTTPS response did not include a Strict-Transport-Security "
                    "header to enforce future HTTPS connections."
                ),
                evidence={"header": "Strict-Transport-Security", "scheme": scheme},
                remediation=_HSTS_REMEDIATION,
            ),
        )

    if len(hsts_values) > 1 or not hsts_values[0].strip():
        return (
            ObservationStatus.MALFORMED,
            _make_finding(
                rule_id="headers.hsts.malformed",
                title="Malformed or duplicate Strict-Transport-Security header",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.MALFORMED,
                affected_origin=affected_origin,
                summary=(
                    "Strict-Transport-Security was empty or emitted multiple times, "
                    "which is invalid under RFC 6797."
                ),
                evidence={
                    "header": "Strict-Transport-Security",
                    "header_count": len(hsts_values),
                    "malformed_reason": "empty_or_duplicate",
                },
                remediation=_HSTS_REMEDIATION,
            ),
        )

    raw_hsts = hsts_values[0].strip()
    max_age: int | None = None
    malformed = False

    for segment in raw_hsts.split(";"):
        part = segment.strip()
        if not part:
            continue
        if "=" in part:
            key, val = part.split("=", 1)
            key_lower = key.strip().lower()
            val_clean = val.strip()
            if len(val_clean) >= 2 and val_clean[0] == '"' and val_clean[-1] == '"':
                val_clean = val_clean[1:-1]
            if key_lower != "max-age" or max_age is not None:
                malformed = True
                break
            if not (val_clean.isascii() and val_clean.isdigit()):
                malformed = True
                break
            max_age = int(val_clean)
        else:
            key_lower = part.lower()
            if key_lower not in ("includesubdomains", "preload"):
                malformed = True
                break

    if malformed or max_age is None:
        return (
            ObservationStatus.MALFORMED,
            _make_finding(
                rule_id="headers.hsts.malformed",
                title="Malformed Strict-Transport-Security header",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.MALFORMED,
                affected_origin=affected_origin,
                summary=(
                    "Strict-Transport-Security could not be parsed as a valid "
                    "RFC 6797 policy with a numeric max-age directive."
                ),
                evidence={
                    "header": "Strict-Transport-Security",
                    "malformed_reason": "invalid_syntax_or_missing_max_age",
                },
                remediation=_HSTS_REMEDIATION,
            ),
        )

    if max_age == 0:
        return (
            ObservationStatus.WEAK,
            _make_finding(
                rule_id="headers.hsts.disabled",
                title="Strict-Transport-Security disabled via max-age=0",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "Strict-Transport-Security specified max-age=0, instructing "
                    "browsers to clear cached HSTS enforcement."
                ),
                evidence={"header": "Strict-Transport-Security", "max_age": max_age},
                remediation=_HSTS_REMEDIATION,
            ),
        )

    if max_age < HSTS_MIN_MAX_AGE_SECONDS:
        return (
            ObservationStatus.WEAK,
            _make_finding(
                rule_id="headers.hsts.short_max_age",
                title="Short Strict-Transport-Security max-age",
                severity=Severity.LOW,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    f"Strict-Transport-Security max-age ({max_age}s) is below the "
                    f"minimum recommended baseline of {HSTS_MIN_MAX_AGE_SECONDS}s (180 days)."
                ),
                evidence={
                    "header": "Strict-Transport-Security",
                    "max_age": max_age,
                    "minimum_recommended_seconds": HSTS_MIN_MAX_AGE_SECONDS,
                },
                remediation=_HSTS_REMEDIATION,
            ),
        )

    return ObservationStatus.PASS, None


_FRAME_REMEDIATION = RemediationGuidance(
    summary=(
        "Protect against clickjacking using CSP frame-ancestors ('none' or 'self') "
        "and/or a consistent X-Frame-Options (DENY or SAMEORIGIN) header."
    ),
    nginx=(
        "add_header Content-Security-Policy \"frame-ancestors 'none'\" always;\n"
        "add_header X-Frame-Options \"DENY\" always;"
    ),
    apache=(
        "Header always set Content-Security-Policy \"frame-ancestors 'none'\"\n"
        "Header always set X-Frame-Options \"DENY\""
    ),
)


def _is_valid_csp_port(port_part: str) -> bool:
    """Validate a CSP port-part (``*`` or integer in 1..65535)."""
    if port_part == "*":
        return True
    if not (port_part.isascii() and port_part.isdigit()):
        return False
    return 1 <= int(port_part) <= 65535


def _is_valid_csp_hostname(host: str, *, allow_ipv4: bool = True) -> bool:
    """Validate a concrete DNS hostname or optional IPv4 literal for CSP host-source."""
    if not host or len(host) > 253 or host.startswith(".") or host.endswith("."):
        return False
    labels = host.split(".")
    if not all(
        len(label) <= 63 and _CSP_HOST_LABEL_RE.fullmatch(label) for label in labels
    ):
        return False
    if all(label.isdigit() for label in labels):
        if not allow_ipv4:
            return False
        try:
            ipaddress.IPv4Address(host)
        except ValueError:
            return False
        return True
    # RFC 3696: top-level domain labels must not be all-numeric.
    if labels[-1].isdigit():
        return False
    return True


def _split_csp_host_port(authority: str) -> tuple[bool, str, bool]:
    """Parse CSP authority into ``(is_valid_syntax, host_part, is_ipv6)``."""
    if not authority:
        return False, "", False

    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            return False, "", False
        ipv6_part = authority[1:closing]
        trailing = authority[closing + 1 :]
        if "%" in ipv6_part:
            return False, "", False
        try:
            ipaddress.IPv6Address(ipv6_part)
        except ValueError:
            return False, "", False
        if trailing:
            if not trailing.startswith(":") or not _is_valid_csp_port(trailing[1:]):
                return False, "", False
        return True, ipv6_part, True

    if "[" in authority or "]" in authority or authority.count(":") > 1:
        return False, "", False

    host = authority
    if ":" in authority:
        host, port_part = authority.split(":", 1)
        if not _is_valid_csp_port(port_part):
            return False, "", False

    if not host:
        return False, "", False

    return True, host, False


def _classify_frame_ancestor_token(tok: str) -> tuple[bool, bool, bool]:
    """Return (is_restrictive, is_weak, is_malformed) for one frame-ancestors token."""
    return _classify_csp_source_token(
        tok,
        valid_keywords=_FRAME_ANCESTOR_KEYWORDS,
        allow_nonce_or_hash=False,
        allowed_schemes=_FRAME_ALLOWED_SCHEMES,
    )


def _classify_frame_ancestors(
    sources: tuple[str, ...],
) -> tuple[bool, bool, bool]:
    """Return (is_restrictive, is_weak, is_malformed) for a frame-ancestors directive."""
    if not sources:
        # Per W3C CSP Level 3, an empty ancestor-source-list matches no ancestors ('none').
        return True, False, False

    lowered = [tok.lower() for tok in sources]
    if "'none'" in lowered and len(lowered) > 1:
        return False, False, True

    has_weak = False
    for tok in lowered:
        restrictive, weak, malformed = _classify_frame_ancestor_token(tok)
        if malformed:
            return False, False, True
        if weak:
            has_weak = True
        elif not restrictive:
            return False, False, True

    if has_weak:
        return False, True, False

    return True, False, False


def _evaluate_frame_protection(
    headers: httpx.Headers,
    parsed_csp_policies: list[_ParsedCSPPolicy],
    *,
    affected_origin: str,
) -> tuple[ObservationStatus, FindingObservation | None]:
    """Evaluate CSP frame-ancestors and X-Frame-Options as one unified control."""
    fa_present = False
    fa_restrictive = False
    fa_weak = False
    fa_malformed = False

    for policy in parsed_csp_policies:
        if policy.is_malformed:
            continue
        if "frame-ancestors" in policy.directives:
            fa_present = True
            r, w, m = _classify_frame_ancestors(policy.directives["frame-ancestors"])
            if m:
                fa_malformed = True
            elif r:
                fa_restrictive = True
            elif w:
                fa_weak = True

    if any(policy.is_malformed for policy in parsed_csp_policies) and any(
        "frame-ancestors" in raw.lower()
        for raw in headers.get_list("content-security-policy", split_commas=True)
    ):
        fa_malformed = True

    xfo_raw = headers.get_list("x-frame-options", split_commas=True)
    xfo_present = bool(xfo_raw)
    xfo_restrictive = False
    xfo_weak = False
    xfo_malformed = False

    if xfo_present:
        normalized_xfo: list[str] = []
        for item in xfo_raw:
            cleaned = item.strip()
            if not cleaned:
                xfo_malformed = True
                break
            upper = " ".join(cleaned.split()).upper()
            normalized_xfo.append(upper)
            if upper in ("DENY", "SAMEORIGIN"):
                xfo_restrictive = True
            elif upper.startswith("ALLOW-FROM ") and len(upper) > len("ALLOW-FROM "):
                xfo_weak = True
            else:
                xfo_malformed = True
                break
        if len(set(normalized_xfo)) > 1:
            xfo_malformed = True

    if not xfo_present:
        xfo_mode = "none"
    elif xfo_malformed:
        xfo_mode = "invalid_or_conflicting"
    elif xfo_weak:
        xfo_mode = "allow_from_deprecated"
    elif normalized_xfo[0] == "DENY":
        xfo_mode = "deny"
    else:
        xfo_mode = "sameorigin"

    if fa_malformed or xfo_malformed:
        return (
            ObservationStatus.MALFORMED,
            _make_finding(
                rule_id="headers.frame_protection.malformed",
                title="Malformed or conflicting frame protection header",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.MALFORMED,
                affected_origin=affected_origin,
                summary=(
                    "Frame protection headers (CSP frame-ancestors or X-Frame-Options) "
                    "contained malformed, empty, or conflicting values."
                ),
                evidence={
                    "frame_ancestors_present": fa_present,
                    "x_frame_options_present": xfo_present,
                    "x_frame_options_mode": xfo_mode,
                },
                remediation=_FRAME_REMEDIATION,
            ),
        )

    if fa_restrictive:
        return ObservationStatus.PASS, None

    if xfo_restrictive and not fa_present:
        return ObservationStatus.PASS, None

    if fa_present and fa_weak:
        return (
            ObservationStatus.WEAK,
            _make_finding(
                rule_id="headers.frame_protection.weak_frame_ancestors",
                title="Permissive CSP frame-ancestors directive",
                severity=Severity.MEDIUM,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "CSP frame-ancestors permits wildcard or insecure HTTP framing "
                    "origins, weakening clickjacking protection."
                ),
                evidence={
                    "frame_ancestors_present": True,
                    "x_frame_options_present": xfo_present,
                },
                remediation=_FRAME_REMEDIATION,
            ),
        )

    if xfo_weak:
        return (
            ObservationStatus.WEAK,
            _make_finding(
                rule_id="headers.frame_protection.deprecated_allow_from",
                title="Deprecated X-Frame-Options ALLOW-FROM directive",
                severity=Severity.LOW,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "X-Frame-Options uses deprecated ALLOW-FROM syntax that is "
                    "ignored by modern browsers; use CSP frame-ancestors instead."
                ),
                evidence={
                    "x_frame_options_mode": "allow_from_deprecated",
                },
                remediation=_FRAME_REMEDIATION,
            ),
        )

    return (
        ObservationStatus.MISSING,
        _make_finding(
            rule_id="headers.frame_protection.missing",
            title="Missing clickjacking frame protection",
            severity=Severity.MEDIUM,
            condition=ObservationStatus.MISSING,
            affected_origin=affected_origin,
            summary=(
                "Neither CSP frame-ancestors nor X-Frame-Options was present to "
                "restrict embedding the site in third-party frames."
            ),
            evidence={
                "frame_ancestors_present": False,
                "x_frame_options_present": False,
            },
            remediation=_FRAME_REMEDIATION,
        ),
    )


_REFERRER_REMEDIATION = RemediationGuidance(
    summary=(
        "Set Referrer-Policy to strict-origin-when-cross-origin, strict-origin, "
        "same-origin, or no-referrer."
    ),
    nginx="add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;",
    apache="Header always set Referrer-Policy \"strict-origin-when-cross-origin\"",
)


def _evaluate_referrer_policy(
    headers: httpx.Headers,
    *,
    affected_origin: str,
) -> tuple[ObservationStatus, FindingObservation | None]:
    """Evaluate Referrer-Policy using last-valid-token browser fallback semantics."""
    raw_values = headers.get_list("referrer-policy", split_commas=True)
    if not raw_values:
        return (
            ObservationStatus.MISSING,
            _make_finding(
                rule_id="headers.referrer_policy.missing",
                title="Missing Referrer-Policy header",
                severity=Severity.LOW,
                condition=ObservationStatus.MISSING,
                affected_origin=affected_origin,
                summary=(
                    "No Referrer-Policy header was present; explicitly configuring "
                    "referrer behavior avoids unintended path/query leakage."
                ),
                evidence={"header": "Referrer-Policy"},
                remediation=_REFERRER_REMEDIATION,
            ),
        )

    tokens = [item.strip().lower() for item in raw_values]
    valid_tokens = [tok for tok in tokens if tok in _ALL_REFERRER_POLICIES]
    if not valid_tokens:
        return (
            ObservationStatus.MALFORMED,
            _make_finding(
                rule_id="headers.referrer_policy.malformed",
                title="Malformed Referrer-Policy header",
                severity=Severity.LOW,
                condition=ObservationStatus.MALFORMED,
                affected_origin=affected_origin,
                summary=(
                    "Referrer-Policy did not contain any recognized standard policy token."
                ),
                evidence={
                    "header": "Referrer-Policy",
                    "malformed_reason": "unrecognized_policy_tokens",
                },
                remediation=_REFERRER_REMEDIATION,
            ),
        )

    effective_policy = valid_tokens[-1]
    if effective_policy in _WEAK_REFERRER_POLICIES:
        return (
            ObservationStatus.WEAK,
            _make_finding(
                rule_id="headers.referrer_policy.weak",
                title="Permissive Referrer-Policy leaks full URLs",
                severity=Severity.LOW,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    f"Effective Referrer-Policy {effective_policy!r} can expose "
                    "full paths and query strings on cross-origin requests."
                ),
                evidence={
                    "header": "Referrer-Policy",
                    "effective_policy": effective_policy,
                },
                remediation=_REFERRER_REMEDIATION,
            ),
        )

    return ObservationStatus.PASS, None


_PERMISSIONS_REMEDIATION = RemediationGuidance(
    summary=(
        "Configure Permissions-Policy to restrict sensitive browser features "
        "without granting wildcard (*) access."
    ),
    nginx=(
        "add_header Permissions-Policy "
        "\"geolocation=(), camera=(), microphone=()\" always;"
    ),
    apache=(
        "Header always set Permissions-Policy "
        "\"geolocation=(), camera=(), microphone=()\""
    ),
)


def _split_permissions_directives(raw_header: str) -> list[str] | None:
    """Split top-level Permissions-Policy directives outside parens and quotes."""
    parts: list[str] = []
    current: list[str] = []
    paren_depth = 0
    in_quotes = False
    escaped = False

    for ch in raw_header:
        if escaped:
            current.append(ch)
            escaped = False
            continue
        if in_quotes:
            current.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue
        if ch == '"':
            in_quotes = True
            current.append(ch)
        elif ch == "(":
            paren_depth += 1
            current.append(ch)
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                return None
            current.append(ch)
        elif ch == "," and paren_depth == 0:
            parts.append("".join(current))
            current.clear()
        else:
            current.append(ch)

    if in_quotes or paren_depth != 0:
        return None
    parts.append("".join(current))
    return parts


def _parse_permission_allowlist(raw_value: str) -> tuple[bool, bool]:
    """Conservatively validate a directive allowlist value.

    Returns ``(is_valid, is_wildcard_star)``. Does not claim full RFC 8941
    Structured Fields coverage (e.g. parameters or byte sequences).
    """
    val = raw_value.strip()
    if val == "*":
        return True, True
    if not (val.startswith("(") and val.endswith(")")):
        return False, False

    inner = val[1:-1].strip()
    if not inner:
        return True, False

    idx = 0
    length = len(inner)
    while idx < length:
        while idx < length and inner[idx] in " \t":
            idx += 1
        if idx >= length:
            break
        if inner[idx] == '"':
            idx += 1
            origin_chars: list[str] = []
            closed = False
            while idx < length:
                ch = inner[idx]
                idx += 1
                if ch == '"':
                    closed = True
                    break
                if ord(ch) < 32 or ord(ch) == 127:
                    return False, False
                origin_chars.append(ch)
            if not closed or not origin_chars:
                return False, False
            if idx < length and inner[idx] not in " \t":
                return False, False
        else:
            start = idx
            while idx < length and inner[idx] not in " \t":
                idx += 1
            token = inner[start:idx]
            if token not in ("self", "src"):
                return False, False

    return True, False


def _evaluate_permissions_policy(
    headers: httpx.Headers,
    *,
    affected_origin: str,
) -> tuple[ObservationStatus, FindingObservation | None]:
    """Evaluate Permissions-Policy conservatively for syntax and sensitive wildcards."""
    raw_headers = headers.get_list("permissions-policy", split_commas=False)
    feature_policy_present = bool(
        headers.get_list("feature-policy", split_commas=False)
    )

    if not raw_headers:
        return (
            ObservationStatus.MISSING,
            _make_finding(
                rule_id="headers.permissions_policy.missing",
                title="Missing Permissions-Policy header",
                severity=Severity.INFORMATIONAL,
                condition=ObservationStatus.MISSING,
                affected_origin=affected_origin,
                summary=(
                    "No Permissions-Policy header was present to constrain access "
                    "to sensitive browser capabilities."
                ),
                evidence={
                    "header": "Permissions-Policy",
                    "legacy_feature_policy_present": feature_policy_present,
                },
                remediation=_PERMISSIONS_REMEDIATION,
            ),
        )

    wildcard_sensitive: list[str] = []
    directive_count = 0

    for raw_header in raw_headers:
        if not raw_header.strip():
            return (
                ObservationStatus.MALFORMED,
                _make_finding(
                    rule_id="headers.permissions_policy.malformed",
                    title="Malformed Permissions-Policy header",
                    severity=Severity.LOW,
                    condition=ObservationStatus.MALFORMED,
                    affected_origin=affected_origin,
                    summary="Permissions-Policy contained an empty header value.",
                    evidence={
                        "header": "Permissions-Policy",
                        "malformed_reason": "empty_header",
                    },
                    remediation=_PERMISSIONS_REMEDIATION,
                ),
            )
        segments = _split_permissions_directives(raw_header)
        if segments is None:
            return (
                ObservationStatus.MALFORMED,
                _make_finding(
                    rule_id="headers.permissions_policy.malformed",
                    title="Malformed Permissions-Policy header",
                    severity=Severity.LOW,
                    condition=ObservationStatus.MALFORMED,
                    affected_origin=affected_origin,
                    summary=(
                        "Permissions-Policy contained unbalanced parentheses or quotes."
                    ),
                    evidence={
                        "header": "Permissions-Policy",
                        "malformed_reason": "unbalanced_delimiters",
                    },
                    remediation=_PERMISSIONS_REMEDIATION,
                ),
            )

        for seg in segments:
            cleaned = seg.strip()
            if not cleaned or "=" not in cleaned:
                return (
                    ObservationStatus.MALFORMED,
                    _make_finding(
                        rule_id="headers.permissions_policy.malformed",
                        title="Malformed Permissions-Policy directive",
                        severity=Severity.LOW,
                        condition=ObservationStatus.MALFORMED,
                        affected_origin=affected_origin,
                        summary=(
                            "Permissions-Policy contained an empty or malformed directive."
                        ),
                        evidence={
                            "header": "Permissions-Policy",
                            "malformed_reason": "invalid_directive",
                        },
                        remediation=_PERMISSIONS_REMEDIATION,
                    ),
                )
            feature, raw_val = cleaned.split("=", 1)
            feature_key = feature.strip()
            if not _PERMISSION_KEY_RE.fullmatch(feature_key):
                return (
                    ObservationStatus.MALFORMED,
                    _make_finding(
                        rule_id="headers.permissions_policy.malformed",
                        title="Malformed Permissions-Policy feature identifier",
                        severity=Severity.LOW,
                        condition=ObservationStatus.MALFORMED,
                        affected_origin=affected_origin,
                        summary=(
                            "Permissions-Policy contained an invalid feature name."
                        ),
                        evidence={
                            "header": "Permissions-Policy",
                            "malformed_reason": "invalid_feature_name",
                        },
                        remediation=_PERMISSIONS_REMEDIATION,
                    ),
                )
            valid_val, is_star = _parse_permission_allowlist(raw_val)
            if not valid_val:
                return (
                    ObservationStatus.MALFORMED,
                    _make_finding(
                        rule_id="headers.permissions_policy.malformed",
                        title="Malformed Permissions-Policy allowlist syntax",
                        severity=Severity.LOW,
                        condition=ObservationStatus.MALFORMED,
                        affected_origin=affected_origin,
                        summary="A Permissions-Policy directive contained invalid allowlist syntax.",
                        evidence={
                            "header": "Permissions-Policy",
                            "malformed_reason": "invalid_allowlist",
                        },
                        remediation=_PERMISSIONS_REMEDIATION,
                    ),
                )
            directive_count += 1
            if is_star and feature_key in _SENSITIVE_PERMISSION_FEATURES:
                wildcard_sensitive.append(feature_key)

    if directive_count == 0:
        return (
            ObservationStatus.MALFORMED,
            _make_finding(
                rule_id="headers.permissions_policy.malformed",
                title="Malformed Permissions-Policy header",
                severity=Severity.LOW,
                condition=ObservationStatus.MALFORMED,
                affected_origin=affected_origin,
                summary="Permissions-Policy contained no valid directives.",
                evidence={
                    "header": "Permissions-Policy",
                    "malformed_reason": "no_valid_directives",
                },
                remediation=_PERMISSIONS_REMEDIATION,
            ),
        )

    if wildcard_sensitive:
        return (
            ObservationStatus.WEAK,
            _make_finding(
                rule_id="headers.permissions_policy.wildcard_sensitive_feature",
                title="Unrestricted wildcard in Permissions-Policy",
                severity=Severity.LOW,
                condition=ObservationStatus.WEAK,
                affected_origin=affected_origin,
                summary=(
                    "Permissions-Policy grants unrestricted wildcard (*) access to "
                    "sensitive browser features."
                ),
                evidence={
                    "header": "Permissions-Policy",
                    "unrestricted_features": tuple(dict.fromkeys(wildcard_sensitive)),
                },
                remediation=_PERMISSIONS_REMEDIATION,
            ),
        )

    return ObservationStatus.PASS, None


def evaluate_security_headers(response: SafeResponse) -> CheckResult:
    """Purely evaluate HTTP security headers on an already-fetched SafeResponse."""
    affected_origin = response.origin
    scheme = urlsplit(affected_origin).scheme.lower()

    csp_status, parsed_csp, csp_finding = _evaluate_csp(
        response.headers, affected_origin=affected_origin
    )
    hsts_status, hsts_finding = _evaluate_hsts(
        response.headers, scheme=scheme, affected_origin=affected_origin
    )
    frame_status, frame_finding = _evaluate_frame_protection(
        response.headers, parsed_csp, affected_origin=affected_origin
    )
    referrer_status, referrer_finding = _evaluate_referrer_policy(
        response.headers, affected_origin=affected_origin
    )
    permissions_status, permissions_finding = _evaluate_permissions_policy(
        response.headers, affected_origin=affected_origin
    )

    findings = tuple(
        finding
        for finding in (
            csp_finding,
            hsts_finding,
            frame_finding,
            referrer_finding,
            permissions_finding,
        )
        if finding is not None
    )

    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.FINDING if findings else CheckStatus.PASSED,
        target_origin=affected_origin,
        assessed_controls={
            "csp": csp_status,
            "hsts": hsts_status,
            "frame_protection": frame_status,
            "referrer_policy": referrer_status,
            "permissions_policy": permissions_status,
        },
        is_complete=True,
        findings=findings,
    )


def _sanitized_error_details(exc: Exception) -> tuple[str, str]:
    """Map validation/transport exceptions to sanitized error codes and messages."""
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


def check_security_headers(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Fetch headers safely via ``safe_request`` and evaluate security headers."""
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
        response = safe_request(
            raw_url,
            allowed_origins=allowed_tuple,
            local_lab_origins=lab_tuple,
            method="GET",
            read_body=False,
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

    return evaluate_security_headers(response)
