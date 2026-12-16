"""Strict allowlist evidence, URL, and text sanitization for persistence."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
import json
import re
from urllib.parse import urlsplit

from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    EvidenceValue,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
)
from website_security_posture_scanner.safe_transport import CertificateVerificationStatus
from website_security_posture_scanner.target_safety import TargetValidationError, normalize_origin

MAX_JSON_PAYLOAD_BYTES = 16_384
MAX_TITLE_LEN = 255
MAX_SUMMARY_LEN = 1024
MAX_ERROR_CODE_LEN = 64
MAX_ERROR_MESSAGE_LEN = 512
MAX_PATH_LEN = 1024

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
_TLS_PROTOCOLS: frozenset[str] = frozenset({"TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0"})
_CIPHER_ENTRY_RE = re.compile(r"^(?:TLSv1\.[0-3]|unknown):[A-Za-z0-9._()-]{1,80}$")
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
_CSP_WEAK_REASONS: frozenset[str] = frozenset(
    {
        "unmitigated_unsafe_inline",
        "unsafe_eval",
        "wildcard_or_insecure_script_source",
        "strict_dynamic_without_nonce_or_hash",
    }
)
_TLS_WEAK_CIPHER_REASONS: frozenset[str] = frozenset(
    {
        "insufficient_cipher_bits",
        "broken_or_obsolete_cipher",
        "non_pfs_key_exchange",
        "legacy_cbc_sha1_cipher",
    }
)
_CERT_STATUS_VALUES: frozenset[str] = frozenset(
    status.value for status in CertificateVerificationStatus
)


class PersistenceValidationError(ValueError):
    """Raised when a check result, finding, URL, or evidence fails sanitization."""


FieldValidator = Callable[[object], EvidenceValue]


@dataclass(frozen=True, slots=True)
class EvidenceSchema:
    """Strict allowlisted key/validator specification for one (check_id, rule_id)."""

    required: Mapping[str, FieldValidator]
    optional: Mapping[str, FieldValidator]


def _v_bool(val: object) -> bool:
    if type(val) is not bool:
        raise PersistenceValidationError(f"Expected bool, got {type(val).__name__}.")
    return val


def _v_false(val: object) -> bool:
    if val is not False:
        raise PersistenceValidationError("Expected bool False.")
    return val


def _v_true(val: object) -> bool:
    if val is not True:
        raise PersistenceValidationError("Expected bool True.")
    return val


def _v_int(*, min_val: int | None = None, max_val: int | None = None) -> FieldValidator:
    def _check(val: object) -> int:
        if type(val) is not int:
            raise PersistenceValidationError(f"Expected int, got {type(val).__name__}.")
        if min_val is not None and val < min_val:
            raise PersistenceValidationError(f"Integer {val} below minimum {min_val}.")
        if max_val is not None and val > max_val:
            raise PersistenceValidationError(f"Integer {val} above maximum {max_val}.")
        return val

    return _check


def _v_enum(allowed: frozenset[str]) -> FieldValidator:
    def _check(val: object) -> str:
        if not isinstance(val, str) or val not in allowed:
            raise PersistenceValidationError(f"Unexpected enum value {val!r}.")
        return val

    return _check


def _v_str_tuple(
    item_validator: Callable[[str], str],
    *,
    max_items: int = 32,
) -> FieldValidator:
    def _check(val: object) -> tuple[str, ...]:
        if not isinstance(val, (tuple, list)):
            raise PersistenceValidationError(
                f"Expected tuple/list of strings, got {type(val).__name__}."
            )
        if len(val) > max_items:
            raise PersistenceValidationError("Evidence sequence exceeds max items.")
        out: list[str] = []
        for item in val:
            if not isinstance(item, str):
                raise PersistenceValidationError("Evidence sequence contains non-str.")
            out.append(item_validator(item))
        return tuple(out)

    return _check


def _v_iso_utc(val: object) -> str:
    if not isinstance(val, str) or len(val) > 40 or _CONTROL_CHAR_RE.search(val):
        raise PersistenceValidationError("Invalid UTC timestamp string in evidence.")
    try:
        parsed = datetime.fromisoformat(val)
    except ValueError as exc:
        raise PersistenceValidationError("Malformed ISO timestamp in evidence.") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise PersistenceValidationError("Timestamp in evidence must be timezone-aware.")
    return val


def _check_cipher_entry(item: str) -> str:
    if not _CIPHER_ENTRY_RE.fullmatch(item):
        raise PersistenceValidationError(f"Invalid cipher evidence identifier {item!r}.")
    return item


def _check_enum_item(allowed: frozenset[str]) -> Callable[[str], str]:
    def _inner(item: str) -> str:
        if item not in allowed:
            raise PersistenceValidationError(f"Unexpected list item {item!r}.")
        return item

    return _inner


_COOKIE_NAME_ENTRY_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")
_HTTP_STATUS_CODE_RE = re.compile(r"^[1-5][0-9]{2}$")
_EXPOSED_MEDIA_TYPE_RE = re.compile(
    r"^(?:unspecified|[a-z0-9][a-z0-9.+_-]{0,31}/[a-z0-9][a-z0-9.+_-]{0,63})$"
)
_MIXED_CONTENT_TAGS: frozenset[str] = frozenset(
    {
        "script",
        "iframe",
        "frame",
        "embed",
        "object",
        "base",
        "link",
        "form",
        "img",
        "audio",
        "video",
        "source",
        "track",
        "style",
        "style_attr",
    }
)


def _check_cookie_name(item: str) -> str:
    if item != "<malformed_cookie>" and not _COOKIE_NAME_ENTRY_RE.fullmatch(item):
        raise PersistenceValidationError(f"Invalid cookie name evidence {item!r}.")
    return item


def _check_http_status_code(item: str) -> str:
    if not _HTTP_STATUS_CODE_RE.fullmatch(item):
        raise PersistenceValidationError(f"Invalid HTTP status code {item!r}.")
    return item


def _v_safe_origin(val: object) -> str:
    if not isinstance(val, str):
        raise PersistenceValidationError("Expected origin string in evidence.")
    return sanitize_persisted_origin(val)


def _check_mixed_origin(item: str) -> str:
    if item == "malformed://invalid":
        return item
    normalized = sanitize_persisted_origin(item)
    if not normalized.startswith("http://"):
        raise PersistenceValidationError(
            f"Mixed-content resource origin must use http:// scheme: {normalized!r}."
        )
    return normalized


def _v_media_type(val: object) -> str:
    if not isinstance(val, str) or not _EXPOSED_MEDIA_TYPE_RE.fullmatch(val):
        raise PersistenceValidationError(f"Invalid sanitized media type {val!r}.")
    return val


_EVIDENCE_SCHEMAS: dict[tuple[str, str], tuple[EvidenceSchema, ...]] = {
    (
        "security_headers",
        "headers.csp.missing",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Content-Security-Policy"})),
                "report_only_present": _v_bool,
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.csp.malformed",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Content-Security-Policy"})),
                "policy_count": _v_int(min_val=1, max_val=64),
            },
            optional={
                "directive": _v_enum(
                    frozenset(
                        {"script-src", "script-src-elem", "script-src-attr", "default-src"}
                    )
                ),
            },
        ),
    ),
    (
        "security_headers",
        "headers.csp.missing_script_directive",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Content-Security-Policy"})),
                "policy_count": _v_int(min_val=1, max_val=64),
                "ignored_duplicate_directives": _v_str_tuple(
                    _check_enum_item(_KNOWN_CSP_DIRECTIVES)
                ),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.csp.weak_script_policy",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Content-Security-Policy"})),
                "policy_count": _v_int(min_val=1, max_val=64),
                "weak_reasons": _v_str_tuple(_check_enum_item(_CSP_WEAK_REASONS)),
                "ignored_duplicate_directives": _v_str_tuple(
                    _check_enum_item(_KNOWN_CSP_DIRECTIVES)
                ),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.hsts.missing",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Strict-Transport-Security"})),
                "scheme": _v_enum(frozenset({"http", "https"})),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.hsts.malformed",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Strict-Transport-Security"})),
                "malformed_reason": _v_enum(
                    frozenset(
                        {"empty_or_duplicate", "invalid_syntax_or_missing_max_age"}
                    )
                ),
            },
            optional={
                "header_count": _v_int(min_val=1, max_val=64),
            },
        ),
    ),
    (
        "security_headers",
        "headers.hsts.disabled",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Strict-Transport-Security"})),
                "max_age": _v_int(min_val=0, max_val=0),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.hsts.short_max_age",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Strict-Transport-Security"})),
                "max_age": _v_int(min_val=1),
                "minimum_recommended_seconds": _v_int(min_val=1),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.frame_protection.malformed",
    ): (
        EvidenceSchema(
            required={
                "frame_ancestors_present": _v_bool,
                "x_frame_options_present": _v_bool,
                "x_frame_options_mode": _v_enum(
                    frozenset(
                        {
                            "none",
                            "deny",
                            "sameorigin",
                            "allow_from_deprecated",
                            "invalid_or_conflicting",
                        }
                    )
                ),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.frame_protection.weak_frame_ancestors",
    ): (
        EvidenceSchema(
            required={
                "frame_ancestors_present": _v_bool,
                "x_frame_options_present": _v_bool,
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.frame_protection.deprecated_allow_from",
    ): (
        EvidenceSchema(
            required={
                "x_frame_options_mode": _v_enum(frozenset({"allow_from_deprecated"})),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.frame_protection.missing",
    ): (
        EvidenceSchema(
            required={
                "frame_ancestors_present": _v_bool,
                "x_frame_options_present": _v_bool,
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.referrer_policy.missing",
    ): (
        EvidenceSchema(
            required={"header": _v_enum(frozenset({"Referrer-Policy"}))},
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.referrer_policy.malformed",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Referrer-Policy"})),
                "malformed_reason": _v_enum(frozenset({"unrecognized_policy_tokens"})),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.referrer_policy.weak",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Referrer-Policy"})),
                "effective_policy": _v_enum(
                    frozenset({"unsafe-url", "no-referrer-when-downgrade"})
                ),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.permissions_policy.missing",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Permissions-Policy"})),
                "legacy_feature_policy_present": _v_bool,
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.permissions_policy.malformed",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Permissions-Policy"})),
                "malformed_reason": _v_enum(
                    frozenset(
                        {
                            "empty_header",
                            "unbalanced_delimiters",
                            "invalid_directive",
                            "invalid_feature_name",
                            "invalid_allowlist",
                            "no_valid_directives",
                        }
                    )
                ),
            },
            optional={},
        ),
    ),
    (
        "security_headers",
        "headers.permissions_policy.wildcard_sensitive_feature",
    ): (
        EvidenceSchema(
            required={
                "header": _v_enum(frozenset({"Permissions-Policy"})),
                "unrestricted_features": _v_str_tuple(
                    _check_enum_item(_SENSITIVE_PERMISSION_FEATURES)
                ),
            },
            optional={},
        ),
    ),
    (
        "tls",
        "tls.protocol.deprecated_version_supported",
    ): (
        EvidenceSchema(
            required={
                "supported_protocols": _v_str_tuple(_check_enum_item(_TLS_PROTOCOLS)),
                "deprecated_protocols": _v_str_tuple(
                    _check_enum_item(frozenset({"TLSv1.0", "TLSv1.1"}))
                ),
                "inconclusive_protocols": _v_str_tuple(_check_enum_item(_TLS_PROTOCOLS)),
                "probe_complete": _v_bool,
                "pfs_tls13_status": _v_enum(frozenset({"unassessed"})),
            },
            optional={},
        ),
    ),
    (
        "tls",
        "tls.protocol.no_modern_tls_supported",
    ): (
        EvidenceSchema(
            required={
                "supported_protocols": _v_str_tuple(_check_enum_item(_TLS_PROTOCOLS)),
                "inconclusive_protocols": _v_str_tuple(_check_enum_item(_TLS_PROTOCOLS)),
                "probe_complete": _v_bool,
                "pfs_tls13_status": _v_enum(frozenset({"unassessed"})),
            },
            optional={},
        ),
    ),
    (
        "tls",
        "tls.cipher.weak_or_non_pfs",
    ): (
        EvidenceSchema(
            required={
                "weak_ciphers": _v_str_tuple(_check_cipher_entry),
                "weak_reasons": _v_str_tuple(_check_enum_item(_TLS_WEAK_CIPHER_REASONS)),
                "inconclusive_protocols": _v_str_tuple(_check_enum_item(_TLS_PROTOCOLS)),
                "unassessed_ciphers": _v_str_tuple(_check_cipher_entry),
                "probe_complete": _v_bool,
                "cipher_scope": _v_enum(frozenset({"negotiated_only_not_exhaustive"})),
                "pfs_tls13_status": _v_enum(frozenset({"unassessed"})),
            },
            optional={},
        ),
    ),
}

_CERT_FAILURE_STATUS_VALUES: frozenset[str] = frozenset(
    {
        CertificateVerificationStatus.EXPIRED.value,
        CertificateVerificationStatus.NOT_YET_VALID.value,
        CertificateVerificationStatus.HOSTNAME_MISMATCH.value,
        CertificateVerificationStatus.UNTRUSTED_OR_INVALID_CHAIN.value,
        CertificateVerificationStatus.OTHER_VERIFICATION_FAILURE.value,
    }
)


_CERT_VERIFICATION_FAILURE_SCHEMA = EvidenceSchema(
    required={
        "certificate_status": _v_enum(_CERT_FAILURE_STATUS_VALUES),
        "certificate_details_available": _v_bool,
        "sni_used": _v_bool,
    },
    optional={
        "verify_code": _v_int(min_val=0, max_val=10_000),
    },
)
_CERT_VERIFIED_DETAILS_SCHEMA = EvidenceSchema(
    required={
        "certificate_status": _v_enum(frozenset({"valid"})),
        "certificate_details_available": _v_bool,
        "days_remaining": _v_int(min_val=-365_000, max_val=365_000),
        "not_after_utc": _v_iso_utc,
        "verified_chain_length": _v_int(min_val=1, max_val=64),
        "san_count": _v_int(min_val=0, max_val=1024),
    },
    optional={},
)
_EVIDENCE_SCHEMAS[("certificate", "certificate.expired")] = (
    _CERT_VERIFICATION_FAILURE_SCHEMA,
    _CERT_VERIFIED_DETAILS_SCHEMA,
)
_EVIDENCE_SCHEMAS[("certificate", "certificate.not_yet_valid")] = (
    _CERT_VERIFICATION_FAILURE_SCHEMA,
    _CERT_VERIFIED_DETAILS_SCHEMA,
)
for _cert_fail_rule in (
    "certificate.hostname_mismatch",
    "certificate.untrusted_chain",
    "certificate.verification_failed",
):
    _EVIDENCE_SCHEMAS[("certificate", _cert_fail_rule)] = (
        _CERT_VERIFICATION_FAILURE_SCHEMA,
    )
for _cert_detail_rule in (
    "certificate.expiring_critical",
    "certificate.expiring_soon",
    "certificate.missing_san",
):
    _EVIDENCE_SCHEMAS[("certificate", _cert_detail_rule)] = (
        _CERT_VERIFIED_DETAILS_SCHEMA,
    )

_COOKIE_FINDING_SCHEMA = EvidenceSchema(
    required={
        "header": _v_enum(frozenset({"Set-Cookie"})),
        "cookie_names": _v_str_tuple(_check_cookie_name),
        "cookie_count": _v_int(min_val=1, max_val=256),
        "has_high_sensitivity_cookie": _v_bool,
        "scheme": _v_enum(frozenset({"http", "https"})),
    },
    optional={
        "count_truncated": _v_true,
    },
)
for _cookie_rule in (
    "cookies.samesite_none_without_secure",
    "cookies.missing_secure",
    "cookies.missing_httponly",
    "cookies.missing_samesite",
    "cookies.prefix_policy_violation",
    "cookies.malformed_attribute",
):
    _EVIDENCE_SCHEMAS[("cookies", _cookie_rule)] = (_COOKIE_FINDING_SCHEMA,)
_EVIDENCE_SCHEMAS[("cookies", "cookies.obsolete_set_cookie2")] = (
    EvidenceSchema(
        required={
            "header": _v_enum(frozenset({"Set-Cookie2"})),
            "cookie_names": _v_str_tuple(_check_cookie_name),
            "cookie_count": _v_int(min_val=1, max_val=256),
            "has_high_sensitivity_cookie": _v_bool,
            "scheme": _v_enum(frozenset({"http", "https"})),
        },
        optional={
            "count_truncated": _v_true,
        },
    ),
)

_HTTPS_REDIRECT_SCHEMA = EvidenceSchema(
    required={
        "initial_scheme": _v_enum(frozenset({"http", "https"})),
        "final_scheme": _v_enum(frozenset({"http", "https"})),
        "final_origin": _v_safe_origin,
        "hop_count": _v_int(min_val=0, max_val=64),
        "status_codes": _v_str_tuple(_check_http_status_code, max_items=64),
        "termination": _v_enum(
            frozenset(
                {
                    "no_https_redirect",
                    "downgrade",
                    "loop",
                    "unapproved_target",
                    "excessive_redirects",
                    "malformed_location",
                }
            )
        ),
        "blocked_scheme": _v_enum(frozenset({"none", "http", "https", "other"})),
    },
    optional={},
)
for _redirect_rule in (
    "https_redirect.no_https_redirect",
    "https_redirect.downgrade",
    "https_redirect.redirect_loop",
    "https_redirect.unapproved_redirect_target",
    "https_redirect.excessive_redirects",
    "https_redirect.malformed_redirect",
):
    _EVIDENCE_SCHEMAS[("https_redirect", _redirect_rule)] = (_HTTPS_REDIRECT_SCHEMA,)

_MIXED_CONTENT_SCHEMA = EvidenceSchema(
    required={
        "page_scheme": _v_enum(frozenset({"https"})),
        "tag_names": _v_str_tuple(_check_enum_item(_MIXED_CONTENT_TAGS)),
        "resource_origins": _v_str_tuple(_check_mixed_origin),
        "occurrence_count": _v_int(min_val=1, max_val=10_000),
    },
    optional={
        "count_truncated": _v_true,
    },
)
for _mixed_rule in (
    "mixed_content.active_resource",
    "mixed_content.insecure_form_action",
    "mixed_content.passive_resource",
):
    _EVIDENCE_SCHEMAS[("mixed_content", _mixed_rule)] = (_MIXED_CONTENT_SCHEMA,)

_EVIDENCE_SCHEMAS[("exposed_paths", "exposed_paths.sensitive_file_exposed")] = (
    EvidenceSchema(
        required={
            "fixed_path": _v_enum(
                frozenset(
                    {"/.env", "/.git/HEAD", "/backup.zip", "/backup.sql", "/config.php.bak"}
                )
            ),
            "path_kind": _v_enum(
                frozenset(
                    {"dotenv", "git_head", "archive_backup", "sql_dump", "php_backup"}
                )
            ),
            "http_status": _v_int(min_val=200, max_val=200),
            "content_type": _v_media_type,
            "indicator_matched": _v_enum(
                frozenset(
                    {
                        "dotenv_assignment_syntax",
                        "git_head_ref_or_oid",
                        "zip_magic_bytes",
                        "sql_dump_markers",
                        "php_source_markers",
                    }
                )
            ),
            "content_retained": _v_false,
        },
        optional={},
    ),
)


def sanitize_controlled_text(
    value: str,
    *,
    field_name: str,
    max_len: int,
    allow_newlines: bool = False,
) -> str:
    """Validate bounded application-generated text without control chars or PEM blobs."""
    if not isinstance(value, str) or not value.strip():
        raise PersistenceValidationError(f"{field_name} must be a non-empty string.")
    if len(value) > max_len:
        raise PersistenceValidationError(
            f"{field_name} exceeds max length ({max_len})."
        )
    if "-----BEGIN" in value:
        raise PersistenceValidationError(f"{field_name} must not contain PEM material.")
    if allow_newlines:
        for ch in value:
            if ord(ch) < 32 and ch != "\n" or ord(ch) == 127:
                raise PersistenceValidationError(
                    f"{field_name} contains prohibited control characters."
                )
    elif _CONTROL_CHAR_RE.search(value):
        raise PersistenceValidationError(
            f"{field_name} contains prohibited control characters."
        )
    return value.strip()


def sanitize_persisted_origin(origin: str) -> str:
    """Validate and canonicalize an origin using ``target_safety.normalize_origin``."""
    try:
        return normalize_origin(origin)
    except TargetValidationError as exc:
        raise PersistenceValidationError(f"Invalid persisted origin: {exc}") from exc


def sanitize_persisted_path(path: str) -> str:
    """Validate a sanitized URL path with zero query strings, fragments, or control chars."""
    if not isinstance(path, str) or not path:
        raise PersistenceValidationError("target_path must be a non-empty string.")
    if len(path) > MAX_PATH_LEN:
        raise PersistenceValidationError("target_path exceeds max length.")
    if not path.startswith("/"):
        raise PersistenceValidationError("target_path must start with '/'.")
    if any(forbidden in path for forbidden in ("?", "#", "\\", "@")) or _CONTROL_CHAR_RE.search(path):
        raise PersistenceValidationError(
            "target_path must not contain query strings, fragments, '@', backslashes, or control characters."
        )
    return path


def sanitize_persisted_resource(resource: str) -> str:
    """Validate an affected_resource origin/URL without query/fragment/userinfo."""
    if not isinstance(resource, str) or not resource:
        raise PersistenceValidationError("affected_resource must be non-empty.")
    if any(forbidden in resource for forbidden in ("?", "#", "\\", "@")) or _CONTROL_CHAR_RE.search(resource):
        raise PersistenceValidationError(
            "affected_resource must not contain query strings, fragments, '@', backslashes, or control characters."
        )
    try:
        parsed = urlsplit(resource)
    except ValueError as exc:
        raise PersistenceValidationError("Malformed affected_resource URL.") from exc
    origin = sanitize_persisted_origin(
        f"{parsed.scheme}://{parsed.netloc}" if parsed.netloc else resource
    )
    if parsed.path and parsed.path != "/":
        return f"{origin}{sanitize_persisted_path(parsed.path)}"
    return origin


def _validate_against_schema(
    raw_evidence: Mapping[str, EvidenceValue],
    schema: EvidenceSchema,
) -> dict[str, str | int | bool | list[str]]:
    expected_keys = set(schema.required) | set(schema.optional)
    actual_keys = set(raw_evidence.keys())
    unknown = actual_keys - expected_keys
    missing = set(schema.required) - actual_keys
    if unknown:
        raise PersistenceValidationError(
            f"Unallowlisted evidence keys: {sorted(unknown)!r}."
        )
    if missing:
        raise PersistenceValidationError(
            f"Missing required evidence keys: {sorted(missing)!r}."
        )

    cleaned: dict[str, str | int | bool | list[str]] = {}
    for key, raw_val in raw_evidence.items():
        validator = schema.required.get(key) or schema.optional[key]
        validated = validator(raw_val)
        cleaned[key] = list(validated) if isinstance(validated, tuple) else validated
    return cleaned


def serialize_validated_evidence(
    *,
    check_id: str,
    rule_id: str,
    evidence: Mapping[str, EvidenceValue],
) -> str:
    """Validate finding evidence against per-(check_id, rule_id) allowlist schemas."""
    schemas = _EVIDENCE_SCHEMAS.get((check_id, rule_id))
    if not schemas:
        raise PersistenceValidationError(
            f"Unregistered (check_id, rule_id) pair for persistence: {(check_id, rule_id)!r}."
        )

    last_err: PersistenceValidationError | None = None
    for schema in schemas:
        try:
            normalized = _validate_against_schema(evidence, schema)
            encoded = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
            if len(encoded.encode("utf-8")) > MAX_JSON_PAYLOAD_BYTES:
                raise PersistenceValidationError("Evidence payload exceeds size limit.")
            return encoded
        except PersistenceValidationError as exc:
            last_err = exc
    assert last_err is not None
    raise last_err


def serialize_remediation(remediation: RemediationGuidance) -> str:
    """Validate and serialize RemediationGuidance into bounded JSON."""
    payload = {
        "summary": sanitize_controlled_text(
            remediation.summary, field_name="remediation.summary", max_len=MAX_SUMMARY_LEN
        ),
        "nginx": (
            sanitize_controlled_text(
                remediation.nginx,
                field_name="remediation.nginx",
                max_len=MAX_SUMMARY_LEN,
                allow_newlines=True,
            )
            if remediation.nginx is not None
            else None
        ),
        "apache": (
            sanitize_controlled_text(
                remediation.apache,
                field_name="remediation.apache",
                max_len=MAX_SUMMARY_LEN,
                allow_newlines=True,
            )
            if remediation.apache is not None
            else None
        ),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_JSON_PAYLOAD_BYTES:
        raise PersistenceValidationError("Remediation payload exceeds size limit.")
    return encoded


def validate_sanitized_finding(finding: FindingObservation) -> tuple[str, str, str]:
    """Validate a FindingObservation and return ``(affected_resource, evidence_json, remediation_json)``."""
    if not _IDENTIFIER_RE.fullmatch(finding.check_id) or not _IDENTIFIER_RE.fullmatch(
        finding.rule_id
    ):
        raise PersistenceValidationError("Invalid check_id or rule_id identifier.")
    if finding.is_vulnerability or finding.cvss_v4_vector is not None or finding.cvss_v4_score is not None:
        raise PersistenceValidationError(
            "v1 persistence rejects vulnerability observations and CVSS fields."
        )
    resource = sanitize_persisted_resource(finding.affected_resource)
    expected_fp = f"{finding.check_id}:{finding.rule_id}:{resource}"
    if finding.fingerprint_key != expected_fp:
        raise PersistenceValidationError(
            "Finding fingerprint_key must equal check_id:rule_id:affected_resource."
        )
    sanitize_controlled_text(finding.title, field_name="finding.title", max_len=MAX_TITLE_LEN)
    sanitize_controlled_text(
        finding.summary, field_name="finding.summary", max_len=MAX_SUMMARY_LEN
    )
    evidence_json = serialize_validated_evidence(
        check_id=finding.check_id, rule_id=finding.rule_id, evidence=finding.evidence
    )
    remediation_json = serialize_remediation(finding.remediation)
    return resource, evidence_json, remediation_json


def validate_check_result_for_persistence(result: CheckResult) -> tuple[str | None, str, str | None, str | None]:
    """Validate a CheckResult for safe persistence and return serialized metadata."""
    if not _IDENTIFIER_RE.fullmatch(result.check_id):
        raise PersistenceValidationError("Invalid CheckResult.check_id identifier.")
    target_origin = (
        sanitize_persisted_origin(result.target_origin)
        if result.target_origin is not None
        else None
    )
    controls_payload = {
        sanitize_controlled_text(str(key), field_name="control_name", max_len=64): ObservationStatus(val).value
        for key, val in result.assessed_controls.items()
    }
    assessed_json = json.dumps(controls_payload, sort_keys=True, separators=(",", ":"))
    if len(assessed_json.encode("utf-8")) > MAX_JSON_PAYLOAD_BYTES:
        raise PersistenceValidationError("assessed_controls payload exceeds size limit.")

    error_code = (
        sanitize_controlled_text(
            result.error_code, field_name="error_code", max_len=MAX_ERROR_CODE_LEN
        )
        if result.error_code is not None
        else None
    )
    if error_code is not None and not _IDENTIFIER_RE.fullmatch(error_code):
        raise PersistenceValidationError(f"Invalid sanitized error_code {error_code!r}.")

    error_message = (
        sanitize_controlled_text(
            result.error_message,
            field_name="error_message",
            max_len=MAX_ERROR_MESSAGE_LEN,
        )
        if result.error_message is not None
        else None
    )
    if error_message is not None and any(
        leak in error_message for leak in ("Traceback (most recent call last)", "http://", "https://")
    ):
        raise PersistenceValidationError(
            "error_message must be a static application message without URLs or tracebacks."
        )

    for finding in result.findings:
        if finding.check_id != result.check_id:
            raise PersistenceValidationError(
                "Finding check_id must match parent CheckResult.check_id."
            )
        validate_sanitized_finding(finding)

    return target_origin, assessed_json, error_code, error_message
