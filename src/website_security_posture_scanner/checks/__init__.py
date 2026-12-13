"""Reusable security posture check modules."""

from dataclasses import dataclass

from website_security_posture_scanner.checks.certificate import (
    CERT_EXPIRY_CRITICAL_DAYS,
    CERT_EXPIRY_SOON_DAYS,
    CHECK_ID as CERTIFICATE_CHECK_ID,
    check_certificate,
    evaluate_certificate,
)
from website_security_posture_scanner.checks.cookies import (
    CHECK_ID as COOKIES_CHECK_ID,
    check_cookies,
    evaluate_cookies,
)
from website_security_posture_scanner.checks.exposed_paths import (
    CHECK_ID as EXPOSED_PATHS_CHECK_ID,
    check_exposed_paths,
    evaluate_exposed_path_probe,
)
from website_security_posture_scanner.checks.https_redirect import (
    CHECK_ID as HTTPS_REDIRECT_CHECK_ID,
    check_https_redirect,
    evaluate_https_redirect,
)
from website_security_posture_scanner.checks.mixed_content import (
    CHECK_ID as MIXED_CONTENT_CHECK_ID,
    check_mixed_content,
    evaluate_mixed_content,
)
from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.checks.security_headers import (
    CHECK_ID as SECURITY_HEADERS_CHECK_ID,
    HSTS_MIN_MAX_AGE_SECONDS,
    check_security_headers,
    evaluate_security_headers,
)
from website_security_posture_scanner.checks.tls import (
    CHECK_ID as TLS_CHECK_ID,
    check_tls_posture,
    evaluate_tls_posture,
)


@dataclass(frozen=True, slots=True)
class CheckCatalogSpec:
    """Authoritative metadata for one registered posture check module."""

    check_id: str
    title: str


REGISTERED_CHECK_SPECS: tuple[CheckCatalogSpec, ...] = (
    CheckCatalogSpec(
        check_id=SECURITY_HEADERS_CHECK_ID,
        title="HTTP Security Headers",
    ),
    CheckCatalogSpec(
        check_id=TLS_CHECK_ID,
        title="TLS Protocols and Ciphers",
    ),
    CheckCatalogSpec(
        check_id=CERTIFICATE_CHECK_ID,
        title="TLS Certificate Validation and Expiry",
    ),
    CheckCatalogSpec(
        check_id=COOKIES_CHECK_ID,
        title="Cookie Security Flags",
    ),
    CheckCatalogSpec(
        check_id=HTTPS_REDIRECT_CHECK_ID,
        title="HTTP-to-HTTPS Redirect Posture",
    ),
    CheckCatalogSpec(
        check_id=MIXED_CONTENT_CHECK_ID,
        title="Landing-Page Mixed Content",
    ),
    CheckCatalogSpec(
        check_id=EXPOSED_PATHS_CHECK_ID,
        title="Exposed Sensitive Files and Backups",
    ),
)

__all__ = [
    "CERTIFICATE_CHECK_ID",
    "CERT_EXPIRY_CRITICAL_DAYS",
    "CERT_EXPIRY_SOON_DAYS",
    "COOKIES_CHECK_ID",
    "CheckCatalogSpec",
    "CheckResult",
    "CheckStatus",
    "EXPOSED_PATHS_CHECK_ID",
    "FindingObservation",
    "HSTS_MIN_MAX_AGE_SECONDS",
    "HTTPS_REDIRECT_CHECK_ID",
    "MIXED_CONTENT_CHECK_ID",
    "ObservationStatus",
    "REGISTERED_CHECK_SPECS",
    "RemediationGuidance",
    "SECURITY_HEADERS_CHECK_ID",
    "Severity",
    "TLS_CHECK_ID",
    "check_certificate",
    "check_cookies",
    "check_exposed_paths",
    "check_https_redirect",
    "check_mixed_content",
    "check_security_headers",
    "check_tls_posture",
    "evaluate_certificate",
    "evaluate_cookies",
    "evaluate_exposed_path_probe",
    "evaluate_https_redirect",
    "evaluate_mixed_content",
    "evaluate_security_headers",
    "evaluate_tls_posture",
]
