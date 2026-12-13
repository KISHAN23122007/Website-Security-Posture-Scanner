"""Reusable TLS certificate posture check (FR-07).

Evaluates a :class:`~website_security_posture_scanner.safe_transport.TLSEndpointInspection`
produced by :func:`~website_security_posture_scanner.safe_transport.inspect_tls_endpoint`:
  - Strict verification failures (expired, not-yet-valid, hostname mismatch,
    untrusted or invalid chain).
  - Verified certificate expiration window (``>30d`` pass, ``8-30d`` low,
    ``1-7d`` medium, ``<=0d`` high) and Subject Alternative Name presence.

Scope notes:
  - Uses Python standard-library ``ssl`` only. When strict ``CERT_REQUIRED``
    verification fails, leaf X.509 attributes (expiry dates, SANs, chain
    length) are unavailable and never invented.
  - Key size, signature hash algorithm, and OCSP/CRL revocation are outside
    standard-library ``ssl.getpeercert()`` visibility.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime

from website_security_posture_scanner.checks.models import (
    CheckResult,
    CheckStatus,
    FindingObservation,
    ObservationStatus,
    RemediationGuidance,
    Severity,
)
from website_security_posture_scanner.safe_transport import (
    CertificateVerificationStatus,
    PrimaryHandshakeStatus,
    TLSEndpointInspection,
    TLSTransportErrorCategory,
    TransportConfig,
    inspect_tls_endpoint,
)

CHECK_ID = "certificate"
CERT_EXPIRY_CRITICAL_DAYS = 7
CERT_EXPIRY_SOON_DAYS = 30

_CERT_REMEDIATION = RemediationGuidance(
    summary=(
        "Install a valid, non-expired X.509 certificate issued by a trusted CA "
        "with matching Subject Alternative Names (SANs) and automated renewal."
    ),
    nginx=(
        "ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;\n"
        "ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;"
    ),
    apache=(
        "SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\n"
        "SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem"
    ),
)

_VERIFICATION_FAILURE_SPECS: dict[
    CertificateVerificationStatus, tuple[str, str, str]
] = {
    CertificateVerificationStatus.EXPIRED: (
        "certificate.expired",
        "Expired TLS certificate",
        "The endpoint presented an expired TLS certificate.",
    ),
    CertificateVerificationStatus.NOT_YET_VALID: (
        "certificate.not_yet_valid",
        "Not-yet-valid TLS certificate",
        "The endpoint presented a TLS certificate whose validity period has not started.",
    ),
    CertificateVerificationStatus.HOSTNAME_MISMATCH: (
        "certificate.hostname_mismatch",
        "TLS certificate hostname mismatch",
        "The endpoint certificate did not match the target hostname.",
    ),
    CertificateVerificationStatus.UNTRUSTED_OR_INVALID_CHAIN: (
        "certificate.untrusted_chain",
        "Untrusted or invalid TLS certificate chain",
        "The endpoint certificate could not be verified against a trusted CA chain.",
    ),
    CertificateVerificationStatus.OTHER_VERIFICATION_FAILURE: (
        "certificate.verification_failed",
        "TLS certificate verification failed",
        "Strict TLS certificate verification failed for the endpoint.",
    ),
}


def _make_cert_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    affected_origin: str,
    summary: str,
    evidence: dict[str, str | int | bool | tuple[str, ...]],
) -> FindingObservation:
    """Construct an immutable certificate posture FindingObservation without CVSS."""
    return FindingObservation(
        check_id=CHECK_ID,
        rule_id=rule_id,
        fingerprint_key=f"{CHECK_ID}:{rule_id}:{affected_origin}",
        title=title,
        severity=severity,
        condition=ObservationStatus.WEAK,
        affected_resource=affected_origin,
        summary=summary,
        evidence=evidence,
        remediation=_CERT_REMEDIATION,
        is_vulnerability=False,
        cvss_v4_vector=None,
        cvss_v4_score=None,
    )


def evaluate_certificate(
    inspection: TLSEndpointInspection,
    *,
    now: datetime | None = None,
) -> CheckResult:
    """Purely evaluate TLS certificate posture from a TLSEndpointInspection."""
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be a timezone-aware datetime.")

    affected_origin = inspection.target_origin

    if (
        inspection.scheme == "http"
        or inspection.primary_status == PrimaryHandshakeStatus.NOT_APPLICABLE
    ):
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=affected_origin,
            assessed_controls={"certificate": ObservationStatus.NOT_APPLICABLE},
            is_complete=True,
            findings=(),
        )

    if (
        inspection.error_category != TLSTransportErrorCategory.NONE
        and inspection.certificate_status == CertificateVerificationStatus.UNAVAILABLE
    ) or inspection.certificate_status == CertificateVerificationStatus.UNAVAILABLE:
        err_code = (
            inspection.error_category.value
            if inspection.error_category != TLSTransportErrorCategory.NONE
            else "tls_handshake_error"
        )
        err_msg = (
            inspection.error_message
            or "Certificate posture could not be verified due to a TLS transport failure."
        )
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=affected_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code=err_code,
            error_message=err_msg,
        )

    origin_label = affected_origin or "unknown"

    if inspection.certificate_status != CertificateVerificationStatus.VALID:
        rule_id, title, summary = _VERIFICATION_FAILURE_SPECS.get(
            inspection.certificate_status,
            _VERIFICATION_FAILURE_SPECS[
                CertificateVerificationStatus.OTHER_VERIFICATION_FAILURE
            ],
        )
        evidence: dict[str, str | int | bool | tuple[str, ...]] = {
            "certificate_status": inspection.certificate_status.value,
            "certificate_details_available": False,
            "sni_used": inspection.sni_hostname is not None,
        }
        if inspection.certificate_verify_code is not None:
            evidence["verify_code"] = inspection.certificate_verify_code

        finding = _make_cert_finding(
            rule_id=rule_id,
            title=title,
            severity=Severity.HIGH,
            affected_origin=origin_label,
            summary=summary,
            evidence=evidence,
        )
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=affected_origin,
            assessed_controls={"certificate": ObservationStatus.WEAK},
            is_complete=True,
            findings=(finding,),
        )

    cert = inspection.certificate
    if cert is None:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=affected_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="certificate_details_unavailable",
            error_message="Verified peer certificate details were unavailable.",
        )

    reference_time = datetime.now(UTC) if now is None else now.astimezone(UTC)
    now_epoch = int(reference_time.timestamp())
    seconds_remaining = cert.not_after_epoch - now_epoch
    days_remaining = seconds_remaining // 86_400
    not_after_utc = datetime.fromtimestamp(cert.not_after_epoch, tz=UTC).isoformat()

    base_evidence: dict[str, str | int | bool | tuple[str, ...]] = {
        "certificate_status": CertificateVerificationStatus.VALID.value,
        "certificate_details_available": True,
        "days_remaining": days_remaining,
        "not_after_utc": not_after_utc,
        "verified_chain_length": cert.verified_chain_length,
        "san_count": len(cert.subject_alt_names),
    }

    findings: list[FindingObservation] = []

    if cert.not_before_epoch > now_epoch:
        findings.append(
            _make_cert_finding(
                rule_id="certificate.not_yet_valid",
                title="Not-yet-valid TLS certificate",
                severity=Severity.HIGH,
                affected_origin=origin_label,
                summary="The endpoint certificate validity start time is in the future.",
                evidence=base_evidence,
            )
        )
    elif seconds_remaining <= 0:
        findings.append(
            _make_cert_finding(
                rule_id="certificate.expired",
                title="Expired TLS certificate",
                severity=Severity.HIGH,
                affected_origin=origin_label,
                summary="The endpoint TLS certificate has expired.",
                evidence=base_evidence,
            )
        )
    elif seconds_remaining <= CERT_EXPIRY_CRITICAL_DAYS * 86_400:
        findings.append(
            _make_cert_finding(
                rule_id="certificate.expiring_critical",
                title="TLS certificate expires within 7 days",
                severity=Severity.MEDIUM,
                affected_origin=origin_label,
                summary=(
                    f"The endpoint TLS certificate expires in {days_remaining} day(s), "
                    f"within the {CERT_EXPIRY_CRITICAL_DAYS}-day critical renewal window."
                ),
                evidence=base_evidence,
            )
        )
    elif seconds_remaining <= CERT_EXPIRY_SOON_DAYS * 86_400:
        findings.append(
            _make_cert_finding(
                rule_id="certificate.expiring_soon",
                title="TLS certificate expires within 30 days",
                severity=Severity.LOW,
                affected_origin=origin_label,
                summary=(
                    f"The endpoint TLS certificate expires in {days_remaining} day(s), "
                    f"within the {CERT_EXPIRY_SOON_DAYS}-day renewal warning window."
                ),
                evidence=base_evidence,
            )
        )

    if not cert.subject_alt_names:
        findings.append(
            _make_cert_finding(
                rule_id="certificate.missing_san",
                title="TLS certificate lacks Subject Alternative Names",
                severity=Severity.MEDIUM,
                affected_origin=origin_label,
                summary=(
                    "The verified TLS certificate did not advertise any Subject "
                    "Alternative Name (SAN) entries."
                ),
                evidence=base_evidence,
            )
        )

    if findings:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=affected_origin,
            assessed_controls={"certificate": ObservationStatus.WEAK},
            is_complete=True,
            findings=tuple(findings),
        )

    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.PASSED,
        target_origin=affected_origin,
        assessed_controls={"certificate": ObservationStatus.PASS},
        is_complete=True,
        findings=(),
    )


def check_certificate(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Safely inspect an endpoint over pinned-IP TLS and evaluate its certificate."""
    inspection = inspect_tls_endpoint(
        raw_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
        config=config,
    )
    return evaluate_certificate(inspection)
