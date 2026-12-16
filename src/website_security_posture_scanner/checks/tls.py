"""Reusable TLS protocol and cipher posture check (FR-06).

Evaluates a :class:`~website_security_posture_scanner.safe_transport.TLSEndpointInspection`
produced by :func:`~website_security_posture_scanner.safe_transport.inspect_tls_endpoint`:
  - Deprecated protocol versions (``TLSv1.0``, ``TLSv1.1``) vs modern TLS
    (``TLSv1.2``, ``TLSv1.3``).
  - Negotiated cipher suite strength and TLS <= 1.2 forward secrecy (PFS).

Scope notes:
  - TLS 1.3 cipher-suite names identify record-protection AEAD/HKDF algorithms
    only, not key-exchange mode; TLS 1.3 forward secrecy is therefore marked
    ``unassessed`` under Python standard-library ``ssl``.
  - Cipher assessment evaluates negotiated ciphers only and does not claim
    exhaustive server cipher enumeration.
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import StrEnum
import re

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
    ProtocolSupportStatus,
    TLSEndpointInspection,
    TLSTransportErrorCategory,
    TransportConfig,
    inspect_tls_endpoint,
)

CHECK_ID = "tls"

_REQUIRED_PROTOCOLS: tuple[str, ...] = ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1.0")
_DEPRECATED_PROTOCOLS: frozenset[str] = frozenset({"TLSv1.0", "TLSv1.1"})
_MODERN_PROTOCOLS: frozenset[str] = frozenset({"TLSv1.2", "TLSv1.3"})
_BROKEN_CIPHER_TOKENS: frozenset[str] = frozenset(
    {
        "NULL",
        "EXP",
        "EXP40",
        "EXP56",
        "EXP1024",
        "EXPORT",
        "EXPORT40",
        "EXPORT56",
        "EXPORT1024",
        "ANON",
        "ADH",
        "AECDH",
        "RC4",
        "DES",
        "DES40",
        "CBC3",
        "3DES",
        "MD5",
    }
)
_PFS_PREFIXES: tuple[str, ...] = ("ECDHE-", "DHE-", "EECDH", "EDH")
_OPENSSL_TLS12_CIPHER_RE = re.compile(
    r"^(?:"
    r"(?:ECDHE|DHE|EECDH|EDH)-(?:(?:ECDSA|RSA|DSS|PSK)-)?|"
    r"(?:RSA-PSK|PSK|ADH|AECDH)-|"
    r"SRP-(?:(?:RSA|DSS)-)?|"
    r"EXP(?:1024|56|40)?-"
    r")?"
    r"(?:"
    r"(?:AES|ARIA)(?:128|256)-GCM-SHA(?:256|384)|"
    r"AES(?:128|256)-CCM8?|"
    r"CHACHA20-POLY1305|"
    r"(?:AES(?:128|256)|AES-(?:128|256)|CAMELLIA(?:128|256)|ARIA(?:128|256)|"
    r"SEED|IDEA|RC4(?:128|-128|-40)?|RC2|DES(?:-CBC3|-CBC)?|3DES|NULL)"
    r"(?:-CBC)?-(?:SHA384|SHA256|SHA|MD5)"
    r")$"
)
_KNOWN_STRONG_TLS13_CIPHERS: frozenset[str] = frozenset(
    {
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_CCM_SHA256",
    }
)
_STRONG_TLS12_CIPHER_RE = re.compile(
    r"^(?:ECDHE|DHE|EECDH|EDH)-(?:(?:ECDSA|RSA|DSS)-)?"
    r"(?:AES(?:128|256)-GCM-SHA(?:256|384)|AES(?:128|256)-CCM|"
    r"CHACHA20-POLY1305|ARIA(?:128|256)-GCM-SHA(?:256|384))$"
)


class _CipherAssessmentKind(StrEnum):
    STRONG = "strong"
    WEAK = "weak"
    UNASSESSED = "unassessed"

_TLS_REMEDIATION = RemediationGuidance(
    summary=(
        "Disable deprecated TLSv1.0 and TLSv1.1 protocols, allow only TLSv1.2 "
        "and TLSv1.3, and configure strong AEAD cipher suites with ephemeral "
        "(ECDHE/DHE) forward-secret key exchange."
    ),
    nginx=(
        "ssl_protocols TLSv1.2 TLSv1.3;\n"
        "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n"
        "ssl_prefer_server_ciphers off;"
    ),
    apache=(
        "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
        "SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"
    ),
)


def _make_tls_finding(
    *,
    rule_id: str,
    title: str,
    severity: Severity,
    affected_origin: str,
    summary: str,
    evidence: dict[str, str | int | bool | tuple[str, ...]],
) -> FindingObservation:
    """Construct an immutable TLS posture FindingObservation without CVSS scores."""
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
        remediation=_TLS_REMEDIATION,
        is_vulnerability=False,
        cvss_v4_vector=None,
        cvss_v4_score=None,
    )


def _assess_negotiated_cipher(
    protocol: str | None,
    cipher_name: str | None,
    cipher_bits: int | None,
) -> tuple[_CipherAssessmentKind, Severity, tuple[str, ...]]:
    """Classify one negotiated cipher suite as strong, weak, or unassessed."""
    if not cipher_name or not cipher_name.strip():
        return _CipherAssessmentKind.UNASSESSED, Severity.INFORMATIONAL, ()

    upper = cipher_name.strip().upper()
    reasons: list[str] = []
    severity = Severity.LOW

    if cipher_bits is not None and cipher_bits < 128:
        reasons.append("insufficient_cipher_bits")
        severity = Severity.HIGH

    if any(token in _BROKEN_CIPHER_TOKENS for token in re.split(r"[-_]+", upper) if token):
        reasons.append("broken_or_obsolete_cipher")
        severity = Severity.HIGH

    if protocol == "TLSv1.3":
        if reasons:
            return _CipherAssessmentKind.WEAK, severity, tuple(reasons)
        if upper in _KNOWN_STRONG_TLS13_CIPHERS:
            return _CipherAssessmentKind.STRONG, Severity.INFORMATIONAL, ()
        return _CipherAssessmentKind.UNASSESSED, Severity.INFORMATIONAL, ()

    if protocol is None or not _OPENSSL_TLS12_CIPHER_RE.match(upper):
        if reasons:
            return _CipherAssessmentKind.WEAK, severity, tuple(reasons)
        return _CipherAssessmentKind.UNASSESSED, Severity.INFORMATIONAL, ()

    if not upper.startswith(_PFS_PREFIXES):
        reasons.append("non_pfs_key_exchange")
        if severity != Severity.HIGH:
            severity = Severity.MEDIUM
    if upper.endswith("-SHA") and not any(
        aead in upper for aead in ("GCM", "CCM", "POLY1305")
    ):
        reasons.append("legacy_cbc_sha1_cipher")
        if severity != Severity.HIGH:
            severity = Severity.MEDIUM

    if reasons:
        return _CipherAssessmentKind.WEAK, severity, tuple(reasons)

    if _STRONG_TLS12_CIPHER_RE.match(upper):
        return _CipherAssessmentKind.STRONG, Severity.INFORMATIONAL, ()

    return _CipherAssessmentKind.UNASSESSED, Severity.INFORMATIONAL, ()


def evaluate_tls_posture(inspection: TLSEndpointInspection) -> CheckResult:
    """Purely evaluate TLS protocol and cipher posture from a TLSEndpointInspection."""
    affected_origin = inspection.target_origin

    if (
        inspection.scheme == "http"
        or inspection.primary_status == PrimaryHandshakeStatus.NOT_APPLICABLE
    ):
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.PASSED,
            target_origin=affected_origin,
            assessed_controls={
                "tls_protocols": ObservationStatus.NOT_APPLICABLE,
                "tls_ciphers": ObservationStatus.NOT_APPLICABLE,
            },
            is_complete=True,
            findings=(),
        )

    if inspection.error_category in (
        TLSTransportErrorCategory.TARGET_VALIDATION_ERROR,
        TLSTransportErrorCategory.DNS_VALIDATION_ERROR,
        TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR,
        TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
        TLSTransportErrorCategory.TIMEOUT_ERROR,
        TLSTransportErrorCategory.CONNECTION_ERROR,
    ):
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=affected_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code=inspection.error_category.value,
            error_message=inspection.error_message,
        )

    if (
        inspection.certificate_status
        not in (
            CertificateVerificationStatus.VALID,
            CertificateVerificationStatus.UNAVAILABLE,
        )
        or inspection.primary_status
        == PrimaryHandshakeStatus.CERTIFICATE_VERIFICATION_FAILED
    ):
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=affected_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="tls_certificate_unverified",
            error_message=(
                "TLS protocol and cipher assessment could not complete because "
                "peer certificate verification failed."
            ),
        )

    origin_label = affected_origin or "unknown"
    probes_by_name = {probe.protocol: probe for probe in inspection.protocol_probes}

    supported_protocols = tuple(
        probe.protocol
        for probe in inspection.protocol_probes
        if probe.status == ProtocolSupportStatus.SUPPORTED
    )
    deprecated_supported = tuple(
        proto for proto in supported_protocols if proto in _DEPRECATED_PROTOCOLS
    )
    modern_supported = tuple(
        proto for proto in supported_protocols if proto in _MODERN_PROTOCOLS
    )
    inconclusive_protocols = tuple(
        proto
        for proto in _REQUIRED_PROTOCOLS
        if proto not in probes_by_name
        or probes_by_name[proto].status == ProtocolSupportStatus.INCONCLUSIVE
    )
    has_incomplete_coverage = bool(inconclusive_protocols) or not inspection.is_complete

    findings: list[FindingObservation] = []
    protocol_weak = False
    cipher_weak = False

    if deprecated_supported:
        protocol_weak = True
        severity = (
            Severity.HIGH if "TLSv1.0" in deprecated_supported else Severity.MEDIUM
        )
        findings.append(
            _make_tls_finding(
                rule_id="tls.protocol.deprecated_version_supported",
                title="Deprecated TLS protocol version supported",
                severity=severity,
                affected_origin=origin_label,
                summary=(
                    "The server accepted deprecated TLS protocol version(s): "
                    f"{', '.join(deprecated_supported)}."
                ),
                evidence={
                    "supported_protocols": supported_protocols,
                    "deprecated_protocols": deprecated_supported,
                    "inconclusive_protocols": inconclusive_protocols,
                    "probe_complete": not has_incomplete_coverage,
                    "pfs_tls13_status": "unassessed",
                },
            )
        )
    elif not modern_supported and not inconclusive_protocols:
        protocol_weak = True
        findings.append(
            _make_tls_finding(
                rule_id="tls.protocol.no_modern_tls_supported",
                title="No modern TLS protocol version supported",
                severity=Severity.HIGH,
                affected_origin=origin_label,
                summary="Neither TLSv1.2 nor TLSv1.3 was supported by the endpoint.",
                evidence={
                    "supported_protocols": supported_protocols,
                    "inconclusive_protocols": inconclusive_protocols,
                    "probe_complete": not has_incomplete_coverage,
                    "pfs_tls13_status": "unassessed",
                },
            )
        )

    cipher_candidates: list[tuple[str | None, str | None, int | None]] = []
    if inspection.primary_status == PrimaryHandshakeStatus.SUCCEEDED:
        cipher_candidates.append(
            (
                inspection.negotiated_protocol,
                inspection.negotiated_cipher,
                inspection.negotiated_cipher_bits,
            )
        )
    elif inspection.negotiated_cipher is not None:
        cipher_candidates.append(
            (
                inspection.negotiated_protocol,
                inspection.negotiated_cipher,
                inspection.negotiated_cipher_bits,
            )
        )
    for probe in inspection.protocol_probes:
        if probe.status == ProtocolSupportStatus.SUPPORTED:
            cipher_candidates.append(
                (probe.protocol, probe.negotiated_cipher, probe.cipher_bits)
            )

    weak_cipher_entries: list[str] = []
    weak_cipher_reasons: list[str] = []
    unassessed_cipher_entries: list[str] = []
    cipher_severity = Severity.LOW
    for proto, cipher_name, cipher_bits in cipher_candidates:
        kind, sev, reasons = _assess_negotiated_cipher(
            proto, cipher_name, cipher_bits
        )
        if kind == _CipherAssessmentKind.WEAK and cipher_name is not None:
            label = f"{proto or 'unknown'}:{cipher_name}"
            if label not in weak_cipher_entries:
                weak_cipher_entries.append(label)
            for reason in reasons:
                if reason not in weak_cipher_reasons:
                    weak_cipher_reasons.append(reason)
            if sev == Severity.HIGH:
                cipher_severity = Severity.HIGH
            elif sev == Severity.MEDIUM and cipher_severity != Severity.HIGH:
                cipher_severity = Severity.MEDIUM
        elif kind == _CipherAssessmentKind.UNASSESSED:
            label = f"{proto or 'unknown'}:{cipher_name or 'unknown'}"
            if label not in unassessed_cipher_entries:
                unassessed_cipher_entries.append(label)

    has_unassessed_ciphers = bool(unassessed_cipher_entries) or not cipher_candidates

    if weak_cipher_entries:
        cipher_weak = True
        findings.append(
            _make_tls_finding(
                rule_id="tls.cipher.weak_or_non_pfs",
                title="Weak or non-forward-secret TLS cipher negotiated",
                severity=cipher_severity,
                affected_origin=origin_label,
                summary=(
                    "The server negotiated weak or non-forward-secret TLS cipher "
                    "suite(s) during handshake probing."
                ),
                evidence={
                    "weak_ciphers": tuple(weak_cipher_entries),
                    "weak_reasons": tuple(weak_cipher_reasons),
                    "inconclusive_protocols": inconclusive_protocols,
                    "unassessed_ciphers": tuple(unassessed_cipher_entries),
                    "probe_complete": not has_incomplete_coverage,
                    "cipher_scope": "negotiated_only_not_exhaustive",
                    "pfs_tls13_status": "unassessed",
                },
            )
        )

    if findings:
        assessed: dict[str, ObservationStatus] = {}
        if protocol_weak:
            assessed["tls_protocols"] = ObservationStatus.WEAK
        elif not has_incomplete_coverage:
            assessed["tls_protocols"] = ObservationStatus.PASS

        if cipher_weak:
            assessed["tls_ciphers"] = ObservationStatus.WEAK
        elif not has_incomplete_coverage and not has_unassessed_ciphers:
            assessed["tls_ciphers"] = ObservationStatus.PASS

        if has_incomplete_coverage or has_unassessed_ciphers:
            return CheckResult(
                check_id=CHECK_ID,
                status=CheckStatus.FINDING,
                target_origin=affected_origin,
                assessed_controls=assessed,
                is_complete=False,
                findings=tuple(findings),
                error_code="tls_probe_partial",
                error_message=(
                    "One or more TLS probes or negotiated cipher assessments were "
                    "inconclusive; confirmed findings are reported, but full "
                    "protocol/cipher coverage was not achieved."
                ),
            )

        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.FINDING,
            target_origin=affected_origin,
            assessed_controls=assessed,
            is_complete=True,
            findings=tuple(findings),
        )

    if has_incomplete_coverage or not modern_supported:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=affected_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="tls_probe_inconclusive",
            error_message=(
                "TLS protocol and cipher probes were inconclusive; complete coverage "
                "could not be verified."
            ),
        )

    if has_unassessed_ciphers:
        return CheckResult(
            check_id=CHECK_ID,
            status=CheckStatus.ERROR,
            target_origin=affected_origin,
            assessed_controls={},
            is_complete=False,
            findings=(),
            error_code="tls_cipher_unassessed",
            error_message=(
                "One or more negotiated TLS cipher suites could not be verified as "
                "strong; cipher posture remains unassessed."
            ),
        )

    return CheckResult(
        check_id=CHECK_ID,
        status=CheckStatus.PASSED,
        target_origin=affected_origin,
        assessed_controls={
            "tls_protocols": ObservationStatus.PASS,
            "tls_ciphers": ObservationStatus.PASS,
        },
        is_complete=True,
        findings=(),
    )


def check_tls_posture(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> CheckResult:
    """Safely probe an endpoint over pinned-IP TLS and evaluate TLS posture."""
    inspection = inspect_tls_endpoint(
        raw_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
        config=config,
    )
    return evaluate_tls_posture(inspection)
