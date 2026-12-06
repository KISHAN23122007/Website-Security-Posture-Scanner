"""Shared immutable result models for passive and active posture checks."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Any

EvidenceScalar = str | int | bool
EvidenceValue = EvidenceScalar | tuple[str, ...]


class Severity(StrEnum):
    """Project-aligned finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class CheckStatus(StrEnum):
    """Canonical project check execution statuses."""

    PASSED = "passed"
    FINDING = "finding"
    ERROR = "error"
    SKIPPED = "skipped"


class ObservationStatus(StrEnum):
    """Control-level evaluation outcome for individual assessed items."""

    PASS = "pass"
    MISSING = "missing"
    WEAK = "weak"
    MALFORMED = "malformed"
    NOT_APPLICABLE = "not_applicable"


def _freeze_evidence_value(value: Any) -> EvidenceValue:
    """Validate and freeze evidence values into immutable scalars or str tuples."""
    if isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, Iterable) and not isinstance(value, (bytes, bytearray, Mapping)):
        items = tuple(str(item) for item in value)
        return items
    raise TypeError(f"Unsupported evidence value type: {type(value).__name__}.")


def _freeze_evidence_mapping(
    raw: Mapping[str, Any],
) -> Mapping[str, EvidenceValue]:
    """Return a deeply immutable MappingProxyType copy of evidence."""
    frozen = {str(key): _freeze_evidence_value(val) for key, val in raw.items()}
    return MappingProxyType(frozen)


def _freeze_controls_mapping(
    raw: Mapping[str, ObservationStatus],
) -> Mapping[str, ObservationStatus]:
    """Return an immutable MappingProxyType copy of assessed control statuses."""
    frozen = {str(key): ObservationStatus(val) for key, val in raw.items()}
    return MappingProxyType(frozen)


@dataclass(frozen=True, slots=True)
class RemediationGuidance:
    """Actionable remediation summary and server configuration examples."""

    summary: str
    nginx: str | None = None
    apache: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        """Serialize guidance into plain JSON-compatible primitives."""
        return {
            "summary": self.summary,
            "nginx": self.nginx,
            "apache": self.apache,
        }


@dataclass(frozen=True, slots=True)
class FindingObservation:
    """Immutable finding observation emitted by a check module.

    Note:
        Ordinary configuration posture observations must keep
        ``is_vulnerability=False`` and leave ``cvss_v4_vector`` and
        ``cvss_v4_score`` as ``None``.
    """

    check_id: str
    rule_id: str
    fingerprint_key: str
    title: str
    severity: Severity
    condition: ObservationStatus
    affected_resource: str
    summary: str
    evidence: Mapping[str, EvidenceValue]
    remediation: RemediationGuidance
    is_vulnerability: bool = False
    cvss_v4_vector: str | None = None
    cvss_v4_score: float | None = None

    def __post_init__(self) -> None:
        if type(self.is_vulnerability) is not bool:
            raise TypeError("is_vulnerability must be a bool.")
        if self.is_vulnerability:
            raise ValueError(
                "Genuine vulnerability observations with CVSS v4.0 scores are not enabled in v1."
            )
        if self.cvss_v4_vector is not None or self.cvss_v4_score is not None:
            raise ValueError(
                "Non-vulnerability posture observations must leave cvss_v4_vector and cvss_v4_score as None."
            )
        object.__setattr__(self, "evidence", _freeze_evidence_mapping(self.evidence))

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding observation into plain JSON-compatible primitives."""
        serialized_evidence: dict[str, Any] = {
            key: list(val) if isinstance(val, tuple) else val
            for key, val in self.evidence.items()
        }
        return {
            "check_id": self.check_id,
            "rule_id": self.rule_id,
            "fingerprint_key": self.fingerprint_key,
            "title": self.title,
            "severity": str(self.severity),
            "condition": str(self.condition),
            "affected_resource": self.affected_resource,
            "summary": self.summary,
            "evidence": serialized_evidence,
            "remediation": self.remediation.to_dict(),
            "is_vulnerability": self.is_vulnerability,
            "cvss_v4_vector": self.cvss_v4_vector,
            "cvss_v4_score": self.cvss_v4_score,
        }


@dataclass(frozen=True, slots=True)
class CheckResult:
    """Immutable outcome produced by a single check module execution."""

    check_id: str
    status: CheckStatus
    target_origin: str | None
    assessed_controls: Mapping[str, ObservationStatus]
    is_complete: bool
    findings: tuple[FindingObservation, ...] = ()
    error_code: str | None = None
    error_message: str | None = None

    def __post_init__(self) -> None:
        if type(self.is_complete) is not bool:
            raise TypeError("is_complete must be a bool.")
        if self.status in (CheckStatus.ERROR, CheckStatus.SKIPPED) and self.is_complete:
            raise ValueError("ERROR and SKIPPED check results must have is_complete=False.")
        if self.error_code is not None and self.is_complete:
            raise ValueError("Check results with an error_code must have is_complete=False.")
        if self.status == CheckStatus.PASSED:
            if not self.is_complete:
                raise ValueError("PASSED check results must have is_complete=True.")
            if self.error_code is not None or self.error_message is not None:
                raise ValueError("PASSED check results must not carry error_code or error_message.")
        object.__setattr__(
            self,
            "assessed_controls",
            _freeze_controls_mapping(self.assessed_controls),
        )
        object.__setattr__(self, "findings", tuple(self.findings))

    def to_dict(self) -> dict[str, Any]:
        """Serialize check result into plain JSON-compatible primitives."""
        return {
            "check_id": self.check_id,
            "status": str(self.status),
            "target_origin": self.target_origin,
            "assessed_controls": {
                key: str(val) for key, val in self.assessed_controls.items()
            },
            "is_complete": self.is_complete,
            "findings": [finding.to_dict() for finding in self.findings],
            "error_code": self.error_code,
            "error_message": self.error_message,
        }
