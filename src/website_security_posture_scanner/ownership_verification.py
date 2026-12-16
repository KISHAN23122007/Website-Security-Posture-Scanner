"""FR-02 external website ownership verification service (DNS TXT and HTTP file token)."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import math
import pathlib
import re
import secrets
import socket
import struct
import time
from urllib.parse import urlsplit

import httpx

from website_security_posture_scanner.safe_transport import (
    DNSValidationError,
    RedirectValidationError,
    ResponseSizeLimitError,
    SafeResponse,
    SafeTransportError,
    TransportConfig,
    safe_request,
)
from website_security_posture_scanner.storage.models import CHALLENGE_METHODS
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    InvalidStateTransitionError,
    OwnershipChallengeRepository,
    OwnershipChallengeView,
    SiteRepository,
    SiteView,
    compute_ownership_token_hash,
)
from website_security_posture_scanner.target_safety import TargetValidationError, normalize_origin

DNS_TXT_RECORD_PREFIX = "_wsps-verification"
FILE_TOKEN_WELL_KNOWN_PATH = "/.well-known/wsps-verification.txt"
TOKEN_PREFIX = "wsps-verify-"

# Transitional compatibility: challenges issued before the project rename store the
# previous DNS/file locations (immutable once issued) and tokens with the previous
# prefix. They remain verifiable. New challenges always use the identifiers above.
LEGACY_DNS_TXT_RECORD_PREFIX = "_cehpoint-verification"
LEGACY_FILE_TOKEN_WELL_KNOWN_PATH = "/.well-known/cehpoint-verification.txt"
LEGACY_TOKEN_PREFIX = "cehpoint-verify-"

DEFAULT_CHALLENGE_TTL_SECONDS = 900
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_MAX_CHALLENGES_PER_WINDOW = 10
DEFAULT_WINDOW_SECONDS = 3600

DEFAULT_DNS_PORT = 53
DEFAULT_DNS_TIMEOUT_SECONDS = 3.0
DEFAULT_DNS_MAX_UDP_BYTES = 4096
DEFAULT_DNS_MAX_TCP_BYTES = 65535
DEFAULT_DNS_MAX_TXT_RECORDS = 64
DEFAULT_DNS_MAX_TXT_CHARS = 1024

DEFAULT_HTTP_MAX_RAW_BYTES = 8192
DEFAULT_HTTP_MAX_DECODED_BYTES = 8192
DEFAULT_HTTP_MAX_CANDIDATE_LINES = 64

_DNS_QNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
_DNS_TYPE_TXT = 16
_DNS_TYPE_CNAME = 5
_DNS_CLASS_IN = 1
_DNS_RCODE_NXDOMAIN = 3
_DNS_MAX_POINTER_JUMPS = 32


class OwnershipVerificationError(Exception):
    """Base error raised for FR-02 ownership verification configuration failures."""


class DNSLookupError(OwnershipVerificationError):
    """Sanitized DNS TXT lookup failure mapped strictly to static error codes."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code


@dataclass(frozen=True, slots=True)
class ChallengeIssuance:
    """One-time challenge issuance payload returning raw token outside storage views."""

    challenge: OwnershipChallengeView
    raw_token: str

    def __repr__(self) -> str:
        return f"ChallengeIssuance(challenge={self.challenge!r}, raw_token='<redacted>')"


@dataclass(frozen=True, slots=True)
class VerificationAttemptOutcome:
    """Sanitized result returned after executing one ownership verification attempt."""

    challenge: OwnershipChallengeView
    site: SiteView
    verified: bool
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class ProbeOutcome:
    """Candidate tokens or sanitized error code produced by a non-DB network probe."""

    candidate_tokens: tuple[str, ...] = ()
    error_code: str | None = None


@dataclass(frozen=True, slots=True)
class DNSResolverConfig:
    """Bounded configuration for the stdlib RFC 1035 DNS TXT verifier client."""

    nameservers: tuple[tuple[str, int], ...] | None = None
    timeout_seconds: float = DEFAULT_DNS_TIMEOUT_SECONDS
    max_udp_bytes: int = DEFAULT_DNS_MAX_UDP_BYTES
    max_tcp_bytes: int = DEFAULT_DNS_MAX_TCP_BYTES
    max_records: int = DEFAULT_DNS_MAX_TXT_RECORDS
    max_record_chars: int = DEFAULT_DNS_MAX_TXT_CHARS

    def __post_init__(self) -> None:
        if (
            isinstance(self.timeout_seconds, bool)
            or not isinstance(self.timeout_seconds, (int, float))
            or math.isnan(self.timeout_seconds)
            or math.isinf(self.timeout_seconds)
            or self.timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a finite number greater than zero.")
        if (
            isinstance(self.max_udp_bytes, bool)
            or not isinstance(self.max_udp_bytes, int)
            or not 512 <= self.max_udp_bytes <= 65535
        ):
            raise ValueError("max_udp_bytes must be between 512 and 65535.")
        if (
            isinstance(self.max_tcp_bytes, bool)
            or not isinstance(self.max_tcp_bytes, int)
            or not 512 <= self.max_tcp_bytes <= 65535
        ):
            raise ValueError("max_tcp_bytes must be between 512 and 65535.")
        if (
            isinstance(self.max_records, bool)
            or not isinstance(self.max_records, int)
            or self.max_records < 1
        ):
            raise ValueError("max_records must be >= 1.")
        if (
            isinstance(self.max_record_chars, bool)
            or not isinstance(self.max_record_chars, int)
            or self.max_record_chars < 64
        ):
            raise ValueError("max_record_chars must be >= 64.")
        if self.nameservers is not None:
            validated: list[tuple[str, int]] = []
            for host, port in self.nameservers:
                if not isinstance(host, str) or not host or "%" in host:
                    raise ValueError("Nameserver host must be a valid IP literal without zone ID.")
                ip = ipaddress.ip_address(host)
                if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                    raise ValueError("IPv4-mapped IPv6 nameserver addresses are not allowed.")
                if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                    raise ValueError("Nameserver port must be in 1..65535.")
                validated.append((ip.compressed, port))
            if not validated:
                raise ValueError("nameservers must not be empty when explicitly set.")
            object.__setattr__(self, "nameservers", tuple(validated))


def _is_ip_literal(hostname: str) -> bool:
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def _accepted_verification_locations(
    *,
    target_origin: str,
    hostname: str,
    method: str,
) -> tuple[str, ...]:
    """Return the current canonical location followed by the legacy-form location."""
    current = expected_verification_location(
        target_origin=target_origin, hostname=hostname, method=method
    )
    if method == "dns_txt":
        legacy = f"{LEGACY_DNS_TXT_RECORD_PREFIX}.{hostname.lower()}"
    else:
        legacy = f"{normalize_origin(target_origin)}{LEGACY_FILE_TOKEN_WELL_KNOWN_PATH}"
    return (current, legacy)


def expected_verification_location(
    *,
    target_origin: str,
    hostname: str,
    method: str,
) -> str:
    """Compute the canonical FR-02 DNS TXT host or HTTPS `.well-known` URL."""
    if method not in CHALLENGE_METHODS:
        raise InvalidStateTransitionError(f"Unsupported challenge method: {method!r}.")
    canonical_origin = normalize_origin(target_origin)
    if method == "dns_txt":
        if not isinstance(hostname, str) or not hostname or _is_ip_literal(hostname):
            raise InvalidStateTransitionError(
                "DNS TXT ownership verification requires a domain hostname, not an IP address."
            )
        return f"{DNS_TXT_RECORD_PREFIX}.{hostname.lower()}"
    if urlsplit(canonical_origin).scheme != "https":
        raise InvalidStateTransitionError(
            "HTTP file-token ownership verification requires an https:// origin; use dns_txt for http:// sites."
        )
    return f"{canonical_origin}{FILE_TOKEN_WELL_KNOWN_PATH}"


def generate_verification_token() -> tuple[str, str, str]:
    """Generate a high-entropy raw challenge token paired with random salt and HMAC hash."""
    raw_token = f"{TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    token_salt = secrets.token_hex(16)
    token_hash = compute_ownership_token_hash(token_salt=token_salt, raw_token=raw_token)
    return raw_token, token_salt, token_hash


def build_verification_transport_config(
    base: TransportConfig | None = None,
) -> TransportConfig:
    """Return a strict HTTP verification TransportConfig forcing `max_redirects=0`."""
    if base is None:
        return TransportConfig(
            connect_timeout=5.0,
            read_timeout=10.0,
            write_timeout=5.0,
            pool_timeout=5.0,
            max_redirects=0,
            max_raw_bytes=DEFAULT_HTTP_MAX_RAW_BYTES,
            max_decoded_bytes=DEFAULT_HTTP_MAX_DECODED_BYTES,
        )
    return TransportConfig(
        connect_timeout=base.connect_timeout,
        read_timeout=base.read_timeout,
        write_timeout=base.write_timeout,
        pool_timeout=base.pool_timeout,
        max_redirects=0,
        max_raw_bytes=min(base.max_raw_bytes, DEFAULT_HTTP_MAX_RAW_BYTES),
        max_decoded_bytes=min(base.max_decoded_bytes, DEFAULT_HTTP_MAX_DECODED_BYTES),
        ca_file=base.ca_file,
    )


def _load_resolv_conf_nameservers(
    resolv_conf_path: str = "/etc/resolv.conf",
) -> tuple[tuple[str, int], ...]:
    """Parse validated system nameserver IP addresses from resolv.conf."""
    path = pathlib.Path(resolv_conf_path)
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError as exc:
        raise DNSLookupError("dns_config_error", "Failed to read DNS resolver configuration.") from exc

    servers: list[tuple[str, int]] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or parts[0].lower() != "nameserver":
            continue
        candidate = parts[1].strip()
        if "%" in candidate:
            continue
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            continue
        normalized = ip.compressed
        if normalized not in seen:
            seen.add(normalized)
            servers.append((normalized, DEFAULT_DNS_PORT))

    if not servers:
        raise DNSLookupError("dns_config_error", "No valid DNS nameservers are configured.")
    return tuple(servers)


def _encode_dns_name(qname: str) -> bytes:
    """Encode an ASCII DNS hostname into RFC 1035 wire-format labels."""
    if not isinstance(qname, str):
        raise DNSLookupError("dns_config_error", "DNS query name must be a string.")
    stripped = qname.strip().rstrip(".")
    if not stripped or len(stripped) > 253 or not stripped.isascii():
        raise DNSLookupError("dns_config_error", "Invalid DNS verification hostname.")

    parts = stripped.split(".")
    encoded = bytearray()
    for label in parts:
        if not _DNS_QNAME_LABEL_RE.fullmatch(label):
            raise DNSLookupError("dns_config_error", "Invalid DNS verification hostname label.")
        label_bytes = label.encode("ascii")
        encoded.append(len(label_bytes))
        encoded.extend(label_bytes)
    encoded.append(0)
    if len(encoded) > 255:
        raise DNSLookupError("dns_config_error", "DNS query name exceeds wire length limit.")
    return bytes(encoded)


def _build_dns_txt_query(qname: str, *, qid: int) -> bytes:
    """Construct a minimal RFC 1035 recursion-desired TXT query packet."""
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(qname) + struct.pack("!HH", _DNS_TYPE_TXT, _DNS_CLASS_IN)
    return header + question


def _read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Safely decode an RFC 1035 domain name with cycle and bounds guards."""
    labels: list[str] = []
    seen_offsets: set[int] = set()
    jumps = 0
    curr = offset
    next_offset: int | None = None
    total_wire_len = 0

    while True:
        if curr >= len(packet):
            raise DNSLookupError("dns_lookup_error", "Truncated DNS name in response packet.")
        if curr in seen_offsets:
            raise DNSLookupError("dns_lookup_error", "Cyclic DNS compression pointer detected.")
        seen_offsets.add(curr)

        length_byte = packet[curr]
        tag = length_byte & 0xC0
        if tag == 0xC0:
            if curr + 1 >= len(packet):
                raise DNSLookupError("dns_lookup_error", "Truncated DNS compression pointer.")
            ptr = ((length_byte & 0x3F) << 8) | packet[curr + 1]
            if ptr >= len(packet):
                raise DNSLookupError("dns_lookup_error", "Out-of-bounds DNS compression pointer.")
            if next_offset is None:
                next_offset = curr + 2
            jumps += 1
            if jumps > _DNS_MAX_POINTER_JUMPS:
                raise DNSLookupError("dns_lookup_error", "Exceeded DNS compression pointer limit.")
            curr = ptr
            continue

        if tag != 0:
            raise DNSLookupError("dns_lookup_error", "Unsupported DNS label type in response.")

        curr += 1
        if length_byte == 0:
            total_wire_len += 1
            break

        total_wire_len += 1 + length_byte
        if total_wire_len > 255 or curr + length_byte > len(packet):
            raise DNSLookupError("dns_lookup_error", "Malformed DNS label length in response.")
        label_bytes = packet[curr : curr + length_byte]
        try:
            label = label_bytes.decode("ascii")
        except UnicodeDecodeError as exc:
            raise DNSLookupError("dns_lookup_error", "Non-ASCII DNS label in response.") from exc
        labels.append(label)
        curr += length_byte

    return ".".join(labels), (curr if next_offset is None else next_offset)


def _decode_txt_rdata(
    rdata: bytes,
    *,
    max_record_chars: int,
) -> str | None:
    """Decode an RFC 1035 TXT RDATA record into a bounded string, or None if invalid."""
    pos = 0
    chunks: list[bytes] = []
    total_bytes = 0
    max_bytes = max_record_chars * 4

    while pos < len(rdata):
        seg_len = rdata[pos]
        pos += 1
        if pos + seg_len > len(rdata):
            raise DNSLookupError("dns_lookup_error", "Malformed TXT RDATA segment length.")
        total_bytes += seg_len
        if total_bytes > max_bytes:
            return None
        chunks.append(rdata[pos : pos + seg_len])
        pos += seg_len

    raw_text = b"".join(chunks)
    if b"\x00" in raw_text:
        return None
    try:
        decoded = raw_text.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    if len(decoded) > max_record_chars:
        return None
    return decoded


def _parse_dns_txt_response(
    packet: bytes,
    *,
    expected_qid: int,
    expected_qname: str,
    max_records: int,
    max_record_chars: int,
) -> tuple[str, ...]:
    """Validate an RFC 1035 DNS TXT response header and extract bounded TXT strings."""
    if len(packet) < 12:
        raise DNSLookupError("dns_lookup_error", "DNS response shorter than 12-byte header.")

    resp_qid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if resp_qid != expected_qid:
        raise DNSLookupError("dns_lookup_error", "DNS response QID mismatch.")
    if (flags & 0x8000) == 0:
        raise DNSLookupError("dns_lookup_error", "DNS packet is not a response.")
    if (flags & 0x7800) != 0:
        raise DNSLookupError("dns_lookup_error", "Unexpected DNS response opcode.")
    if (flags & 0x0200) != 0:
        raise DNSLookupError("dns_lookup_error", "DNS response remains truncated.")

    rcode = flags & 0x000F
    if rcode == _DNS_RCODE_NXDOMAIN:
        raise DNSLookupError("dns_nxdomain", "Verification DNS TXT record not found (NXDOMAIN).")
    if rcode != 0:
        raise DNSLookupError("dns_servfail", "DNS resolver returned an error status.")

    target_name = expected_qname.strip().rstrip(".").lower()
    offset = 12
    if qdcount != 1:
        raise DNSLookupError("dns_lookup_error", "DNS response must contain exactly one question.")

    qname, offset = _read_dns_name(packet, offset)
    if offset + 4 > len(packet):
        raise DNSLookupError("dns_lookup_error", "Truncated DNS question section.")
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    offset += 4
    if qname.lower() != target_name or qtype != _DNS_TYPE_TXT or qclass != _DNS_CLASS_IN:
        raise DNSLookupError("dns_lookup_error", "DNS response question did not match query.")

    valid_owners: set[str] = {target_name}
    txt_values: list[str] = []

    for _ in range(ancount):
        rr_name, offset = _read_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise DNSLookupError("dns_lookup_error", "Truncated DNS answer resource record.")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise DNSLookupError("dns_lookup_error", "Truncated DNS answer RDATA.")
        rdata_start = offset
        rdata_end = offset + rdlength
        offset = rdata_end

        owner_norm = rr_name.lower()
        if rclass != _DNS_CLASS_IN or owner_norm not in valid_owners:
            continue

        if rtype == _DNS_TYPE_CNAME:
            cname_target, cname_end = _read_dns_name(packet[:rdata_end], rdata_start)
            if cname_end != rdata_end:
                raise DNSLookupError("dns_lookup_error", "Malformed CNAME RDATA in DNS answer.")
            if cname_target:
                valid_owners.add(cname_target.lower())
            continue

        if rtype == _DNS_TYPE_TXT:
            if len(txt_values) >= max_records:
                continue
            txt = _decode_txt_rdata(
                packet[rdata_start:rdata_end],
                max_record_chars=max_record_chars,
            )
            if txt is not None:
                txt_values.append(txt)

    return tuple(txt_values)


def _recv_exact(sock: socket.socket, length: int, *, deadline: float) -> bytes:
    """Read an exact byte count from a TCP socket before the monotonic deadline."""
    buf = bytearray()
    while len(buf) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS TCP read timed out.")
        sock.settimeout(remaining)
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise DNSLookupError("dns_lookup_error", "DNS TCP connection closed prematurely.")
        buf.extend(chunk)
    return bytes(buf)


def _query_single_nameserver(
    query: bytes,
    *,
    qid: int,
    ns_ip: str,
    ns_port: int,
    timeout_seconds: float,
    max_udp_bytes: int,
    max_tcp_bytes: int,
) -> bytes:
    """Send a UDP DNS query to one nameserver with TCP fallback on TC=1."""
    deadline = time.monotonic() + timeout_seconds
    ip_obj = ipaddress.ip_address(ns_ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET

    with socket.socket(family, socket.SOCK_DGRAM) as udp_sock:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS UDP query timed out.")
        udp_sock.settimeout(remaining)
        udp_sock.sendto(query, (ip_obj.compressed, ns_port))
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("DNS UDP response timed out.")
            udp_sock.settimeout(remaining)
            resp, sender = udp_sock.recvfrom(max_udp_bytes)
            sender_ip_raw = sender[0].split("%", 1)[0]
            try:
                sender_ip = ipaddress.ip_address(sender_ip_raw)
            except ValueError:
                continue
            if sender_ip != ip_obj or sender[1] != ns_port:
                continue
            if len(resp) < 12:
                raise DNSLookupError("dns_lookup_error", "Malformed UDP DNS response.")
            resp_qid, flags = struct.unpack("!HH", resp[:4])
            if resp_qid != qid:
                continue
            if (flags & 0x0200) == 0:
                return resp
            break

    # TC=1 truncation bit set: retry exact query over TCP within remaining deadline.
    with socket.socket(family, socket.SOCK_STREAM) as tcp_sock:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS TCP fallback timed out.")
        tcp_sock.settimeout(remaining)
        tcp_sock.connect((ip_obj.compressed, ns_port))
        tcp_sock.sendall(struct.pack("!H", len(query)) + query)
        len_prefix = _recv_exact(tcp_sock, 2, deadline=deadline)
        (tcp_len,) = struct.unpack("!H", len_prefix)
        if tcp_len < 12 or tcp_len > max_tcp_bytes:
            raise DNSLookupError("dns_lookup_error", "Invalid DNS TCP response length.")
        tcp_resp = _recv_exact(tcp_sock, tcp_len, deadline=deadline)
        _, tcp_flags = struct.unpack("!HH", tcp_resp[:4])
        if (tcp_flags & 0x0200) != 0:
            raise DNSLookupError("dns_lookup_error", "DNS TCP fallback response remains truncated.")
        return tcp_resp


def query_dns_txt_records(
    qname: str,
    *,
    config: DNSResolverConfig | None = None,
    resolv_conf_path: str = "/etc/resolv.conf",
) -> tuple[str, ...]:
    """Query DNS TXT records for `qname` over UDP/TCP using Python stdlib sockets."""
    effective = DNSResolverConfig() if config is None else config
    nameservers = (
        effective.nameservers
        if effective.nameservers is not None
        else _load_resolv_conf_nameservers(resolv_conf_path)
    )
    qid = secrets.randbelow(65536)
    query = _build_dns_txt_query(qname, qid=qid)

    last_error: DNSLookupError | None = None
    for ns_ip, ns_port in nameservers:
        try:
            packet = _query_single_nameserver(
                query,
                qid=qid,
                ns_ip=ns_ip,
                ns_port=ns_port,
                timeout_seconds=effective.timeout_seconds,
                max_udp_bytes=effective.max_udp_bytes,
                max_tcp_bytes=effective.max_tcp_bytes,
            )
            return _parse_dns_txt_response(
                packet,
                expected_qid=qid,
                expected_qname=qname,
                max_records=effective.max_records,
                max_record_chars=effective.max_record_chars,
            )
        except TimeoutError as exc:
            last_error = DNSLookupError("dns_timeout", "DNS TXT verification query timed out.")
            last_error.__cause__ = exc
        except DNSLookupError as exc:
            if exc.error_code == "dns_nxdomain":
                raise
            last_error = exc
        except OSError as exc:
            last_error = DNSLookupError("dns_lookup_error", "DNS TXT socket lookup failed.")
            last_error.__cause__ = exc

    if last_error is not None:
        raise last_error
    raise DNSLookupError("dns_lookup_error", "DNS TXT lookup failed.")


def _extract_http_token_candidates(
    response: SafeResponse,
    *,
    max_lines: int = DEFAULT_HTTP_MAX_CANDIDATE_LINES,
) -> ProbeOutcome:
    """Validate the `.well-known/wsps-verification.txt` HTTP response and extract lines."""
    if response.status_code != 200:
        return ProbeOutcome(error_code="http_unexpected_status")

    raw_content_type = response.headers.get("content-type")
    if raw_content_type is None:
        return ProbeOutcome(error_code="http_invalid_content_type")
    media_type = raw_content_type.split(";", 1)[0].strip().lower()
    if media_type != "text/plain":
        return ProbeOutcome(error_code="http_invalid_content_type")

    body = response.body
    if body is None or not body or b"\x00" in body:
        return ProbeOutcome(error_code="http_invalid_body")

    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return ProbeOutcome(error_code="http_invalid_body")

    # Preserve lone trailing '\r' and all leading/trailing spaces/tabs; only strip CR in CRLF.
    raw_parts = text.split("\n")
    last_idx = len(raw_parts) - 1
    lines = [
        line_value
        for idx, part in enumerate(raw_parts)
        if (
            line_value := (
                part[:-1] if idx < last_idx and part.endswith("\r") else part
            )
        )
        != ""
    ]
    if not lines or len(lines) > max_lines:
        return ProbeOutcome(error_code="http_invalid_body")

    return ProbeOutcome(candidate_tokens=tuple(lines), error_code=None)


class OwnershipVerificationService:
    """Transactional orchestration service for FR-02 DNS TXT and HTTP file verification."""

    def __init__(
        self,
        challenge_repo: OwnershipChallengeRepository,
        *,
        site_repo: SiteRepository | None = None,
        dns_config: DNSResolverConfig | None = None,
        transport_config: TransportConfig | None = None,
        txt_resolver: Callable[[str], Sequence[str]] | None = None,
        http_fetcher: Callable[..., SafeResponse] | None = None,
    ) -> None:
        self._challenge_repo = challenge_repo
        self._site_repo = (
            site_repo
            if site_repo is not None
            else SiteRepository(challenge_repo._engine, challenge_repo.policy)
        )
        self._dns_config = DNSResolverConfig() if dns_config is None else dns_config
        self._transport_config = build_verification_transport_config(transport_config)
        self._txt_resolver = txt_resolver
        self._http_fetcher = http_fetcher if http_fetcher is not None else safe_request

    def issue_challenge(
        self,
        site_id: int,
        *,
        method: str,
        ttl_seconds: int = DEFAULT_CHALLENGE_TTL_SECONDS,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        max_challenges_per_window: int = DEFAULT_MAX_CHALLENGES_PER_WINDOW,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        now: datetime | None = None,
    ) -> ChallengeIssuance:
        """Issue a hashed FR-02 challenge and return the one-time raw token."""
        if method not in CHALLENGE_METHODS:
            raise InvalidStateTransitionError(f"Unsupported challenge method: {method!r}.")

        site = self._site_repo.get_site(site_id)
        if not site.is_active or site.deleted_at is not None:
            raise InvalidStateTransitionError(
                f"Cannot issue ownership challenge for soft-deleted site {site_id}."
            )
        if site.is_local_lab or self._challenge_repo.policy.is_trusted_local_lab_origin(
            site.normalized_origin
        ):
            raise AuthorizationPolicyError(
                f"Local-lab site {site_id} does not use external ownership challenges."
            )

        expected_location = expected_verification_location(
            target_origin=site.normalized_origin,
            hostname=site.hostname,
            method=method,
        )
        raw_token, token_salt, token_hash = generate_verification_token()
        view = self._challenge_repo.issue_challenge(
            site_id,
            method=method,
            expected_location=expected_location,
            token_salt=token_salt,
            token_hash=token_hash,
            ttl_seconds=ttl_seconds,
            max_attempts=max_attempts,
            max_challenges_per_window=max_challenges_per_window,
            window_seconds=window_seconds,
            now=now,
        )
        return ChallengeIssuance(challenge=view, raw_token=raw_token)

    def _run_dns_probe(self, expected_location: str) -> ProbeOutcome:
        try:
            if self._txt_resolver is not None:
                records = tuple(self._txt_resolver(expected_location))
            else:
                records = query_dns_txt_records(expected_location, config=self._dns_config)
        except DNSLookupError as exc:
            return ProbeOutcome(error_code=exc.error_code)
        except TimeoutError:
            return ProbeOutcome(error_code="dns_timeout")
        except OSError:
            return ProbeOutcome(error_code="dns_lookup_error")
        return ProbeOutcome(
            candidate_tokens=_sanitized_dns_candidates(
                records,
                max_records=self._dns_config.max_records,
                max_record_chars=self._dns_config.max_record_chars,
            ),
            error_code="token_not_found",
        )

    def _run_http_probe(self, claimed: OwnershipChallengeView) -> ProbeOutcome:
        if (
            urlsplit(claimed.target_origin_snapshot).scheme != "https"
            or urlsplit(claimed.expected_location).scheme != "https"
        ):
            return ProbeOutcome(error_code="invalid_expected_location")
        try:
            response = self._http_fetcher(
                claimed.expected_location,
                allowed_origins=(claimed.target_origin_snapshot,),
                local_lab_origins=(),
                method="GET",
                headers={"Accept": "text/plain"},
                read_body=True,
                config=self._transport_config,
            )
        except RedirectValidationError:
            return ProbeOutcome(error_code="http_redirect_blocked")
        except DNSValidationError:
            return ProbeOutcome(error_code="http_dns_error")
        except ResponseSizeLimitError:
            return ProbeOutcome(error_code="http_size_limit")
        except httpx.TimeoutException:
            return ProbeOutcome(error_code="http_timeout")
        except (httpx.HTTPError, SafeTransportError, TargetValidationError):
            return ProbeOutcome(error_code="http_transport_error")

        return _extract_http_token_candidates(response)

    def verify_challenge(
        self,
        challenge_id: int,
        *,
        now: datetime | None = None,
    ) -> VerificationAttemptOutcome:
        """Atomically claim one attempt, execute DNS/HTTP proof check outside DB tx, and resolve."""
        claimed = self._challenge_repo.claim_attempt(challenge_id, now=now)
        if claimed.status != "pending":
            site = self._site_repo.get_site(claimed.site_id)
            return VerificationAttemptOutcome(
                challenge=claimed,
                site=site,
                verified=False,
                error_code=claimed.last_error_code,
            )

        try:
            accepted_locations = _accepted_verification_locations(
                target_origin=claimed.target_origin_snapshot,
                hostname=claimed.expected_hostname_snapshot,
                method=claimed.method,
            )
        except (InvalidStateTransitionError, TargetValidationError):
            accepted_locations = ()

        if (
            claimed.expected_location not in accepted_locations
            or self._challenge_repo.policy.is_trusted_local_lab_origin(
                claimed.target_origin_snapshot
            )
        ):
            probe = ProbeOutcome(error_code="invalid_expected_location")
        else:
            try:
                if claimed.method == "dns_txt":
                    probe = self._run_dns_probe(claimed.expected_location)
                else:
                    probe = self._run_http_probe(claimed)
            except Exception:
                probe = ProbeOutcome(error_code="verification_probe_error")

        resolved_challenge, updated_site = self._challenge_repo.resolve_attempt(
            claimed.id,
            claimed_attempt=claimed.attempt_count,
            candidate_tokens=probe.candidate_tokens,
            failure_error_code=probe.error_code or "token_not_found",
            now=now,
        )
        return VerificationAttemptOutcome(
            challenge=resolved_challenge,
            site=updated_site,
            verified=(resolved_challenge.status == "verified"),
            error_code=resolved_challenge.last_error_code,
        )

    def get_challenge(self, challenge_id: int) -> OwnershipChallengeView:
        """Return an immutable sanitized challenge view without secrets."""
        return self._challenge_repo.get_challenge(challenge_id)

    def list_challenges_for_site(self, site_id: int) -> list[OwnershipChallengeView]:
        """Return all ownership challenges for a site ordered newest-first."""
        return self._challenge_repo.list_challenges_for_site(site_id)


def _sanitized_dns_candidates(
    records: Iterable[object],
    *,
    max_records: int = DEFAULT_DNS_MAX_TXT_RECORDS,
    max_record_chars: int = DEFAULT_DNS_MAX_TXT_CHARS,
) -> tuple[str, ...]:
    """Filter and bound candidate TXT records from custom or wire DNS resolvers."""
    bounded: list[str] = []
    for item in records:
        if not isinstance(item, str):
            continue
        if "\x00" in item or len(item) > max_record_chars:
            continue
        bounded.append(item)
        if len(bounded) >= max_records:
            break
    return tuple(bounded)


__all__ = [
    "ChallengeIssuance",
    "DEFAULT_CHALLENGE_TTL_SECONDS",
    "DEFAULT_DNS_MAX_TCP_BYTES",
    "DEFAULT_DNS_MAX_TXT_CHARS",
    "DEFAULT_DNS_MAX_TXT_RECORDS",
    "DEFAULT_DNS_MAX_UDP_BYTES",
    "DEFAULT_DNS_PORT",
    "DEFAULT_DNS_TIMEOUT_SECONDS",
    "DEFAULT_HTTP_MAX_CANDIDATE_LINES",
    "DEFAULT_HTTP_MAX_DECODED_BYTES",
    "DEFAULT_HTTP_MAX_RAW_BYTES",
    "DEFAULT_MAX_ATTEMPTS",
    "DEFAULT_MAX_CHALLENGES_PER_WINDOW",
    "DEFAULT_WINDOW_SECONDS",
    "DNSLookupError",
    "DNSResolverConfig",
    "DNS_TXT_RECORD_PREFIX",
    "FILE_TOKEN_WELL_KNOWN_PATH",
    "OwnershipVerificationError",
    "OwnershipVerificationService",
    "ProbeOutcome",
    "TOKEN_PREFIX",
    "LEGACY_DNS_TXT_RECORD_PREFIX",
    "LEGACY_FILE_TOKEN_WELL_KNOWN_PATH",
    "LEGACY_TOKEN_PREFIX",
    "VerificationAttemptOutcome",
    "build_verification_transport_config",
    "expected_verification_location",
    "generate_verification_token",
    "query_dns_txt_records",
]
