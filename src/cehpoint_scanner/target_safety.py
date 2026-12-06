"""URL-level target validation and origin allowlist enforcement.

IMPORTANT SECURITY BOUNDARY:
    This module implements ONLY the first, static URL-level safety layer.
    Passing ``validate_target_url`` does NOT by itself authorize making a
    network connection. It intentionally performs NO DNS resolution and NO
    network requests.

    Before any HTTP or TLS connection is opened, downstream scanner components
    MUST still perform:
      1. DNS resolution and connection-time validation of every resolved IP
         address against prohibited ranges (private, loopback, link-local,
         cloud metadata, CGNAT, multicast, reserved, unspecified).
      2. DNS-rebinding protection (connecting to / pinning the validated IP).
      3. Re-validation of every HTTP redirect hop (URL + resolved IP) before
         following redirects.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit

ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})
DEFAULT_PORTS: dict[str, int] = {"http": 80, "https": 443}

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_HEX_TOKEN_RE = re.compile(r"^0x[0-9a-f]+$")
_LOCAL_HOSTNAME_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".test",
    ".lab",
)
_RFC1918_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
)
_IPV4_LOOPBACK_NETWORK = ipaddress.IPv4Network("127.0.0.0/8")
_IPV6_LOOPBACK_ADDR = ipaddress.IPv6Address("::1")
_IPV6_ULA_NETWORK = ipaddress.IPv6Network("fc00::/7")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class TargetValidationError(ValueError):
    """Raised when a target URL or allowlist origin violates safety rules."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    """Normalized representation of a URL that passed URL-level validation.

    Note:
        This object indicates only that the input URL passed static syntax,
        normalization, and origin-allowlist checks. It does NOT authorize a
        network request on its own; DNS/IP and redirect checks are still
        required at connection time.
    """

    url: str
    origin: str
    scheme: str
    hostname: str
    port: int
    is_local_lab: bool


def _reject_unsafe_characters(value: str, *, context: str) -> None:
    """Reject empty strings, backslashes, whitespace, control/format chars, and fragments."""
    if not isinstance(value, str) or not value:
        raise TargetValidationError(f"{context} must be a non-empty string.")
    if "#" in value:
        raise TargetValidationError(f"{context} must not contain a URL fragment ('#').")
    if "\\" in value:
        raise TargetValidationError(f"{context} must not contain backslashes ('\\\\').")
    for ch in value:
        if ch.isspace() or unicodedata.category(ch).startswith("C"):
            raise TargetValidationError(
                f"{context} must not contain whitespace or control characters."
            )


def _split_netloc(netloc: str) -> tuple[str, str | None, bool]:
    """Extract raw host, optional raw port string, and bracket flag from netloc."""
    if not netloc:
        raise TargetValidationError("URL is missing a host.")
    if "@" in netloc:
        raise TargetValidationError("URL credentials ('@') are not allowed.")
    if "\\" in netloc:
        raise TargetValidationError("Backslashes are not allowed in the URL host.")
    if "%" in netloc:
        raise TargetValidationError(
            "Percent-encoded characters and zone IDs are not allowed in the URL host."
        )

    if netloc.startswith("["):
        closing_idx = netloc.find("]")
        if closing_idx == -1:
            raise TargetValidationError("Malformed IPv6 host: missing closing bracket.")
        raw_host = netloc[1:closing_idx]
        remainder = netloc[closing_idx + 1 :]
        if not raw_host:
            raise TargetValidationError("Empty IPv6 host literal.")
        if remainder == "":
            return raw_host, None, True
        if not remainder.startswith(":"):
            raise TargetValidationError("Malformed authority after IPv6 literal.")
        raw_port = remainder[1:]
        if not raw_port:
            raise TargetValidationError("Empty port after ':' is not allowed.")
        return raw_host, raw_port, True

    if "[" in netloc or "]" in netloc:
        raise TargetValidationError("Malformed brackets in URL host.")

    colon_count = netloc.count(":")
    if colon_count > 1:
        raise TargetValidationError(
            "Malformed host: unbracketed IPv6 literal or multiple colons."
        )
    if colon_count == 1:
        raw_host, raw_port = netloc.split(":", 1)
        if not raw_port:
            raise TargetValidationError("Empty port after ':' is not allowed.")
        return raw_host, raw_port, False

    return netloc, None, False


def _parse_port(raw_port: str | None, scheme: str) -> int:
    """Validate an explicit port or return the default port for the scheme."""
    if raw_port is None:
        return DEFAULT_PORTS[scheme]
    if not (raw_port.isascii() and raw_port.isdigit()):
        raise TargetValidationError(f"Invalid port: {raw_port!r}.")
    if raw_port.startswith("0"):
        raise TargetValidationError(f"Port must not have leading zeros: {raw_port!r}.")
    port = int(raw_port)
    if not 1 <= port <= 65535:
        raise TargetValidationError(f"Port out of range (1-65535): {port}.")
    return port


def _is_ambiguous_numeric_label(label: str) -> bool:
    """Return True if a label looks like a decimal, octal, or hex integer."""
    return label.isdigit() or bool(_HEX_TOKEN_RE.match(label))


def _normalize_host(
    raw_host: str, *, is_bracketed: bool
) -> tuple[str, IPAddress | None]:
    """Validate and normalize an IPv4/IPv6 literal or DNS hostname."""
    if not raw_host:
        raise TargetValidationError("URL host must not be empty.")

    if is_bracketed:
        if not raw_host.isascii():
            raise TargetValidationError("IPv6 host literal must be ASCII.")
        try:
            ipv6 = ipaddress.IPv6Address(raw_host)
        except ipaddress.AddressValueError as exc:
            raise TargetValidationError(f"Malformed IPv6 literal: {raw_host!r}.") from exc
        if ipv6.ipv4_mapped is not None:
            raise TargetValidationError(
                "IPv4-mapped IPv6 literals are not permitted."
            )
        return ipv6.compressed, ipv6

    # Check strict dotted-quad IPv4 before stripping any trailing dot so
    # malformed forms like "127.0.0.1." are rejected rather than normalized.
    if raw_host.isascii():
        try:
            ipv4 = ipaddress.IPv4Address(raw_host)
        except ipaddress.AddressValueError:
            pass
        else:
            return str(ipv4), ipv4

    had_trailing_dot = raw_host.endswith(".")
    stripped_host = raw_host[:-1] if had_trailing_dot else raw_host
    if not stripped_host or stripped_host.endswith(".") or stripped_host.startswith("."):
        raise TargetValidationError(f"Malformed hostname: {raw_host!r}.")

    try:
        ascii_host = stripped_host.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise TargetValidationError(
            f"Invalid internationalized hostname: {raw_host!r}."
        ) from exc

    if len(ascii_host) > 253:
        raise TargetValidationError("Hostname exceeds maximum length of 253 bytes.")

    # Reject non-ASCII inputs (e.g., fullwidth digits) that normalize to IPv4.
    try:
        ipaddress.IPv4Address(ascii_host)
    except ipaddress.AddressValueError:
        pass
    else:
        raise TargetValidationError(
            f"Ambiguous or trailing-dot IPv4 literal is not allowed: {raw_host!r}."
        )

    labels = ascii_host.split(".")
    for label in labels:
        if not _DNS_LABEL_RE.match(label):
            raise TargetValidationError(f"Malformed hostname label: {label!r}.")

    # Reject shorthand/integer/octal/hex IPv4 forms such as 127.1, 0177.0.0.1,
    # 2130706433, or 0x7f000001 (RFC 3696 also forbids all-numeric TLDs).
    if all(_is_ambiguous_numeric_label(label) for label in labels) or _is_ambiguous_numeric_label(
        labels[-1]
    ):
        raise TargetValidationError(
            f"Ambiguous or non-standard numeric host is not allowed: {raw_host!r}."
        )

    return ascii_host, None


def _format_origin(
    scheme: str, hostname: str, port: int, *, is_ipv6: bool
) -> str:
    """Format canonical origin string, omitting default HTTP/HTTPS ports."""
    host_part = f"[{hostname}]" if is_ipv6 else hostname
    if port == DEFAULT_PORTS[scheme]:
        return f"{scheme}://{host_part}"
    return f"{scheme}://{host_part}:{port}"


def is_prohibited_ip(ip: IPAddress) -> bool:
    """Return True if an IP literal is non-global or in any prohibited range."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
        or not ip.is_global
    )


def is_approved_local_lab_ip(ip: IPAddress) -> bool:
    """Return True only for loopback, RFC 1918 IPv4, or IPv6 ULA (fc00::/7) literals."""
    if isinstance(ip, ipaddress.IPv4Address):
        return ip in _IPV4_LOOPBACK_NETWORK or any(
            ip in net for net in _RFC1918_NETWORKS
        )
    if ip.ipv4_mapped is not None:
        return False
    return ip == _IPV6_LOOPBACK_ADDR or ip in _IPV6_ULA_NETWORK


def _is_local_only_hostname(hostname: str) -> bool:
    """Return True for single-label or reserved local/lab hostnames."""
    return (
        hostname == "localhost"
        or "." not in hostname
        or hostname.endswith(_LOCAL_HOSTNAME_SUFFIXES)
    )


def _is_explicit_local_lab_hostname(hostname: str) -> bool:
    """Return True only for localhost or explicitly designated local/lab suffixes."""
    return hostname == "localhost" or hostname.endswith(_LOCAL_HOSTNAME_SUFFIXES)


def _parse_url_components(
    raw_url: str, *, require_origin_only: bool
) -> tuple[str, str, str, int, IPAddress | None, str]:
    """Parse and normalize URL or origin components without network/DNS calls."""
    context = "Origin" if require_origin_only else "Target URL"
    _reject_unsafe_characters(raw_url, context=context)

    try:
        parsed = urlsplit(raw_url)
    except ValueError as exc:
        raise TargetValidationError(f"Malformed {context.lower()}: {exc}") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise TargetValidationError(
            f"Unsupported or missing URL scheme: {parsed.scheme!r}. Only http and https are allowed."
        )

    if parsed.fragment:
        raise TargetValidationError(f"{context} must not contain a URL fragment.")

    raw_host, raw_port, is_bracketed = _split_netloc(parsed.netloc)
    port = _parse_port(raw_port, scheme)
    hostname, ip_obj = _normalize_host(raw_host, is_bracketed=is_bracketed)

    if require_origin_only and (parsed.path or parsed.query):
        raise TargetValidationError(
            "Configured origin must not include a path or query string."
        )

    origin = _format_origin(
        scheme, hostname, port, is_ipv6=isinstance(ip_obj, ipaddress.IPv6Address)
    )
    path = parsed.path or "/"
    canonical_url = f"{origin}{path}"
    if parsed.query:
        canonical_url = f"{canonical_url}?{parsed.query}"

    return origin, canonical_url, hostname, port, ip_obj, scheme


def normalize_origin(raw_origin: str) -> str:
    """Validate and return a canonical ``scheme://host[:port]`` origin string."""
    origin, _, _, _, _, _ = _parse_url_components(
        raw_origin, require_origin_only=True
    )
    return origin


def _build_external_allowlist(allowed_origins: Iterable[str]) -> frozenset[str]:
    """Normalize and validate external allowlist origins."""
    normalized: set[str] = set()
    for entry in allowed_origins:
        origin, _, hostname, _, ip_obj, _ = _parse_url_components(
            entry, require_origin_only=True
        )
        if ip_obj is not None and is_prohibited_ip(ip_obj):
            raise TargetValidationError(
                f"Prohibited IP literal cannot be added to allowed_origins: {origin!r}."
            )
        if ip_obj is None and _is_local_only_hostname(hostname):
            raise TargetValidationError(
                f"Local hostname must use local_lab_origins, not allowed_origins: {origin!r}."
            )
        normalized.add(origin)
    return frozenset(normalized)


def _build_local_lab_allowlist(local_lab_origins: Iterable[str]) -> frozenset[str]:
    """Normalize and validate explicit local-lab allowlist origins."""
    normalized: set[str] = set()
    for entry in local_lab_origins:
        origin, _, hostname, _, ip_obj, _ = _parse_url_components(
            entry, require_origin_only=True
        )
        if ip_obj is not None:
            if not is_approved_local_lab_ip(ip_obj):
                raise TargetValidationError(
                    f"local_lab_origins accepts only loopback or private lab IPs, got: {origin!r}."
                )
        elif not _is_explicit_local_lab_hostname(hostname):
            raise TargetValidationError(
                f"local_lab_origins must not contain public domain {origin!r}."
            )
        normalized.add(origin)
    return frozenset(normalized)


def validate_target_url(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
) -> ValidatedTarget:
    """Validate and normalize an HTTP/HTTPS target URL against exact allowlists.

    Args:
        raw_url: Candidate target URL submitted for scanning.
        allowed_origins: Explicitly approved external ``scheme://host[:port]``
            origins. Rejects private, loopback, link-local, reserved IP literals
            and local-only hostnames.
        local_lab_origins: Explicitly configured local/private lab origins
            (loopback, RFC 1918/ULA private IPs, or local lab hostnames). Public
            domains and public/link-local/reserved IPs are rejected.

    Returns:
        A normalized :class:`ValidatedTarget`.

    Raises:
        TargetValidationError: If the URL is invalid, prohibited, or not matched
            by an exact normalized allowlist origin.

    Warning:
        URL-level validation alone does NOT authorize network connections.
        Downstream code must still resolve DNS, verify resolved IPs at
        connection time against prohibited ranges, prevent DNS rebinding, and
        re-validate every redirect hop.
    """
    external_allowlist = _build_external_allowlist(allowed_origins)
    local_lab_allowlist = _build_local_lab_allowlist(local_lab_origins)

    if not external_allowlist and not local_lab_allowlist:
        raise TargetValidationError(
            "Target rejected: no explicit origin allowlist is configured."
        )

    origin, canonical_url, hostname, port, ip_obj, scheme = _parse_url_components(
        raw_url, require_origin_only=False
    )

    if origin in local_lab_allowlist:
        return ValidatedTarget(
            url=canonical_url,
            origin=origin,
            scheme=scheme,
            hostname=hostname,
            port=port,
            is_local_lab=True,
        )

    if ip_obj is not None and is_prohibited_ip(ip_obj):
        raise TargetValidationError(
            f"Unapproved private, loopback, link-local, or reserved IP literal: {origin!r}."
        )

    if ip_obj is None and _is_local_only_hostname(hostname):
        raise TargetValidationError(
            f"Unapproved local target origin: {origin!r}."
        )

    if origin in external_allowlist:
        return ValidatedTarget(
            url=canonical_url,
            origin=origin,
            scheme=scheme,
            hostname=hostname,
            port=port,
            is_local_lab=False,
        )

    raise TargetValidationError(
        f"Target origin {origin!r} is not in the configured allowlist."
    )
