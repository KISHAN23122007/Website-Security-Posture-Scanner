"""Safe HTTP/HTTPS transport with DNS/IP pinning, TLS verification, and hop guards.

This module implements the connection-time network safety layer on top of
:mod:`website_security_posture_scanner.target_safety`:
  1. Re-validates every candidate URL and redirect hop through
     ``validate_target_url`` against explicit ``allowed_origins`` and
     ``local_lab_origins`` (never trusting a caller-supplied ``is_local_lab``).
  2. Resolves DNS once per hop, validates every returned IP address against the
     policy, rejects mixed safe/unsafe answers, and deterministically selects a
     single pinned IP with zero fallback to unvalidated addresses.
  3. Connects strictly to the pinned IP via ``httpcore.SyncBackend`` while
     preserving the logical hostname for HTTP ``Host``, TLS SNI, and strict
     certificate hostname verification.
  4. Disables automatic redirects, environment proxy inheritance, ``.netrc``
     credentials, and cookie jars; strips ``Set-Cookie`` headers; rejects
     HTTPS-to-HTTP downgrades; enforces strict timeouts; and bounds both raw
     and decoded response sizes using bounded streaming decompression.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
import contextlib
from dataclasses import dataclass
from enum import StrEnum
import ipaddress
import re
import socket
import ssl
import warnings
import zlib
from urllib.parse import urljoin

import httpcore
import httpx

from website_security_posture_scanner.target_safety import (
    IPAddress,
    TargetValidationError,
    ValidatedTarget,
    is_approved_local_lab_ip,
    is_prohibited_ip,
    validate_target_url,
)

ALLOWED_METHODS: frozenset[str] = frozenset({"GET", "HEAD"})
REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})

_FORBIDDEN_OUTBOUND_HEADERS: frozenset[str] = frozenset(
    {"cookie", "authorization", "proxy-authorization"}
)
_MANAGED_OUTBOUND_HEADERS: frozenset[str] = frozenset(
    {"host", "content-length", "transfer-encoding", "accept-encoding"}
)
_HOP_BY_HOP_HEADERS: frozenset[str] = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_HTTP_FIELD_NAME_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_STRIPPED_RESPONSE_HEADERS: frozenset[str] = frozenset(
    {"set-cookie", "set-cookie2"}
)
_STREAM_CHUNK_SIZE = 16_384

_HTTPCORE_TO_HTTPX_EXCEPTIONS: tuple[tuple[type[Exception], type[httpx.HTTPError]], ...] = (
    (httpcore.ConnectTimeout, httpx.ConnectTimeout),
    (httpcore.ReadTimeout, httpx.ReadTimeout),
    (httpcore.WriteTimeout, httpx.WriteTimeout),
    (httpcore.PoolTimeout, httpx.PoolTimeout),
    (httpcore.TimeoutException, httpx.TimeoutException),
    (httpcore.ConnectError, httpx.ConnectError),
    (httpcore.ReadError, httpx.ReadError),
    (httpcore.WriteError, httpx.WriteError),
    (httpcore.NetworkError, httpx.NetworkError),
    (httpcore.ProxyError, httpx.ProxyError),
    (httpcore.UnsupportedProtocol, httpx.UnsupportedProtocol),
    (httpcore.LocalProtocolError, httpx.LocalProtocolError),
    (httpcore.RemoteProtocolError, httpx.RemoteProtocolError),
    (httpcore.ProtocolError, httpx.ProtocolError),
)


class SafeTransportError(RuntimeError):
    """Base error raised when a request violates transport safety controls."""


class DNSValidationError(SafeTransportError):
    """Raised when DNS resolution fails or returns any prohibited/mixed IP."""


class RedirectValidationError(SafeTransportError):
    """Raised when a redirect hop is unsafe, malformed, looped, or exceeds limits."""


class ResponseSizeLimitError(SafeTransportError):
    """Raised when raw or decoded response bytes exceed configured bounds."""


@dataclass(frozen=True, slots=True)
class TransportConfig:
    """Bounded timeouts, redirect limits, response-size caps, and CA config.

    TLS certificate validation and hostname verification (``CERT_REQUIRED`` and
    ``check_hostname=True``) are always enforced and cannot be disabled.
    """

    connect_timeout: float = 5.0
    read_timeout: float = 10.0
    write_timeout: float = 5.0
    pool_timeout: float = 5.0
    max_redirects: int = 5
    max_raw_bytes: int = 1_048_576
    max_decoded_bytes: int = 1_048_576
    ca_file: str | None = None

    def __post_init__(self) -> None:
        for field_name in (
            "connect_timeout",
            "read_timeout",
            "write_timeout",
            "pool_timeout",
        ):
            if getattr(self, field_name) <= 0:
                raise ValueError(f"{field_name} must be greater than zero.")
        if self.max_redirects < 0:
            raise ValueError("max_redirects must be non-negative.")
        if self.max_raw_bytes < 0 or self.max_decoded_bytes < 0:
            raise ValueError("max_raw_bytes and max_decoded_bytes must be non-negative.")


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    """Validated target paired with deterministically selected pinned IP.

    ``validated_ips`` is sorted deterministically by ``(ip.version, int(ip))``
    (canonical IPv4 before IPv6, ascending numeric address) and ``pinned_ip`` is
    ``validated_ips[0]``.
    """

    target: ValidatedTarget
    validated_ips: tuple[IPAddress, ...]
    pinned_ip: IPAddress


@dataclass(frozen=True, slots=True)
class RedirectHop:
    """Sanitized metadata recorded for each followed redirect hop."""

    url: str
    origin: str
    status_code: int
    pinned_ip: str
    location: str


@dataclass(frozen=True, slots=True)
class SafeResponse:
    """Sanitized response metadata and optional bounded body.

    ``Set-Cookie`` and ``Set-Cookie2`` headers are always stripped from
    ``headers``. ``body`` is ``None`` unless ``read_body=True`` was requested
    on a ``GET`` request.
    """

    url: str
    origin: str
    status_code: int
    headers: httpx.Headers
    body: bytes | None
    pinned_ip: str
    hops: tuple[RedirectHop, ...]
    is_local_lab: bool


def _is_ip_allowed_for_target(ip: IPAddress, *, is_local_lab: bool) -> bool:
    """Return True if an IP satisfies the policy for local-lab or external mode."""
    if is_local_lab:
        return is_approved_local_lab_ip(ip)
    return not is_prohibited_ip(ip)


def _parse_resolved_ip(raw_addr: str) -> IPAddress:
    """Parse a resolved sockaddr address, rejecting scope IDs or invalid IPs."""
    if not raw_addr or "%" in raw_addr:
        raise DNSValidationError(
            f"Resolved IP address contains an unsupported zone/scope ID: {raw_addr!r}."
        )
    try:
        ip = ipaddress.ip_address(raw_addr)
    except ValueError as exc:
        raise DNSValidationError(f"Malformed resolved IP address: {raw_addr!r}.") from exc
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        raise DNSValidationError(
            f"IPv4-mapped IPv6 address is prohibited: {raw_addr!r}."
        )
    return ip


def resolve_and_validate_target(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
) -> ResolvedTarget:
    """Validate URL, resolve DNS if needed, validate every IP, and pin one IP.

    Local-lab mode is derived exclusively from ``validate_target_url`` against
    the configured ``allowed_origins`` and ``local_lab_origins``.

    Deterministic IP selection:
        All unique validated IPs are sorted by ``(ip.version, int(ip))`` (IPv4
        before IPv6, ascending numeric address) and ``pinned_ip`` is set to
        ``validated_ips[0]``. Any prohibited or mixed DNS answer fails closed.
    """
    target = validate_target_url(
        raw_url,
        allowed_origins=allowed_origins,
        local_lab_origins=local_lab_origins,
    )

    try:
        literal_ip = ipaddress.ip_address(target.hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not _is_ip_allowed_for_target(literal_ip, is_local_lab=target.is_local_lab):
            raise DNSValidationError(
                f"Target IP literal is prohibited by policy: {str(literal_ip)!r}."
            )
        return ResolvedTarget(
            target=target,
            validated_ips=(literal_ip,),
            pinned_ip=literal_ip,
        )

    try:
        addr_infos = socket.getaddrinfo(
            target.hostname,
            target.port,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )
    except socket.gaierror as exc:
        raise DNSValidationError(
            f"DNS resolution failed for {target.hostname!r}."
        ) from exc

    if not addr_infos:
        raise DNSValidationError(
            f"DNS resolution returned no addresses for {target.hostname!r}."
        )

    unique_ips: set[IPAddress] = set()
    for _, _, _, _, sockaddr in addr_infos:
        if not sockaddr:
            raise DNSValidationError("DNS resolution returned an empty socket address.")
        ip = _parse_resolved_ip(str(sockaddr[0]))
        if not _is_ip_allowed_for_target(ip, is_local_lab=target.is_local_lab):
            raise DNSValidationError(
                f"DNS resolution for {target.hostname!r} included prohibited IP {str(ip)!r}."
            )
        unique_ips.add(ip)

    ordered_ips = tuple(sorted(unique_ips, key=lambda item: (item.version, int(item))))
    return ResolvedTarget(
        target=target,
        validated_ips=ordered_ips,
        pinned_ip=ordered_ips[0],
    )


@contextlib.contextmanager
def _map_httpcore_exceptions() -> Iterator[None]:
    """Translate public httpcore exceptions to their public httpx counterparts."""
    try:
        yield
    except Exception as exc:
        mapped_exc: type[httpx.HTTPError] | None = None
        for from_exc, to_exc in _HTTPCORE_TO_HTTPX_EXCEPTIONS:
            if isinstance(exc, from_exc) and (
                mapped_exc is None or issubclass(to_exc, mapped_exc)
            ):
                mapped_exc = to_exc
        if mapped_exc is None:
            raise
        raise mapped_exc(str(exc)) from exc


class _CoreResponseStream(httpx.SyncByteStream):
    """Public SyncByteStream adapter wrapping an httpcore Response stream."""

    def __init__(self, core_response: httpcore.Response) -> None:
        self._core_response = core_response

    def __iter__(self) -> Iterator[bytes]:
        assert isinstance(self._core_response.stream, Iterable)
        with _map_httpcore_exceptions():
            for chunk in self._core_response.stream:
                yield chunk

    def close(self) -> None:
        self._core_response.close()


class PinnedNetworkBackend(httpcore.SyncBackend):
    """httpcore SyncBackend that connects exclusively to the single pinned IP."""

    def __init__(self, resolved: ResolvedTarget) -> None:
        self._resolved = resolved

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        expected = self._resolved.target
        if host != expected.hostname or port != expected.port:
            raise httpcore.ConnectError(
                f"Blocked unpinned connection target {host!r}:{port}."
            )
        pinned = self._resolved.pinned_ip
        if not _is_ip_allowed_for_target(pinned, is_local_lab=expected.is_local_lab):
            raise httpcore.ConnectError(
                f"Blocked prohibited pinned IP {str(pinned)!r}."
            )
        return super().connect_tcp(
            host=str(pinned),
            port=port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.NetworkStream:
        raise httpcore.ConnectError("Unix domain sockets are disabled.")


def _build_ssl_context(
    config: TransportConfig,
    *,
    tls_version: ssl.TLSVersion | None = None,
    minimum_version: ssl.TLSVersion | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS SSLContext with verification and hostname checking enabled."""
    if config.ca_file is not None:
        ssl_context = ssl.create_default_context(cafile=config.ca_file)
    else:
        ssl_context = httpx.create_ssl_context(verify=True, trust_env=False)
    ssl_context.verify_mode = ssl.CERT_REQUIRED
    ssl_context.check_hostname = True
    if tls_version is not None:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ssl_context.minimum_version = tls_version
            ssl_context.maximum_version = tls_version
    elif minimum_version is not None:
        ssl_context.minimum_version = minimum_version
    return ssl_context


class SafeHTTPTransport(httpx.BaseTransport):
    """Single-hop, non-keepalive HTTPX transport pinned to a ResolvedTarget."""

    def __init__(self, resolved: ResolvedTarget, *, config: TransportConfig) -> None:
        ssl_context = _build_ssl_context(config)

        self._pool = httpcore.ConnectionPool(
            ssl_context=ssl_context,
            max_connections=1,
            max_keepalive_connections=0,
            retries=0,
            network_backend=PinnedNetworkBackend(resolved),
        )

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        assert isinstance(request.stream, httpx.SyncByteStream)
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_exceptions():
            core_response = self._pool.handle_request(core_request)

        return httpx.Response(
            status_code=core_response.status,
            headers=core_response.headers,
            stream=_CoreResponseStream(core_response),
            extensions=core_response.extensions,
        )

    def close(self) -> None:
        self._pool.close()


class _BoundedBodyDecoder:
    """Enforce raw and decoded byte limits using bounded streaming decompression.

    Never calls ``zlib.decompressobj.flush()`` because its ``length`` parameter
    is only a buffer hint and does not cap decompressed output size.
    """

    def __init__(
        self,
        content_encoding: str | None,
        *,
        max_raw_bytes: int,
        max_decoded_bytes: int,
    ) -> None:
        encoding = (content_encoding or "identity").strip().lower()
        if encoding not in ("", "identity", "gzip", "x-gzip", "deflate"):
            raise SafeTransportError(
                f"Unsupported Content-Encoding: {encoding!r}."
            )
        self._encoding = "identity" if encoding == "" else encoding
        self._max_raw_bytes = max_raw_bytes
        self._max_decoded_bytes = max_decoded_bytes
        self._raw_total = 0
        self._decoded_total = 0
        self._chunks: list[bytes] = []
        self._decompressor: zlib._Decompress | None = None
        self._deflate_started = False
        self._deflate_prefix = bytearray()

        if self._encoding in ("gzip", "x-gzip"):
            self._decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)

    def feed(self, raw_chunk: bytes) -> None:
        """Validate raw length and decode ``raw_chunk`` within decoded bounds."""
        self._raw_total += len(raw_chunk)
        if self._raw_total > self._max_raw_bytes:
            raise ResponseSizeLimitError(
                f"Raw response exceeded max_raw_bytes ({self._max_raw_bytes})."
            )

        if not raw_chunk:
            return

        if self._encoding == "identity":
            if self._decoded_total + len(raw_chunk) > self._max_decoded_bytes:
                raise ResponseSizeLimitError(
                    f"Response body exceeded max_decoded_bytes ({self._max_decoded_bytes})."
                )
            self._decoded_total += len(raw_chunk)
            self._chunks.append(raw_chunk)
            return

        if self._encoding == "deflate" and not self._deflate_started:
            self._deflate_prefix.extend(raw_chunk)
            if len(self._deflate_prefix) < 2:
                return
            initial_data = bytes(self._deflate_prefix)
            self._deflate_prefix.clear()
            self._start_deflate_with_data(initial_data)
            return

        assert self._decompressor is not None
        if self._decompressor.eof:
            raise SafeTransportError(
                "Unexpected trailing data after compressed response stream."
            )
        self._decompress_bounded(raw_chunk)

    def _start_deflate_with_data(self, initial_data: bytes) -> None:
        """Initialize deflate decompressor, falling back once to raw deflate."""
        self._deflate_started = True
        zlib_decomp = zlib.decompressobj()
        remaining = self._max_decoded_bytes - self._decoded_total
        try:
            out = zlib_decomp.decompress(initial_data, max_length=remaining + 1)
        except zlib.error:
            raw_decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                out = raw_decomp.decompress(initial_data, max_length=remaining + 1)
            except zlib.error as exc:
                raise SafeTransportError("Malformed deflate response stream.") from exc
            self._decompressor = raw_decomp
        else:
            self._decompressor = zlib_decomp

        self._record_decompressed(out, remaining=remaining)

    def _decompress_bounded(self, data: bytes) -> None:
        """Decompress one chunk strictly bounded by remaining decoded capacity."""
        assert self._decompressor is not None
        remaining = self._max_decoded_bytes - self._decoded_total
        try:
            out = self._decompressor.decompress(data, max_length=remaining + 1)
        except zlib.error as exc:
            raise SafeTransportError(
                f"Malformed {self._encoding} response stream."
            ) from exc
        self._record_decompressed(out, remaining=remaining)

    def _record_decompressed(self, out: bytes, *, remaining: int) -> None:
        assert self._decompressor is not None
        if len(out) > remaining or bool(self._decompressor.unconsumed_tail):
            raise ResponseSizeLimitError(
                f"Decoded response exceeded max_decoded_bytes ({self._max_decoded_bytes})."
            )
        if out:
            self._decoded_total += len(out)
            self._chunks.append(out)

    def finalize(self) -> bytes:
        """Verify stream completion without calling unbounded ``flush()``."""
        if self._encoding == "identity":
            return b"".join(self._chunks)

        if self._encoding == "deflate" and not self._deflate_started:
            if not self._deflate_prefix:
                raise SafeTransportError(
                    "Truncated or incomplete deflate response stream."
                )
            initial_data = bytes(self._deflate_prefix)
            self._deflate_prefix.clear()
            self._start_deflate_with_data(initial_data)

        assert self._decompressor is not None
        if not self._decompressor.eof:
            raise SafeTransportError(
                f"Truncated or incomplete {self._encoding} response stream."
            )
        if self._decompressor.unused_data:
            raise SafeTransportError(
                "Unexpected trailing data after compressed response stream."
            )
        return b"".join(self._chunks)


def _parse_connection_nominated_headers(value: str) -> set[str]:
    """Validate and extract lowercase header names from a Connection header."""
    nominated: set[str] = set()
    for raw_token in value.split(","):
        token = raw_token.strip(" \t").lower()
        if not token or not _HTTP_FIELD_NAME_RE.fullmatch(token):
            raise SafeTransportError(
                f"Malformed or empty Connection header token: {raw_token.strip(' \t')!r}."
            )
        nominated.add(token)
    return nominated


def _sanitize_outbound_headers(
    headers: Mapping[str, str] | None,
) -> dict[str, str]:
    """Validate caller headers, strip hop-by-hop headers, and set Accept-Encoding."""
    if headers is None:
        return {"Accept-Encoding": "identity"}

    validated_items: list[tuple[str, str, str]] = []
    nominated_headers: set[str] = set()

    for raw_key, raw_value in headers.items():
        if not isinstance(raw_key, str) or not isinstance(raw_value, str):
            raise SafeTransportError("HTTP header names and values must be strings.")
        if "\r" in raw_key or "\n" in raw_key or "\r" in raw_value or "\n" in raw_value:
            raise SafeTransportError("HTTP headers must not contain CR/LF.")
        lowered = raw_key.lower()
        if lowered in _FORBIDDEN_OUTBOUND_HEADERS:
            raise SafeTransportError(
                f"Header {raw_key!r} is prohibited by safe_request."
            )
        if lowered == "connection":
            nominated_headers.update(_parse_connection_nominated_headers(raw_value))
        validated_items.append((raw_key, raw_value, lowered))

    blocked = _MANAGED_OUTBOUND_HEADERS | _HOP_BY_HOP_HEADERS | nominated_headers
    sanitized = {
        raw_key: raw_value
        for raw_key, raw_value, lowered in validated_items
        if lowered not in blocked
    }
    sanitized["Accept-Encoding"] = "identity"
    return sanitized


def _sanitize_response_headers(headers: httpx.Headers) -> httpx.Headers:
    """Return a copy of response headers with ``Set-Cookie`` headers removed."""
    return httpx.Headers(
        [
            (key, value)
            for key, value in headers.multi_items()
            if key.lower() not in _STRIPPED_RESPONSE_HEADERS
        ]
    )


def _verify_stream_peer_ip(
    network_stream: object, *, expected_ip: IPAddress
) -> str:
    """Verify and return the actual connected peer IP from a stream, failing closed."""
    if network_stream is None or not hasattr(network_stream, "get_extra_info"):
        raise SafeTransportError(
            "Connected peer address could not be verified: missing network stream."
        )

    try:
        server_addr = network_stream.get_extra_info("server_addr")
    except OSError as exc:
        raise SafeTransportError(
            "Connected peer address could not be verified: socket unavailable."
        ) from exc
    if (
        not isinstance(server_addr, tuple)
        or not server_addr
        or not isinstance(server_addr[0], str)
    ):
        raise SafeTransportError(
            "Connected peer address could not be verified: invalid server_addr."
        )

    raw_peer_ip = server_addr[0]
    if "%" in raw_peer_ip:
        raise SafeTransportError(
            f"Connected peer IP contains an unsupported scope ID: {raw_peer_ip!r}."
        )
    try:
        peer_ip = ipaddress.ip_address(raw_peer_ip)
    except ValueError as exc:
        raise SafeTransportError(
            f"Malformed connected peer IP address: {raw_peer_ip!r}."
        ) from exc

    if isinstance(peer_ip, ipaddress.IPv6Address) and peer_ip.ipv4_mapped is not None:
        raise SafeTransportError(
            f"Connected peer used prohibited IPv4-mapped IPv6 address: {raw_peer_ip!r}."
        )

    if peer_ip != expected_ip:
        raise SafeTransportError(
            f"Connected peer IP {str(peer_ip)!r} does not match pinned IP {str(expected_ip)!r}."
        )
    return str(peer_ip)


def _extract_server_ip(response: httpx.Response, *, expected_ip: IPAddress) -> str:
    """Verify and return the actual connected peer IP, failing closed on mismatch."""
    return _verify_stream_peer_ip(
        response.extensions.get("network_stream"),
        expected_ip=expected_ip,
    )


def _is_same_origin(left: ValidatedTarget, right: ValidatedTarget) -> bool:
    """Return True only when normalized scheme, hostname, and port match."""
    return (left.scheme, left.hostname, left.port) == (
        right.scheme,
        right.hostname,
        right.port,
    )


def _check_content_length(headers: httpx.Headers, *, max_raw_bytes: int) -> None:
    """Fail fast when an explicit Content-Length header exceeds max_raw_bytes."""
    raw_value = headers.get("content-length")
    if raw_value is None:
        return
    try:
        declared = int(raw_value.strip())
    except ValueError as exc:
        raise SafeTransportError("Malformed Content-Length header.") from exc
    if declared < 0:
        raise SafeTransportError("Negative Content-Length header is invalid.")
    if declared > max_raw_bytes:
        raise ResponseSizeLimitError(
            f"Declared Content-Length ({declared}) exceeds max_raw_bytes ({max_raw_bytes})."
        )


def _execute_single_hop(
    resolved: ResolvedTarget,
    *,
    method: str,
    outbound_headers: Mapping[str, str],
    read_body: bool,
    config: TransportConfig,
) -> tuple[int, httpx.Headers, bytes | None, str]:
    """Execute one non-redirecting request hop with bounded cleanup."""
    timeout = httpx.Timeout(
        connect=config.connect_timeout,
        read=config.read_timeout,
        write=config.write_timeout,
        pool=config.pool_timeout,
    )
    with SafeHTTPTransport(resolved, config=config) as transport:
        with httpx.Client(
            transport=transport,
            follow_redirects=False,
            trust_env=False,
            cookies=None,
            auth=None,
            timeout=timeout,
        ) as client:
            with client.stream(
                method,
                resolved.target.url,
                headers=outbound_headers,
            ) as response:
                connected_ip = _extract_server_ip(
                    response, expected_ip=resolved.pinned_ip
                )
                sanitized_headers = _sanitize_response_headers(response.headers)
                is_redirect = (
                    response.status_code in REDIRECT_STATUS_CODES
                    and "location" in response.headers
                )

                if (
                    not read_body
                    or is_redirect
                    or method == "HEAD"
                    or response.status_code in (204, 304)
                ):
                    return response.status_code, sanitized_headers, None, connected_ip

                _check_content_length(
                    response.headers, max_raw_bytes=config.max_raw_bytes
                )
                decoder = _BoundedBodyDecoder(
                    response.headers.get("content-encoding"),
                    max_raw_bytes=config.max_raw_bytes,
                    max_decoded_bytes=config.max_decoded_bytes,
                )
                for raw_chunk in response.iter_raw(chunk_size=_STREAM_CHUNK_SIZE):
                    decoder.feed(raw_chunk)
                body = decoder.finalize()
                return response.status_code, sanitized_headers, body, connected_ip


def safe_request(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    method: str = "GET",
    headers: Mapping[str, str] | None = None,
    read_body: bool = False,
    config: TransportConfig | None = None,
) -> SafeResponse:
    """Perform a safe ``GET`` or ``HEAD`` request with per-hop validation.

    Security guarantees:
        - Accepts only ``GET`` and ``HEAD`` methods.
        - Derives local-lab authorization strictly from ``allowed_origins`` and
          ``local_lab_origins`` via :func:`validate_target_url`.
        - Resolves DNS per hop, rejects mixed/prohibited answers, and pins the
          socket to a single deterministically selected IP.
        - Rejects ``Cookie``, ``Authorization``, and ``Proxy-Authorization`` in
          caller headers, disables cookie jars, strips ``Set-Cookie``/``Set-Cookie2``
          from ``SafeResponse.headers``, preserves safe caller headers only on
          same-origin redirects (compared by normalized scheme, hostname, and
          port), and drops all caller-supplied headers on cross-origin redirects.
        - Disables automatic redirects, rejects HTTPS-to-HTTP downgrades,
          detects loops, enforces ``max_redirects``, and preserves ``GET`` as
          ``GET`` and ``HEAD`` as ``HEAD`` across ``301/302/303/307/308``.
        - Enforces timeouts and both raw and decoded response-size bounds.
    """
    if not isinstance(method, str):
        raise SafeTransportError("HTTP method must be a string.")
    normalized_method = method.strip().upper()
    if normalized_method not in ALLOWED_METHODS:
        raise SafeTransportError(
            f"Unsupported HTTP method {method!r}. Only GET and HEAD are allowed."
        )

    effective_config = TransportConfig() if config is None else config
    current_headers = _sanitize_outbound_headers(headers)

    allowed_list = tuple(allowed_origins)
    lab_list = tuple(local_lab_origins)

    current_resolved = resolve_and_validate_target(
        raw_url,
        allowed_origins=allowed_list,
        local_lab_origins=lab_list,
    )
    initial_target = current_resolved.target
    visited_urls: set[str] = {current_resolved.target.url}
    hops: list[RedirectHop] = []

    while True:
        hop_headers = dict(current_headers)
        status_code, resp_headers, body, connected_ip = _execute_single_hop(
            current_resolved,
            method=normalized_method,
            outbound_headers=hop_headers,
            read_body=read_body,
            config=effective_config,
        )

        location = resp_headers.get("location")
        if status_code not in REDIRECT_STATUS_CODES or location is None:
            return SafeResponse(
                url=current_resolved.target.url,
                origin=current_resolved.target.origin,
                status_code=status_code,
                headers=resp_headers,
                body=body,
                pinned_ip=connected_ip,
                hops=tuple(hops),
                is_local_lab=current_resolved.target.is_local_lab,
            )

        if len(hops) >= effective_config.max_redirects:
            raise RedirectValidationError(
                f"Exceeded maximum redirect limit ({effective_config.max_redirects})."
            )

        if not location or any(ch in location for ch in ("\r", "\n", "\x00")):
            raise RedirectValidationError("Malformed redirect Location header.")

        hops.append(
            RedirectHop(
                url=current_resolved.target.url,
                origin=current_resolved.target.origin,
                status_code=status_code,
                pinned_ip=connected_ip,
                location=location,
            )
        )

        next_raw_url = urljoin(current_resolved.target.url, location)
        try:
            next_resolved = resolve_and_validate_target(
                next_raw_url,
                allowed_origins=allowed_list,
                local_lab_origins=lab_list,
            )
        except Exception as exc:
            raise RedirectValidationError(
                f"Redirect target rejected: {exc}"
            ) from exc

        if (
            current_resolved.target.scheme == "https"
            and next_resolved.target.scheme == "http"
        ):
            raise RedirectValidationError(
                "HTTPS-to-HTTP redirect downgrade is not allowed."
            )

        if next_resolved.target.url in visited_urls:
            raise RedirectValidationError("Redirect loop detected.")

        if not _is_same_origin(
            current_resolved.target, next_resolved.target
        ) or not _is_same_origin(initial_target, next_resolved.target):
            current_headers = _sanitize_outbound_headers(None)

        visited_urls.add(next_resolved.target.url)
        current_resolved = next_resolved


class PrimaryHandshakeStatus(StrEnum):
    """Outcome of the primary default-context TLS handshake."""

    SUCCEEDED = "succeeded"
    CERTIFICATE_VERIFICATION_FAILED = "certificate_verification_failed"
    TLS_HANDSHAKE_FAILED = "tls_handshake_failed"
    TRANSPORT_OR_SAFETY_ERROR = "transport_or_safety_error"
    NOT_APPLICABLE = "not_applicable"


class ProtocolSupportStatus(StrEnum):
    """Outcome of probing one specific TLS protocol version."""

    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    INCONCLUSIVE = "inconclusive"


class TLSFailureReason(StrEnum):
    """Sanitized failure classification for primary or per-protocol TLS probes."""

    PROTOCOL_VERSION_ALERT = "protocol_version_alert"
    SERVER_UNSUPPORTED_PROTOCOL = "server_unsupported_protocol"
    HANDSHAKE_FAILURE_ALERT = "handshake_failure_alert"
    CLIENT_PROTOCOL_UNAVAILABLE = "client_protocol_unavailable"
    CLIENT_CONFIGURATION_ERROR = "client_configuration_error"
    CERTIFICATE_VERIFICATION_FAILED = "certificate_verification_failed"
    TLS_ALERT_OR_EOF = "tls_alert_or_eof"
    TIMEOUT = "timeout"
    CONNECTION_ERROR = "connection_error"
    SAFETY_ERROR = "safety_error"


class CertificateVerificationStatus(StrEnum):
    """Strict certificate verification outcome derived from OpenSSL verify codes."""

    VALID = "valid"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    HOSTNAME_MISMATCH = "hostname_mismatch"
    UNTRUSTED_OR_INVALID_CHAIN = "untrusted_or_invalid_chain"
    OTHER_VERIFICATION_FAILURE = "other_verification_failure"
    UNAVAILABLE = "unavailable"


class TLSTransportErrorCategory(StrEnum):
    """Sanitized top-level transport error category for TLS inspection."""

    NONE = "none"
    TARGET_VALIDATION_ERROR = "target_validation_error"
    DNS_VALIDATION_ERROR = "dns_validation_error"
    SAFE_TRANSPORT_ERROR = "safe_transport_error"
    TIMEOUT_ERROR = "timeout_error"
    CONNECTION_ERROR = "connection_error"
    TLS_HANDSHAKE_ERROR = "tls_handshake_error"
    TLS_CONFIGURATION_ERROR = "tls_configuration_error"


@dataclass(frozen=True, slots=True)
class TLSProtocolProbe:
    """Outcome of probing a single TLS protocol version on a fresh pinned socket."""

    protocol: str
    status: ProtocolSupportStatus
    negotiated_cipher: str | None = None
    cipher_bits: int | None = None
    failure_reason: TLSFailureReason | None = None


@dataclass(frozen=True, slots=True)
class TLSCertificateDetails:
    """Sanitized leaf certificate metadata extracted after strict verification."""

    subject_common_name: str | None
    issuer_common_name: str | None
    issuer_organization: str | None
    not_before_epoch: int
    not_after_epoch: int
    subject_alt_names: tuple[str, ...]
    serial_number: str | None
    verified_chain_length: int


@dataclass(frozen=True, slots=True)
class TLSEndpointInspection:
    """Immutable TLS and certificate inspection snapshot from pinned-IP probes."""

    target_origin: str | None
    scheme: str
    is_local_lab: bool
    pinned_ip: str | None
    sni_hostname: str | None
    primary_status: PrimaryHandshakeStatus
    primary_failure_reason: TLSFailureReason | None
    negotiated_protocol: str | None
    negotiated_cipher: str | None
    negotiated_cipher_bits: int | None
    certificate_status: CertificateVerificationStatus
    certificate_verify_code: int | None
    certificate: TLSCertificateDetails | None
    protocol_probes: tuple[TLSProtocolProbe, ...]
    is_complete: bool
    error_category: TLSTransportErrorCategory
    error_message: str | None


_TLS_PROTOCOL_PROBES: tuple[tuple[str, ssl.TLSVersion], ...] = (
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.0", ssl.TLSVersion.TLSv1),
)
_TLS_HAS_FLAGS: dict[ssl.TLSVersion, bool] = {
    ssl.TLSVersion.TLSv1: ssl.HAS_TLSv1,
    ssl.TLSVersion.TLSv1_1: ssl.HAS_TLSv1_1,
    ssl.TLSVersion.TLSv1_2: ssl.HAS_TLSv1_2,
    ssl.TLSVersion.TLSv1_3: ssl.HAS_TLSv1_3,
}
_HOSTNAME_MISMATCH_VERIFY_CODES: frozenset[int] = frozenset({62, 63, 64})
_UNTRUSTED_CHAIN_VERIFY_CODES: frozenset[int] = frozenset(
    {18, 19, 20, 21, 22, 24, 25, 26, 27, 33}
)
_MAX_CERT_TEXT_LEN = 256
_MAX_SAN_ENTRIES = 32


def _sanitize_tls_text(value: str, *, limit: int = _MAX_CERT_TEXT_LEN) -> str:
    """Strip control characters and bound TLS metadata string length."""
    cleaned = "".join(ch if 32 <= ord(ch) != 127 else " " for ch in value).strip()
    if len(cleaned) <= limit:
        return cleaned
    return f"{cleaned[: limit - 3]}..."


def _extract_rdn_field(rdn_seq: object, field_name: str) -> str | None:
    """Extract the first matching RDN attribute from ``getpeercert()``."""
    if not isinstance(rdn_seq, tuple):
        return None
    for rdn in rdn_seq:
        if not isinstance(rdn, tuple):
            continue
        for item in rdn:
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and item[0] == field_name
                and isinstance(item[1], str)
            ):
                return _sanitize_tls_text(item[1])
    return None


def _extract_certificate_details(ssl_obj: object) -> TLSCertificateDetails:
    """Extract sanitized certificate metadata from a verified SSLObject/SSLSocket."""
    getpeercert = getattr(ssl_obj, "getpeercert", None)
    if not callable(getpeercert):
        raise SafeTransportError("TLS peer certificate accessor is unavailable.")
    peercert = getpeercert(False)
    if not isinstance(peercert, dict):
        raise SafeTransportError("Verified peer certificate metadata was unavailable.")

    raw_not_before = peercert.get("notBefore")
    raw_not_after = peercert.get("notAfter")
    if not isinstance(raw_not_before, str) or not isinstance(raw_not_after, str):
        raise SafeTransportError("Verified peer certificate lacked validity dates.")

    not_before_epoch = int(ssl.cert_time_to_seconds(raw_not_before))
    not_after_epoch = int(ssl.cert_time_to_seconds(raw_not_after))

    raw_sans = peercert.get("subjectAltName", ())
    sans: list[str] = []
    if isinstance(raw_sans, tuple):
        for entry in raw_sans[:_MAX_SAN_ENTRIES]:
            if (
                isinstance(entry, tuple)
                and len(entry) == 2
                and isinstance(entry[0], str)
                and isinstance(entry[1], str)
            ):
                sans.append(_sanitize_tls_text(f"{entry[0]}:{entry[1]}"))

    raw_serial = peercert.get("serialNumber")
    serial_number = (
        _sanitize_tls_text(raw_serial) if isinstance(raw_serial, str) else None
    )

    verified_chain_length = 1
    get_verified_chain = getattr(ssl_obj, "get_verified_chain", None)
    if callable(get_verified_chain):
        chain = get_verified_chain()
        if isinstance(chain, list) and chain:
            verified_chain_length = len(chain)

    return TLSCertificateDetails(
        subject_common_name=_extract_rdn_field(peercert.get("subject"), "commonName"),
        issuer_common_name=_extract_rdn_field(peercert.get("issuer"), "commonName"),
        issuer_organization=_extract_rdn_field(
            peercert.get("issuer"), "organizationName"
        ),
        not_before_epoch=not_before_epoch,
        not_after_epoch=not_after_epoch,
        subject_alt_names=tuple(sans),
        serial_number=serial_number,
        verified_chain_length=verified_chain_length,
    )


def _classify_cert_verify_code(verify_code: int | None) -> CertificateVerificationStatus:
    """Map an OpenSSL verify_code to a sanitized certificate failure category."""
    if verify_code == 10:
        return CertificateVerificationStatus.EXPIRED
    if verify_code == 9:
        return CertificateVerificationStatus.NOT_YET_VALID
    if verify_code in _HOSTNAME_MISMATCH_VERIFY_CODES:
        return CertificateVerificationStatus.HOSTNAME_MISMATCH
    if verify_code in _UNTRUSTED_CHAIN_VERIFY_CODES:
        return CertificateVerificationStatus.UNTRUSTED_OR_INVALID_CHAIN
    return CertificateVerificationStatus.OTHER_VERIFICATION_FAILURE


def _unwrap_exception_chain(exc: BaseException) -> list[BaseException]:
    """Return bounded exception chain following ``__cause__`` and ``__context__``."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        chain.append(current)
        current = current.__cause__ or current.__context__
    return chain


@dataclass(frozen=True, slots=True)
class _SingleHandshakeOutcome:
    succeeded: bool
    protocol: str | None = None
    cipher: str | None = None
    cipher_bits: int | None = None
    certificate: TLSCertificateDetails | None = None
    cert_status: CertificateVerificationStatus = CertificateVerificationStatus.UNAVAILABLE
    verify_code: int | None = None
    failure_reason: TLSFailureReason | None = None
    error_category: TLSTransportErrorCategory = TLSTransportErrorCategory.NONE


def _can_initiate_tls_version(
    ssl_context: ssl.SSLContext,
    tls_version: ssl.TLSVersion,
    *,
    server_hostname: str | None,
) -> bool:
    """Verify via MemoryBIO that ``ssl_context`` can locally initiate ``tls_version``."""
    if not _TLS_HAS_FLAGS.get(tls_version, False):
        return False
    if (
        ssl_context.minimum_version != tls_version
        or ssl_context.maximum_version != tls_version
    ):
        return False
    in_bio = ssl.MemoryBIO()
    out_bio = ssl.MemoryBIO()
    try:
        ssl_obj = ssl_context.wrap_bio(
            in_bio,
            out_bio,
            server_side=False,
            server_hostname=server_hostname,
        )
        ssl_obj.do_handshake()
    except ssl.SSLWantReadError:
        return out_bio.pending > 0
    except (ssl.SSLError, ValueError, NotImplementedError):
        return False
    return False


def _classify_tls_exception(
    exc: BaseException,
    *,
    local_version_capable: bool = False,
) -> _SingleHandshakeOutcome:
    """Classify a failed pinned TLS connection/handshake without leaking internals."""
    chain = _unwrap_exception_chain(exc)

    for item in chain:
        if isinstance(item, SafeTransportError):
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=TLSFailureReason.SAFETY_ERROR,
                error_category=TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR,
            )

    for item in chain:
        if isinstance(item, ssl.SSLCertVerificationError):
            raw_code = getattr(item, "verify_code", None)
            verify_code = raw_code if isinstance(raw_code, int) else None
            return _SingleHandshakeOutcome(
                succeeded=False,
                cert_status=_classify_cert_verify_code(verify_code),
                verify_code=verify_code,
                failure_reason=TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED,
                error_category=TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR,
            )

    for item in chain:
        if isinstance(item, ssl.SSLError):
            reason = getattr(item, "reason", None)
            if reason == "TLSV1_ALERT_PROTOCOL_VERSION":
                failure_reason = TLSFailureReason.PROTOCOL_VERSION_ALERT
            elif reason == "SSLV3_ALERT_HANDSHAKE_FAILURE":
                failure_reason = TLSFailureReason.HANDSHAKE_FAILURE_ALERT
            elif reason == "NO_PROTOCOLS_AVAILABLE":
                failure_reason = TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE
            elif reason == "UNSUPPORTED_PROTOCOL":
                failure_reason = (
                    TLSFailureReason.SERVER_UNSUPPORTED_PROTOCOL
                    if local_version_capable
                    else TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE
                )
            else:
                failure_reason = TLSFailureReason.TLS_ALERT_OR_EOF
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=failure_reason,
                error_category=TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR,
            )

    for item in chain:
        if isinstance(item, ValueError):
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=TLSFailureReason.CLIENT_CONFIGURATION_ERROR,
                error_category=TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
            )

    for item in chain:
        if isinstance(item, (httpcore.TimeoutException, TimeoutError, socket.timeout)):
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=TLSFailureReason.TIMEOUT,
                error_category=TLSTransportErrorCategory.TIMEOUT_ERROR,
            )

    return _SingleHandshakeOutcome(
        succeeded=False,
        failure_reason=TLSFailureReason.CONNECTION_ERROR,
        error_category=TLSTransportErrorCategory.CONNECTION_ERROR,
    )


def _perform_pinned_tls_handshake(
    resolved: ResolvedTarget,
    *,
    config: TransportConfig,
    tls_version: ssl.TLSVersion | None = None,
    minimum_version: ssl.TLSVersion | None = None,
) -> _SingleHandshakeOutcome:
    """Open a fresh pinned TCP connection and perform a strict TLS handshake only."""
    try:
        ssl_context = _build_ssl_context(
            config, tls_version=tls_version, minimum_version=minimum_version
        )
    except ValueError:
        if tls_version is not None:
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE,
                error_category=TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR,
            )
        return _SingleHandshakeOutcome(
            succeeded=False,
            failure_reason=TLSFailureReason.CLIENT_CONFIGURATION_ERROR,
            error_category=TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
        )
    except ssl.SSLError as exc:
        if (
            tls_version is not None
            and getattr(exc, "reason", None) == "NO_PROTOCOLS_AVAILABLE"
        ):
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE,
                error_category=TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR,
            )
        return _SingleHandshakeOutcome(
            succeeded=False,
            failure_reason=TLSFailureReason.CLIENT_CONFIGURATION_ERROR,
            error_category=TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
        )
    except OSError:
        return _SingleHandshakeOutcome(
            succeeded=False,
            failure_reason=TLSFailureReason.CLIENT_CONFIGURATION_ERROR,
            error_category=TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
        )

    local_version_capable = False
    if tls_version is not None:
        local_version_capable = _can_initiate_tls_version(
            ssl_context,
            tls_version,
            server_hostname=resolved.target.hostname,
        )
        if not local_version_capable:
            return _SingleHandshakeOutcome(
                succeeded=False,
                failure_reason=TLSFailureReason.CLIENT_PROTOCOL_UNAVAILABLE,
                error_category=TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR,
            )

    backend = PinnedNetworkBackend(resolved)
    raw_stream: httpcore.NetworkStream | None = None
    tls_stream: httpcore.NetworkStream | None = None
    try:
        raw_stream = backend.connect_tcp(
            host=resolved.target.hostname,
            port=resolved.target.port,
            timeout=config.connect_timeout,
        )
        tls_stream = raw_stream.start_tls(
            ssl_context=ssl_context,
            server_hostname=resolved.target.hostname,
            timeout=config.connect_timeout,
        )
        _verify_stream_peer_ip(tls_stream, expected_ip=resolved.pinned_ip)

        ssl_obj = tls_stream.get_extra_info("ssl_object")
        if ssl_obj is None:
            raise SafeTransportError("TLS handshake did not expose ssl_object.")

        raw_protocol = ssl_obj.version()
        negotiated_protocol = "TLSv1.0" if raw_protocol == "TLSv1" else raw_protocol
        cipher_tuple = ssl_obj.cipher()
        cipher_name = cipher_tuple[0] if isinstance(cipher_tuple, tuple) and cipher_tuple else None
        cipher_bits = (
            int(cipher_tuple[2])
            if isinstance(cipher_tuple, tuple)
            and len(cipher_tuple) >= 3
            and isinstance(cipher_tuple[2], int)
            else None
        )
        cert_details = _extract_certificate_details(ssl_obj)
        return _SingleHandshakeOutcome(
            succeeded=True,
            protocol=negotiated_protocol,
            cipher=cipher_name,
            cipher_bits=cipher_bits,
            certificate=cert_details,
            cert_status=CertificateVerificationStatus.VALID,
        )
    except (
        SafeTransportError,
        httpcore.NetworkError,
        httpcore.ProtocolError,
        httpcore.TimeoutException,
        ssl.SSLError,
        OSError,
    ) as exc:
        return _classify_tls_exception(
            exc, local_version_capable=local_version_capable
        )
    finally:
        if tls_stream is not None:
            with contextlib.suppress(Exception):
                tls_stream.close()
        elif raw_stream is not None:
            with contextlib.suppress(Exception):
                raw_stream.close()


def _sanitized_transport_error_message(category: TLSTransportErrorCategory) -> str:
    """Return a static sanitized error message for a transport error category."""
    if category == TLSTransportErrorCategory.TARGET_VALIDATION_ERROR:
        return "Target URL failed safety validation."
    if category == TLSTransportErrorCategory.DNS_VALIDATION_ERROR:
        return "DNS resolution failed target-safety validation."
    if category == TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR:
        return "Connection blocked by transport safety controls."
    if category == TLSTransportErrorCategory.TIMEOUT_ERROR:
        return "TLS connection timed out."
    if category == TLSTransportErrorCategory.CONNECTION_ERROR:
        return "Failed to establish a TCP connection to the target."
    if category == TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR:
        return "TLS handshake failed."
    if category == TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR:
        return "Local TLS client configuration failed."
    return "Transport error occurred."


def inspect_tls_endpoint(
    raw_url: str,
    *,
    allowed_origins: Iterable[str],
    local_lab_origins: Iterable[str] = (),
    config: TransportConfig | None = None,
) -> TLSEndpointInspection:
    """Inspect TLS protocols, negotiated ciphers, and certificate posture safely.

    Security invariants:
      - Re-validates URL and DNS resolution via :func:`resolve_and_validate_target`.
      - Connects strictly to the pinned IP via :class:`PinnedNetworkBackend` and
        verifies the actual connected peer IP on every probe.
      - Always enforces ``CERT_REQUIRED`` and ``check_hostname=True`` without
        ``@SECLEVEL=0``.
      - Performs no HTTP requests and follows no redirects.
    """
    effective_config = TransportConfig() if config is None else config
    allowed_list = tuple(allowed_origins)
    lab_list = tuple(local_lab_origins)

    try:
        validated = validate_target_url(
            raw_url,
            allowed_origins=allowed_list,
            local_lab_origins=lab_list,
        )
    except TargetValidationError:
        return TLSEndpointInspection(
            target_origin=None,
            scheme="",
            is_local_lab=False,
            pinned_ip=None,
            sni_hostname=None,
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=TLSFailureReason.SAFETY_ERROR,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.TARGET_VALIDATION_ERROR,
            error_message=_sanitized_transport_error_message(
                TLSTransportErrorCategory.TARGET_VALIDATION_ERROR
            ),
        )

    if validated.scheme == "http":
        return TLSEndpointInspection(
            target_origin=validated.origin,
            scheme="http",
            is_local_lab=validated.is_local_lab,
            pinned_ip=None,
            sni_hostname=None,
            primary_status=PrimaryHandshakeStatus.NOT_APPLICABLE,
            primary_failure_reason=None,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=True,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )

    try:
        resolved = resolve_and_validate_target(
            raw_url,
            allowed_origins=allowed_list,
            local_lab_origins=lab_list,
        )
    except DNSValidationError:
        return TLSEndpointInspection(
            target_origin=validated.origin,
            scheme=validated.scheme,
            is_local_lab=validated.is_local_lab,
            pinned_ip=None,
            sni_hostname=None,
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=TLSFailureReason.SAFETY_ERROR,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=TLSTransportErrorCategory.DNS_VALIDATION_ERROR,
            error_message=_sanitized_transport_error_message(
                TLSTransportErrorCategory.DNS_VALIDATION_ERROR
            ),
        )

    try:
        ipaddress.ip_address(resolved.target.hostname)
    except ValueError:
        sni_hostname: str | None = resolved.target.hostname
    else:
        sni_hostname = None

    pinned_ip_str = str(resolved.pinned_ip)

    primary = _perform_pinned_tls_handshake(
        resolved,
        config=effective_config,
        minimum_version=ssl.TLSVersion.TLSv1_2,
    )

    if primary.error_category in (
        TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR,
        TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
        TLSTransportErrorCategory.TIMEOUT_ERROR,
        TLSTransportErrorCategory.CONNECTION_ERROR,
    ):
        return TLSEndpointInspection(
            target_origin=resolved.target.origin,
            scheme=resolved.target.scheme,
            is_local_lab=resolved.target.is_local_lab,
            pinned_ip=pinned_ip_str,
            sni_hostname=sni_hostname,
            primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
            primary_failure_reason=primary.failure_reason,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=CertificateVerificationStatus.UNAVAILABLE,
            certificate_verify_code=None,
            certificate=None,
            protocol_probes=(),
            is_complete=False,
            error_category=primary.error_category,
            error_message=_sanitized_transport_error_message(primary.error_category),
        )

    if primary.failure_reason == TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED:
        inconclusive_probes = tuple(
            TLSProtocolProbe(
                protocol=label,
                status=ProtocolSupportStatus.INCONCLUSIVE,
                failure_reason=TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED,
            )
            for label, _ in _TLS_PROTOCOL_PROBES
        )
        return TLSEndpointInspection(
            target_origin=resolved.target.origin,
            scheme=resolved.target.scheme,
            is_local_lab=resolved.target.is_local_lab,
            pinned_ip=pinned_ip_str,
            sni_hostname=sni_hostname,
            primary_status=PrimaryHandshakeStatus.CERTIFICATE_VERIFICATION_FAILED,
            primary_failure_reason=TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED,
            negotiated_protocol=None,
            negotiated_cipher=None,
            negotiated_cipher_bits=None,
            certificate_status=primary.cert_status,
            certificate_verify_code=primary.verify_code,
            certificate=None,
            protocol_probes=inconclusive_probes,
            is_complete=False,
            error_category=TLSTransportErrorCategory.NONE,
            error_message=None,
        )

    if primary.succeeded:
        primary_status = PrimaryHandshakeStatus.SUCCEEDED
        primary_failure_reason: TLSFailureReason | None = None
    else:
        primary_status = PrimaryHandshakeStatus.TLS_HANDSHAKE_FAILED
        primary_failure_reason = primary.failure_reason

    probes: list[TLSProtocolProbe] = []
    highest_verified_outcome: _SingleHandshakeOutcome | None = (
        primary if primary.succeeded else None
    )
    cert_failure_outcome: _SingleHandshakeOutcome | None = None

    for label, tls_ver in _TLS_PROTOCOL_PROBES:
        outcome = _perform_pinned_tls_handshake(
            resolved, config=effective_config, tls_version=tls_ver
        )
        if outcome.error_category in (
            TLSTransportErrorCategory.SAFE_TRANSPORT_ERROR,
            TLSTransportErrorCategory.TLS_CONFIGURATION_ERROR,
        ):
            return TLSEndpointInspection(
                target_origin=resolved.target.origin,
                scheme=resolved.target.scheme,
                is_local_lab=resolved.target.is_local_lab,
                pinned_ip=pinned_ip_str,
                sni_hostname=sni_hostname,
                primary_status=PrimaryHandshakeStatus.TRANSPORT_OR_SAFETY_ERROR,
                primary_failure_reason=outcome.failure_reason,
                negotiated_protocol=None,
                negotiated_cipher=None,
                negotiated_cipher_bits=None,
                certificate_status=CertificateVerificationStatus.UNAVAILABLE,
                certificate_verify_code=None,
                certificate=None,
                protocol_probes=(),
                is_complete=False,
                error_category=outcome.error_category,
                error_message=_sanitized_transport_error_message(outcome.error_category),
            )
        if outcome.succeeded and outcome.protocol == label:
            probes.append(
                TLSProtocolProbe(
                    protocol=label,
                    status=ProtocolSupportStatus.SUPPORTED,
                    negotiated_cipher=outcome.cipher,
                    cipher_bits=outcome.cipher_bits,
                )
            )
            if highest_verified_outcome is None:
                highest_verified_outcome = outcome
        elif outcome.succeeded:
            probes.append(
                TLSProtocolProbe(
                    protocol=label,
                    status=ProtocolSupportStatus.INCONCLUSIVE,
                    failure_reason=TLSFailureReason.TLS_ALERT_OR_EOF,
                )
            )
        elif outcome.failure_reason in (
            TLSFailureReason.PROTOCOL_VERSION_ALERT,
            TLSFailureReason.SERVER_UNSUPPORTED_PROTOCOL,
        ):
            probes.append(
                TLSProtocolProbe(
                    protocol=label,
                    status=ProtocolSupportStatus.UNSUPPORTED,
                    failure_reason=outcome.failure_reason,
                )
            )
        else:
            if (
                outcome.failure_reason
                == TLSFailureReason.CERTIFICATE_VERIFICATION_FAILED
                and cert_failure_outcome is None
            ):
                cert_failure_outcome = outcome
            probes.append(
                TLSProtocolProbe(
                    protocol=label,
                    status=ProtocolSupportStatus.INCONCLUSIVE,
                    failure_reason=outcome.failure_reason,
                )
            )

    if primary.succeeded or (
        highest_verified_outcome is not None and cert_failure_outcome is None
    ):
        assert highest_verified_outcome is not None
        cert_status = CertificateVerificationStatus.VALID
        cert_verify_code = None
        cert_details = highest_verified_outcome.certificate
        neg_protocol = highest_verified_outcome.protocol
        neg_cipher = highest_verified_outcome.cipher
        neg_bits = highest_verified_outcome.cipher_bits
        top_error_cat = TLSTransportErrorCategory.NONE
        top_error_msg = None
    elif cert_failure_outcome is not None:
        cert_status = cert_failure_outcome.cert_status
        cert_verify_code = cert_failure_outcome.verify_code
        cert_details = None
        neg_protocol = None
        neg_cipher = None
        neg_bits = None
        top_error_cat = TLSTransportErrorCategory.NONE
        top_error_msg = None
    else:
        cert_status = CertificateVerificationStatus.UNAVAILABLE
        cert_verify_code = None
        cert_details = None
        neg_protocol = None
        neg_cipher = None
        neg_bits = None
        top_error_cat = TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR
        top_error_msg = _sanitized_transport_error_message(
            TLSTransportErrorCategory.TLS_HANDSHAKE_ERROR
        )

    is_complete = (
        cert_status == CertificateVerificationStatus.VALID
        and all(
            p.status
            in (ProtocolSupportStatus.SUPPORTED, ProtocolSupportStatus.UNSUPPORTED)
            for p in probes
        )
    )

    return TLSEndpointInspection(
        target_origin=resolved.target.origin,
        scheme=resolved.target.scheme,
        is_local_lab=resolved.target.is_local_lab,
        pinned_ip=pinned_ip_str,
        sni_hostname=sni_hostname,
        primary_status=primary_status,
        primary_failure_reason=primary_failure_reason,
        negotiated_protocol=neg_protocol,
        negotiated_cipher=neg_cipher,
        negotiated_cipher_bits=neg_bits,
        certificate_status=cert_status,
        certificate_verify_code=cert_verify_code,
        certificate=cert_details,
        protocol_probes=tuple(probes),
        is_complete=is_complete,
        error_category=top_error_cat,
        error_message=top_error_msg,
    )
