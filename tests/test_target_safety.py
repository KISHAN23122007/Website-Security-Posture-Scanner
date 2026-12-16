"""Focused tests for URL-level target safety and origin allowlist enforcement."""

from __future__ import annotations

import socket

import pytest

from website_security_posture_scanner.target_safety import (
    TargetValidationError,
    ValidatedTarget,
    normalize_origin,
    validate_target_url,
)


class TestValidAndNormalizedTargets:
    """Valid HTTP/HTTPS targets matching exact normalized origins."""

    def test_accepts_exact_https_origin_and_normalizes_defaults(self) -> None:
        result = validate_target_url(
            "HTTPS://Example.COM:443/login?next=/dashboard",
            allowed_origins=["https://example.com"],
        )

        assert result == ValidatedTarget(
            url="https://example.com/login?next=/dashboard",
            origin="https://example.com",
            scheme="https",
            hostname="example.com",
            port=443,
            is_local_lab=False,
        )

    def test_accepts_http_with_non_default_port_and_normalizes_empty_path(self) -> None:
        result = validate_target_url(
            "http://app.example.com:8080",
            allowed_origins=["http://APP.EXAMPLE.COM:8080"],
        )

        assert result == ValidatedTarget(
            url="http://app.example.com:8080/",
            origin="http://app.example.com:8080",
            scheme="http",
            hostname="app.example.com",
            port=8080,
            is_local_lab=False,
        )

    def test_normalizes_default_http_port_in_allowlist_and_target(self) -> None:
        result = validate_target_url(
            "http://example.com/status",
            allowed_origins=["http://example.com:80"],
        )

        assert result.origin == "http://example.com"
        assert result.port == 80
        assert result.url == "http://example.com/status"

    def test_normalizes_trailing_dot_hostname(self) -> None:
        result = validate_target_url(
            "https://Example.COM./",
            allowed_origins=["https://example.com"],
        )

        assert result.hostname == "example.com"
        assert result.origin == "https://example.com"
        assert result.url == "https://example.com/"

    def test_normalizes_idna_unicode_and_punycode_equivalently(self) -> None:
        from_unicode = validate_target_url(
            "https://BÜCHER.example/info",
            allowed_origins=["https://xn--bcher-kva.example"],
        )
        from_punycode = validate_target_url(
            "https://XN--BCHER-KVA.EXAMPLE/info",
            allowed_origins=["https://BÜCHER.example"],
        )

        assert from_unicode.hostname == "xn--bcher-kva.example"
        assert from_unicode.origin == "https://xn--bcher-kva.example"
        assert from_punycode == from_unicode

    def test_normalizes_global_ipv6_literal(self) -> None:
        result = validate_target_url(
            "https://[2606:4700:4700:0000:0000:0000:0000:1111]:443/check",
            allowed_origins=["https://[2606:4700:4700::1111]"],
        )

        assert result.hostname == "2606:4700:4700::1111"
        assert result.origin == "https://[2606:4700:4700::1111]"
        assert result.url == "https://[2606:4700:4700::1111]/check"


class TestAllowlistEnforcement:
    """Exact origin matching and fail-closed allowlist behaviour."""

    def test_empty_allowlists_fail_closed(self) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url("https://example.com", allowed_origins=[])

    @pytest.mark.parametrize(
        "candidate",
        [
            "https://other.example.com",
            "http://example.com",
            "https://example.com:8443",
            "https://sub.example.com",
            "https://notexample.com",
        ],
    )
    def test_rejects_non_exact_origin_matches(self, candidate: str) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                candidate,
                allowed_origins=["https://example.com"],
            )

    @pytest.mark.parametrize(
        "bad_origin",
        [
            "https://example.com/",
            "https://example.com/path",
            "https://example.com?a=1",
            "https://example.com#frag",
            "ftp://example.com",
        ],
    )
    def test_normalize_origin_rejects_paths_queries_fragments_and_bad_schemes(
        self, bad_origin: str
    ) -> None:
        with pytest.raises(TargetValidationError):
            normalize_origin(bad_origin)


class TestLocalLabTargets:
    """Explicitly allowlisted local lab targets vs prohibited local/public targets."""

    @pytest.mark.parametrize(
        ("target_url", "lab_origin", "expected_origin"),
        [
            ("http://127.0.0.1:8080/health", "http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://localhost:8081/", "http://localhost:8081", "http://localhost:8081"),
            ("http://[::1]:8080/index.html", "http://[0:0:0:0:0:0:0:1]:8080", "http://[::1]:8080"),
            ("http://10.0.0.5:8080", "http://10.0.0.5:8080", "http://10.0.0.5:8080"),
            ("http://172.16.10.20:8080", "http://172.16.10.20:8080", "http://172.16.10.20:8080"),
            ("http://192.168.10.20:8000", "http://192.168.10.20:8000", "http://192.168.10.20:8000"),
            ("http://[fc00::1]:8080", "http://[fc00::1]:8080", "http://[fc00::1]:8080"),
            ("http://[fd12:3456:789a::1]:8080", "http://[fd12:3456:789a::1]:8080", "http://[fd12:3456:789a::1]:8080"),
            ("http://nginx-good.local:8080", "http://nginx-good.local:8080", "http://nginx-good.local:8080"),
            ("http://nginx-bad.test", "http://nginx-bad.test:80", "http://nginx-bad.test"),
        ],
    )
    def test_permits_explicitly_allowlisted_local_lab_targets(
        self, target_url: str, lab_origin: str, expected_origin: str
    ) -> None:
        result = validate_target_url(
            target_url,
            allowed_origins=[],
            local_lab_origins=[lab_origin],
        )

        assert result.origin == expected_origin
        assert result.is_local_lab is True

    def test_rejects_local_lab_target_with_mismatched_port_or_scheme(self) -> None:
        for bad_url in (
            "http://127.0.0.1:9000/",
            "https://127.0.0.1:8080/",
            "http://localhost:8080/",
        ):
            with pytest.raises(TargetValidationError):
                validate_target_url(
                    bad_url,
                    allowed_origins=[],
                    local_lab_origins=["http://127.0.0.1:8080"],
                )

    @pytest.mark.parametrize(
        "misplaced_local_origin",
        [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://10.0.0.5",
            "http://192.168.1.10",
            "http://localhost:8080",
            "http://app.local:8080",
            "http://nginx-bad.test",
            "https://site.test",
            "http://nginx-good",
        ],
    )
    def test_rejects_local_origins_placed_in_external_allowed_origins(
        self, misplaced_local_origin: str
    ) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                misplaced_local_origin,
                allowed_origins=[misplaced_local_origin],
            )

    def test_rejects_unlisted_reserved_lab_hostname(self) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                "http://nginx-bad.test/",
                allowed_origins=["https://example.com"],
                local_lab_origins=["http://nginx-good.test"],
            )

    @pytest.mark.parametrize(
        "invalid_lab_origin",
        [
            "https://example.com",
            "https://sub.example.org:8443",
            "http://nginx-bad",
            "http://intranet",
            "http://8.8.8.8",
            "http://169.254.169.254",
            "http://[fe80::1]",
            "http://0.0.0.0",
            "http://[::]",
            "http://224.0.0.1",
            "http://[ff02::1]",
            "http://240.0.0.1",
            "http://100.64.0.1",
            "http://192.0.2.1",
            "http://[2001:db8::1]",
            "http://[::ffff:127.0.0.1]",
        ],
    )
    def test_rejects_public_and_non_lab_special_origins_in_local_lab_origins(
        self, invalid_lab_origin: str
    ) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                invalid_lab_origin,
                allowed_origins=[],
                local_lab_origins=[invalid_lab_origin],
            )


class TestProhibitedIPsAndInvalidURLs:
    """Reject prohibited IP literals, credentials, bad schemes, fragments, and malformed hosts."""

    @pytest.mark.parametrize(
        "prohibited_url",
        [
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://10.0.0.1/",
            "http://172.16.0.1/",
            "http://192.168.1.1/",
            "http://[fc00::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/",
            "http://0.0.0.0/",
            "http://[::]/",
            "http://100.64.0.1/",
            "http://224.0.0.1/",
            "http://240.0.0.1/",
            "http://[2001:db8::1]/",
            "http://[::ffff:127.0.0.1]/",
        ],
    )
    def test_rejects_unapproved_prohibited_ip_literals(self, prohibited_url: str) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                prohibited_url,
                allowed_origins=["https://example.com"],
                local_lab_origins=["http://127.0.0.1:8080"],
            )

    @pytest.mark.parametrize(
        "ambiguous_url",
        [
            "http://127.1/",
            "http://127.0.1/",
            "http://2130706433/",
            "http://0x7f000001/",
            "http://0x7f.0.0.1/",
            "http://0177.0.0.1/",
            "http://017700000001/",
            "http://127.0.0.1./",
            "http://１２７．０．０．１/",
            "https://example.123/",
        ],
    )
    def test_rejects_ambiguous_and_non_standard_numeric_ipv4_forms(
        self, ambiguous_url: str
    ) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                ambiguous_url,
                allowed_origins=["https://example.com"],
                local_lab_origins=["http://127.0.0.1"],
            )

    @pytest.mark.parametrize(
        "invalid_url",
        [
            "",
            "example.com",
            "//example.com",
            "ftp://example.com",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hello",
            "gopher://example.com",
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://@example.com/",
            "https://example.com#section",
            "https://example.com/#",
            "https://example.com#@evil.com",
            "https://example.com\\@evil.com",
            "https://evil.com\\@example.com",
            "https://example.com\\path",
            "https://example.com/a\\b",
            "https://example.com/?next=\\evil",
            "https://example%2ecom/",
            "https://exa%6dple.com/",
            "https://example.com:",
            "https://[::1]:",
            "https://example.com:0",
            "https://example.com:65536",
            "https://example.com:abc",
            "https://example.com:0443",
            "https://[::1",
            "https://[::1]]",
            "https://::1/",
            "https://[not-ipv6]/",
            "https://[fe80::1%eth0]/",
            "https://[fe80::1%25eth0]/",
            "https://[127.0.0.1]/",
            "https://example.com../",
            "https://.example.com/",
            "https://-bad.example.com/",
            "https://example.com/path with spaces",
            "https://example.com/\n",
            "https://bad\u200bhost.example/",
        ],
    )
    def test_rejects_invalid_and_edge_case_urls(self, invalid_url: str) -> None:
        with pytest.raises(TargetValidationError):
            validate_target_url(
                invalid_url,
                allowed_origins=["https://example.com"],
                local_lab_origins=["http://[::1]:8080"],
            )


def test_performs_no_dns_resolution_or_network_requests(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _forbid_network(*args: object, **kwargs: object) -> object:
        raise AssertionError("target_safety must not perform DNS or network calls")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setattr(socket, "gethostbyname", _forbid_network)
    monkeypatch.setattr(socket, "create_connection", _forbid_network)

    result = validate_target_url(
        "https://example.com/about",
        allowed_origins=["https://example.com"],
    )
    assert result.origin == "https://example.com"
