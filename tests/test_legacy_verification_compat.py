"""Old and new ownership-verification protocol identifiers must both verify.

Challenges issued before the project rename persist their previous DNS/file
location and a token carrying the previous prefix. They must keep verifying,
while all newly issued challenges use the neutral identifiers.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import secrets

import httpx
import pytest

from website_security_posture_scanner.ownership_verification import (
    DNS_TXT_RECORD_PREFIX,
    FILE_TOKEN_WELL_KNOWN_PATH,
    LEGACY_DNS_TXT_RECORD_PREFIX,
    LEGACY_FILE_TOKEN_WELL_KNOWN_PATH,
    LEGACY_TOKEN_PREFIX,
    TOKEN_PREFIX,
    OwnershipVerificationService,
)
from website_security_posture_scanner.safe_transport import SafeResponse
from website_security_posture_scanner.storage import (
    OwnershipChallengeRepository,
    create_sqlite_engine,
    init_db,
)
from website_security_posture_scanner.storage.repository import (
    ScannerPolicyConfig,
    SiteRepository,
    compute_ownership_token_hash,
)

_T0 = datetime(2026, 12, 6, 12, 0, 0, tzinfo=UTC)


def _services(txt_resolver=None, http_fetcher=None):
    engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=())
    sites = SiteRepository(engine, policy)
    challenges = OwnershipChallengeRepository(engine, policy)
    svc = OwnershipVerificationService(
        challenges, site_repo=sites, txt_resolver=txt_resolver, http_fetcher=http_fetcher
    )
    return sites, challenges, svc


def _issue_legacy(challenges, site_id, *, method, location):
    """Persist a challenge exactly as a pre-rename installation would have."""
    raw_token = f"{LEGACY_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    salt = secrets.token_hex(16)
    view = challenges.issue_challenge(
        site_id,
        method=method,
        expected_location=location,
        token_salt=salt,
        token_hash=compute_ownership_token_hash(token_salt=salt, raw_token=raw_token),
        now=_T0,
    )
    return view, raw_token


def _response(url: str, body: bytes) -> SafeResponse:
    return SafeResponse(
        url=url,
        origin=url.rsplit("/.well-known", 1)[0],
        status_code=200,
        headers=httpx.Headers({"content-type": "text/plain; charset=utf-8"}),
        body=body,
        pinned_ip="93.184.216.34",
        hops=(),
        is_local_lab=False,
    )


def test_new_challenges_use_neutral_identifiers():
    sites, _, svc = _services()
    site = sites.register_site(name="Site", target_url="https://new.example.com", now=_T0)
    dns = svc.issue_challenge(site.id, method="dns_txt", now=_T0)
    assert dns.challenge.expected_location == f"{DNS_TXT_RECORD_PREFIX}.new.example.com"
    assert dns.raw_token.startswith(TOKEN_PREFIX)
    http_issue = svc.issue_challenge(site.id, method="file_token", now=_T0 + timedelta(seconds=1))
    assert http_issue.challenge.expected_location == (
        f"https://new.example.com{FILE_TOKEN_WELL_KNOWN_PATH}"
    )
    for value in (dns.challenge.expected_location, http_issue.challenge.expected_location, dns.raw_token):
        assert "cehpoint" not in value.lower()


def test_new_protocol_dns_end_to_end_verifies():
    seen = []
    sites, _, svc = _services(txt_resolver=lambda name: (seen.append(name), (holder[0],))[1])
    holder = [""]
    site = sites.register_site(name="Site", target_url="https://dns-new.example.com", now=_T0)
    issued = svc.issue_challenge(site.id, method="dns_txt", now=_T0)
    holder[0] = issued.raw_token
    outcome = svc.verify_challenge(issued.challenge.id, now=_T0 + timedelta(seconds=5))
    assert outcome.verified is True
    assert seen == ["_wsps-verification.dns-new.example.com"]


def test_legacy_dns_challenge_still_verifies_at_legacy_location():
    seen = []
    holder = [""]
    sites, challenges, svc = _services(txt_resolver=lambda name: (seen.append(name), (holder[0],))[1])
    site = sites.register_site(name="Legacy", target_url="https://dns-old.example.com", now=_T0)
    view, raw_token = _issue_legacy(
        challenges, site.id, method="dns_txt",
        location=f"{LEGACY_DNS_TXT_RECORD_PREFIX}.dns-old.example.com",
    )
    holder[0] = raw_token
    outcome = svc.verify_challenge(view.id, now=_T0 + timedelta(seconds=5))
    assert outcome.verified is True
    assert outcome.site.id == site.id
    # The stored (legacy) location is the one that is probed, not the new one.
    assert seen == [f"{LEGACY_DNS_TXT_RECORD_PREFIX}.dns-old.example.com"]


def test_legacy_file_token_challenge_still_verifies_at_legacy_url():
    holder = [b""]
    fetched = []

    def fetcher(url, **kwargs):
        fetched.append(url)
        return _response(url, holder[0])

    sites, challenges, svc = _services(http_fetcher=fetcher)
    site = sites.register_site(name="Legacy", target_url="https://file-old.example.com", now=_T0)
    view, raw_token = _issue_legacy(
        challenges, site.id, method="file_token",
        location=f"https://file-old.example.com{LEGACY_FILE_TOKEN_WELL_KNOWN_PATH}",
    )
    holder[0] = raw_token.encode() + b"\n"
    outcome = svc.verify_challenge(view.id, now=_T0 + timedelta(seconds=5))
    assert outcome.verified is True
    assert fetched == [f"https://file-old.example.com{LEGACY_FILE_TOKEN_WELL_KNOWN_PATH}"]


def test_legacy_challenge_with_wrong_token_is_still_rejected():
    sites, challenges, svc = _services(txt_resolver=lambda name: (f"{LEGACY_TOKEN_PREFIX}WRONG_TOKEN_0000000000000000",))
    site = sites.register_site(name="Legacy", target_url="https://neg.example.com", now=_T0)
    view, _ = _issue_legacy(
        challenges, site.id, method="dns_txt",
        location=f"{LEGACY_DNS_TXT_RECORD_PREFIX}.neg.example.com",
    )
    outcome = svc.verify_challenge(view.id, now=_T0 + timedelta(seconds=5))
    assert outcome.verified is False
    assert outcome.error_code == "token_not_found"


@pytest.mark.parametrize(
    "bad_location",
    [
        "_evil-verification.tamper.example.com",
        "_wsps-verification.other-host.example.com",
        "_cehpoint-verification.other-host.example.com",
    ],
)
def test_tampered_stored_location_is_rejected(bad_location):
    sites, challenges, svc = _services(txt_resolver=lambda name: ("unused",))
    site = sites.register_site(name="Tamper", target_url="https://tamper.example.com", now=_T0)
    view, raw_token = _issue_legacy(challenges, site.id, method="dns_txt", location=bad_location)
    outcome = svc.verify_challenge(view.id, now=_T0 + timedelta(seconds=5))
    assert outcome.verified is False
    assert outcome.error_code == "invalid_expected_location"


def test_stored_hash_domain_is_unchanged_for_existing_challenges():
    """Pin the frozen hash domain with a known-answer vector computed pre-rename."""
    import hashlib
    import hmac

    salt = "00112233445566778899aabbccddeeff"
    token = "cehpoint-verify-KNOWN_ANSWER_TOKEN_0123456789"
    expected = hmac.new(
        bytes.fromhex(salt),
        b"cehpoint.fr02.ownership_challenge.v1\x00" + token.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    assert compute_ownership_token_hash(token_salt=salt, raw_token=token) == expected
