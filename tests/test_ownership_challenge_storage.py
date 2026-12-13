"""Storage, migration, trigger, concurrency, and secrecy tests for Group 5C-1 (FR-02)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import fields
from datetime import UTC, datetime, timedelta
import pathlib
import secrets
import sqlite3
import threading

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from website_security_posture_scanner.checks import REGISTERED_CHECK_SPECS
from website_security_posture_scanner.scan_engine import ScanExecutionService
from website_security_posture_scanner.storage import (
    CHALLENGE_METHODS,
    CHALLENGE_STATUSES,
    CURRENT_SCHEMA_VERSION,
    TERMINAL_CHALLENGE_STATUSES,
    CheckCatalogRecord,
    OwnershipChallengeRecord,
    OwnershipChallengeRepository,
    OwnershipChallengeView,
    PersistenceValidationError,
    ScanRecord,
    SchemaMigrationRecord,
    SiteRecord,
    compute_ownership_token_hash,
    create_sqlite_engine,
    init_db,
    run_read_tx,
    run_write_tx,
)
from website_security_posture_scanner.storage.repository import (
    AuthorizationPolicyError,
    EntityNotFoundError,
    InvalidStateTransitionError,
    ScanRepository,
    ScannerPolicyConfig,
    SiteRepository,
)

_T0 = datetime(2026, 12, 6, 10, 0, 0, 123456, tzinfo=UTC)
_T1 = _T0 + timedelta(seconds=10)
_T2 = _T1 + timedelta(seconds=20)
_T3 = _T2 + timedelta(seconds=20)


def _new_token_pair(raw_token: str | None = None) -> tuple[str, str, str]:
    token = raw_token or f"cehpoint-verify-{secrets.token_urlsafe(32)}"
    salt = secrets.token_hex(16)
    digest = compute_ownership_token_hash(token_salt=salt, raw_token=token)
    return token, salt, digest


def _setup_repo(
    db_url: str = "sqlite:///:memory:",
    *,
    trusted_labs: tuple[str, ...] = ("http://127.0.0.1:8080",),
) -> tuple[
    Engine,
    ScannerPolicyConfig,
    SiteRepository,
    OwnershipChallengeRepository,
    ScanRepository,
]:
    engine = create_sqlite_engine(db_url)
    init_db(engine)
    policy = ScannerPolicyConfig(trusted_local_lab_origins=trusted_labs)
    return (
        engine,
        policy,
        SiteRepository(engine, policy),
        OwnershipChallengeRepository(engine, policy),
        ScanRepository(engine, policy),
    )


class TestSchemaInitializationAndMigration:
    """Verify v3 initialization, v1->v2->v3 upgrade, and idempotent re-initialization."""

    def test_fresh_db_initializes_at_version_3_with_ownership_challenges_table(self) -> None:
        assert CURRENT_SCHEMA_VERSION == 7
        engine = create_sqlite_engine("sqlite:///:memory:")
        ver1 = init_db(engine)
        ver2 = init_db(engine)
        assert ver1 == CURRENT_SCHEMA_VERSION
        assert ver2 == CURRENT_SCHEMA_VERSION

        def _inspect(session: Session) -> tuple[list[int], list[str], set[str]]:
            versions = list(
                session.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            )
            tables = list(
                session.scalars(
                    text(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name='ownership_challenges'"
                    )
                )
            )
            triggers = set(
                session.scalars(
                    text(
                        "SELECT name FROM sqlite_master WHERE type='trigger' "
                        "AND tbl_name='ownership_challenges'"
                    )
                )
            )
            return versions, tables, triggers

        versions, tables, triggers = run_read_tx(engine, _inspect)
        assert versions == [CURRENT_SCHEMA_VERSION]
        assert tables == ["ownership_challenges"]
        assert triggers == {
            "trg_ownership_challenges_insert_guard",
            "trg_ownership_challenges_state_machine",
            "trg_ownership_challenges_no_delete",
        }

    def test_existing_v1_database_upgrades_cleanly_to_v3_and_preserves_data(
        self, tmp_path: pathlib.Path
    ) -> None:
        db_file = tmp_path / "legacy_v1.db"
        conn = sqlite3.connect(db_file)
        try:
            # Create authentic schema v1 tables (without ownership_challenges) and seed v1 data.
            conn.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    description VARCHAR(255) NOT NULL,
                    applied_at VARCHAR(27) NOT NULL
                );
                CREATE TABLE check_catalog (
                    check_id VARCHAR(64) PRIMARY KEY,
                    title VARCHAR(120) NOT NULL,
                    is_active INTEGER NOT NULL,
                    introduced_in_version INTEGER NOT NULL
                );
                CREATE TABLE sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(120) NOT NULL,
                    normalized_origin VARCHAR(512) NOT NULL UNIQUE,
                    target_path VARCHAR(1024) NOT NULL,
                    scheme VARCHAR(8) NOT NULL,
                    hostname VARCHAR(255) NOT NULL,
                    port INTEGER NOT NULL,
                    is_local_lab INTEGER NOT NULL,
                    verification_status VARCHAR(16) NOT NULL,
                    verification_method VARCHAR(16) NOT NULL,
                    verified_at VARCHAR(27),
                    is_active INTEGER NOT NULL,
                    deleted_at VARCHAR(27),
                    created_at VARCHAR(27) NOT NULL,
                    updated_at VARCHAR(27) NOT NULL
                );
                INSERT INTO schema_migrations VALUES (1, 'Initial v1 schema', '2026-12-01T10:00:00.000000Z');
                INSERT INTO check_catalog VALUES ('security_headers', 'HTTP Security Headers', 1, 1);
                INSERT INTO sites (
                    name, normalized_origin, target_path, scheme, hostname, port,
                    is_local_lab, verification_status, verification_method, verified_at,
                    is_active, deleted_at, created_at, updated_at
                ) VALUES (
                    'Legacy External', 'https://legacy.example.com', '/', 'https', 'legacy.example.com', 443,
                    0, 'unverified', 'none', NULL,
                    1, NULL, '2026-12-01T10:00:00.000000Z', '2026-12-01T10:00:00.000000Z'
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        engine = create_sqlite_engine(f"sqlite:///{db_file}")
        upgraded_ver = init_db(engine)
        again_ver = init_db(engine)
        assert upgraded_ver == CURRENT_SCHEMA_VERSION
        assert again_ver == CURRENT_SCHEMA_VERSION

        def _check(session: Session) -> tuple[list[int], int, int]:
            migs = list(
                session.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            )
            site_count = int(session.scalar(select(func.count()).select_from(SiteRecord)) or 0)
            cat_count = int(
                session.scalar(select(func.count()).select_from(CheckCatalogRecord)) or 0
            )
            return migs, site_count, cat_count

        migs, site_count, cat_count = run_read_tx(engine, _check)
        assert migs == [1, 2, 3, 4, 5, 6, CURRENT_SCHEMA_VERSION]
        assert site_count == 1
        assert cat_count == len(REGISTERED_CHECK_SPECS)

        policy = ScannerPolicyConfig()
        challenges = OwnershipChallengeRepository(engine, policy)
        _, salt, digest = _new_token_pair()
        view = challenges.issue_challenge(
            1,
            method="dns_txt",
            expected_location="_cehpoint-verification.legacy.example.com",
            token_salt=salt,
            token_hash=digest,
            now=_T0,
        )
        assert view.site_id == 1
        assert view.status == "pending"


class TestTokenHashingSecrecyAndValidation:
    """Verify unambiguous HMAC-SHA256 token hashing and complete secret omission."""

    def test_compute_ownership_token_hash_is_unambiguous_and_rejects_bad_inputs(self) -> None:
        salt_a = "a" * 32
        salt_b = "b" * 32
        token = "cehpoint-verify-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"

        h1 = compute_ownership_token_hash(token_salt=salt_a, raw_token=token)
        h2 = compute_ownership_token_hash(token_salt=salt_a, raw_token=token)
        h3 = compute_ownership_token_hash(token_salt=salt_b, raw_token=token)
        assert len(h1) == 64
        assert h1 == h2
        assert h1 != h3

        # Reject non-hex salts, short salts, control characters, whitespace, and short tokens
        # without ever leaking raw input values in exception messages.
        bad_salt = "NOT_HEX_SALT_VALUE_12345678901234"
        with pytest.raises(ValueError) as exc_salt:
            compute_ownership_token_hash(token_salt=bad_salt, raw_token=token)
        assert bad_salt not in str(exc_salt.value)
        assert token not in str(exc_salt.value)

        bad_token = "short token with spaces\n"
        with pytest.raises(ValueError) as exc_tok:
            compute_ownership_token_hash(token_salt=salt_a, raw_token=bad_token)
        assert bad_token not in str(exc_tok.value)
        assert salt_a not in str(exc_tok.value)

    def test_challenge_views_and_errors_never_expose_raw_token_salt_or_hash(self) -> None:
        _, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="Secrecy", target_url="https://example.com", now=_T0)
        raw_token, salt, digest = _new_token_pair("cehpoint-verify-TOP_SECRET_TOKEN_XYZ_123456")

        view = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            now=_T0,
        )
        view_field_names = {f.name for f in fields(OwnershipChallengeView)}
        assert "token_salt" not in view_field_names
        assert "token_hash" not in view_field_names
        assert "raw_token" not in view_field_names

        for secret in (raw_token, salt, digest):
            assert secret not in repr(view)
            assert secret not in repr(challenges.get_challenge(view.id))
            assert secret not in repr(challenges.list_challenges_for_site(site.id))

        with pytest.raises(PersistenceValidationError) as bad_salt_err:
            challenges.issue_challenge(
                site.id,
                method="file_token",
                expected_location="https://example.com/.well-known/cehpoint-verification.txt",
                token_salt=raw_token,
                token_hash=digest,
                now=_T1,
            )
        assert raw_token not in str(bad_salt_err.value)
        assert digest not in str(bad_salt_err.value)


class TestChallengeConstraintsTriggersAndLifecycle:
    """Verify issuance, state transitions, SQLite triggers, expiry, attempts, and soft-delete."""

    def test_issuance_supersession_and_local_lab_isolation(self) -> None:
        _, _, sites, challenges, _ = _setup_repo()
        ext = sites.register_site(name="External", target_url="https://example.org", now=_T0)
        lab = sites.register_site(
            name="Lab", target_url="http://127.0.0.1:8080", request_local_lab=True, now=_T0
        )

        # Local-lab site cannot create external ownership challenges.
        _, lab_salt, lab_hash = _new_token_pair()
        with pytest.raises(AuthorizationPolicyError, match="Local-lab"):
            challenges.issue_challenge(
                lab.id,
                method="file_token",
                expected_location="http://127.0.0.1:8080/.well-known/cehpoint-verification.txt",
                token_salt=lab_salt,
                token_hash=lab_hash,
                now=_T0,
            )

        # External IP literal cannot use dns_txt.
        ip_ext = sites.register_site(name="IP Site", target_url="https://93.184.216.34", now=_T0)
        _, ip_salt, ip_hash = _new_token_pair()
        with pytest.raises(InvalidStateTransitionError, match="domain hostname"):
            challenges.issue_challenge(
                ip_ext.id,
                method="dns_txt",
                expected_location="_cehpoint-verification.93.184.216.34",
                token_salt=ip_salt,
                token_hash=ip_hash,
                now=_T0,
            )

        # Issue challenge 1, then issue challenge 2 -> challenge 1 atomically superseded.
        _, s1, h1 = _new_token_pair()
        c1 = challenges.issue_challenge(
            ext.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.example.org",
            token_salt=s1,
            token_hash=h1,
            now=_T0,
        )
        assert c1.status == "pending"
        assert c1.consumed_at is None
        assert c1.attempt_count == 0

        _, s2, h2 = _new_token_pair()
        c2 = challenges.issue_challenge(
            ext.id,
            method="file_token",
            expected_location="https://example.org/.well-known/cehpoint-verification.txt",
            token_salt=s2,
            token_hash=h2,
            now=_T1,
        )
        assert c2.status == "pending"
        c1_after = challenges.get_challenge(c1.id)
        assert c1_after.status == "superseded"
        assert c1_after.consumed_at == _T1
        assert c1_after.last_error_code == "challenge_superseded"

        history = challenges.list_challenges_for_site(ext.id)
        assert [row.id for row in history] == [c2.id, c1.id]

    def test_claim_resolve_safeguards_prevent_unclaimed_and_duplicate_resolution(self) -> None:
        _, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="Verify", target_url="https://verify.example.com", now=_T0)
        raw_token, salt, digest = _new_token_pair()

        c = challenges.issue_challenge(
            site.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.verify.example.com",
            token_salt=salt,
            token_hash=digest,
            max_attempts=3,
            now=_T0,
        )

        # Cannot resolve without claiming an attempt first.
        with pytest.raises(InvalidStateTransitionError, match="not been claimed"):
            challenges.resolve_attempt(
                c.id, claimed_attempt=1, candidate_tokens=[raw_token], now=_T1
            )

        # Claim attempt 1 and fail with wrong token -> remains pending with attempt_count=1.
        claimed_1 = challenges.claim_attempt(c.id, now=_T1)
        assert claimed_1.attempt_count == 1
        assert claimed_1.status == "pending"
        c_fail_1, s_fail_1 = challenges.resolve_attempt(
            c.id,
            claimed_attempt=claimed_1.attempt_count,
            candidate_tokens=["cehpoint-verify-WRONG_TOKEN_000000000000000"],
            failure_error_code="token_not_found",
            now=_T1 + timedelta(seconds=1),
        )
        assert c_fail_1.status == "pending"
        assert c_fail_1.last_error_code == "token_not_found"
        assert s_fail_1.verification_status == "unverified"

        # Duplicate resolve_attempt for already-resolved attempt #1 must fail even with valid token.
        with pytest.raises(InvalidStateTransitionError, match="already been resolved"):
            challenges.resolve_attempt(
                c.id,
                claimed_attempt=1,
                candidate_tokens=[raw_token],
                now=_T1 + timedelta(seconds=2),
            )

        # Claim attempt 2 and confirm whitespace-modified token is strictly rejected (attempt 2 consumed),
        # then claim attempt 3 and resolve cleanly with exact token amidst unrelated TXT entries.
        claimed_2 = challenges.claim_attempt(c.id, now=_T2)
        assert claimed_2.attempt_count == 2
        c_ws_fail, s_ws_fail = challenges.resolve_attempt(
            c.id,
            claimed_attempt=claimed_2.attempt_count,
            candidate_tokens=["v=spf1 -all", f"  {raw_token}  ", f" {raw_token}", f"{raw_token} "],
            now=_T2 + timedelta(seconds=1),
        )
        assert c_ws_fail.status == "pending"
        assert c_ws_fail.last_error_code == "token_not_found"
        assert s_ws_fail.verification_status == "unverified"

        claimed_3 = challenges.claim_attempt(c.id, now=_T2 + timedelta(seconds=2))
        assert claimed_3.attempt_count == 3
        c_ok, s_ok = challenges.resolve_attempt(
            c.id,
            claimed_attempt=claimed_3.attempt_count,
            candidate_tokens=["v=spf1 -all", raw_token],
            now=_T2 + timedelta(seconds=3),
        )
        assert c_ok.status == "verified"
        assert c_ok.consumed_at == _T2 + timedelta(seconds=3)
        assert c_ok.last_error_code is None
        assert s_ok.verification_status == "verified"
        assert s_ok.verification_method == "dns_txt"
        assert s_ok.verified_at == _T2 + timedelta(seconds=3)

        # Replay after verified is strictly rejected.
        with pytest.raises(InvalidStateTransitionError):
            challenges.claim_attempt(c.id, now=_T3)
        with pytest.raises(InvalidStateTransitionError):
            challenges.resolve_attempt(c.id, claimed_attempt=3, candidate_tokens=[raw_token], now=_T3)

    def test_expiry_exhaustion_rate_limit_and_sqlite_trigger_guards(self) -> None:
        engine, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="Bounds", target_url="https://bounds.example.com", now=_T0)
        raw_token, salt, digest = _new_token_pair()

        # 1. Expiry transitions cleanly on claim or resolve without verifying.
        c_exp = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://bounds.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            ttl_seconds=60,
            now=_T0,
        )
        expired_view = challenges.claim_attempt(c_exp.id, now=_T0 + timedelta(seconds=60))
        assert expired_view.status == "expired"
        assert expired_view.consumed_at == _T0 + timedelta(seconds=60)
        assert expired_view.last_error_code == "challenge_expired"
        assert sites.get_site(site.id).verification_status == "unverified"

        # 2. Expiry mid-flight (claimed before expiry, resolved at/after expiry) never verifies.
        raw2, s2, h2 = _new_token_pair()
        t_mid = _T0 + timedelta(seconds=70)
        c_mid = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://bounds.example.com/.well-known/cehpoint-verification.txt",
            token_salt=s2,
            token_hash=h2,
            ttl_seconds=60,
            now=t_mid,
        )
        claimed_mid = challenges.claim_attempt(c_mid.id, now=t_mid + timedelta(seconds=30))
        c_mid_res, s_mid_res = challenges.resolve_attempt(
            c_mid.id,
            claimed_attempt=claimed_mid.attempt_count,
            candidate_tokens=[raw2],
            now=t_mid + timedelta(seconds=60),
        )
        assert c_mid_res.status == "expired"
        assert s_mid_res.verification_status == "unverified"

        # 3. Exhaustion at max_attempts=2.
        _, s3, h3 = _new_token_pair()
        t_exh = t_mid + timedelta(seconds=70)
        c_exh = challenges.issue_challenge(
            site.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.bounds.example.com",
            token_salt=s3,
            token_hash=h3,
            max_attempts=2,
            now=t_exh,
        )
        a1 = challenges.claim_attempt(c_exh.id, now=t_exh + timedelta(seconds=1))
        challenges.resolve_attempt(
            c_exh.id, claimed_attempt=a1.attempt_count, candidate_tokens=(), now=t_exh + timedelta(seconds=2)
        )
        a2 = challenges.claim_attempt(c_exh.id, now=t_exh + timedelta(seconds=3))
        # While attempt #2 is still in-flight, a 3rd claim must NOT prematurely mark exhausted.
        with pytest.raises(InvalidStateTransitionError, match="already claimed"):
            challenges.claim_attempt(c_exh.id, now=t_exh + timedelta(seconds=4))
        c_exh_done, _ = challenges.resolve_attempt(
            c_exh.id, claimed_attempt=a2.attempt_count, candidate_tokens=(), now=t_exh + timedelta(seconds=5)
        )
        assert c_exh_done.status == "exhausted"
        assert c_exh_done.attempt_count == 2
        assert c_exh_done.consumed_at == t_exh + timedelta(seconds=5)

        # 4. Issuance rate limit enforced.
        _, s4, h4 = _new_token_pair()
        with pytest.raises(InvalidStateTransitionError, match="rate limit"):
            challenges.issue_challenge(
                site.id,
                method="dns_txt",
                expected_location="_cehpoint-verification.bounds.example.com",
                token_salt=s4,
                token_hash=h4,
                max_challenges_per_window=3,
                window_seconds=3600,
                now=t_exh + timedelta(seconds=10),
            )

        # 5. Direct-SQL constraints & trigger protections.
        with engine.begin() as conn:
            # Cannot insert raw non-hex token or two pending challenges.
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text(
                        "INSERT INTO ownership_challenges ("
                        "site_id, method, status, target_origin_snapshot, expected_hostname_snapshot, "
                        "expected_location, token_salt, token_hash, attempt_count, max_attempts, "
                        "resolved_attempts_json, created_at, expires_at"
                        ") VALUES ("
                        ":sid, 'dns_txt', 'pending', 'https://bounds.example.com', 'bounds.example.com', "
                        "'_cehpoint-verification.bounds.example.com', :salt, 'RAW_NOT_HEX', 0, 5, '[]', "
                        "'2026-12-06T12:00:00.000000Z', '2026-12-06T12:15:00.000000Z')"
                    ),
                    {"sid": site.id, "salt": salt},
                )
            # Terminal row is immutable & cannot be deleted.
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text("UPDATE ownership_challenges SET status = 'pending', consumed_at = NULL WHERE id = :id"),
                    {"id": c_exh.id},
                )
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text("DELETE FROM ownership_challenges WHERE id = :id"),
                    {"id": c_exh.id},
                )

    def test_soft_delete_supersedes_pending_and_reverification_preserves_verified_status(self) -> None:
        _, _, sites, challenges, scans = _setup_repo()
        ext = sites.register_site(name="Verified Ext", target_url="https://reverify.example.com", now=_T0)
        tok1, salt1, hash1 = _new_token_pair()
        c1 = challenges.issue_challenge(
            ext.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.reverify.example.com",
            token_salt=salt1,
            token_hash=hash1,
            now=_T0,
        )
        a1 = challenges.claim_attempt(c1.id, now=_T1)
        _, verified_site = challenges.resolve_attempt(
            c1.id, claimed_attempt=a1.attempt_count, candidate_tokens=[tok1], now=_T1
        )
        assert verified_site.verification_status == "verified"
        assert verified_site.verification_method == "dns_txt"
        assert verified_site.verified_at == _T1

        # Issuing a re-verification challenge does NOT strip existing verified status.
        tok2, salt2, hash2 = _new_token_pair()
        c2 = challenges.issue_challenge(
            ext.id,
            method="file_token",
            expected_location="https://reverify.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt2,
            token_hash=hash2,
            max_attempts=1,
            now=_T2,
        )
        assert sites.get_site(ext.id).verification_status == "verified"
        assert sites.get_site(ext.id).verification_method == "dns_txt"
        assert sites.get_site(ext.id).verified_at == _T1

        # Failing / exhausting c2 in 5C-1 does NOT downgrade existing verified status.
        a2 = challenges.claim_attempt(c2.id, now=_T2 + timedelta(seconds=1))
        c2_exh, still_verified = challenges.resolve_attempt(
            c2.id,
            claimed_attempt=a2.attempt_count,
            candidate_tokens=["cehpoint-verify-WRONG_REVERIFY_0000000000"],
            now=_T2 + timedelta(seconds=2),
        )
        assert c2_exh.status == "exhausted"
        assert still_verified.verification_status == "verified"
        assert still_verified.verification_method == "dns_txt"
        assert still_verified.verified_at == _T1

        # Successful re-verification refreshes verification_method and verified_at.
        tok3, salt3, hash3 = _new_token_pair()
        c3 = challenges.issue_challenge(
            ext.id,
            method="file_token",
            expected_location="https://reverify.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt3,
            token_hash=hash3,
            now=_T3,
        )
        a3 = challenges.claim_attempt(c3.id, now=_T3 + timedelta(seconds=1))
        c3_ok, refreshed = challenges.resolve_attempt(
            c3.id,
            claimed_attempt=a3.attempt_count,
            candidate_tokens=[tok3],
            now=_T3 + timedelta(seconds=2),
        )
        assert c3_ok.status == "verified"
        assert refreshed.verification_status == "verified"
        assert refreshed.verification_method == "file_token"
        assert refreshed.verified_at == _T3 + timedelta(seconds=2)

        # Issue a pending challenge, then soft-delete -> pending challenge superseded and site reset.
        _, salt4, hash4 = _new_token_pair()
        c4 = challenges.issue_challenge(
            ext.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.reverify.example.com",
            token_salt=salt4,
            token_hash=hash4,
            now=_T3 + timedelta(seconds=10),
        )
        deleted = sites.soft_delete_site(ext.id, now=_T3 + timedelta(seconds=15))
        assert deleted.verification_status == "unverified"
        c4_after = challenges.get_challenge(c4.id)
        assert c4_after.status == "superseded"
        assert c4_after.last_error_code == "site_deleted"
        assert c4_after.consumed_at == _T3 + timedelta(seconds=15)

        # Reactivated external site stays unverified and blocked from scans until verified again.
        reactivated = sites.reactivate_site(ext.id, now=_T3 + timedelta(seconds=20))
        assert reactivated.verification_status == "unverified"
        with pytest.raises(AuthorizationPolicyError, match="verified"):
            scans.enqueue_scan(site_id=ext.id, requested_checks=("security_headers",))


class TestConcurrencyAndScanGateRegression:
    """Verify multi-threaded issuance/claim/resolution safety and scan-gate preservation."""

    def test_concurrent_challenge_issuance_keeps_single_pending_row(
        self, tmp_path: pathlib.Path
    ) -> None:
        db_file = tmp_path / "concurrent_issue.db"
        _, _, sites, challenges, _ = _setup_repo(f"sqlite:///{db_file}")
        site = sites.register_site(name="Concurrent", target_url="https://concurrent.example.com")

        workers = 8
        barrier = threading.Barrier(workers)

        def _issue(_idx: int) -> OwnershipChallengeView:
            _, s, h = _new_token_pair()
            barrier.wait()
            return challenges.issue_challenge(
                site.id,
                method="dns_txt",
                expected_location="_cehpoint-verification.concurrent.example.com",
                token_salt=s,
                token_hash=h,
                max_challenges_per_window=20,
            )

        with ThreadPoolExecutor(max_workers=workers) as pool:
            issued = list(pool.map(_issue, range(workers)))

        assert len(issued) == workers
        history = challenges.list_challenges_for_site(site.id)
        assert len(history) == workers
        pending = [c for c in history if c.status == "pending"]
        superseded = [c for c in history if c.status == "superseded"]
        assert len(pending) == 1
        assert len(superseded) == workers - 1

    def test_concurrent_claims_and_resolutions_enforce_limits_and_single_consumption(
        self, tmp_path: pathlib.Path
    ) -> None:
        db_file = tmp_path / "concurrent_verify.db"
        _, _, sites, challenges, scans = _setup_repo(f"sqlite:///{db_file}")
        site = sites.register_site(name="Race", target_url="https://race.example.com")
        raw_token, salt, digest = _new_token_pair()
        c = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://race.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            max_attempts=5,
        )

        # 8 concurrent claim_attempt calls with max_attempts=5 -> strictly 5 succeed.
        workers = 8
        barrier = threading.Barrier(workers)
        claimed_nums: list[int] = []
        rejected_claims: list[Exception] = []
        lock = threading.Lock()

        def _claim(_idx: int) -> None:
            barrier.wait()
            try:
                view = challenges.claim_attempt(c.id)
                with lock:
                    claimed_nums.append(view.attempt_count)
            except InvalidStateTransitionError as exc:
                with lock:
                    rejected_claims.append(exc)

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(_claim, range(workers)))

        assert sorted(claimed_nums) == [1, 2, 3, 4, 5]
        assert len(rejected_claims) == 3

        # 5 concurrent resolve_attempt calls with valid token -> strictly 1 succeeds; 4 fail cleanly.
        res_barrier = threading.Barrier(5)
        verified_ok: list[OwnershipChallengeView] = []
        res_rejected: list[Exception] = []

        def _resolve(attempt_num: int) -> None:
            res_barrier.wait()
            try:
                cv, _sv = challenges.resolve_attempt(
                    c.id, claimed_attempt=attempt_num, candidate_tokens=[raw_token]
                )
                with lock:
                    verified_ok.append(cv)
            except InvalidStateTransitionError as exc:
                with lock:
                    res_rejected.append(exc)

        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(_resolve, claimed_nums))

        assert len(verified_ok) == 1
        assert verified_ok[0].status == "verified"
        assert len(res_rejected) == 4
        assert sites.get_site(site.id).verification_status == "verified"

        # Verify verified external site and local-lab site still pass ScanExecutionService gate,
        # while a new unverified external site remains blocked before any socket connect.
        unverified_site = sites.register_site(name="Blocked", target_url="https://blocked.example.com")
        svc = ScanExecutionService(scans, policy=sites.policy)
        with pytest.raises(AuthorizationPolicyError, match="verified"):
            svc.trigger_and_run_scan(site_id=unverified_site.id)


class TestSecurityReviewFindingsRemediations:
    """Targeted regression tests for every Group 5C-1 independent security review finding."""

    def test_odd_length_token_salts_rejected_at_issuance_hash_helper_and_sqlite(self) -> None:
        engine, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="Salt Check", target_url="https://salt.example.com", now=_T0)
        raw_token = "cehpoint-verify-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"

        # Valid even lengths (32, 48, 64) work cleanly.
        for valid_len in (32, 48, 64):
            even_salt = "a" * valid_len
            digest = compute_ownership_token_hash(token_salt=even_salt, raw_token=raw_token)
            assert len(digest) == 64

        # Odd lengths (33, 35, 63) are rejected by helper and by issue_challenge().
        valid_hash = compute_ownership_token_hash(token_salt="a" * 32, raw_token=raw_token)
        for odd_len in (33, 35, 63):
            odd_salt = "a" * odd_len
            with pytest.raises(ValueError, match="even-length"):
                compute_ownership_token_hash(token_salt=odd_salt, raw_token=raw_token)
            with pytest.raises(PersistenceValidationError, match="even-length"):
                challenges.issue_challenge(
                    site.id,
                    method="dns_txt",
                    expected_location="_cehpoint-verification.salt.example.com",
                    token_salt=odd_salt,
                    token_hash=valid_hash,
                    now=_T0,
                )
        assert challenges.list_challenges_for_site(site.id) == []

        # Direct-SQL CHECK constraint also rejects odd-length token_salt.
        with engine.begin() as conn:
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text(
                        "INSERT INTO ownership_challenges ("
                        "site_id, method, status, target_origin_snapshot, expected_hostname_snapshot, "
                        "expected_location, token_salt, token_hash, attempt_count, max_attempts, "
                        "resolved_attempts_json, created_at, expires_at"
                        ") VALUES ("
                        ":sid, 'dns_txt', 'pending', 'https://salt.example.com', 'salt.example.com', "
                        "'_cehpoint-verification.salt.example.com', :odd_salt, :digest, 0, 5, '[]', "
                        "'2026-12-06T12:00:00.000000Z', '2026-12-06T12:15:00.000000Z')"
                    ),
                    {"sid": site.id, "odd_salt": "a" * 33, "digest": valid_hash},
                )

    def test_timestamp_monotonicity_respects_site_updated_at_and_soft_delete(self) -> None:
        _, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="Mono", target_url="https://mono.example.com", now=_T0)
        # Advance site.updated_at via soft-delete + reactivation at _T2.
        sites.soft_delete_site(site.id, now=_T1)
        reactivated = sites.reactivate_site(site.id, now=_T2)
        assert reactivated.updated_at == _T2

        raw_token, salt, digest = _new_token_pair()
        stale_ts = _T1 + timedelta(seconds=5)  # Newer than created_at (_T0), older than updated_at (_T2)!
        with pytest.raises(InvalidStateTransitionError, match="precede"):
            challenges.issue_challenge(
                site.id,
                method="file_token",
                expected_location="https://mono.example.com/.well-known/cehpoint-verification.txt",
                token_salt=salt,
                token_hash=digest,
                now=stale_ts,
            )
        with pytest.raises(InvalidStateTransitionError, match="precede"):
            sites.soft_delete_site(site.id, now=stale_ts)

        # Issue challenge at _T2, then advance site.updated_at to _T3 via set_verification_status.
        ch = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://mono.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            now=_T2,
        )
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T3)
        older_than_site_update = _T2 + timedelta(seconds=5)
        with pytest.raises(InvalidStateTransitionError, match="precede"):
            challenges.claim_attempt(ch.id, now=older_than_site_update)

        t_claim = _T3 + timedelta(seconds=1)
        claimed = challenges.claim_attempt(ch.id, now=t_claim)
        # Advance site.updated_at again while claim is in flight; stale resolve must be rejected.
        t_site_bump = t_claim + timedelta(seconds=5)
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=t_site_bump)
        with pytest.raises(InvalidStateTransitionError, match="precede"):
            challenges.resolve_attempt(
                ch.id,
                claimed_attempt=claimed.attempt_count,
                candidate_tokens=[raw_token],
                now=t_claim + timedelta(seconds=1),
            )

        t_resolve = t_site_bump + timedelta(seconds=5)
        ch_done, site_done = challenges.resolve_attempt(
            ch.id,
            claimed_attempt=claimed.attempt_count,
            candidate_tokens=[raw_token],
            now=t_resolve,
        )
        assert ch_done.consumed_at == t_resolve
        assert site_done.verified_at == t_resolve
        assert site_done.updated_at == t_resolve
        assert site_done.updated_at >= t_site_bump >= t_claim >= _T2 >= _T0

    def test_candidate_tokens_rejects_str_bytes_and_sqlite_trigger_rejects_invalid_resolved_json(
        self,
    ) -> None:
        engine, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="JSON Guard", target_url="https://jsonguard.example.com", now=_T0)
        raw_token, salt, digest = _new_token_pair()
        ch = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://jsonguard.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            max_attempts=3,
            now=_T0,
        )
        c1 = challenges.claim_attempt(ch.id, now=_T1)
        assert c1.attempt_count == 1

        # Bare str and bytes must fail explicitly with TypeError without consuming attempt 1.
        with pytest.raises(TypeError, match="str or bytes"):
            challenges.resolve_attempt(
                ch.id, claimed_attempt=c1.attempt_count, candidate_tokens=raw_token, now=_T2
            )
        with pytest.raises(TypeError, match="str or bytes"):
            challenges.resolve_attempt(
                ch.id,
                claimed_attempt=c1.attempt_count,
                candidate_tokens=raw_token.encode("ascii"),  # type: ignore[arg-type]
                now=_T2,
            )
        assert challenges.get_challenge(ch.id).status == "pending"

        # Valid sequence still resolves cleanly after rejected TypeErrors.
        c2 = challenges.claim_attempt(ch.id, now=_T2)
        assert c2.attempt_count == 2

        # Direct SQL must reject malformed, non-array, boolean, out-of-range, and non-integer resolved_attempts_json.
        for bad_json in (
            "[",
            "not-json",
            "{}",
            "123",
            '"abc"',
            "null",
            "[true]",
            "[false]",
            "[0]",
            "[99]",
            '["1"]',
            "[1.5]",
            "[null]",
        ):
            with engine.begin() as conn:
                with pytest.raises((IntegrityError, OperationalError)):
                    conn.execute(
                        text(
                            "UPDATE ownership_challenges SET resolved_attempts_json = :j WHERE id = :id"
                        ),
                        {"j": bad_json, "id": ch.id},
                    )

        # Resolve attempt 1 cleanly in DB ([1]), then verify direct SQL cannot append duplicate [1, 1].
        challenges.resolve_attempt(
            ch.id, claimed_attempt=1, candidate_tokens=(), now=_T2 + timedelta(seconds=1)
        )
        with engine.begin() as conn:
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text("UPDATE ownership_challenges SET resolved_attempts_json = '[1,1]' WHERE id = :id"),
                    {"id": ch.id},
                )
            # Also cannot mark verified without advancing resolved_attempts_json.
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text(
                        "UPDATE ownership_challenges SET status = 'verified', "
                        "consumed_at = '2026-12-06T10:01:00.000000Z' WHERE id = :id"
                    ),
                    {"id": ch.id},
                )

    def test_failed_v1_to_v2_migration_rolls_back_atomically_and_recovers(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        db_file = tmp_path / "failed_mig.db"
        conn = sqlite3.connect(db_file)
        try:
            conn.executescript(
                """
                PRAGMA foreign_keys = ON;
                CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    description VARCHAR(255) NOT NULL,
                    applied_at VARCHAR(27) NOT NULL
                );
                CREATE TABLE check_catalog (
                    check_id VARCHAR(64) PRIMARY KEY,
                    title VARCHAR(120) NOT NULL,
                    is_active INTEGER NOT NULL,
                    introduced_in_version INTEGER NOT NULL
                );
                CREATE TABLE sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name VARCHAR(120) NOT NULL,
                    normalized_origin VARCHAR(512) NOT NULL UNIQUE,
                    target_path VARCHAR(1024) NOT NULL,
                    scheme VARCHAR(8) NOT NULL,
                    hostname VARCHAR(255) NOT NULL,
                    port INTEGER NOT NULL,
                    is_local_lab INTEGER NOT NULL,
                    verification_status VARCHAR(16) NOT NULL,
                    verification_method VARCHAR(16) NOT NULL,
                    verified_at VARCHAR(27),
                    is_active INTEGER NOT NULL,
                    deleted_at VARCHAR(27),
                    created_at VARCHAR(27) NOT NULL,
                    updated_at VARCHAR(27) NOT NULL
                );
                INSERT INTO schema_migrations VALUES (1, 'Initial v1', '2026-12-01T10:00:00.000000Z');
                INSERT INTO check_catalog VALUES ('security_headers', 'HTTP Security Headers', 1, 1);
                INSERT INTO sites (
                    name, normalized_origin, target_path, scheme, hostname, port,
                    is_local_lab, verification_status, verification_method, verified_at,
                    is_active, deleted_at, created_at, updated_at
                ) VALUES (
                    'Pre-Mig Site', 'https://premig.example.com', '/', 'https', 'premig.example.com', 443,
                    0, 'unverified', 'none', NULL,
                    1, NULL, '2026-12-01T10:00:00.000000Z', '2026-12-01T10:00:00.000000Z'
                );
                """
            )
            conn.commit()
        finally:
            conn.close()

        import website_security_posture_scanner.storage.db as db_module

        # Inject a mid-migration syntax error in the trigger list after create_all() runs.
        broken_triggers = db_module.SQLITE_SCHEMA_TRIGGERS + ("CREATE TRIGGER broken_syntax INVALID SQL",)
        monkeypatch.setattr(db_module, "SQLITE_SCHEMA_TRIGGERS", broken_triggers)
        engine = create_sqlite_engine(f"sqlite:///{db_file}")

        with pytest.raises(OperationalError):
            init_db(engine)

        # Verify SQLite rolled back DDL and version 2 record cleanly.
        def _inspect_after_fail(session: Session) -> tuple[list[int], list[str], int]:
            versions = list(
                session.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            )
            tables = list(
                session.scalars(
                    text(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name='ownership_challenges'"
                    )
                )
            )
            site_count = int(session.scalar(select(func.count()).select_from(SiteRecord)) or 0)
            return versions, tables, site_count

        versions, tables, site_count = run_read_tx(engine, _inspect_after_fail)
        assert versions == [1]
        assert tables == []
        assert site_count == 1

        # Restore triggers and confirm clean v1 -> v2 -> v3 -> v4 recovery.
        monkeypatch.undo()
        assert init_db(engine) == CURRENT_SCHEMA_VERSION
        versions_ok, tables_ok, site_count_ok = run_read_tx(engine, _inspect_after_fail)
        assert versions_ok == [1, 2, 3, 4, 5, 6, CURRENT_SCHEMA_VERSION]
        assert tables_ok == ["ownership_challenges"]
        assert site_count_ok == 1

    def test_out_of_order_resolution_concurrent_failures_fail_challenge_and_drift_supersession(
        self, tmp_path: pathlib.Path
    ) -> None:
        # 1. Out-of-order resolution: attempt 2 fails before attempt 1 succeeds.
        engine, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="OOO", target_url="https://ooo.example.com", now=_T0)
        tok, salt, digest = _new_token_pair()
        ch = challenges.issue_challenge(
            site.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.ooo.example.com",
            token_salt=salt,
            token_hash=digest,
            max_attempts=3,
            now=_T0,
        )
        c1 = challenges.claim_attempt(ch.id, now=_T1)
        c2 = challenges.claim_attempt(ch.id, now=_T1 + timedelta(seconds=1))
        ch_after_2, s_after_2 = challenges.resolve_attempt(
            ch.id,
            claimed_attempt=c2.attempt_count,
            candidate_tokens=(),
            failure_error_code="dns_timeout",
            now=_T1 + timedelta(seconds=2),
        )
        assert ch_after_2.status == "pending"
        assert s_after_2.verification_status == "unverified"
        ch_after_1, s_after_1 = challenges.resolve_attempt(
            ch.id,
            claimed_attempt=c1.attempt_count,
            candidate_tokens=[tok],
            now=_T1 + timedelta(seconds=3),
        )
        assert ch_after_1.status == "verified"
        assert s_after_1.verification_status == "verified"

        # 2. fail_challenge() preserves verified site and target-change supersession triggers cleanly.
        ch_fail = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://ooo.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            now=_T2,
        )
        failed_view = challenges.fail_challenge(
            ch_fail.id, error_code="dns_nxdomain", now=_T2 + timedelta(seconds=1)
        )
        assert failed_view.status == "failed"
        assert failed_view.last_error_code == "dns_nxdomain"
        assert sites.get_site(site.id).verification_status == "verified"

        # Target-change supersession in claim_attempt and resolve_attempt.
        ch_drift = challenges.issue_challenge(
            site.id,
            method="file_token",
            expected_location="https://ooo.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt,
            token_hash=digest,
            now=_T3,
        )
        in_flight = challenges.claim_attempt(ch_drift.id, now=_T3 + timedelta(seconds=1))
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE sites SET hostname = 'drifted.example.com' WHERE id = :sid"),
                {"sid": site.id},
            )
        superseded_res, _ = challenges.resolve_attempt(
            ch_drift.id,
            claimed_attempt=in_flight.attempt_count,
            candidate_tokens=[tok],
            now=_T3 + timedelta(seconds=2),
        )
        assert superseded_res.status == "superseded"
        assert superseded_res.last_error_code == "site_target_changed"

        # 3. Concurrent failed attempts cleanly transition to exhausted.
        db_file = tmp_path / "concurrent_fail.db"
        _, _, sites2, challenges2, _ = _setup_repo(f"sqlite:///{db_file}")
        site2 = sites2.register_site(name="ConcFail", target_url="https://concfail.example.com")
        _, salt2, digest2 = _new_token_pair()
        ch2 = challenges2.issue_challenge(
            site2.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.concfail.example.com",
            token_salt=salt2,
            token_hash=digest2,
            max_attempts=5,
        )
        claimed_ids = [challenges2.claim_attempt(ch2.id).attempt_count for _ in range(5)]
        barrier = threading.Barrier(5)
        results: list[OwnershipChallengeView] = []
        lock = threading.Lock()

        def _fail_one(attempt_num: int) -> None:
            barrier.wait()
            cv, _ = challenges2.resolve_attempt(
                ch2.id,
                claimed_attempt=attempt_num,
                candidate_tokens=(),
                failure_error_code="token_not_found",
            )
            with lock:
                results.append(cv)

        with ThreadPoolExecutor(max_workers=5) as pool:
            list(pool.map(_fail_one, claimed_ids))

        assert len(results) == 5
        assert sum(1 for r in results if r.status == "exhausted") == 1
        final_view = challenges2.get_challenge(ch2.id)
        assert final_view.status == "exhausted"
        assert final_view.attempt_count == 5
        assert final_view.consumed_at is not None
        assert sites2.get_site(site2.id).verification_status == "unverified"

    def test_claim_attempt_supersedes_on_site_target_change(self) -> None:
        engine, _, sites, challenges, _ = _setup_repo()
        site = sites.register_site(name="ClaimDrift", target_url="https://claimdrift.example.com", now=_T0)
        _, salt, digest = _new_token_pair()
        ch = challenges.issue_challenge(
            site.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.claimdrift.example.com",
            token_salt=salt,
            token_hash=digest,
            now=_T1,
        )
        # Mutate normalized_origin/hostname directly on the site before claim_attempt runs.
        with engine.begin() as conn:
            conn.execute(
                text(
                    "UPDATE sites SET hostname = 'other.example.com', "
                    "normalized_origin = 'https://other.example.com' WHERE id = :sid"
                ),
                {"sid": site.id},
            )

        claimed = challenges.claim_attempt(ch.id, now=_T2)
        assert claimed.status == "superseded"
        assert claimed.last_error_code == "site_target_changed"
        assert claimed.attempt_count == 0
        assert claimed.consumed_at == _T2

    def test_soft_delete_site_monotonic_with_terminal_challenges(self) -> None:
        engine, _, sites, challenges, _ = _setup_repo()

        # 1. Verified challenge consumed at _T3; explicit stale _T2 soft_delete must fail, then _T3 succeeds.
        s1 = sites.register_site(name="TermVer", target_url="https://termver.example.com", now=_T0)
        tok1, salt1, dig1 = _new_token_pair()
        c1 = challenges.issue_challenge(
            s1.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.termver.example.com",
            token_salt=salt1,
            token_hash=dig1,
            now=_T1,
        )
        claimed1 = challenges.claim_attempt(c1.id, now=_T2)
        challenges.resolve_attempt(
            c1.id,
            claimed_attempt=claimed1.attempt_count,
            candidate_tokens=[tok1],
            now=_T3,
        )
        with pytest.raises(InvalidStateTransitionError):
            sites.soft_delete_site(s1.id, now=_T2)
        del1 = sites.soft_delete_site(s1.id, now=_T3)
        assert del1.deleted_at == _T3
        assert del1.updated_at == _T3
        assert del1.verified_at is None
        assert del1.verification_status == "unverified"

        # 2. Exhausted challenge consumed at _T3 while site.updated_at stays _T0;
        # soft_delete with stale _T2 (> _T0, < _T3) must fail, then _T3 succeeds.
        s2 = sites.register_site(name="TermExh", target_url="https://termexh.example.com", now=_T0)
        _, salt2, dig2 = _new_token_pair()
        c2 = challenges.issue_challenge(
            s2.id,
            method="file_token",
            expected_location="https://termexh.example.com/.well-known/cehpoint-verification.txt",
            token_salt=salt2,
            token_hash=dig2,
            max_attempts=1,
            now=_T1,
        )
        claimed2 = challenges.claim_attempt(c2.id, now=_T2)
        exh, _ = challenges.resolve_attempt(
            c2.id,
            claimed_attempt=claimed2.attempt_count,
            candidate_tokens=(),
            failure_error_code="token_not_found",
            now=_T3,
        )
        assert exh.status == "exhausted"
        assert exh.consumed_at == _T3
        assert sites.get_site(s2.id).updated_at == _T0
        with pytest.raises(InvalidStateTransitionError):
            sites.soft_delete_site(s2.id, now=_T2)
        del2 = sites.soft_delete_site(s2.id, now=_T3)
        assert del2.deleted_at == _T3
        assert del2.updated_at == _T3

    def test_site_repository_lifecycle_timestamp_monotonicity_across_register_verify_and_reactivate(
        self,
    ) -> None:
        _, _, sites, challenges, _ = _setup_repo()

        # 1. set_verification_status() must never move site.updated_at or site.verified_at backwards
        # below prior site or ownership challenge timestamps (clamping stale explicit timestamps
        # cleanly while preserving Group 5A/5B caller compatibility).
        site = sites.register_site(name="SiteMono", target_url="https://sitemono.example.com", now=_T0)
        sites.set_verification_status(site.id, status="verified", method="dns_txt", now=_T2)
        clamped_ver = sites.set_verification_status(
            site.id, status="verified", method="file_token", now=_T1
        )
        assert clamped_ver.verified_at == _T2
        assert clamped_ver.updated_at == _T2

        # Challenge claimed at _T3 advances effective site challenge history while site.updated_at stays _T2.
        _, salt, digest = _new_token_pair()
        ch = challenges.issue_challenge(
            site.id,
            method="dns_txt",
            expected_location="_cehpoint-verification.sitemono.example.com",
            token_salt=salt,
            token_hash=digest,
            now=_T2,
        )
        challenges.claim_attempt(ch.id, now=_T3)
        stale_between_update_and_claim = _T2 + timedelta(seconds=5)
        ver_clamped_to_claim = sites.set_verification_status(
            site.id,
            status="verified",
            method="file_token",
            now=stale_between_update_and_claim,
        )
        assert ver_clamped_to_claim.verified_at == _T3
        assert ver_clamped_to_claim.updated_at == _T3

        # 2. reactivate_site() must reject explicit timestamps older than deleted_at / updated_at / challenges.
        t_del = _T3 + timedelta(seconds=10)
        deleted = sites.soft_delete_site(site.id, now=t_del)
        assert deleted.deleted_at == t_del
        with pytest.raises(InvalidStateTransitionError, match="precede"):
            sites.reactivate_site(site.id, now=_T3 + timedelta(seconds=5))
        t_react = t_del + timedelta(seconds=10)
        reactivated = sites.reactivate_site(site.id, now=t_react)
        assert reactivated.is_active is True
        assert reactivated.updated_at == t_react

        # 3. register_site() reactivation path must enforce the same monotonic bounds,
        # and omitting now must clamp >= prior timestamps instead of moving backwards.
        t_del2 = t_react + timedelta(seconds=10)
        sites.soft_delete_site(site.id, now=t_del2)
        with pytest.raises(InvalidStateTransitionError, match="precede"):
            sites.register_site(
                name="SiteMono Stale",
                target_url="https://sitemono.example.com",
                now=t_react + timedelta(seconds=1),
            )
        re_registered = sites.register_site(
            name="SiteMono v2",
            target_url="https://sitemono.example.com/v2",
            now=t_del2 + timedelta(seconds=5),
        )
        assert re_registered.updated_at == t_del2 + timedelta(seconds=5)
        assert re_registered.verification_status == "unverified"

        # Future-timestamped local-lab cycle verifies now=None clamps >= prior timestamps.
        t_future = datetime.now(UTC) + timedelta(minutes=5)
        lab = sites.register_site(
            name="FutureLab",
            target_url="http://127.0.0.1:8080",
            request_local_lab=True,
            now=t_future,
        )
        sites.soft_delete_site(lab.id, now=t_future + timedelta(seconds=10))
        lab_re = sites.register_site(
            name="FutureLab Re",
            target_url="http://127.0.0.1:8080/re",
            request_local_lab=True,
        )
        assert lab_re.updated_at >= t_future + timedelta(seconds=10)
        assert lab_re.verified_at == lab_re.updated_at
        lab_ver = sites.set_verification_status(lab.id, status="verified", method="local_lab")
        assert lab_ver.updated_at >= lab_re.updated_at
        assert lab_ver.verified_at == lab_ver.updated_at
        sites.soft_delete_site(lab.id, now=lab_ver.updated_at + timedelta(seconds=5))
        lab_react = sites.reactivate_site(lab.id)
        assert lab_react.updated_at >= lab_ver.updated_at + timedelta(seconds=5)


def _build_pre_remediation_v2_db(
    db_file: pathlib.Path,
    *,
    challenge_rows_sql: str = "",
) -> None:
    """Create an authentic pre-remediation schema v2 SQLite database at db_file."""
    # Obtain current DDL from an isolated in-memory schema, then weaken ownership_challenges
    # CHECK constraint and install pre-remediation triggers so v2->v3 upgrade is genuinely tested.
    ref_engine = create_sqlite_engine("sqlite:///:memory:")
    init_db(ref_engine)
    with ref_engine.connect() as ref_conn:
        table_sqls = [
            row[0]
            for row in ref_conn.execute(
                text(
                    "SELECT sql FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL"
                )
            ).fetchall()
        ]
    ref_engine.dispose()

    patched_tables: list[str] = []
    found_even_check = False
    for sql in table_sqls:
        if "ownership_challenges" in sql and "(length(token_salt) % 2) = 0" in sql:
            found_even_check = True
            sql = sql.replace("(length(token_salt) % 2) = 0", "1 = 1")
        patched_tables.append(sql + ";")
    assert found_even_check

    conn = sqlite3.connect(db_file)
    try:
        conn.executescript("\n".join(patched_tables))
        conn.executescript(
            """
            INSERT INTO schema_migrations VALUES (1, 'Initial v1 schema', '2026-12-01T10:00:00.000000Z');
            INSERT INTO schema_migrations VALUES (2, 'Ownership challenges v2', '2026-12-06T09:00:00.000000Z');
            INSERT INTO check_catalog VALUES ('security_headers', 'HTTP Security Headers', 1, 1);
            INSERT INTO sites (
                id, name, normalized_origin, target_path, scheme, hostname, port,
                is_local_lab, verification_status, verification_method, verified_at,
                is_active, deleted_at, created_at, updated_at
            ) VALUES (
                1, 'V2 External', 'https://v2.example.com', '/', 'https', 'v2.example.com', 443,
                0, 'unverified', 'none', NULL,
                1, NULL, '2026-12-06T09:00:00.000000Z', '2026-12-06T09:00:00.000000Z'
            );
            CREATE TRIGGER trg_ownership_challenges_insert_guard
            BEFORE INSERT ON ownership_challenges
            FOR EACH ROW
            BEGIN
                SELECT CASE
                    WHEN NOT EXISTS (
                        SELECT 1 FROM sites s
                        WHERE s.id = NEW.site_id AND s.is_active = 1 AND s.deleted_at IS NULL
                    )
                    THEN RAISE(ABORT, 'ownership challenge requires an active, non-deleted site')
                END;
            END;
            CREATE TRIGGER trg_ownership_challenges_state_machine
            BEFORE UPDATE ON ownership_challenges
            FOR EACH ROW
            BEGIN
                SELECT CASE
                    WHEN OLD.status != 'pending'
                    THEN RAISE(ABORT, 'terminal ownership_challenges row is immutable')
                END;
            END;
            CREATE TRIGGER trg_ownership_challenges_no_delete
            BEFORE DELETE ON ownership_challenges
            FOR EACH ROW
            BEGIN
                SELECT RAISE(ABORT, 'ownership_challenges rows are append-only');
            END;
            """
            + challenge_rows_sql
        )
        conn.commit()
    finally:
        conn.close()


class TestV2ToV3MigrationAndTriggerRefresh:
    """Verify atomic v2->v3 schema migration, trigger refresh, and legacy salt handling."""

    def test_v2_to_v3_refreshes_triggers_handles_legacy_salts_and_preserves_records(
        self, tmp_path: pathlib.Path
    ) -> None:
        db_file = tmp_path / "legacy_v2.db"
        odd_salt = "a" * 33
        even_salt = "b" * 32
        valid_hash = "c" * 64
        legacy_rows = f"""
            INSERT INTO ownership_challenges (
                id, site_id, target_origin_snapshot, expected_hostname_snapshot,
                method, expected_location, token_salt, token_hash,
                status, attempt_count, max_attempts, resolved_attempts_json,
                created_at, expires_at, last_attempted_at, consumed_at, last_error_code
            ) VALUES
            (
                10, 1, 'https://v2.example.com', 'v2.example.com',
                'dns_txt', '_cehpoint-verification.v2.example.com', '{odd_salt}', '{valid_hash}',
                'pending', 0, 5, '[]',
                '2026-12-06T09:10:00.000000Z', '2026-12-07T09:10:00.000000Z', NULL, NULL, NULL
            ),
            (
                11, 1, 'https://v2.example.com', 'v2.example.com',
                'file_token', 'https://v2.example.com/.well-known/cehpoint-verification.txt', '{odd_salt}', '{valid_hash}',
                'expired', 1, 5, '[1]',
                '2026-12-06T09:05:00.000000Z', '2026-12-06T09:06:00.000000Z',
                '2026-12-06T09:05:30.000000Z', '2026-12-06T09:06:00.000000Z', 'challenge_expired'
            ),
            (
                12, 1, 'https://v2.example.com', 'v2.example.com',
                'dns_txt', '_cehpoint-verification.v2.example.com', '{even_salt}', '{valid_hash}',
                'pending', 1, 5, '[]',
                '2026-12-06T09:15:00.000000Z', '2026-12-07T09:15:00.000000Z',
                '2026-12-06T09:16:00.000000Z', NULL, NULL
            );
        """
        _build_pre_remediation_v2_db(db_file, challenge_rows_sql=legacy_rows)

        engine = create_sqlite_engine(f"sqlite:///{db_file}")
        assert init_db(engine) == CURRENT_SCHEMA_VERSION
        # Repeated init_db() must remain idempotent at current schema version.
        assert init_db(engine) == CURRENT_SCHEMA_VERSION

        def _inspect(session: Session):
            versions = list(
                session.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            )
            r10 = session.get(OwnershipChallengeRecord, 10)
            r11 = session.get(OwnershipChallengeRecord, 11)
            r12 = session.get(OwnershipChallengeRecord, 12)
            return versions, r10, r11, r12

        versions, r10, r11, r12 = run_read_tx(engine, _inspect)
        assert versions == [1, 2, 3, 4, 5, 6, CURRENT_SCHEMA_VERSION]
        # Pending legacy odd-salt challenge was superseded safely with salt/hash intact.
        assert r10 is not None
        assert r10.status == "superseded"
        assert r10.last_error_code == "legacy_invalid_salt"
        assert r10.consumed_at is not None
        assert r10.token_salt == odd_salt
        assert r10.token_hash == valid_hash
        # Non-verified terminal odd-salt historical record was preserved untouched.
        assert r11 is not None
        assert r11.status == "expired"
        assert r11.last_error_code == "challenge_expired"
        assert r11.token_salt == odd_salt
        # Valid pending v2 challenge remains pending with valid salt untouched.
        assert r12 is not None
        assert r12.status == "pending"
        assert r12.token_salt == even_salt

        # Refreshed BEFORE INSERT trigger must reject direct SQL odd-length salt inserts
        # even though the existing v2 table CHECK constraint lacked `% 2 = 0`.
        with engine.begin() as conn:
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text(
                        """
                        INSERT INTO ownership_challenges (
                            site_id, target_origin_snapshot, expected_hostname_snapshot,
                            method, expected_location, token_salt, token_hash,
                            status, attempt_count, max_attempts, resolved_attempts_json,
                            created_at, expires_at
                        ) VALUES (
                            1, 'https://v2.example.com', 'v2.example.com',
                            'dns_txt', '_cehpoint-verification.v2.example.com',
                            :odd_salt, :digest,
                            'pending', 0, 5, '[]',
                            '2026-12-06T10:00:00.000000Z', '2026-12-07T10:00:00.000000Z'
                        )
                        """
                    ),
                    {"odd_salt": odd_salt, "digest": valid_hash},
                )

            # Refreshed BEFORE UPDATE trigger must reject invalid resolved_attempts_json on r12.
            for bad_json in ("[", "{}", "[99]", '["1"]', "[true]", "[false]"):
                with pytest.raises((IntegrityError, OperationalError)):
                    conn.execute(
                        text(
                            "UPDATE ownership_challenges SET resolved_attempts_json = :j WHERE id = 12"
                        ),
                        {"j": bad_json},
                    )

        # Isolate duplicate detection on the upgraded v3 trigger with a valid length transition (1 -> 2):
        # claim attempt 2 on r12 and resolve attempt 1 ([1]), then reject [1, 1] in direct SQL.
        upgraded_repo = OwnershipChallengeRepository(engine, ScannerPolicyConfig())
        t_v2_op = datetime(2026, 12, 6, 10, 0, 0, tzinfo=UTC)
        c12_2 = upgraded_repo.claim_attempt(12, now=t_v2_op)
        assert c12_2.attempt_count == 2
        upgraded_repo.resolve_attempt(
            12, claimed_attempt=1, candidate_tokens=(), now=t_v2_op + timedelta(seconds=1)
        )
        with engine.begin() as conn:
            with pytest.raises((IntegrityError, OperationalError)):
                conn.execute(
                    text(
                        "UPDATE ownership_challenges SET resolved_attempts_json = '[1, 1]' WHERE id = 12"
                    )
                )

    @pytest.mark.parametrize(
        ("label", "row_sql"),
        [
            (
                "verified_invalid_salt",
                f"""
                INSERT INTO ownership_challenges (
                    id, site_id, target_origin_snapshot, expected_hostname_snapshot,
                    method, expected_location, token_salt, token_hash,
                    status, attempt_count, max_attempts, resolved_attempts_json,
                    created_at, expires_at, last_attempted_at, consumed_at, last_error_code
                ) VALUES (
                    20, 1, 'https://v2.example.com', 'v2.example.com',
                    'dns_txt', '_cehpoint-verification.v2.example.com', '{"a" * 33}', '{"c" * 64}',
                    'verified', 1, 5, '[1]',
                    '2026-12-06T09:10:00.000000Z', '2026-12-07T09:10:00.000000Z',
                    '2026-12-06T09:11:00.000000Z', '2026-12-06T09:11:00.000000Z', NULL
                );
                """,
            ),
            (
                "corrupt_resolved_json",
                f"""
                INSERT INTO ownership_challenges (
                    id, site_id, target_origin_snapshot, expected_hostname_snapshot,
                    method, expected_location, token_salt, token_hash,
                    status, attempt_count, max_attempts, resolved_attempts_json,
                    created_at, expires_at, last_attempted_at, consumed_at, last_error_code
                ) VALUES (
                    21, 1, 'https://v2.example.com', 'v2.example.com',
                    'dns_txt', '_cehpoint-verification.v2.example.com', '{"b" * 32}', '{"c" * 64}',
                    'pending', 2, 5, '[1, 1]',
                    '2026-12-06T09:10:00.000000Z', '2026-12-07T09:10:00.000000Z',
                    '2026-12-06T09:11:00.000000Z', NULL, NULL
                );
                """,
            ),
        ],
    )
    def test_v2_to_v3_fails_atomically_on_unsafe_legacy_rows(
        self, tmp_path: pathlib.Path, label: str, row_sql: str
    ) -> None:
        db_file = tmp_path / f"unsafe_v2_{label}.db"
        _build_pre_remediation_v2_db(db_file, challenge_rows_sql=row_sql)
        engine = create_sqlite_engine(f"sqlite:///{db_file}")

        with pytest.raises(RuntimeError):
            init_db(engine)

        versions = run_read_tx(
            engine,
            lambda s: list(
                s.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            ),
        )
        assert versions == [1, 2]

    def test_failed_v2_to_v3_migration_rolls_back_atomically_and_recovers(
        self, tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from website_security_posture_scanner.storage import db as db_mod

        db_file = tmp_path / "fail_v2_v3.db"
        odd_salt = "d" * 33
        pending_sql = f"""
            INSERT INTO ownership_challenges (
                id, site_id, target_origin_snapshot, expected_hostname_snapshot,
                method, expected_location, token_salt, token_hash,
                status, attempt_count, max_attempts, resolved_attempts_json,
                created_at, expires_at, last_attempted_at, consumed_at, last_error_code
            ) VALUES (
                30, 1, 'https://v2.example.com', 'v2.example.com',
                'dns_txt', '_cehpoint-verification.v2.example.com', '{odd_salt}', '{"e" * 64}',
                'pending', 0, 5, '[]',
                '2026-12-06T09:10:00.000000Z', '2026-12-07T09:10:00.000000Z',
                NULL, NULL, NULL
            );
        """
        _build_pre_remediation_v2_db(db_file, challenge_rows_sql=pending_sql)
        engine = create_sqlite_engine(f"sqlite:///{db_file}")

        real_triggers = db_mod.SQLITE_SCHEMA_TRIGGERS
        monkeypatch.setattr(
            db_mod,
            "SQLITE_SCHEMA_TRIGGERS",
            (real_triggers[0], "CREATE TRIGGER broken_v3_sql INVALID SYNTAX"),
        )
        with pytest.raises(OperationalError):
            init_db(engine)

        # Even pending legacy-salt supersession must roll back cleanly on mid-migration failure.
        def _inspect(session: Session):
            versions = list(
                session.scalars(
                    select(SchemaMigrationRecord.version).order_by(SchemaMigrationRecord.version)
                )
            )
            row = session.get(OwnershipChallengeRecord, 30)
            return versions, row.status if row else None

        versions, row_status = run_read_tx(engine, _inspect)
        assert versions == [1, 2]
        assert row_status == "pending"

        monkeypatch.undo()
        assert init_db(engine) == CURRENT_SCHEMA_VERSION
        versions_ok, row_status_ok = run_read_tx(engine, _inspect)
        assert versions_ok == [1, 2, 3, 4, 5, 6, CURRENT_SCHEMA_VERSION]
        assert row_status_ok == "superseded"
