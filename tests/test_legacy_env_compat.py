"""Backward compatibility for the deprecated environment-variable prefix."""

from __future__ import annotations

import warnings

import pytest

from website_security_posture_scanner import _compat
from website_security_posture_scanner.cli import _resolve_database_url, _resolve_trusted_local_labs
from website_security_posture_scanner.scheduler import SMTPNotificationConfig

LEGACY = _compat.LEGACY_ENV_PREFIX


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    _compat._warned.clear()
    for key in list(__import__("os").environ):
        if key.startswith((_compat.ENV_PREFIX, LEGACY)):
            monkeypatch.delenv(key, raising=False)


def test_new_name_is_read_without_warning(monkeypatch):
    monkeypatch.setenv("WSPS_SMTP_HOST", "mail.example.test")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert _compat.get_env("WSPS_SMTP_HOST", "x") == "mail.example.test"


def test_legacy_name_still_works_and_warns_once(monkeypatch):
    monkeypatch.setenv(f"{LEGACY}SMTP_HOST", "legacy.example.test")
    with pytest.warns(FutureWarning, match="deprecated; use WSPS_SMTP_HOST"):
        assert _compat.get_env("WSPS_SMTP_HOST") == "legacy.example.test"
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert _compat.get_env("WSPS_SMTP_HOST") == "legacy.example.test"


def test_new_name_takes_precedence_over_legacy(monkeypatch):
    monkeypatch.setenv(f"{LEGACY}SMTP_HOST", "legacy.example.test")
    monkeypatch.setenv("WSPS_SMTP_HOST", "new.example.test")
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert _compat.get_env("WSPS_SMTP_HOST") == "new.example.test"


def test_empty_new_value_is_respected_not_overridden_by_legacy(monkeypatch):
    monkeypatch.setenv(f"{LEGACY}DATABASE_URL", "sqlite:///legacy.db")
    monkeypatch.setenv("WSPS_DATABASE_URL", "")
    assert _compat.get_env("WSPS_DATABASE_URL", "default") == ""


def test_default_returned_when_unset():
    assert _compat.get_env("WSPS_SMTP_HOST", "fallback") == "fallback"
    assert _compat.get_env("WSPS_SMTP_USERNAME") is None


def test_rejects_non_prefixed_names():
    with pytest.raises(ValueError):
        _compat.get_env("SOMETHING_ELSE")


def test_cli_database_url_and_labs_accept_legacy_names(monkeypatch):
    monkeypatch.setenv(f"{LEGACY}DATABASE_URL", "sqlite:///legacy-compat.db")
    monkeypatch.setenv(f"{LEGACY}TRUSTED_LOCAL_LAB_ORIGINS", "http://127.0.0.1:9001, http://127.0.0.1:9002")
    with pytest.warns(FutureWarning):
        assert _resolve_database_url(None) == "sqlite:///legacy-compat.db"
    with pytest.warns(FutureWarning):
        assert _resolve_trusted_local_labs(["http://127.0.0.1:9003"]) == (
            "http://127.0.0.1:9001",
            "http://127.0.0.1:9002",
            "http://127.0.0.1:9003",
        )


def test_smtp_config_from_legacy_environment(monkeypatch):
    for suffix, value in {
        "SMTP_ENABLED": "1",
        "SMTP_HOST": "legacy-mail.example.test",
        "SMTP_PORT": "2525",
        "SMTP_TIMEOUT": "7.5",
        "NOTIFICATION_MAX_ATTEMPTS": "5",
        "NOTIFICATION_RETRY_BACKOFF_SECONDS": "12.0",
        "NOTIFICATION_LEASE_SECONDS": "90.0",
    }.items():
        monkeypatch.setenv(f"{LEGACY}{suffix}", value)
    with pytest.warns(FutureWarning):
        config = SMTPNotificationConfig.from_env()
    assert config.host == "legacy-mail.example.test"
    assert config.port == 2525
    assert config.timeout_seconds == 7.5
    assert config.max_attempts == 5
    assert config.retry_backoff_seconds == 12.0
    assert config.lease_duration_seconds == 90.0


def test_smtp_config_new_names_win(monkeypatch):
    monkeypatch.setenv(f"{LEGACY}SMTP_PORT", "2525")
    monkeypatch.setenv("WSPS_SMTP_PORT", "1026")
    assert SMTPNotificationConfig.from_env().port == 1026
