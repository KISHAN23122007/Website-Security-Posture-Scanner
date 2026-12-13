"""Tests for Group 6D-1 package metadata, CLI entrypoints, dashboard assets, and .env.example."""

from __future__ import annotations

from importlib import metadata, resources
from pathlib import Path
import subprocess
import sys
import tomllib

from fastapi.testclient import TestClient
import pytest

from website_security_posture_scanner import __version__
from website_security_posture_scanner.cli import entrypoint
from website_security_posture_scanner.main import _DASHBOARD_DIR, create_app

_REPO_ROOT = Path(__file__).resolve().parent.parent
_EXPECTED_DASHBOARD_ASSETS = frozenset(
    {
        "api.js",
        "app.js",
        "charts.js",
        "dom.js",
        "index.html",
        "styles.css",
        "views.js",
    }
)
_SUPPORTED_ENV_VARS = frozenset(
    {
        "CEHPOINT_DATABASE_URL",
        "CEHPOINT_TRUSTED_LOCAL_LAB_ORIGINS",
        "CEHPOINT_SMTP_ENABLED",
        "CEHPOINT_SMTP_HOST",
        "CEHPOINT_SMTP_PORT",
        "CEHPOINT_SMTP_STARTTLS",
        "CEHPOINT_SMTP_TIMEOUT",
        "CEHPOINT_SMTP_SENDER",
        "CEHPOINT_ALERT_RECIPIENT",
        "CEHPOINT_SMTP_USERNAME",
        "CEHPOINT_SMTP_PASSWORD",
        "CEHPOINT_NOTIFICATION_MAX_ATTEMPTS",
        "CEHPOINT_NOTIFICATION_RETRY_BACKOFF_SECONDS",
        "CEHPOINT_NOTIFICATION_LEASE_SECONDS",
    }
)


def test_pyproject_metadata_and_installed_distribution() -> None:
    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]

    assert project["name"] == "cehpoint-scanner"
    assert project["version"] == __version__
    assert project["requires-python"] == ">=3.12"
    assert project["dependencies"] == ["fastapi", "uvicorn", "sqlalchemy", "httpx"]
    assert project["scripts"]["cehpoint-scanner"] == "website_security_posture_scanner.cli:entrypoint"

    dist = metadata.distribution("cehpoint-scanner")
    assert dist.version == __version__
    console_eps = [ep for ep in dist.entry_points if ep.group == "console_scripts" and ep.name == "cehpoint-scanner"]
    assert len(console_eps) == 1
    assert console_eps[0].value == "website_security_posture_scanner.cli:entrypoint"


def test_cli_entrypoint_and_python_module_execution(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # Verify callable entrypoint directly (`cehpoint-scanner --version`).
    monkeypatch.setattr(sys, "argv", ["cehpoint-scanner", "--version"])
    with pytest.raises(SystemExit) as exc_info:
        entrypoint()
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == f"cehpoint-scanner {__version__}"

    # Verify `python -m website_security_posture_scanner` works cleanly in a subprocess.
    ver_proc = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert ver_proc.returncode == 0
    assert __version__ in ver_proc.stdout

    help_proc = subprocess.run(
        [sys.executable, "-m", "website_security_posture_scanner", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0
    for command_name in ("scan", "batch", "scheduler"):
        assert command_name in help_proc.stdout


def test_dashboard_asset_discovery_and_package_data(tmp_path: Path) -> None:
    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    package_data_globs = pyproject["tool"]["setuptools"]["package-data"]["website_security_posture_scanner"]

    resource_dir = resources.files("website_security_posture_scanner").joinpath("dashboard")
    assert resource_dir.is_dir()

    discovered_via_resources = {
        entry.name for entry in resource_dir.iterdir() if entry.is_file() and not entry.name.endswith(".py")
    }
    discovered_via_main = {
        path.name for path in _DASHBOARD_DIR.iterdir() if path.is_file() and not path.name.endswith(".py")
    }
    assert discovered_via_resources == _EXPECTED_DASHBOARD_ASSETS
    assert discovered_via_main == _EXPECTED_DASHBOARD_ASSETS

    for asset_name in discovered_via_main:
        ext = Path(asset_name).suffix
        assert f"dashboard/*{ext}" in package_data_globs

    app = create_app(database_url=f"sqlite:///{tmp_path / 'pkg_assets.db'}")
    client = TestClient(app, base_url="http://127.0.0.1:8000", client=("127.0.0.1", 50000))
    assert client.get("/").status_code == 200
    assert client.get("/favicon.ico").status_code == 200
    for asset_name in _EXPECTED_DASHBOARD_ASSETS:
        assert client.get(f"/static/{asset_name}").status_code == 200


def test_env_example_contains_supported_placeholder_vars_only() -> None:
    env_path = _REPO_ROOT / ".env.example"
    assert env_path.is_file()
    content = env_path.read_text(encoding="utf-8")

    parsed: dict[str, str] = {}
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        assert "=" in line
        key, value = line.split("=", 1)
        key = key.strip()
        parsed[key] = value.strip()

    assert set(parsed.keys()) == _SUPPORTED_ENV_VARS
    assert parsed["CEHPOINT_SMTP_USERNAME"] == ""
    assert parsed["CEHPOINT_SMTP_PASSWORD"] == ""
    assert parsed["CEHPOINT_TRUSTED_LOCAL_LAB_ORIGINS"] == ""
    assert parsed["CEHPOINT_DATABASE_URL"].startswith("sqlite:///")
    assert parsed["CEHPOINT_SMTP_HOST"] == "127.0.0.1"
    assert parsed["CEHPOINT_SMTP_SENDER"].endswith("@cehpoint.local")
    assert parsed["CEHPOINT_ALERT_RECIPIENT"].endswith("@cehpoint.local")
    assert "Bearer" not in content
    assert "BEGIN PRIVATE KEY" not in content
    assert "cehpoint-verify-" not in content
