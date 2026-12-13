"""The previous package, CLI and factory names remain usable (deprecated)."""

from __future__ import annotations

import subprocess
import sys

import pytest

import website_security_posture_scanner as new_pkg


def _run(*args: str, **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args], capture_output=True, text=True, timeout=60, **kwargs
    )


def test_legacy_import_warns_and_resolves_to_identical_modules():
    code = (
        "import warnings\n"
        "with warnings.catch_warnings(record=True) as w:\n"
        "    warnings.simplefilter('always')\n"
        "    import cehpoint_scanner\n"
        "    assert any(issubclass(x.category, FutureWarning) for x in w)\n"
        "from cehpoint_scanner.storage.repository import SiteRepository as Old\n"
        "from cehpoint_scanner.checks.models import CheckStatus as OldStatus\n"
        "import website_security_posture_scanner.storage.repository as r\n"
        "import website_security_posture_scanner.checks.models as m\n"
        "assert Old is r.SiteRepository and OldStatus is m.CheckStatus\n"
        "import cehpoint_scanner.safe_transport as old_st\n"
        "import website_security_posture_scanner.safe_transport as new_st\n"
        "assert old_st is new_st\n"
        "print('ok')\n"
    )
    proc = _run("-c", code)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"


def test_legacy_asgi_path_resolves_to_the_same_app_object():
    code = (
        "import importlib, warnings\n"
        "warnings.simplefilter('ignore')\n"
        "old = importlib.import_module('cehpoint_scanner.main')\n"
        "new = importlib.import_module('website_security_posture_scanner.main')\n"
        "assert old is new and old.app is new.app\n"
        "print('ok')\n"
    )
    proc = _run("-c", code)
    assert proc.returncode == 0, proc.stderr


def test_legacy_python_dash_m_still_runs():
    proc = _run("-W", "ignore", "-m", "cehpoint_scanner", "--version")
    assert proc.returncode == 0, proc.stderr
    assert new_pkg.__version__ in proc.stdout


def test_legacy_cli_alias_warns_on_stderr_and_matches_new_behaviour(monkeypatch, capsys):
    from website_security_posture_scanner import cli

    monkeypatch.setattr(sys, "argv", ["old-name", "--version"])
    with pytest.raises(SystemExit) as exc:
        cli.legacy_entrypoint()
    captured = capsys.readouterr()
    assert exc.value.code == 0
    assert "deprecated" in captured.err and "wsps-scanner" in captured.err
    assert new_pkg.__version__ in captured.out


def test_unrelated_import_names_are_not_hijacked():
    code = (
        "import warnings; warnings.simplefilter('ignore')\n"
        "import cehpoint_scanner\n"
        "try:\n    import cehpoint_scanner.does_not_exist\n"
        "except ModuleNotFoundError:\n    print('ok')\n"
    )
    proc = _run("-c", code)
    assert proc.stdout.strip() == "ok", proc.stderr


def test_legacy_demo_factory_shim_reexports_new_factory():
    code = (
        "import warnings\n"
        "with warnings.catch_warnings(record=True) as w:\n"
        "    warnings.simplefilter('always')\n"
        "    import cehpoint_demo_factory as old\n"
        "    assert any(issubclass(x.category, FutureWarning) for x in w)\n"
        "import wsps_demo_factory as new\n"
        "assert old.create_local_lab_app is new.create_local_lab_app\n"
        "assert type(new.create_local_lab_app()).__name__ == 'FastAPI'\n"
        "print('ok')\n"
    )
    from pathlib import Path

    root = str(Path(__file__).resolve().parent.parent)
    proc = _run("-c", code, cwd=root, env={**__import__("os").environ, "PYTHONPATH": root})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "ok"
