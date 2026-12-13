"""Deprecated import alias for ``website_security_posture_scanner``.

Transitional compatibility shim for installations, service files and scripts
that still import the previous package name (for example
``uvicorn cehpoint_scanner.main:app`` or ``from cehpoint_scanner.cli import main``).

Every ``cehpoint_scanner.<submodule>`` import resolves to the *same* module object
as ``website_security_posture_scanner.<submodule>`` (no duplicate copies), so
isinstance checks, monkeypatching and shared state behave identically.
Switch imports to ``website_security_posture_scanner``; this shim will be removed
in a future release.
"""

from __future__ import annotations

import importlib
import importlib.abc
import importlib.util
import os
import sys
import warnings

import website_security_posture_scanner as _new
from website_security_posture_scanner import __version__

_LEGACY = __name__
_CURRENT = _new.__name__

warnings.warn(
    f"The '{_LEGACY}' package is deprecated; import '{_CURRENT}' instead.",
    FutureWarning,
    stacklevel=2,
)

# Only this shim's own files (``__main__``) live here; every other submodule is
# served by the alias finder below.
__path__: list[str] = [os.path.dirname(__file__)]


class _AliasLoader(importlib.abc.Loader):
    def create_module(self, spec):  # type: ignore[no-untyped-def]
        return importlib.import_module(_CURRENT + spec.name[len(_LEGACY) :])

    def exec_module(self, module) -> None:  # type: ignore[no-untyped-def]
        """The real module is already executed; nothing to do."""


class _AliasFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):  # type: ignore[no-untyped-def]
        if fullname.startswith(_LEGACY + ".") and fullname != _LEGACY + ".__main__":
            return importlib.util.spec_from_loader(fullname, _AliasLoader())
        return None


if not any(isinstance(f, _AliasFinder) for f in sys.meta_path):
    sys.meta_path.insert(0, _AliasFinder())

__all__ = ["__version__"]
