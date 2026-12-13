"""Transitional backward-compatibility helpers.

The project was renamed to *Website Security Posture Scanner*. Existing
installations may still configure the application with the previous
environment-variable prefix. These helpers keep such installations working
while steering operators to the ``WSPS_`` prefix.

Remove this module (and its callers) once the deprecation window has ended.
"""

from __future__ import annotations

import os
import warnings
from collections.abc import Mapping

ENV_PREFIX = "WSPS_"
LEGACY_ENV_PREFIX = "CEHPOINT_"

_warned: set[str] = set()


def legacy_env_name(name: str) -> str:
    """Return the deprecated environment-variable name for a ``WSPS_`` name."""
    if not name.startswith(ENV_PREFIX):
        raise ValueError(f"Environment variable {name!r} must start with {ENV_PREFIX!r}.")
    return LEGACY_ENV_PREFIX + name[len(ENV_PREFIX) :]


def get_env(
    name: str,
    default: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """Read ``name`` (a ``WSPS_*`` variable), falling back to its deprecated alias.

    The new name always wins when both are set. Using only the deprecated name
    still works but emits a one-time :class:`FutureWarning` per variable.
    """
    env = os.environ if environ is None else environ
    if name in env:
        return env[name]
    legacy = legacy_env_name(name)
    if legacy in env:
        if legacy not in _warned:
            _warned.add(legacy)
            warnings.warn(
                f"Environment variable {legacy} is deprecated; use {name} instead. "
                "The old name will be removed in a future release.",
                FutureWarning,
                stacklevel=2,
            )
        return env[legacy]
    return default
