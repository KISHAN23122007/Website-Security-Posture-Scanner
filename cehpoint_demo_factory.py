"""Deprecated alias for ``wsps_demo_factory`` (transitional compatibility shim).

Existing commands such as ``uvicorn --factory cehpoint_demo_factory:create_local_lab_app``
keep working. Switch to ``wsps_demo_factory`` before this file is removed.
"""
import warnings

from wsps_demo_factory import create_local_lab_app

warnings.warn(
    "cehpoint_demo_factory is deprecated; use wsps_demo_factory instead.",
    FutureWarning,
    stacklevel=2,
)

__all__ = ["create_local_lab_app"]
