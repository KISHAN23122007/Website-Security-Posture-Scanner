"""Deprecated: ``python -m cehpoint_scanner`` now forwards to the renamed package."""

from website_security_posture_scanner.cli import entrypoint

if __name__ == "__main__":
    entrypoint()
