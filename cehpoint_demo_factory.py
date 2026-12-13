"""Optional CEHpoint app factory for the four explicitly trusted local lab origins.

Copy this file into the CEHpoint project root, alongside pyproject.toml, then run:
  uvicorn --factory cehpoint_demo_factory:create_local_lab_app --host 127.0.0.1 --port 8000
"""
from website_security_posture_scanner.main import create_app
from website_security_posture_scanner.storage.repository import ScannerPolicyConfig


def create_local_lab_app():
    return create_app(
        policy=ScannerPolicyConfig(
            trusted_local_lab_origins=(
                "http://127.0.0.1:8081",
                "http://127.0.0.1:8082",
                "http://127.0.0.1:8083",
                "http://127.0.0.1:8084",
            )
        )
    )
