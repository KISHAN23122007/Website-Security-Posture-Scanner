"""Minimal FastAPI application entry point for the posture scanner backend."""

from fastapi import FastAPI
from pydantic import BaseModel

from cehpoint_scanner import __version__

APP_TITLE = "Website Security Assessment Platform"


class HealthResponse(BaseModel):
    """Typed response payload returned by the health check endpoint."""

    status: str
    service: str
    version: str


app = FastAPI(
    title=APP_TITLE,
    version=__version__,
)


@app.get("/health", response_model=HealthResponse, tags=["health"])
def read_health() -> HealthResponse:
    """Return service health metadata to confirm the backend is reachable."""
    return HealthResponse(
        status="ok",
        service=APP_TITLE,
        version=__version__,
    )
