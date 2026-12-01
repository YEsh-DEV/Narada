"""Constant-time bearer authentication for internal Java-to-Python calls."""

import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from agentlens_intelligence.config import Settings

MAX_TOKEN_LENGTH = 512
_bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_settings(request: Request) -> Settings:
    """Retrieve application settings attached to FastAPI state."""
    return request.app.state.settings


def require_internal_bearer(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> None:
    """Verify the project-local bearer secret using constant-time comparison (fail-closed)."""
    expected = settings.internal_bearer_secret
    if expected is None or not expected.strip():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Internal bearer authentication secret is not configured",
        )

    if (
        credentials is None
        or credentials.scheme.lower() != "bearer"
        or not credentials.credentials
        or len(credentials.credentials) > MAX_TOKEN_LENGTH
        or not secrets.compare_digest(credentials.credentials.encode("utf-8"), expected.encode("utf-8"))
    ):
        raise _unauthorized()
