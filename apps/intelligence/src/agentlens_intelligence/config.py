"""Runtime configuration for the AgentLens G0 intelligence fixture."""

from dataclasses import dataclass
import os

DEFAULT_MAX_BODY_BYTES = 16_384


@dataclass(frozen=True, slots=True)
class Settings:
    """Bounded configuration loaded from environment variables without hardcoded secrets."""

    internal_bearer_secret: str | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES

    @classmethod
    def from_env(cls) -> "Settings":
        """Load settings from process environment variables."""
        secret = os.environ.get("AGENTLENS_INTERNAL_BEARER_SECRET", "").strip() or None
        max_body_bytes = int(os.environ.get("AGENTLENS_MAX_BODY_BYTES", DEFAULT_MAX_BODY_BYTES))
        if not 256 <= max_body_bytes <= 1_048_576:
            raise ValueError("AGENTLENS_MAX_BODY_BYTES must be between 256 and 1048576")
        return cls(internal_bearer_secret=secret, max_body_bytes=max_body_bytes)
