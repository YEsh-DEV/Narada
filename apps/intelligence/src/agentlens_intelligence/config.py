"""Runtime configuration for the AgentLens intelligence service."""

from dataclasses import dataclass
import os
from pydantic import SecretStr

from agentlens_intelligence.providers import HOSTED_ENDPOINTS, ProviderConfig

DEFAULT_MAX_BODY_BYTES = 16_384
DEFAULT_MAX_TOKEN_LENGTH = 512


def resolve_provider_api_key(provider: str, environ: dict[str, str] | None = None) -> str | None:
    """Resolve provider credential cleanly without silent precedence across conflicting keys."""
    env = os.environ if environ is None else environ
    if provider == "openai":
        return env.get("OPENAI_API_KEY", "").strip() or None
    if provider == "gemini":
        gemini_key = env.get("GEMINI_API_KEY", "").strip()
        google_key = env.get("GOOGLE_API_KEY", "").strip()
        if gemini_key and google_key and gemini_key != google_key:
            raise ValueError("Conflicting GEMINI_API_KEY and GOOGLE_API_KEY values; configure only GEMINI_API_KEY")
        return gemini_key or google_key or None
    return None


@dataclass(frozen=True, slots=True)
class Settings:
    """Bounded configuration loaded from environment variables without hardcoded secrets."""

    internal_bearer_secret: str | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_token_length: int = DEFAULT_MAX_TOKEN_LENGTH
    gateway_url: str = "http://127.0.0.1:8080/internal/v1/evidence/query"
    specialist_url: str | None = None
    specialist_bearer_secret: str | None = None
    default_provider_config: ProviderConfig | None = None

    @classmethod
    def from_env(cls) -> "Settings":
        """Load settings from process environment variables."""
        raw_secret = os.environ.get("AGENTLENS_INTERNAL_BEARER_SECRET")
        secret = raw_secret.strip() if raw_secret and raw_secret.strip() else None

        raw_max_bytes = os.environ.get("AGENTLENS_MAX_BODY_BYTES")
        max_body_bytes = DEFAULT_MAX_BODY_BYTES
        if raw_max_bytes is not None:
            parsed = int(raw_max_bytes)
            if parsed < 256 or parsed > 1_048_576:
                raise ValueError("AGENTLENS_MAX_BODY_BYTES must be between 256 and 1048576")
            max_body_bytes = parsed

        gateway_url = os.environ.get(
            "AGENTLENS_EVIDENCE_GATEWAY_URL",
            "http://127.0.0.1:8080/internal/v1/evidence/query",
        ).strip()
        specialist_url = os.environ.get("AGENTLENS_SPECIALIST_URL", "").strip() or None
        specialist_secret = os.environ.get("AGENTLENS_SPECIALIST_BEARER_SECRET", "").strip() or None

        default_provider_config: ProviderConfig | None = None
        llm_provider = os.environ.get("AGENTLENS_LLM_PROVIDER", "").strip().lower()
        llm_model = os.environ.get("AGENTLENS_LLM_MODEL", "").strip()
        if llm_provider in {"ollama", "openai", "gemini"} and llm_model:
            default_endpoint = HOSTED_ENDPOINTS.get(llm_provider, "http://127.0.0.1:11434")
            llm_endpoint = os.environ.get("AGENTLENS_LLM_ENDPOINT", default_endpoint).strip() or default_endpoint
            hosted_approved = os.environ.get("AGENTLENS_LLM_HOSTED_EGRESS_APPROVED", "false").lower() == "true"
            synthetic_only = os.environ.get("AGENTLENS_LLM_SYNTHETIC_ONLY", "true").lower() != "false"
            api_key_val = resolve_provider_api_key(llm_provider)
            raw_classes = [c.strip() for c in os.environ.get("AGENTLENS_LLM_PERMITTED_CLASSES", "metadata").split(",") if c.strip()]
            default_provider_config = ProviderConfig(
                provider=llm_provider,  # type: ignore[arg-type]
                model=llm_model,
                endpoint=llm_endpoint,
                api_key=SecretStr(api_key_val) if api_key_val else None,
                hosted_egress_approved=hosted_approved,
                synthetic_data_only=synthetic_only,
                permitted_classes=frozenset(raw_classes or ["metadata"]),  # type: ignore[arg-type]
            )

        return cls(
            internal_bearer_secret=secret,
            max_body_bytes=max_body_bytes,
            gateway_url=gateway_url,
            specialist_url=specialist_url,
            specialist_bearer_secret=specialist_secret,
            default_provider_config=default_provider_config,
        )
