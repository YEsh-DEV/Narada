"""Deployment-owned model configuration. No request may supply a destination or key."""

from dataclasses import dataclass
import hashlib
import ipaddress
import json
import re
from typing import Literal
from urllib.parse import urlsplit
from pydantic import Field, SecretStr, model_validator
from agentlens_intelligence.reports import StrictModel

HOSTED_ENDPOINTS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "gemini": "https://generativelanguage.googleapis.com",
}


def compute_policy_fingerprint(
    provider: str,
    model: str,
    endpoint: str,
    hosted_egress_approved: bool,
    permitted_classes: set[str] | frozenset[str] | list[str] | tuple[str, ...],
) -> str:
    """Canonical SHA-256 policy fingerprint matching Java ModelPolicyController.computeFingerprint."""
    classes = sorted(set(permitted_classes or ["metadata"]))
    canonical = f"{provider or ''}|{model or ''}|{endpoint or ''}|{str(bool(hosted_egress_approved)).lower()}|{','.join(classes)}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

_SECRET_REDACTION_RE = re.compile(r"(AIza[0-9A-Za-z_-]{10,}|sk-[0-9A-Za-z_-]{10,}|Bearer\s+\S+)", re.IGNORECASE)
_RETRY_SECONDS_RE = re.compile(r"retry(?:-after|\s+in)\s+([0-9]+(?:\.[0-9]+)?)\s*s?", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class ProviderErrorInfo:
    category: Literal[
        "rate_limit",
        "quota_exhausted",
        "invalid_credentials",
        "unsupported_model",
        "timeout",
        "connection_error",
        "malformed_response",
        "upstream_error",
    ]
    retryable: bool
    status_code: int | None
    retry_after_seconds: float | None
    detail: str


def _sanitize_error_detail(text: str) -> str:
    return _SECRET_REDACTION_RE.sub("[REDACTED]", text)[:180]


def classify_provider_error(exc: BaseException) -> ProviderErrorInfo:
    """Map provider/SDK exceptions to bounded categories without leaking secrets."""
    chain: list[BaseException] = []
    cur: BaseException | None = exc
    while cur is not None and cur not in chain and len(chain) < 6:
        chain.append(cur)
        cur = cur.__cause__ or cur.__context__

    combined_lower = " | ".join(f"{type(e).__name__}: {e}" for e in chain).lower()
    status_code: int | None = None
    retry_after: float | None = None

    for item in chain:
        for attr in ("status_code", "code"):
            raw_code = getattr(item, attr, None)
            if isinstance(raw_code, int) and 100 <= raw_code <= 599:
                status_code = raw_code
                break
        resp = getattr(item, "response", None)
        if resp is not None:
            if status_code is None and isinstance(getattr(resp, "status_code", None), int):
                status_code = resp.status_code
            headers = getattr(resp, "headers", None)
            if headers is not None:
                raw_ra = headers.get("retry-after") or headers.get("Retry-After")
                if raw_ra is not None:
                    try:
                        retry_after = float(raw_ra)
                    except ValueError:
                        pass
        if retry_after is None:
            m = _RETRY_SECONDS_RE.search(str(item))
            if m:
                try:
                    retry_after = float(m.group(1))
                except ValueError:
                    pass

    detail = _sanitize_error_detail(str(exc) or type(exc).__name__)
    if any(isinstance(e, TimeoutError) or "timeout" in type(e).__name__.lower() for e in chain) or "timed out" in combined_lower:
        return ProviderErrorInfo("timeout", True, status_code, retry_after, detail)
    if any("connect" in type(e).__name__.lower() for e in chain) or isinstance(exc, ConnectionError):
        return ProviderErrorInfo("connection_error", True, status_code, retry_after, detail)
    if any(token in combined_lower for token in ("insufficient_quota", "quota_exceeded", "exceeded your current quota", "billing")):
        return ProviderErrorInfo("quota_exhausted", False, status_code or 429, retry_after, detail)
    if status_code == 429 or "ratelimit" in combined_lower or "resource_exhausted" in combined_lower or " 429 " in combined_lower:
        return ProviderErrorInfo("rate_limit", True, status_code or 429, retry_after, detail)
    if status_code in (401, 403) or any(token in combined_lower for token in ("unauthenticated", "invalid_api_key", "api key not valid", "permission_denied", "authenticationerror")):
        return ProviderErrorInfo("invalid_credentials", False, status_code, None, detail)
    if status_code == 404 or any(token in combined_lower for token in ("model_not_found", "not_found", "unsupported model")):
        return ProviderErrorInfo("unsupported_model", False, status_code or 404, None, detail)
    if any(token in combined_lower for token in ("validationerror", "jsondecodeerror", "invalid json", "empty response", "no json", "json object")):
        return ProviderErrorInfo("malformed_response", False, status_code, None, detail)
    return ProviderErrorInfo("upstream_error", status_code is not None and status_code >= 500, status_code, retry_after, detail)


class ProviderConfig(StrictModel):
    provider: Literal["ollama", "openai", "gemini"]
    model: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$")
    endpoint: str = Field(max_length=256)
    api_key: SecretStr | None = Field(default=None, exclude=True)
    permitted_classes: frozenset[Literal["metadata", "logs", "source"]] = frozenset({"metadata"})
    hosted_egress_approved: bool = False
    synthetic_data_only: bool = True

    @model_validator(mode="after")
    def destination_policy(self):
        url = urlsplit(self.endpoint)
        if url.username or url.password or url.query or url.fragment:
            raise ValueError("Model endpoint must not include credentials, query or fragment")
        expected_hosted = HOSTED_ENDPOINTS.get(self.provider)
        if expected_hosted is not None:
            if self.endpoint != expected_hosted:
                raise ValueError("Unsupported hosted destination")
            if not self.hosted_egress_approved or self.api_key is None or not self.api_key.get_secret_value():
                raise ValueError("Hosted provider requires explicit egress approval and a secret")
        else:
            if url.scheme != "http" or url.path not in ("", "/"):
                raise ValueError("Local endpoint must be an HTTP origin")
            try:
                address = ipaddress.ip_address(url.hostname or "")
                port = url.port
            except ValueError as exc:
                raise ValueError("Local model requires a pinned IP address") from exc
            if not (address.is_private or address.is_loopback) or address.is_link_local or address.is_multicast or address.is_unspecified or port is None:
                raise ValueError("Local model requires a private unicast address and explicit port")
            if self.api_key is not None:
                raise ValueError("Local Ollama does not accept hosted credentials")
        return self

    def fingerprint(self) -> str:
        return compute_policy_fingerprint(
            self.provider,
            self.model,
            self.endpoint,
            self.hosted_egress_approved,
            self.permitted_classes,
        )


def create_model(config: ProviderConfig):
    """Construct only after the caller has checked a matching qualification record."""
    if config.provider == "ollama":
        from langchain_ollama import ChatOllama
        return ChatOllama(model=config.model, base_url=config.endpoint, temperature=0,
                          num_predict=2048, client_kwargs={"timeout": 30, "trust_env": False})
    if config.provider == "gemini":
        from langchain_google_genai import ChatGoogleGenerativeAI
        return ChatGoogleGenerativeAI(
            model=config.model,
            google_api_key=config.api_key,
            base_url=config.endpoint,
            temperature=0,
            max_output_tokens=2048,
            timeout=30.0,
            max_retries=2,
            client_args={"trust_env": False},
        )
    from langchain_openai import ChatOpenAI
    return ChatOpenAI(model=config.model, api_key=config.api_key, base_url=config.endpoint,
                      temperature=0, max_tokens=2048, timeout=30, max_retries=0)
