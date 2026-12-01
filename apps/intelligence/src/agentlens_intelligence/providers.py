"""Deployment-owned model configuration. No request may supply a destination or key."""

import hashlib
import ipaddress
import json
from typing import Literal
from urllib.parse import urlsplit
from pydantic import Field, SecretStr, model_validator
from agentlens_intelligence.reports import StrictModel


class ProviderConfig(StrictModel):
    provider: Literal["ollama", "openai"]
    model: str = Field(min_length=1, max_length=128, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$")
    endpoint: str = Field(max_length=256)
    api_key: SecretStr | None = Field(default=None, exclude=True)
    permitted_classes: frozenset[Literal["metadata", "logs", "source"]] = frozenset({"metadata"})
    hosted_egress_approved: bool = False

    @model_validator(mode="after")
    def destination_policy(self):
        url = urlsplit(self.endpoint)
        if url.username or url.password or url.query or url.fragment:
            raise ValueError("Model endpoint must not include credentials, query or fragment")
        if self.provider == "openai":
            if self.endpoint != "https://api.openai.com/v1":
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
        document = self.model_dump(mode="json")
        document["permitted_classes"] = sorted(self.permitted_classes)
        return hashlib.sha256(json.dumps(document, sort_keys=True).encode()).hexdigest()


def create_model(config: ProviderConfig):
    """Construct only after the caller has checked a matching qualification record."""
    if config.provider == "ollama":
        from langchain_ollama import ChatOllama
        return ChatOllama(model=config.model, base_url=config.endpoint, temperature=0,
                          num_predict=2048, client_kwargs={"timeout": 30, "trust_env": False})
    from langchain_openai import ChatOpenAI
    return ChatOpenAI(model=config.model, api_key=config.api_key, base_url=config.endpoint,
                      temperature=0, max_tokens=2048, timeout=30, max_retries=0)
