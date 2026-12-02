import pytest
from pydantic import ValidationError
from agentlens_intelligence.providers import ProviderConfig
from agentlens_intelligence.reports import Evidence, JobScope, InvestigationReport, validate_evidence, validate_references


def scope(**changes):
    return JobScope(job_id="j", project_id="p", service_id="s", environment="test", lease_epoch=1).model_copy(update=changes)


def evidence(**changes):
    return Evidence(id="e", scope=scope(), classification="metadata", content="connection refused", complete=True, provenance="probe:1").model_copy(update=changes)


def test_scope_and_budget_are_independent_of_model():
    for items in [[evidence(scope=scope(project_id="other"))], [evidence(), evidence()], [evidence(id=str(i), content="x" * 4096) for i in range(7)]]:
        with pytest.raises(ValueError):
            validate_evidence(scope(), items)
    validate_evidence(scope(), [evidence()])


def test_claims_must_reference_authorized_evidence():
    report = InvestigationReport(outcome="HYPOTHESIS", observations=[], hypotheses=[{"statement":"Database connection failed", "evidence_ids":["invented"]}], unknowns=[])
    with pytest.raises(ValueError, match="Unknown evidence"):
        validate_references(report, [evidence()])
    with pytest.raises(ValidationError):
        InvestigationReport(outcome="HYPOTHESIS", observations=[], hypotheses=[], unknowns=[])


@pytest.mark.parametrize("endpoint", ["http://169.254.169.254:80", "http://localhost:11434", "http://8.8.8.8:11434", "http://127.0.0.1:11434/api/chat", "http://user:pass@127.0.0.1:11434", "http://0.0.0.0:11434", "http://224.0.0.1:11434"])
def test_local_destination_restrictions(endpoint):
    with pytest.raises(ValidationError):
        ProviderConfig(provider="ollama", model="model", endpoint=endpoint)


def test_hosted_requires_explicit_approval_and_no_secret_serialization():
    for provider, endpoint in [("openai", "https://api.openai.com/v1"), ("gemini", "https://generativelanguage.googleapis.com")]:
        with pytest.raises(ValidationError):
            ProviderConfig(provider=provider, model="model", endpoint=endpoint, api_key="secret")
        config = ProviderConfig(provider=provider, model="model", endpoint=endpoint, api_key="secret", hosted_egress_approved=True)
        assert "secret" not in config.model_dump_json()
        assert config.fingerprint() != config.model_copy(update={"model": "other"}).fingerprint()
