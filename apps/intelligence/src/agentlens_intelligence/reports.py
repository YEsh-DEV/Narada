"""Untrusted model output contracts; reference validity does not prove causality."""

from typing import Annotated, Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator
from agentlens_intelligence.schemas import IdentifierStr, EpochInt


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class JobScope(StrictModel):
    job_id: IdentifierStr
    project_id: IdentifierStr
    service_id: IdentifierStr
    environment: IdentifierStr
    lease_epoch: EpochInt


class Evidence(StrictModel):
    id: IdentifierStr
    scope: JobScope
    classification: Literal["metadata", "logs", "source"]
    content: Annotated[str, Field(max_length=4096)]
    complete: bool
    provenance: Annotated[str, Field(min_length=1, max_length=512)]


class Claim(StrictModel):
    statement: Annotated[str, Field(min_length=1, max_length=1000)]
    evidence_ids: Annotated[list[IdentifierStr], Field(min_length=1, max_length=10)]
    counter_evidence_ids: Annotated[list[IdentifierStr], Field(max_length=10)] = []


class InvestigationReport(StrictModel):
    schema_version: Literal[1] = 1
    outcome: Literal["HYPOTHESIS", "INCONCLUSIVE"]
    observations: Annotated[list[Claim], Field(max_length=12)]
    hypotheses: Annotated[list[Claim], Field(max_length=5)]
    unknowns: Annotated[list[Annotated[str, Field(min_length=1, max_length=512)]], Field(max_length=10)]

    @model_validator(mode="after")
    def require_support(self):
        if self.outcome == "HYPOTHESIS" and not self.hypotheses:
            raise ValueError("A hypothesis outcome requires a supported hypothesis")
        if self.outcome == "INCONCLUSIVE" and not self.unknowns:
            raise ValueError("An inconclusive outcome must explain missing knowledge")
        return self


def validate_evidence(scope: JobScope, evidence: list[Evidence]) -> None:
    if len(evidence) > 20 or sum(len(item.content.encode()) for item in evidence) > 24_000:
        raise ValueError("Evidence budget exceeded")
    if len({item.id for item in evidence}) != len(evidence):
        raise ValueError("Duplicate evidence identifiers")
    if any(item.scope != scope for item in evidence):
        raise ValueError("Evidence scope mismatch")


def validate_references(report: InvestigationReport, evidence: list[Evidence]) -> None:
    available = {item.id for item in evidence}
    for claim in [*report.observations, *report.hypotheses]:
        if not set(claim.evidence_ids + claim.counter_evidence_ids) <= available:
            raise ValueError("Unknown evidence reference")
