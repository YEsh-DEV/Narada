"""Bounded Pydantic schemas for the G0 investigation fixture endpoint."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StringConstraints

IdentifierStr = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=128,
        strip_whitespace=True,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$",
    ),
]
EpochInt = Annotated[StrictInt, Field(ge=1, le=2_147_483_647)]
BoundedNote = Annotated[str, Field(min_length=1, max_length=256)]

FIXTURE_LABEL = "G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION"
FIXTURE_SUMMARY = "G0 deterministic fixture stub executed. Not an AI investigation."


class InvestigationFixtureRequest(BaseModel):
    """Scoped job claim envelope sent by Java control plane to Python G0 fixture."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    job_id: IdentifierStr
    project_id: IdentifierStr
    lease_epoch: EpochInt
    incident_id: IdentifierStr | None = None
    service_id: IdentifierStr | None = None


class FixtureInvestigationResult(BaseModel):
    """Deterministic stub outcome explicitly marked as non-AI fixture output."""

    model_config = ConfigDict(extra="forbid")

    is_ai_investigation: Literal[False] = False
    outcome: Literal["INCONCLUSIVE_FIXTURE"] = "INCONCLUSIVE_FIXTURE"
    summary: Annotated[str, Field(min_length=1, max_length=512)]
    observations: Annotated[list[BoundedNote], Field(min_length=1, max_length=5)]
    hypotheses: Annotated[list[BoundedNote], Field(max_length=5)]
    missing_evidence: Annotated[list[IdentifierStr], Field(min_length=1, max_length=5)]
    recommendations: Annotated[list[BoundedNote], Field(min_length=1, max_length=5)]


class InvestigationFixtureResponse(BaseModel):
    """Bounded fixture response echoing job scope and lease epoch."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    fixture: Literal[True] = True
    fixture_label: Literal["G0_DETERMINISTIC_STUB_NOT_AI_INVESTIGATION"] = FIXTURE_LABEL
    status: Literal["FIXTURE_COMPLETED"] = "FIXTURE_COMPLETED"
    job_id: IdentifierStr
    project_id: IdentifierStr
    lease_epoch: EpochInt
    result: FixtureInvestigationResult


def build_deterministic_fixture_response(
    payload: InvestigationFixtureRequest,
) -> InvestigationFixtureResponse:
    """Produce a deterministic, non-AI fixture response from validated request fields."""
    return InvestigationFixtureResponse(
        job_id=payload.job_id,
        project_id=payload.project_id,
        lease_epoch=payload.lease_epoch,
        result=FixtureInvestigationResult(
            summary=FIXTURE_SUMMARY,
            observations=[
                f"Received authenticated fixture request for job_id={payload.job_id} at lease_epoch={payload.lease_epoch}.",
                "No model call, MCP tool call, or A2A delegation was executed (G0 stub).",
            ],
            hypotheses=[],
            missing_evidence=[
                "g0-fixture-no-live-telemetry",
                "g0-fixture-no-llm-execution",
            ],
            recommendations=[
                "Java control plane should finalize only if stored lease_epoch matches.",
            ],
        ),
    )
