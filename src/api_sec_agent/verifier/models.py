"""Shared schema for verifier-completed batches emitted by the api-sec-agent.

The agent is the owner of this schema. Downstream consumers (e.g. the Final CRS
adapter) duplicate the model locally to avoid cross-repo imports — the JSON
wire format defined here is the contract.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["info", "low", "medium", "high", "critical"]
"""Severity taxonomy — matches Final CRS `FindingSeverity` (StrEnum members)."""


def utc_now() -> datetime:
    return datetime.now(UTC)


class AgentFinding(BaseModel):
    """A single confirmed verifier finding the agent wants to hand to consumers.

    The `id` field is the verifier-generated finding id (12-char hex), unique
    within a single pipeline run. Consumers MUST mint their own stable
    external_finding_id from the deterministic fields below.
    """

    id: str = Field(..., description="Verifier-generated finding id (12-char hex)")
    type: str = Field(..., description="OWASP-aligned primary finding type, e.g. broken_authentication")
    severity: Severity = "info"
    title: str = Field(..., min_length=1, max_length=256)
    description: str = Field(default="", max_length=4000)
    endpoint_method: str | None = Field(default=None, max_length=16)
    endpoint_path: str | None = Field(default=None, max_length=512)
    endpoint_url: str | None = Field(default=None, max_length=2048)
    owasp_category: str = Field(default="", max_length=128)
    cvss: float = Field(default=0.0, ge=0.0, le=10.0)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    rationale: str = Field(default="", max_length=4000)
    evidence: dict[str, Any] = Field(default_factory=dict)
    request: dict[str, Any] | None = None
    response: dict[str, Any] | None = None
    probe_evidence: list[str] = Field(default_factory=list)
    discovered_at: datetime = Field(default_factory=utc_now)

    model_config = {"extra": "allow"}


class AgentVerdictBatch(BaseModel):
    """All verified findings from a single api-sec-agent pipeline run.

    `scan_id` is the durable join key — it is minted per pipeline invocation
    and reused by downstream consumers to dedupe mission creation.
    """

    scan_id: str = Field(..., min_length=1, max_length=64)
    target: str = Field(..., min_length=1, max_length=2048)
    source: str = Field(default="api-sec-agent", max_length=64)
    findings: list[AgentFinding] = Field(default_factory=list)
    emitted_at: datetime = Field(default_factory=utc_now)
    agent_version: str = Field(default="0.1.0", max_length=32)
    target_url: str | None = Field(default=None, max_length=2048)
    discovered_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    workflow_steps: int = Field(default=0, ge=0)

    model_config = {"extra": "allow"}