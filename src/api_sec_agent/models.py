from pydantic import BaseModel, Field, field_validator
from typing import List, Literal


FindingStatus = Literal["candidate", "verified", "false_positive", "needs_review"]

PRIMARY_FINDING_TYPES = Literal[
    "information_disclosure",
    "broken_object_level_authorization",
    "broken_authentication",
    "broken_function_level_authorization",
    "mass_assignment",
    "security_misconfiguration",
    "excessive_data_exposure",
    "missing_rate_limiting",
    "improper_assets_management",
    "server_side_request_forgery",
    "injection",
    "FINDING_NOT_SURE",
    "FINDING_NONE_NOT_VULNERABLE"
]

PRIMARY_OWASP_CATEGORIES = Literal[
    "API1:2023 - Broken Object Level Authorization",
    "API2:2023 - Broken Authentication",
    "API3:2023 - Broken Object Property Level Authorization",
    "API4:2023 - Unrestricted Resource Consumption",
    "API5:2023 - Broken Function Level Authorization",
    "API6:2023 - Unrestricted Access to Sensitive Business Flows",
    "API7:2023 - Server Side Request Forgery",
    "API8:2023 - Security Misconfiguration",
    "API9:2023 - Improper Inventory Management",
    "API10:2023 - Unsafe Consumption of APIs",
    "CATEGORY_NOT_SURE",
    "CATEGORY_NONE_NOT_VULNERABLE",
    "",
]


class EndpointInfo(BaseModel):
    url: str = Field(..., description="The full URL of the discovered API endpoint")
    method: str = Field(..., description="The HTTP method used (e.g., GET, POST, PUT, DELETE)")
    purpose: str = Field(default="", description="Inferred purpose of the endpoint based on context")


class EndpointRegistry(BaseModel):
    endpoints: List[EndpointInfo] = Field(default_factory=list, description="A list of discovered API endpoints")
    skipped_endpoints: List[EndpointInfo] = Field(default_factory=list, description="A list of API endpoints that were skipped due to timeouts or errors")


class FullRequest(BaseModel):
    method: str = Field(..., description="HTTP method used")
    url: str = Field(..., description="The full URL the request was sent to")
    headers: dict[str, str] = Field(default_factory=dict, description="Request headers sent")
    body: str = Field(default="", description="Request body payload")

# Maybe we will add id to match Request -> Response records together
class FullResponse(BaseModel):
    status_code: int = Field(..., description="HTTP status code returned")
    headers: dict[str, str] = Field(default_factory=dict, description="Response headers received")
    body: str = Field(default="", description="Response body content")


class PrimaryFinding(BaseModel):
    type: PRIMARY_FINDING_TYPES = ...
    severity: Literal["critical", "high", "medium", "low", "info"] = "info"
    description: str = Field(..., description="...")
    owasp_category: PRIMARY_OWASP_CATEGORIES = ""
    evidence: str = ""
    id: str = Field(default="", description="Unique identifier for this finding")
    status: FindingStatus = "candidate"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0, description="Model confidence the finding is a true positive")
    url: str = Field(default="", description="The URL/endpoint the finding was observed on")
    method: str = Field(default="", description="HTTP method the finding was observed with")
    request: "FullRequest | None" = Field(default=None, description="Full request snapshot that produced the finding")
    response: "FullResponse | None" = Field(default=None, description="Full response snapshot that produced the finding")
    verification: "VerificationResult | None" = Field(default=None, description="Result of the dual-stage verification, once run")


class ProbeSpec(BaseModel):
    """A crafted re-probe used to actively confirm a candidate finding."""
    method: str = Field(..., description="HTTP method (GET, POST, PUT, DELETE, PATCH)")
    url: str = Field(..., description="Full URL to probe")
    body: str = Field(default="", description="Request body payload")
    headers: dict[str, str] = Field(default_factory=dict, description="Request headers for the probe")
    expect_status: int | None = Field(default=None, description="Expected status code that would confirm the finding (None = any)")
    expect_match: str = Field(default="", description="Regex substring expected in the response body that would confirm the finding")
    description: str = Field(default="", description="Human-readable description of what this probe checks")


class VerificationResult(BaseModel):
    verified: bool = Field(..., description="Whether the verifier confirmed the finding")
    verdict: Literal["confirmed", "rejected", "inconclusive"] = Field(
        default="inconclusive",
        description="Raw verifier verdict — the outcome, independent of the derived 'verified' flag",
    )
    confidence: float = Field(default=0.5, ge=0.0, le=1.0, description="Verifier confidence")
    rationale: str = Field(default="", description="Verifier reasoning for the verdict")
    method: Literal["llm", "probe", "both", "tool_loop"] = "llm"
    probe_evidence: list[str] = Field(default_factory=list, description="Evidence collected from active re-probes")


class VerifierVerdict(BaseModel):
    """Raw structured output from the isolated verifier LLM."""
    verdict: Literal["confirmed", "refuted", "needs_more_evidence"] = ...
    confidence: float = Field(default=0.5, ge=0.0, le=1.0, description="0.0-1.0 confidence in the verdict")
    rationale: str = Field(default="", description="Reasoning, based ONLY on the evidence provided")
    additional_probes: list[str] = Field(default_factory=list, description="Suggested additional probes, if any")


class ConfirmedVulnerability(BaseModel):
    finding: PrimaryFinding = Field(..., description="The verified finding")
    verification: VerificationResult = Field(..., description="Verification that confirmed it")
    remediation: str = Field(default="", description="Suggested remediation guidance")
    cvss: float = Field(default=0.0, ge=0.0, le=10.0, description="Approximate CVSS v3 score")


_ConfirmedVulnerability = ConfirmedVulnerability
_FindingStatus = FindingStatus


class WorkflowStep(BaseModel):
    method: str = Field(..., description="HTTP method (GET, POST, PUT, DELETE, etc.)")
    url: str = Field(..., description="The full URL of the step")
    purpose: str = Field(default="", description="What this step accomplishes in the workflow")
    request: FullRequest = Field(default_factory=lambda: FullRequest(method="", url=""), description="The full request sent for this step")
    response: FullResponse = Field(default_factory=lambda: FullResponse(status_code=0), description="The full response received for this step")


class WorkflowSequence(BaseModel):
    name: str = Field(..., description="A short descriptive name for this workflow")
    reasoning: str = Field(..., description="Why this sequence makes sense given the endpoint purposes and state dependencies")
    steps: List[WorkflowStep] = Field(..., description="Ordered list of steps in this workflow")

class SequencingStep(BaseModel):
    method: str = Field(..., description="HTTP method (GET, POST, PUT, DELETE, etc.)")
    url: str = Field(..., description="The full URL of the step")
    purpose: str = Field(default="", description="What this step accomplishes in the workflow")

class SequencingSequence(BaseModel):
    name: str = Field(..., description="A short descriptive name for this workflow")
    reasoning: str = Field(..., description="Why this sequence makes sense given the endpoint purposes and state dependencies")
    steps: List[SequencingStep] = Field(..., description="Ordered list of steps in this workflow")

class SequencingOutput(BaseModel):
    sequences: list[SequencingSequence] = Field(..., description="List of deduced workflow sequences")

class StepResult(BaseModel):
    step: WorkflowStep = Field(..., description="The workflow step that was executed")
    request: FullRequest = Field(..., description="The HTTP request that was sent")
    response: FullResponse = Field(..., description="The HTTP response that was received")
    summary: str = Field(default="", description="LLM-generated summary of this step's purpose and behavior")
    extracted_context: dict[str, str] = Field(default_factory=dict, description="State extracted from this step (tokens, IDs, etc.)")
    findings: List[PrimaryFinding] = Field(default_factory=list, description="Security findings from this step")

# Model to capture response from primary_testing_agent LLM
class StepEvalResult(BaseModel):
    purpose_description: str = Field(default="", description="1-sentence description of what this step does in the application flow")
    state_changes: dict[str, str] = Field(default_factory=dict, description="What changed (tokens, IDs, cookies)")
    security_observations: list[PrimaryFinding] = Field(default_factory=list, description="Security observations from this step")




