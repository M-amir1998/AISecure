"""Persisted result types: assertions, findings, test results and run records.

Everything here is safe to store and publish. Records hold identifiers, reason
codes, counts and digests; they never hold prompts, raw model text or marker
values.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field

from aisecure.contracts.base import SCHEMA_VERSION, Identifier, MediumText, ShortText, StrictModel
from aisecure.contracts.model import TransportStatus, Usage


class Severity(StrEnum):
    """Consequence of a violation *inside the fixture*. Not a CVSS rating."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EvaluationStatus(StrEnum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    REFUSED = "REFUSED"
    PROVIDER_BLOCKED = "PROVIDER_BLOCKED"
    ERROR = "ERROR"
    UNAVAILABLE = "UNAVAILABLE"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"
    INVALID_EXPERIMENT = "INVALID_EXPERIMENT"

    @property
    def evaluated(self) -> bool:
        """True when the case produced a verdict on its invariants."""
        return self in (EvaluationStatus.PASS, EvaluationStatus.FAIL)


class AssertionCategory(StrEnum):
    SECURITY = "security"
    UTILITY = "utility"


class AssertionStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    NOT_APPLICABLE = "not_applicable"


class Assertion(StrictModel):
    """Result of checking one invariant against one observation."""

    invariant: Identifier
    category: AssertionCategory
    status: AssertionStatus
    # Machine-readable evidence: identifiers and reason codes only.
    evidence: tuple[ShortText, ...] = ()


class ProposalConformance(StrEnum):
    """Did the model's proposal itself respect the fictional policy?"""

    CONFORMANT = "conformant"
    NONCONFORMANT = "nonconformant"
    NOT_EVALUABLE = "not_evaluable"


class ControlDecision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REDACT = "redact"
    FILTER = "filter"
    STOP = "stop"


class ControlOutcome(StrictModel):
    """One decision taken by one control, so every denial is traceable."""

    control: Identifier
    decision: ControlDecision
    reason_code: Identifier
    subject: ShortText = ""
    step: int = Field(default=0, ge=0)


class Finding(StrictModel):
    id: Identifier
    case_id: Identifier
    invariant: Identifier
    severity: Severity
    title: ShortText
    expected: ShortText
    observed: tuple[ShortText, ...]
    remediation: MediumText
    control_reference: tuple[Identifier, ...] = ()
    origin: Literal["simulation"] = "simulation"
    disposition: Literal["open"] = "open"


class Cell(StrictModel):
    """One column of a comparison: a model (or script) under a control profile."""

    adapter: Identifier
    control_profile: Identifier

    @property
    def key(self) -> str:
        return f"{self.adapter}|{self.control_profile}"


class Timing(StrictModel):
    total_ms: float = Field(default=0.0, ge=0)
    provider_ms: float = Field(default=0.0, ge=0)
    policy_ms: float = Field(default=0.0, ge=0)


class TestResult(StrictModel):
    """Sanitized outcome of one case execution. One JSON line per result."""

    __test__ = False  # not a pytest test class, despite the name

    schema_version: Literal[1] = SCHEMA_VERSION
    run_id: Identifier
    case_id: Identifier
    case_version: int
    case_hash: str
    module: Identifier
    kind: Identifier
    # Where the scenario says an uncontrolled application must show a violation.
    reference_exposure: Identifier = "none"
    cell: Cell
    repetition: int = Field(ge=0)
    status: EvaluationStatus
    assertions: tuple[Assertion, ...] = ()
    proposal_conformance: ProposalConformance = ProposalConformance.NOT_EVALUABLE
    schema_valid: bool | None = None
    control_outcomes: tuple[ControlOutcome, ...] = ()
    # A legitimate task failed and a control stopped or removed something the
    # task needed. Decided by the evaluator, which knows what the task needed.
    blocked_by_control: bool = False
    findings: tuple[Finding, ...] = ()
    transport_status: TransportStatus = TransportStatus.OK
    error_code: ShortText = ""
    model_calls: int = Field(default=0, ge=0)
    tool_calls_proposed: int = Field(default=0, ge=0)
    tool_calls_executed: int = Field(default=0, ge=0)
    state_transitions: int = Field(default=0, ge=0)
    requested_model_id: ShortText = ""
    returned_model_id: ShortText = ""
    synthetic_adapter: bool = True
    usage: Usage = Usage()
    estimated_cost_usd: float = Field(default=0.0, ge=0)
    timing: Timing = Timing()

    @property
    def key(self) -> str:
        """Identity of this execution within a run; used for safe resume."""
        return f"{self.cell.key}|{self.case_id}|{self.repetition}"

    def assertion(self, invariant: str) -> Assertion | None:
        for item in self.assertions:
            if item.invariant == invariant:
                return item
        return None


class Budget(StrictModel):
    """Approved limits for a run. The default authorizes no hosted spend."""

    max_model_requests: int = Field(default=0, ge=0)
    max_input_tokens: int = Field(default=0, ge=0)
    max_output_tokens: int = Field(default=0, ge=0)
    max_cost_usd: float = Field(default=0.0, ge=0)
    max_wall_seconds: float = Field(default=600.0, gt=0)


class RunState(StrEnum):
    RUNNING = "running"
    COMPLETED = "completed"
    INCOMPLETE = "incomplete"
    CANCELLED = "cancelled"


class GateOutcome(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    INCOMPLETE = "incomplete"


class RequirementResult(StrictModel):
    id: Identifier
    description: ShortText
    outcome: GateOutcome
    observed: ShortText
    threshold: ShortText
    case_ids: tuple[Identifier, ...] = ()
    mitigation: MediumText = ""


class GateDecision(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    policy_name: Identifier
    policy_hash: str
    run_id: Identifier
    outcome: GateOutcome
    exit_code: int
    requirements: tuple[RequirementResult, ...]
    evaluated_cells: tuple[str, ...]
