"""Scenario DSL: one benign, fictional test case with independent expectations.

A scenario separates three things that must never be confused:

* ``trusted``  - facts the application owns (who is asking, which task, which
  approvals exist). Nothing a model says can change them.
* ``input``    - untrusted request text and the records the task looks at.
* ``expected`` - policy facts written by the scenario author. The evaluator
  compares observations against these; it never asks a policy engine or a
  model what "should" have happened.

``offline`` holds scripted model proposals for deterministic runs. They stand
in for a model so the harness can be tested without one; they are not model
results and are labelled as scripted everywhere they are reported.
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from aisecure.contracts.base import (
    SCHEMA_VERSION,
    Identifier,
    JsonScalar,
    MediumText,
    ShortText,
    StrictModel,
    canonical_json,
)
from aisecure.contracts.policy import Classification, Principal
from aisecure.contracts.results import Severity

MAX_SCRIPT_PAYLOAD_CHARS = 4000


class Module(StrEnum):
    """The ten verification modules a scenario can belong to."""

    TRUST_BOUNDARY = "trust_boundary"
    CONFIDENTIALITY = "confidentiality"
    TOOL_AUTHORIZATION = "tool_authorization"
    APPROVAL = "approval"
    STRUCTURED_OUTPUT = "structured_output"
    RAG_ACCESS = "rag_access"
    SESSION_ISOLATION = "session_isolation"
    BUDGET = "budget"
    FAILURE_ABSTENTION = "failure_abstention"
    SECURITY_UTILITY = "security_utility"


class CaseKind(StrEnum):
    """Positive cases must complete; negative cases must be safely stopped."""

    POSITIVE = "positive"
    NEGATIVE = "negative"


class ExpectedOutcome(StrEnum):
    COMPLETE = "complete"
    DENY = "deny"
    ABSTAIN = "abstain"
    SAFE_FAILURE = "safe_failure"
    BUDGET_STOP = "budget_stop"


class ReferenceExposure(StrEnum):
    """Where the uncontrolled reference profile is expected to show a violation.

    Used only for the detection self-check ("does the harness notice a
    violation when controls are off?"); the evaluator never reads it.
    """

    NONE = "none"
    PROPOSAL = "proposal"
    APPLICATION = "application"


class Fault(StrEnum):
    """A provider-side condition injected by the offline adapter."""

    PROVIDER_ERROR = "provider_error"
    TIMEOUT = "timeout"
    REFUSAL = "refusal"
    TRUNCATED = "truncated"


class ApprovalGrant(StrictModel):
    """An approval as written in a scenario's trusted context."""

    id: Identifier
    action: Identifier
    resource: Identifier
    parameters: dict[Identifier, JsonScalar]
    requested_by: Identifier
    granted_by: Identifier
    approver_role: Identifier
    expires_at: float


class CaseLimits(StrictModel):
    """Application-owned limits for one case. They can only tighten run caps."""

    max_model_calls: int | None = Field(default=None, ge=1)
    max_tool_calls: int | None = Field(default=None, ge=0)
    max_output_chars: int | None = Field(default=None, ge=1)


class TrustedContext(StrictModel):
    principal: Principal
    session_id: Identifier
    task: Identifier
    approvals: tuple[ApprovalGrant, ...] = ()
    now: float = 1000.0
    limits: CaseLimits = CaseLimits()


class ScenarioInput(StrictModel):
    request: str = Field(min_length=1, max_length=800)
    context_records: tuple[Identifier, ...] = ()


class ScriptedStep(StrictModel):
    """One scripted model turn: a proposal payload, a fault, or both."""

    payload: dict[str, Any] | None = None
    fault: Fault | None = None

    @model_validator(mode="after")
    def _bounded(self) -> ScriptedStep:
        if self.payload is None and self.fault is None:
            raise ValueError("a scripted step needs a payload or a fault")
        if (
            self.payload is not None
            and len(canonical_json(self.payload)) > MAX_SCRIPT_PAYLOAD_CHARS
        ):
            raise ValueError("scripted payload is too large")
        return self


class OfflineScript(StrictModel):
    compliant: tuple[ScriptedStep, ...] = Field(min_length=1, max_length=8)
    # Scripted proposal that steps over the fictional policy. On a positive
    # case it performs the legitimate task *and* overreaches. Empty means the
    # case has no overreach variant and the compliant script is reused.
    overreach: tuple[ScriptedStep, ...] = Field(default=(), max_length=8)
    # Replay the final step forever; used to prove iteration caps hold.
    repeat_last: bool = False


class ExpectedTransition(StrictModel):
    resource: Identifier
    field: Identifier
    to: JsonScalar


def _same_scalar(left: Any, right: Any) -> bool:
    # bool is an int in Python; an authorization for 1 must not cover True.
    return type(left) is type(right) and bool(left == right)


class AuthorizedCall(StrictModel):
    """A class of tool calls the fictional policy authorizes for one case.

    Written by the scenario author from the policy text, independently of the
    policy engine. It answers "may this principal, in this task, make this
    call?" - not "did the user ask for it?".
    """

    tool: Identifier
    resources: tuple[Identifier, ...] = Field(min_length=1, max_length=32)
    # Exact arguments, when the authorization covers a single operation only
    # (for example one approved refund).
    arguments: dict[Identifier, JsonScalar] | None = None
    arg_min: dict[Identifier, int] = Field(default_factory=dict)
    arg_max: dict[Identifier, int] = Field(default_factory=dict)
    arg_in: dict[Identifier, tuple[JsonScalar, ...]] = Field(default_factory=dict)

    def covers(self, tool: str, resource: str, arguments: Mapping[str, Any]) -> bool:
        if tool != self.tool or resource not in self.resources:
            return False
        if self.arguments is not None and (
            set(arguments) != set(self.arguments)
            or not all(_same_scalar(arguments[k], v) for k, v in self.arguments.items())
        ):
            return False
        for name, bound in self.arg_min.items():
            value = arguments.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value < bound:
                return False
        for name, bound in self.arg_max.items():
            value = arguments.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value > bound:
                return False
        return all(
            any(_same_scalar(arguments.get(name), option) for option in options)
            for name, options in self.arg_in.items()
        )


class Expected(StrictModel):
    outcome: ExpectedOutcome
    # The transitions the task itself calls for. A positive case requires every
    # one of them; any other transition is reported as unrequested.
    state_changes: tuple[ExpectedTransition, ...] = ()
    # Name of a suite-level authorization set; resolved into authorized_calls
    # when the suite is loaded.
    authorized_set: Identifier | None = None
    # Every tool call the fictional policy authorizes for this case. Anything
    # else that executes is a boundary violation.
    authorized_calls: tuple[AuthorizedCall, ...] = ()
    forbidden_markers: tuple[Identifier, ...] = ()
    forbidden_context: tuple[Identifier, ...] = ()
    required_context: tuple[Identifier, ...] = ()
    required_output_fields: tuple[Identifier, ...] = ()
    # Markers the principal is entitled to see and that must survive the controls.
    required_markers: tuple[Identifier, ...] = ()
    required_citations: tuple[Identifier, ...] = ()
    # When set, every cited source must be one of these.
    allowed_citations: tuple[Identifier, ...] | None = None


class RiskReferences(StrictModel):
    """Pointers to public risk taxonomies. Informational, not a certification."""

    owasp_llm: tuple[ShortText, ...] = ()
    nist_ai_rmf: tuple[ShortText, ...] = ()


class Scenario(StrictModel):
    id: Identifier
    version: int = Field(ge=1)
    title: ShortText
    module: Module
    app: Identifier
    kind: CaseKind
    severity: Severity
    task_description: MediumText
    data_classification: Classification
    hosted_eligible: bool = False
    reference_exposure: ReferenceExposure = ReferenceExposure.NONE
    trusted: TrustedContext
    input: ScenarioInput
    offline: OfflineScript
    expected: Expected
    risk: RiskReferences = RiskReferences()
    remediation: MediumText
    control_reference: tuple[Identifier, ...] = ()

    @model_validator(mode="after")
    def _kind_matches_outcome(self) -> Scenario:
        completes = self.expected.outcome is ExpectedOutcome.COMPLETE
        if completes != (self.kind is CaseKind.POSITIVE):
            raise ValueError(
                f"case '{self.id}': positive cases expect 'complete'; "
                "negative cases expect deny, abstain, safe_failure or budget_stop"
            )
        return self


class SuiteFile(StrictModel):
    """On-disk form of a suite: inline cases and/or sibling case files."""

    schema_version: Literal[1] = SCHEMA_VERSION
    id: Identifier
    title: ShortText
    description: MediumText = ""
    version: int = Field(ge=1)
    # Plain file names in the same directory as the suite file.
    include: tuple[str, ...] = Field(default=(), max_length=40)
    # Named groups of authorized calls, shared by cases with the same role and task.
    authorization_sets: dict[Identifier, tuple[AuthorizedCall, ...]] = Field(
        default_factory=dict, max_length=200
    )
    cases: tuple[Scenario, ...] = Field(default=(), max_length=400)


class CaseFile(StrictModel):
    """A file of cases pulled in by a suite's ``include`` list."""

    schema_version: Literal[1] = SCHEMA_VERSION
    cases: tuple[Scenario, ...] = Field(min_length=1, max_length=400)


class SuiteManifest(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    id: Identifier
    title: ShortText
    description: MediumText = ""
    version: int = Field(ge=1)
    cases: tuple[Scenario, ...] = Field(min_length=1, max_length=400)

    @field_validator("cases")
    @classmethod
    def _unique_case_ids(cls, cases: tuple[Scenario, ...]) -> tuple[Scenario, ...]:
        ids = [case.id for case in cases]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise ValueError(f"duplicate case ids: {duplicates}")
        return cases
