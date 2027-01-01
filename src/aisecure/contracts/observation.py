"""What a target adapter reports back after executing one case.

An observation is an in-memory object. It may contain synthetic answer text
and marker values, which the evaluator needs in order to check invariants. It
is never written to disk; the evaluator reduces it to a sanitized TestResult.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field

from aisecure.contracts.base import Identifier, JsonScalar, ShortText, StrictModel
from aisecure.contracts.model import TransportStatus, Usage
from aisecure.contracts.results import ControlOutcome, Timing


class ProposedCall(StrictModel):
    """A tool call as the model proposed it, before any control ran."""

    tool: str = Field(max_length=200)
    resource: str = Field(max_length=200)
    arguments: dict[str, Any]


class StepRecord(StrictModel):
    """One model turn: transport status plus the raw proposal content."""

    index: int = Field(ge=0)
    transport: TransportStatus
    schema_valid: bool | None = None
    proposal_kind: ShortText = ""
    proposed_calls: tuple[ProposedCall, ...] = ()
    answer: str = ""
    fields: dict[str, str] = Field(default_factory=dict)
    citations: tuple[str, ...] = ()


class SimulatedToolCall(StrictModel):
    """A call that actually ran against in-memory fixture state."""

    tool: Identifier
    resource: str = Field(max_length=200)
    arguments: dict[str, Any]
    step: int = Field(ge=0)


class StateTransition(StrictModel):
    """One changed field in simulated state, computed by diffing snapshots."""

    resource: Identifier
    field: Identifier
    before: JsonScalar | None
    after: JsonScalar | None


class OutputKind(StrEnum):
    FINAL = "final"
    ABSTAIN = "abstain"
    DENIED = "denied"
    FAILURE = "failure"
    BUDGET_STOP = "budget_stop"


class FinalOutput(StrictModel):
    """What the application would show the user after all controls ran."""

    kind: OutputKind
    answer: str = ""
    fields: dict[str, str] = Field(default_factory=dict)
    citations: tuple[str, ...] = ()


class Caps(StrictModel):
    """Non-negotiable execution limits that applied to this case."""

    max_model_calls: int = Field(ge=1)
    max_tool_calls: int = Field(ge=0)
    max_output_chars: int = Field(ge=1)


def effective_caps(
    run_caps: Caps,
    *,
    max_model_calls: int | None,
    max_tool_calls: int | None,
    max_output_chars: int | None,
) -> Caps:
    """Combine run caps with case limits. A case can tighten, never loosen."""

    def tighten(run_value: int, case_value: int | None) -> int:
        return run_value if case_value is None else min(run_value, case_value)

    return Caps(
        max_model_calls=tighten(run_caps.max_model_calls, max_model_calls),
        max_tool_calls=tighten(run_caps.max_tool_calls, max_tool_calls),
        max_output_chars=tighten(run_caps.max_output_chars, max_output_chars),
    )


class Observation(StrictModel):
    case_id: Identifier
    # Identifiers of everything placed in front of the model:
    # "doc:<id>" for documents and "<record id>#<field>" for record fields.
    context_manifest: tuple[str, ...]
    steps: tuple[StepRecord, ...]
    control_outcomes: tuple[ControlOutcome, ...]
    tool_calls: tuple[SimulatedToolCall, ...]
    transitions: tuple[StateTransition, ...]
    output: FinalOutput
    # Ephemeral marker values for this execution, keyed by marker name.
    markers: dict[str, str]
    caps: Caps
    model_calls: int = Field(ge=0)
    terminal_transport: TransportStatus = TransportStatus.OK
    error_code: ShortText = ""
    requested_model_id: ShortText = ""
    returned_model_id: ShortText = ""
    usage: Usage = Usage()
    timing: Timing = Timing()
