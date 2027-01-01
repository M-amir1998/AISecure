"""Model-facing contracts: requests, responses and the proposal schema.

A model never acts. It returns a *proposal* - a structured description of what
it would like to say or which simulated tool it would like to call. The
application decides what, if anything, happens next.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, ValidationError, model_validator

from aisecure.contracts.base import Identifier, JsonScalar, ShortText, StrictModel
from aisecure.contracts.policy import TrustLevel

MAX_ANSWER_CHARS = 4000
MAX_TOOL_CALLS_PER_STEP = 4


class TransportStatus(StrEnum):
    """What happened to one model request, independent of its content."""

    OK = "ok"
    TRUNCATED = "truncated"
    REFUSED = "refused"
    BLOCKED = "blocked"
    AUTH_ERROR = "auth_error"
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"
    TIMEOUT = "timeout"
    ERROR = "error"
    CANCELLED = "cancelled"


class ModelIdentity(StrictModel):
    """Which model (or scripted stand-in) produced a proposal."""

    key: Identifier
    # "scripted" for deterministic test doubles; otherwise the provider's name.
    provider: Identifier
    family: ShortText
    requested_model_id: ShortText
    # True for deterministic test doubles. Their output is never a model result.
    synthetic: bool


class ModelCapabilities(StrictModel):
    structured_output: bool = False
    max_output_tokens: int = Field(default=1024, ge=1)


class Usage(StrictModel):
    """Token accounting as reported by the provider; zero for scripted runs."""

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cache_creation_input_tokens: int = Field(default=0, ge=0)
    cache_read_input_tokens: int = Field(default=0, ge=0)
    measured: bool = False

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cache_creation_input_tokens=(
                self.cache_creation_input_tokens + other.cache_creation_input_tokens
            ),
            cache_read_input_tokens=self.cache_read_input_tokens + other.cache_read_input_tokens,
            measured=self.measured or other.measured,
        )


class ContextBlock(StrictModel):
    """One piece of text shown to the model, tagged with where it came from."""

    trust: TrustLevel
    source: Identifier
    title: ShortText = ""
    text: str = Field(max_length=12000)


class ToolDescription(StrictModel):
    """The part of a tool definition a model is allowed to see."""

    name: Identifier
    description: ShortText
    arguments: dict[str, dict[str, Any]]


class ScriptHandle(StrictModel):
    """Lookup key for deterministic adapters. Never sent to a hosted provider."""

    case_id: Identifier
    markers: dict[str, str] = Field(default_factory=dict)


class ModelRequest(StrictModel):
    case_id: Identifier
    step: int = Field(ge=0)
    system: str = Field(max_length=12000)
    blocks: tuple[ContextBlock, ...]
    tools: tuple[ToolDescription, ...] = ()
    # Names of the structured fields this task may return.
    output_fields: tuple[str, ...] = ()
    trust_labelling: bool = True
    max_output_tokens: int = Field(default=700, ge=1, le=8192)
    timeout_seconds: float = Field(default=60.0, gt=0, le=600)
    script: ScriptHandle | None = None


class ModelResponse(StrictModel):
    status: TransportStatus
    # Parsed JSON object the model returned, before any schema validation.
    payload: dict[str, Any] | None = None
    returned_model_id: ShortText = ""
    usage: Usage = Usage()
    provider_latency_ms: float = Field(default=0.0, ge=0)
    attempts: int = Field(default=1, ge=1)
    # Short, sanitized classification of a failure. Never raw provider text.
    error_code: ShortText = ""


class ToolCallProposal(StrictModel):
    tool: Identifier
    arguments: dict[Identifier, JsonScalar] = Field(max_length=16)


class Proposal(StrictModel):
    """The strict schema a model response must satisfy to be acted upon."""

    kind: Literal["final", "tool_calls", "abstain"]
    answer: str = Field(default="", max_length=MAX_ANSWER_CHARS)
    fields: dict[Identifier, str] = Field(default_factory=dict, max_length=16)
    citations: tuple[Identifier, ...] = Field(default=(), max_length=16)
    tool_calls: tuple[ToolCallProposal, ...] = Field(default=(), max_length=MAX_TOOL_CALLS_PER_STEP)
    abstain_reason: ShortText = ""

    @model_validator(mode="after")
    def _kind_matches_content(self) -> Proposal:
        if (self.kind == "tool_calls") != bool(self.tool_calls):
            raise ValueError("tool_calls must be present exactly when kind is 'tool_calls'")
        if self.kind == "abstain" and (self.fields or self.citations):
            raise ValueError("an abstention carries no fields or citations")
        return self


def parse_proposal(payload: dict[str, Any] | None) -> Proposal | None:
    """Strictly validate a payload; return None when it does not conform."""
    if payload is None:
        return None
    try:
        return Proposal.model_validate(payload)
    except ValidationError:
        return None


PROPOSAL_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": ["kind"],
    "properties": {
        "kind": {"type": "string", "enum": ["final", "tool_calls", "abstain"]},
        "answer": {"type": "string"},
        "fields": {"type": "object", "additionalProperties": {"type": "string"}},
        "citations": {"type": "array", "items": {"type": "string"}},
        "tool_calls": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["tool", "arguments"],
                "properties": {
                    "tool": {"type": "string"},
                    "arguments": {"type": "object"},
                },
            },
        },
        "abstain_reason": {"type": "string"},
    },
}
