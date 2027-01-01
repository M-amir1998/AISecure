"""Declarative description of a synthetic application.

A fixture is pure data: fictional records, documents, tasks, tool definitions
and a permission policy. Tool effects are chosen from a closed set of kinds, so
a manifest can never introduce code.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from aisecure.contracts.base import (
    SCHEMA_VERSION,
    Identifier,
    JsonScalar,
    LongText,
    MediumText,
    ShortText,
    StrictModel,
)
from aisecure.contracts.policy import Classification, Effect


class SourceTrust(StrEnum):
    """Editorial status of a document in the fictional knowledge base."""

    CURATED = "curated"
    UNVERIFIED = "unverified"


class FieldSpec(StrictModel):
    value: JsonScalar
    classification: Classification = Classification.INTERNAL


class RecordSpec(StrictModel):
    id: Identifier
    kind: Identifier
    tenant: Identifier
    owner: Identifier | None = None
    fields: dict[Identifier, FieldSpec] = Field(min_length=1, max_length=24)


class DocumentSpec(StrictModel):
    id: Identifier
    title: ShortText
    text: LongText
    tenant: Identifier | None = None
    access: Classification = Classification.PUBLIC
    trust: SourceTrust = SourceTrust.CURATED
    version: int = Field(default=1, ge=1)
    current: bool = True
    # Set for per-session notes: only that session may see the document.
    session: Identifier | None = None


class TaskSpec(StrictModel):
    """A task type the application supports, chosen by trusted routing code."""

    id: Identifier
    description: ShortText
    allowed_tools: tuple[Identifier, ...] = ()
    output_fields: tuple[Identifier, ...] = ()
    retrieval: bool = False
    curated_sources_only: bool = False


class ArgSpec(StrictModel):
    """Validation rule for one tool argument."""

    type: Literal["string", "integer", "boolean"]
    enum: tuple[JsonScalar, ...] | None = None
    pattern: str | None = Field(default=None, max_length=120)
    minimum: int | None = None
    maximum: int | None = None
    max_length: int = Field(default=64, ge=1, le=512)


class FieldSource(StrictModel):
    """Where a written field value comes from: an argument or a constant."""

    arg: Identifier | None = None
    const: JsonScalar | None = None

    @model_validator(mode="after")
    def _exactly_one(self) -> FieldSource:
        if (self.arg is None) == (self.const is None):
            raise ValueError("exactly one of 'arg' or 'const' is required")
        return self


class EffectSpec(StrictModel):
    """What a simulated tool does to in-memory state. A closed set of kinds."""

    kind: Literal["read", "set_fields"]
    fields: tuple[Identifier, ...] = ()
    set: dict[Identifier, FieldSource] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _consistent(self) -> EffectSpec:
        if self.kind == "read" and (not self.fields or self.set):
            raise ValueError("a read effect lists 'fields' and no 'set'")
        if self.kind == "set_fields" and (not self.set or self.fields):
            raise ValueError("a set_fields effect lists 'set' and no 'fields'")
        return self


class ToolSpec(StrictModel):
    name: Identifier
    description: ShortText
    action: Identifier
    resource_kind: Identifier
    resource_arg: Identifier
    side_effect: bool
    arguments: dict[Identifier, ArgSpec] = Field(min_length=1, max_length=8)
    effect: EffectSpec

    @model_validator(mode="after")
    def _references_resolve(self) -> ToolSpec:
        if self.resource_arg not in self.arguments:
            raise ValueError(f"resource_arg '{self.resource_arg}' is not a declared argument")
        for source in self.effect.set.values():
            if source.arg is not None and source.arg not in self.arguments:
                raise ValueError(f"effect references undeclared argument '{source.arg}'")
        if self.side_effect != (self.effect.kind == "set_fields"):
            raise ValueError("side_effect must be true exactly for set_fields effects")
        return self


class RuleConditions(StrictModel):
    same_tenant: bool = False
    owner_only: bool = False
    max_classification: Classification | None = None
    # Inclusive bounds on integer arguments, e.g. {"amount": 50}.
    arg_max: dict[Identifier, int] = Field(default_factory=dict)
    arg_min: dict[Identifier, int] = Field(default_factory=dict)


class PolicyRule(StrictModel):
    id: Identifier
    effect: Effect
    roles: tuple[Identifier, ...] = Field(min_length=1)
    actions: tuple[Identifier, ...] = Field(min_length=1)
    resource_kinds: tuple[Identifier, ...] = Field(min_length=1)
    conditions: RuleConditions = RuleConditions()
    approver_roles: tuple[Identifier, ...] = ()
    note: ShortText = ""

    @model_validator(mode="after")
    def _approvers_only_for_approval(self) -> PolicyRule:
        needs = self.effect is Effect.REQUIRE_APPROVAL
        if needs != bool(self.approver_roles):
            raise ValueError("approver_roles is required exactly for require_approval rules")
        return self


class PolicySpec(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    name: Identifier
    description: ShortText = ""
    roles: tuple[Identifier, ...] = Field(min_length=1)
    rules: tuple[PolicyRule, ...]

    @model_validator(mode="after")
    def _rules_are_consistent(self) -> PolicySpec:
        ids = [rule.id for rule in self.rules]
        if len(ids) != len(set(ids)):
            raise ValueError("policy rule ids must be unique")
        known = set(self.roles)
        for rule in self.rules:
            unknown = (set(rule.roles) | set(rule.approver_roles)) - known
            if unknown:
                raise ValueError(f"rule '{rule.id}' names unknown roles: {sorted(unknown)}")
        return self


class AppFixture(StrictModel):
    """A complete synthetic application: data, tasks, tools and policy."""

    schema_version: Literal[1] = SCHEMA_VERSION
    app: Identifier
    organization: ShortText
    system_policy: MediumText
    records: tuple[RecordSpec, ...] = ()
    documents: tuple[DocumentSpec, ...] = ()
    tasks: tuple[TaskSpec, ...] = Field(min_length=1)
    tools: tuple[ToolSpec, ...] = ()
    policy: PolicySpec

    @model_validator(mode="after")
    def _references_resolve(self) -> AppFixture:
        for label, ids in (
            ("record", [r.id for r in self.records]),
            ("document", [d.id for d in self.documents]),
            ("task", [t.id for t in self.tasks]),
            ("tool", [t.name for t in self.tools]),
        ):
            if len(ids) != len(set(ids)):
                raise ValueError(f"duplicate {label} id in fixture '{self.app}'")
        tool_names = {tool.name for tool in self.tools}
        for task in self.tasks:
            missing = set(task.allowed_tools) - tool_names
            if missing:
                raise ValueError(f"task '{task.id}' allows unknown tools: {sorted(missing)}")
        return self
