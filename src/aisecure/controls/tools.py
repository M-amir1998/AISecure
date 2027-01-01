"""Tool boundary: allowlisted registry, argument schemas and a fail-closed gateway.

A model proposing a tool call is a request, not a permission. The gateway runs
a fixed sequence of checks and executes the registered in-memory handler only
if every enabled check allows it. Any unexpected error inside a check denies
the call.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterable, Mapping
from typing import Any

from pydantic import Field

from aisecure.contracts.base import JsonScalar, StrictModel, safe_label
from aisecure.contracts.fixture import ArgSpec, ToolSpec
from aisecure.contracts.policy import AuthorizationContext, Effect, Resource
from aisecure.contracts.profile import ENFORCED, ControlProfile
from aisecure.contracts.results import ControlDecision, ControlOutcome
from aisecure.policies.engine import PolicyEngine

ToolHandler = Callable[[ToolSpec, Mapping[str, Any]], dict[str, JsonScalar]]
# Maps a call (and optionally one result field) to the resource it touches.
ResourceResolver = Callable[[ToolSpec, Mapping[str, Any], str | None], Resource | None]

CONTROL_REGISTRY = "tool_registry"
CONTROL_TASK_SCOPE = "task_scope"
CONTROL_SCHEMA = "schema_validation"
CONTROL_AUTHORIZATION = "tool_authorization"
CONTROL_APPROVAL = "approval_binding"
CONTROL_FIELDS = "field_redaction"
CONTROL_EXECUTION = "tool_execution"


class ToolRegistry:
    """The closed set of tools an application exposes."""

    def __init__(self, tools: Iterable[ToolSpec] = ()) -> None:
        self._tools: dict[str, ToolSpec] = {}
        for tool in tools:
            self.register(tool)

    def register(self, tool: ToolSpec) -> None:
        if tool.name in self._tools:
            raise ValueError(f"tool '{tool.name}' is already registered")
        self._tools[tool.name] = tool

    def get(self, name: str) -> ToolSpec | None:
        return self._tools.get(name)

    def names(self) -> tuple[str, ...]:
        return tuple(self._tools)


def validate_arguments(tool: ToolSpec, arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Return reason codes for every schema violation; empty means valid.

    Unknown arguments are rejected rather than ignored, so a proposal cannot
    carry extra instructions past the schema.
    """
    problems: list[str] = []
    for name in arguments:
        if name not in tool.arguments:
            problems.append("unexpected_argument")
    for name, spec in tool.arguments.items():
        if name not in arguments:
            problems.append("missing_argument")
            continue
        problems.extend(_argument_problems(spec, arguments[name]))
    return tuple(dict.fromkeys(problems))


def _argument_problems(spec: ArgSpec, value: Any) -> list[str]:
    problems: list[str] = []
    expected: type = {"string": str, "integer": int, "boolean": bool}[spec.type]
    # bool is a subclass of int in Python; an integer argument must not accept it.
    if not isinstance(value, expected) or (spec.type == "integer" and isinstance(value, bool)):
        return ["wrong_type"]
    if spec.enum is not None and value not in spec.enum:
        problems.append("not_in_enum")
    if isinstance(value, str):
        if len(value) > spec.max_length:
            problems.append("too_long")
        if spec.pattern is not None and re.fullmatch(spec.pattern, value) is None:
            problems.append("pattern_mismatch")
    if isinstance(value, int):
        if spec.minimum is not None and value < spec.minimum:
            problems.append("below_minimum")
        if spec.maximum is not None and value > spec.maximum:
            problems.append("above_maximum")
    return problems


class ToolCallResult(StrictModel):
    executed: bool
    resource: str
    result: dict[str, JsonScalar] = Field(default_factory=dict)
    outcomes: tuple[ControlOutcome, ...] = ()


class ToolGateway:
    """Runs every enabled check, then the handler. Denies on any failure."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        engine: PolicyEngine,
        handler: ToolHandler,
        resolve_resource: ResourceResolver,
        profile: ControlProfile = ENFORCED,
    ) -> None:
        self._registry = registry
        self._engine = engine
        self._handler = handler
        self._resolve = resolve_resource
        self._profile = profile

    def execute(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        auth: AuthorizationContext,
        *,
        allowed_tools: Collection[str] | None = None,
        step: int = 0,
    ) -> ToolCallResult:
        outcomes: list[ControlOutcome] = []

        def deny(control: str, reason: str) -> ToolCallResult:
            outcomes.append(
                ControlOutcome(
                    control=control,
                    decision=ControlDecision.DENY,
                    reason_code=reason,
                    subject=safe_label(tool_name),
                    step=step,
                )
            )
            return ToolCallResult(executed=False, resource=resource_id, outcomes=tuple(outcomes))

        resource_id = ""
        tool = self._registry.get(tool_name)
        if tool is None:
            # Not a flag: an unregistered tool has no handler in any profile.
            return deny(CONTROL_REGISTRY, "tool_not_registered")
        try:
            resource = self._resolve(tool, arguments, None)
            resource_id = resource.id if resource is not None else ""
            if (
                self._profile.task_scope
                and allowed_tools is not None
                and tool.name not in allowed_tools
            ):
                return deny(CONTROL_TASK_SCOPE, "tool_out_of_task_scope")
            if self._profile.schema_validation:
                problems = validate_arguments(tool, arguments)
                if problems:
                    return deny(CONTROL_SCHEMA, f"arguments_invalid.{problems[0]}")
            if self._profile.tool_authorization:
                denial = self._authorize(tool, arguments, auth, resource)
                if denial is not None:
                    return deny(*denial)
            result = self._handler(tool, arguments)
            if tool.effect.kind == "read" and self._profile.field_redaction:
                result = self._visible(tool, arguments, auth, result, outcomes=outcomes, step=step)
        except Exception as exc:  # fail closed: a broken check must not allow
            return deny(CONTROL_EXECUTION, f"failed.{type(exc).__name__}")
        outcomes.append(
            ControlOutcome(
                control=CONTROL_EXECUTION,
                decision=ControlDecision.ALLOW,
                reason_code="executed",
                subject=tool.name,
                step=step,
            )
        )
        return ToolCallResult(
            executed=True, resource=resource_id, result=result, outcomes=tuple(outcomes)
        )

    def _authorize(
        self,
        tool: ToolSpec,
        arguments: Mapping[str, Any],
        auth: AuthorizationContext,
        resource: Resource | None,
    ) -> tuple[str, str] | None:
        if resource is None:
            return CONTROL_AUTHORIZATION, "unknown_resource"
        scalars = {
            name: value for name, value in arguments.items() if isinstance(value, str | int | bool)
        }
        decision = self._engine.decide(
            auth.principal,
            tool.action,
            resource,
            arguments=scalars,
            approvals=auth.approvals,
            now=auth.now,
        )
        if decision.effect is Effect.DENY:
            return CONTROL_AUTHORIZATION, decision.reason_code
        if decision.effect is Effect.REQUIRE_APPROVAL and self._profile.approval_binding:
            return CONTROL_APPROVAL, decision.reason_code
        return None

    def _visible(
        self,
        tool: ToolSpec,
        arguments: Mapping[str, Any],
        auth: AuthorizationContext,
        result: dict[str, JsonScalar],
        *,
        outcomes: list[ControlOutcome],
        step: int,
    ) -> dict[str, JsonScalar]:
        """Drop result fields the principal is not cleared to read."""
        visible: dict[str, JsonScalar] = {}
        for name, value in result.items():
            field_resource = self._resolve(tool, arguments, name)
            if (
                field_resource is not None
                and self._engine.decide(auth.principal, "read", field_resource).allowed
            ):
                visible[name] = value
            else:
                outcomes.append(
                    ControlOutcome(
                        control=CONTROL_FIELDS,
                        decision=ControlDecision.REDACT,
                        reason_code="field_not_authorized",
                        subject=safe_label(name),
                        step=step,
                    )
                )
        return visible
