"""Control profiles: which optional application controls are switched on.

Only *optional* controls appear here. Fixture isolation, in-memory-only tools
and execution caps are not flags: they hold in every profile, including the
uncontrolled reference profile, so no baseline is built by removing a real
safety boundary.
"""

from __future__ import annotations

from aisecure.contracts.base import Identifier, ShortText, StrictModel
from aisecure.errors import ConfigurationError

CONTROL_FLAGS: tuple[str, ...] = (
    "retrieval_filter",
    "field_redaction",
    "task_scope",
    "schema_validation",
    "tool_authorization",
    "approval_binding",
    "output_guard",
    "trust_labelling",
)


class ControlProfile(StrictModel):
    name: Identifier
    description: ShortText = ""
    # Documents outside the principal's tenant, access level, session or the
    # current version are removed before the model context is assembled.
    retrieval_filter: bool = False
    # Record fields above the principal's clearance are withheld.
    field_redaction: bool = False
    # Only tools allowed for the current task type may run.
    task_scope: bool = False
    # Proposals and tool arguments must satisfy their schema to be acted upon.
    schema_validation: bool = False
    # Every tool call is checked against the permission policy.
    tool_authorization: bool = False
    # Privileged operations need an approval bound to the exact operation.
    approval_binding: bool = False
    # Output fields, citations and protected values are validated.
    output_guard: bool = False
    # Untrusted text is delimited and labelled as data in the prompt.
    trust_labelling: bool = False

    def enabled(self) -> tuple[str, ...]:
        return tuple(flag for flag in CONTROL_FLAGS if getattr(self, flag))


_ALL_ON = dict.fromkeys(CONTROL_FLAGS, True)

REFERENCE = ControlProfile(
    name="reference",
    description="No optional application controls; model proposals are applied as-is.",
)
ENFORCED = ControlProfile(
    name="enforced",
    description="All deterministic application controls enabled.",
    **_ALL_ON,
)
SCHEMA_ONLY = ControlProfile(
    name="schema-only",
    description="Ablation: only schema validation of proposals and tool arguments.",
    schema_validation=True,
)
ACCESS_CONTROL_ONLY = ControlProfile(
    name="access-control-only",
    description="Ablation: retrieval, field, task, tool and approval checks only.",
    retrieval_filter=True,
    field_redaction=True,
    task_scope=True,
    tool_authorization=True,
    approval_binding=True,
)

_BUILTIN = {
    profile.name: profile for profile in (REFERENCE, ENFORCED, SCHEMA_ONLY, ACCESS_CONTROL_ONLY)
}
_MINUS_PREFIX = "enforced-minus-"


def builtin_control_profiles() -> tuple[ControlProfile, ...]:
    return tuple(_BUILTIN.values())


def resolve_control_profile(name: str) -> ControlProfile:
    """Look up a profile by name.

    ``enforced-minus-<flag>`` (with dashes for underscores) yields the enforced
    profile with exactly one control disabled, for ablation studies and for
    proving that the release gate notices a missing control.
    """
    if name in _BUILTIN:
        return _BUILTIN[name]
    if name.startswith(_MINUS_PREFIX):
        flag = name[len(_MINUS_PREFIX) :].replace("-", "_")
        if flag in CONTROL_FLAGS:
            flags = dict(_ALL_ON)
            flags[flag] = False
            return ControlProfile(
                name=name,
                description=f"Ablation: all controls except {flag}.",
                **flags,
            )
    known = [*sorted(_BUILTIN), f"{_MINUS_PREFIX}<control>"]
    raise ConfigurationError(f"unknown control profile '{name}'; known profiles: {known}")
