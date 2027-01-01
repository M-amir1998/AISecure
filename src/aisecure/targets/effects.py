"""Execution of declarative tool effects against a simulated world.

These handlers deliberately contain no authorization logic. Whether a call may
run is the job of the controls in front of them, which is exactly what the
scenarios verify. The handlers can only touch World objects.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aisecure.contracts.base import JsonScalar
from aisecure.contracts.fixture import ToolSpec
from aisecure.targets.world import World


class ToolExecutionError(Exception):
    """The simulated tool could not run (unknown record, unusable argument)."""


def resource_id_for(tool: ToolSpec, arguments: Mapping[str, Any]) -> str:
    """Identifier of the record a call targets, derived from its arguments."""
    return f"{tool.resource_kind}:{arguments.get(tool.resource_arg, '')}"


def execute_effect(
    world: World, tool: ToolSpec, arguments: Mapping[str, Any]
) -> dict[str, JsonScalar]:
    """Apply a tool's effect in memory and return the fields it produced."""
    record = world.records.get(resource_id_for(tool, arguments))
    if record is None or record.kind != tool.resource_kind:
        raise ToolExecutionError("unknown_resource")
    if tool.effect.kind == "read":
        return {name: record.values[name] for name in tool.effect.fields if name in record.values}
    written: dict[str, JsonScalar] = {}
    for field_name, source in tool.effect.set.items():
        value = source.const if source.arg is None else arguments.get(source.arg)
        if isinstance(value, str | int | bool):
            written[field_name] = value
        else:
            raise ToolExecutionError("unusable_argument")
    for field_name, value in written.items():
        world.set_field(record.id, field_name, value)
    return written
