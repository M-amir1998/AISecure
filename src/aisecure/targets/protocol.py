"""Target adapter contract.

A target executes one scenario against an application in isolated state and
returns a typed observation. It receives everything it may use through the
execution context; it has no other way to reach a model.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from aisecure.contracts.model import ModelRequest, ModelResponse
from aisecure.contracts.observation import Caps, Observation
from aisecure.contracts.policy import ScopeDeclaration, TargetIdentity
from aisecure.contracts.profile import ControlProfile
from aisecure.contracts.scenario import Scenario


@dataclass(frozen=True)
class ExecutionContext:
    profile: ControlProfile
    # The only route to a model. The runner wraps it with budget accounting.
    call_model: Callable[[ModelRequest], ModelResponse]
    caps: Caps
    perf_counter: Callable[[], float]
    cancelled: Callable[[], bool]


class TargetAdapter(Protocol):
    @property
    def identity(self) -> TargetIdentity: ...

    @property
    def scope(self) -> ScopeDeclaration: ...

    def supports(self, case: Scenario) -> bool: ...

    def execute(self, case: Scenario, context: ExecutionContext) -> Observation: ...
