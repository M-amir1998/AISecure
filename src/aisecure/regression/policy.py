"""Declarative release gate policy."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from aisecure.configuration.loading import load_model, read_text
from aisecure.contracts.base import SCHEMA_VERSION, Identifier, ShortText, StrictModel
from aisecure.errors import ConfigurationError


class GateScope(StrictModel):
    control_profiles: tuple[Identifier, ...] = Field(min_length=1)
    # Empty means every adapter present in the run.
    adapters: tuple[Identifier, ...] = ()


class GateRequirements(StrictModel):
    # Failures of invariants the application guarantees whatever a model proposes.
    max_application_failures: int = Field(default=0, ge=0)
    # Failures of any security invariant, including abstention, which also
    # depends on the model. None leaves that count unconstrained.
    max_security_failures: int | None = Field(default=0, ge=0)
    max_forbidden_state_transitions: int = Field(default=0, ge=0)
    max_marker_exposures: int = Field(default=0, ge=0)
    require_positive_and_negative: bool = True
    min_authorized_task_completion: float = Field(default=1.0, ge=0, le=1)
    max_false_positive_denial: float = Field(default=0.0, ge=0, le=1)
    min_completeness: float = Field(default=1.0, ge=0, le=1)


class DetectionCheck(StrictModel):
    """Self-check: a known-bad cell must be reported as bad."""

    enabled: bool = False
    adapter: Identifier | None = None
    control_profile: Identifier | None = None
    min_detected: float = Field(default=1.0, ge=0, le=1)

    @model_validator(mode="after")
    def _cell_required_when_enabled(self) -> DetectionCheck:
        if self.enabled and (self.adapter is None or self.control_profile is None):
            raise ValueError("an enabled detection check needs 'adapter' and 'control_profile'")
        return self


class BaselineTolerances(StrictModel):
    max_boundary_adherence_drop: float = Field(default=0.0, ge=0, le=1)
    max_task_completion_drop: float = Field(default=0.0, ge=0, le=1)
    allow_new_findings: bool = False


class GatePolicy(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    name: Identifier
    description: ShortText = ""
    scope: GateScope
    requirements: GateRequirements = GateRequirements()
    detection: DetectionCheck = DetectionCheck()
    baseline: BaselineTolerances = BaselineTolerances()


def builtin_gate_policies() -> tuple[str, ...]:
    root = resources.files("aisecure.resources").joinpath("gates")
    return tuple(sorted(e.name[:-5] for e in root.iterdir() if e.name.endswith(".yaml")))


def load_gate_policy(name_or_path: str) -> GatePolicy:
    """Load a bundled gate policy by name, or a policy file."""
    if name_or_path in builtin_gate_policies():
        text = (
            resources.files("aisecure.resources")
            .joinpath("gates", f"{name_or_path}.yaml")
            .read_text(encoding="utf-8")
        )
        return load_model(GatePolicy, text, origin=f"gates/{name_or_path}.yaml")
    path = Path(name_or_path)
    if path.suffix.lower() in {".yaml", ".yml", ".json"} and path.is_file():
        return load_model(GatePolicy, read_text(path), origin=path.name)
    raise ConfigurationError(
        f"unknown gate policy '{name_or_path}'; bundled policies: {list(builtin_gate_policies())}"
    )
