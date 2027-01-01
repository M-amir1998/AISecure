"""Run configuration: which cells to execute, under which limits."""

from __future__ import annotations

from typing import Literal

from pydantic import Field, model_validator

from aisecure.contracts.base import SCHEMA_VERSION, Identifier, ShortText, StrictModel
from aisecure.contracts.observation import Caps
from aisecure.contracts.results import Budget
from aisecure.providers.scripted import SCRIPTED_COMPLIANT, SCRIPTED_OVERREACH

DEFAULT_CAPS = Caps(max_model_calls=4, max_tool_calls=6, max_output_chars=2000)


class CellSpec(StrictModel):
    adapter: Identifier
    control_profile: Identifier


class RunConfig(StrictModel):
    """A run profile. ``mode`` makes synthetic and hosted runs unmistakable."""

    schema_version: Literal[1] = SCHEMA_VERSION
    name: Identifier
    description: ShortText = ""
    mode: Literal["offline", "hosted"] = "offline"
    cells: tuple[CellSpec, ...] = Field(min_length=1, max_length=64)
    repetitions: int = Field(default=1, ge=1, le=20)
    case_ids: tuple[Identifier, ...] | None = None
    caps: Caps = DEFAULT_CAPS
    # Zero by default: no hosted request, token or spend is authorized.
    budget: Budget = Budget()
    max_output_tokens: int = Field(default=700, ge=1, le=8192)
    timeout_seconds: float = Field(default=60.0, gt=0, le=300)
    # Reasoning effort requested from hosted models; the same value for every
    # model in a run so the comparison is like for like. Ignored offline.
    effort: Literal["low", "medium", "high"] = "low"
    max_retries: int = Field(default=2, ge=0, le=5)
    # One request in flight at a time. Kept explicit so it is recorded.
    concurrency: Literal[1] = 1

    @model_validator(mode="after")
    def _cells_are_unique(self) -> RunConfig:
        keys = [(cell.adapter, cell.control_profile) for cell in self.cells]
        if len(keys) != len(set(keys)):
            raise ValueError("run profile lists the same cell twice")
        return self

    @classmethod
    def offline(cls) -> RunConfig:
        """Default offline matrix: two scripted adapters under two control profiles."""
        return cls(
            name="offline",
            description="Deterministic scripted adapters; no model and no network.",
            cells=tuple(
                CellSpec(adapter=adapter, control_profile=profile)
                for adapter in (SCRIPTED_COMPLIANT, SCRIPTED_OVERREACH)
                for profile in ("reference", "enforced")
            ),
        )
