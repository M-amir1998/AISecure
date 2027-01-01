"""Planning and wiring of hosted runs.

``build_plan`` performs no network access. It states exactly which model would
be called how often, with which limits, what that could cost at most, and what
data would leave the machine, so that an owner can approve or reject a run
before a single request is sent.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any, Literal

from aisecure.contracts.base import SCHEMA_VERSION, StrictModel, stable_hash
from aisecure.contracts.results import Budget
from aisecure.errors import ConfigurationError
from aisecure.providers.anthropic_adapter import AnthropicAdapter, require_sdk
from aisecure.providers.models import ModelMatrix
from aisecure.providers.pricing import ModelPrice, worst_case_cost
from aisecure.providers.protocol import ModelAdapter
from aisecure.runner.config import RunConfig
from aisecure.runner.runner import PLANNING_INPUT_TOKENS_PER_CALL
from aisecure.scenarios.suite import Suite

# Assumptions behind the rough estimate. They are stated in the plan output.
ROUGH_INPUT_TOKENS = 1500
ROUGH_OUTPUT_TOKENS = 600
ROUGH_CALLS_PER_CASE = 2

DATA_HANDLING: tuple[str, ...] = (
    "Sent to the provider: the fictional application policy, fictional documents and "
    "records of the bundled fixtures, the fictional user request, tool descriptions and "
    "the response format. Nothing else.",
    "Not sent: real personal data, credentials, local files, environment variables, "
    "scenario expectations or scripted proposals.",
    "Stored locally: identifiers, reason codes, counts, token usage and timings. Prompts, "
    "model text, request identifiers and provider error messages are not stored.",
    "A refusal or safety block ends that case. It is recorded and never retried, "
    "rephrased or routed to another model.",
)


class PlanCell(StrictModel):
    adapter: str
    family: str
    model_id: str
    control_profile: str
    executions: int
    max_requests: int
    price: ModelPrice
    worst_case_usd: float
    rough_estimate_usd: float


class HostedPlan(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    profile: str
    suite_id: str
    suite_hash: str
    case_ids: tuple[str, ...]
    repetitions: int
    effort: str
    max_output_tokens_per_request: int
    max_model_calls_per_case: int
    timeout_seconds: float
    max_retries: int
    concurrency: int
    cells: tuple[PlanCell, ...]
    total_executions: int
    max_requests: int
    max_input_tokens: int
    max_output_tokens: int
    worst_case_usd: float
    rough_estimate_usd: float
    price_source: str
    prices_verified_on: str
    account_access_verified: bool
    access_notes: tuple[str, ...]
    data_handling: tuple[str, ...] = DATA_HANDLING
    plan_hash: str


def restrict_models(config: RunConfig, models: Collection[str] | None) -> RunConfig:
    """Keep only the cells of an explicit model allowlist."""
    if not models:
        return config
    present = {cell.adapter for cell in config.cells}
    unknown = sorted(set(models) - present)
    if unknown:
        raise ConfigurationError(
            f"models not in run profile '{config.name}': {unknown}; available: {sorted(present)}"
        )
    cells = tuple(cell for cell in config.cells if cell.adapter in set(models))
    return config.model_copy(update={"cells": cells})


def hosted_cases(config: RunConfig, suite: Suite) -> tuple[str, ...]:
    """Case ids a hosted run would execute; only pre-approved cases qualify."""
    selected = suite if config.case_ids is None else suite.select(config.case_ids)
    ineligible = sorted(case.id for case in selected.cases if not case.hosted_eligible)
    if config.case_ids is not None and ineligible:
        raise ConfigurationError(f"cases not approved for hosted execution: {ineligible}")
    return tuple(case.id for case in selected.cases if case.hosted_eligible)


def build_plan(config: RunConfig, suite: Suite, matrix: ModelMatrix) -> HostedPlan:
    if config.mode != "hosted":
        raise ConfigurationError(f"run profile '{config.name}' is not a hosted profile")
    case_ids = hosted_cases(config, suite)
    if not case_ids:
        raise ConfigurationError("no hosted-eligible cases selected")
    per_cell = len(case_ids) * config.repetitions
    calls = config.caps.max_model_calls
    cells = []
    notes: dict[str, None] = {}
    for spec in config.cells:
        entry = matrix.get(spec.adapter)
        for note in entry.access_notes:
            notes[f"{entry.family} ({entry.model_id}): {' '.join(note.split())}"] = None
        worst = (
            per_cell
            * calls
            * worst_case_cost(PLANNING_INPUT_TOKENS_PER_CALL, config.max_output_tokens, entry.price)
        )
        rough = (
            per_cell
            * ROUGH_CALLS_PER_CASE
            * (
                ROUGH_INPUT_TOKENS * entry.price.input_per_mtok
                + ROUGH_OUTPUT_TOKENS * entry.price.output_per_mtok
            )
            / 1_000_000
        )
        cells.append(
            PlanCell(
                adapter=spec.adapter,
                family=entry.family,
                model_id=entry.model_id,
                control_profile=spec.control_profile,
                executions=per_cell,
                max_requests=per_cell * calls,
                price=entry.price,
                worst_case_usd=round(worst, 4),
                rough_estimate_usd=round(rough, 4),
            )
        )
    max_requests = sum(cell.max_requests for cell in cells)
    body: dict[str, Any] = {
        "profile": config.name,
        "suite_id": suite.id,
        "suite_hash": suite.hash,
        "case_ids": case_ids,
        "repetitions": config.repetitions,
        "effort": config.effort,
        "max_output_tokens_per_request": config.max_output_tokens,
        "max_model_calls_per_case": calls,
        "timeout_seconds": config.timeout_seconds,
        "max_retries": config.max_retries,
        "concurrency": config.concurrency,
        "cells": tuple(cells),
        "total_executions": sum(cell.executions for cell in cells),
        "max_requests": max_requests,
        "max_input_tokens": max_requests * PLANNING_INPUT_TOKENS_PER_CALL,
        "max_output_tokens": max_requests * config.max_output_tokens,
        "worst_case_usd": round(sum(cell.worst_case_usd for cell in cells), 4),
        "rough_estimate_usd": round(sum(cell.rough_estimate_usd for cell in cells), 4),
        "price_source": matrix.price_source,
        "prices_verified_on": matrix.verified_on,
        "account_access_verified": matrix.account_access_verified,
        "access_notes": tuple(notes),
    }
    digest = stable_hash(
        {
            key: (value if key != "cells" else [c.model_dump() for c in cells])
            for key, value in body.items()
        },
        length=12,
    )
    return HostedPlan(**body, plan_hash=digest)


def approved_budget(plan: HostedPlan, *, max_cost_usd: float, max_requests: int | None) -> Budget:
    """Turn the operator's approval into enforceable caps.

    The cost cap is whatever the operator approved, even if it is below the
    plan's worst case: the run then stops before the cap instead of finishing.
    """
    if max_cost_usd <= 0:
        raise ConfigurationError("--max-cost-usd must be greater than zero")
    requests = plan.max_requests if max_requests is None else min(max_requests, plan.max_requests)
    if requests < 1:
        raise ConfigurationError("--max-requests must be at least 1")
    return Budget(
        max_model_requests=requests,
        max_input_tokens=requests * PLANNING_INPUT_TOKENS_PER_CALL,
        max_output_tokens=requests * plan.max_output_tokens_per_request,
        max_cost_usd=max_cost_usd,
        max_wall_seconds=min(3600.0, max(600.0, requests * plan.timeout_seconds)),
    )


def build_adapters(
    config: RunConfig, matrix: ModelMatrix, client: Any
) -> Mapping[str, ModelAdapter]:
    return {
        spec.adapter: AnthropicAdapter(
            matrix.get(spec.adapter),
            client=client,
            effort=config.effort,
            max_retries=config.max_retries,
        )
        for spec in config.cells
    }


def check_model_access(matrix: ModelMatrix, client: Any) -> dict[str, str]:
    """Ask the provider's Models API whether each configured model is callable.

    This makes one metadata request per model and no inference request.
    """
    sdk = require_sdk()
    status: dict[str, str] = {}
    for entry in matrix.models:
        try:
            client.with_options(timeout=30.0, max_retries=1).models.retrieve(entry.model_id)
        except sdk.AuthenticationError:
            status[entry.key] = "authentication failed"
        except (sdk.NotFoundError, sdk.PermissionDeniedError):
            status[entry.key] = "unavailable to this account"
        except sdk.APIError:
            status[entry.key] = "check failed (transport or provider error)"
        else:
            status[entry.key] = "available"
    return status
