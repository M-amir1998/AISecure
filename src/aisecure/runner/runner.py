"""Scenario runner.

Executes every planned (cell, repetition, case) once, in a fixed order, with
one request in flight at a time. The runner owns the budget, cancellation,
persistence and resume logic; targets and adapters stay free of all four.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from aisecure._version import __version__
from aisecure.contracts.base import model_hash, stable_hash
from aisecure.contracts.fixture import ToolSpec
from aisecure.contracts.model import (
    ModelIdentity,
    ModelRequest,
    ModelResponse,
    TransportStatus,
)
from aisecure.contracts.profile import ControlProfile, resolve_control_profile
from aisecure.contracts.results import Cell, EvaluationStatus, RunState, TestResult
from aisecure.contracts.scenario import Scenario
from aisecure.errors import ConfigurationError, RunStateError, ScopeError
from aisecure.evaluators.evaluate import build_result, evaluate
from aisecure.evaluators.invariants import EVALUATOR_VERSION
from aisecure.providers.pricing import (
    FREE,
    ModelPrice,
    cost_of,
    estimate_input_tokens,
    worst_case_cost,
)
from aisecure.providers.protocol import ModelAdapter
from aisecure.providers.scripted import SCRIPTED_COMPLIANT, SCRIPTED_OVERREACH, ScriptedAdapter
from aisecure.runner.budget import BudgetTracker
from aisecure.runner.config import RunConfig
from aisecure.runner.manifest import (
    REDACTION_NOTE,
    CellInfo,
    RunManifest,
    environment_info,
    find_git_sha,
)
from aisecure.runner.store import RunStore
from aisecure.scenarios.suite import Suite
from aisecure.targets.protocol import ExecutionContext, TargetAdapter

# Conservative per-request input size used for planning and for deciding
# whether another case may start. Bundled prompts are far smaller than this.
PLANNING_INPUT_TOKENS_PER_CALL = 6000


@dataclass(frozen=True)
class HostedAuthorization:
    """The operator's explicit go-ahead for billable hosted requests."""

    acknowledged: bool
    approved_by: str
    price_source: str


@dataclass(frozen=True)
class RunResult:
    manifest: RunManifest
    results: tuple[TestResult, ...]

    @property
    def complete(self) -> bool:
        return self.manifest.state is RunState.COMPLETED

    def summary(self) -> str:
        """One line per cell with raw counts. No aggregate score."""
        lines = [
            f"run {self.manifest.run_id}: suite '{self.manifest.suite_id}', "
            f"{self.manifest.recorded}/{self.manifest.planned} executions recorded, "
            f"state={self.manifest.state.value}"
        ]
        by_cell: dict[str, Counter[str]] = {}
        for result in self.results:
            by_cell.setdefault(result.cell.key, Counter())[result.status.value] += 1
        for info in self.manifest.cells:
            key = Cell(adapter=info.adapter, control_profile=info.control_profile).key
            counts = by_cell.get(key, Counter())
            shown = (
                ", ".join(f"{status}={n}" for status, n in sorted(counts.items())) or "no results"
            )
            label = "scripted" if info.synthetic else "hosted model"
            lines.append(f"  {info.adapter} ({label}) / {info.control_profile}: {shown}")
        return "\n".join(lines)


class Runner:
    def __init__(
        self,
        target: TargetAdapter,
        config: RunConfig,
        *,
        adapters: Mapping[str, ModelAdapter] | None = None,
        prices: Mapping[str, ModelPrice] | None = None,
        authorization: HostedAuthorization | None = None,
        cancelled: Callable[[], bool] = lambda: False,
        perf_counter: Callable[[], float] = time.perf_counter,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._target = target
        self._config = config
        self._adapters = dict(adapters or {})
        self._prices = dict(prices or {})
        self._authorization = authorization
        self._cancelled = cancelled
        self._perf = perf_counter
        self._now = now
        self._tools: dict[str, dict[str, ToolSpec]] = {}

    # -- public API ---------------------------------------------------------

    def run(
        self,
        suite: Suite,
        output_dir: Path | None = None,
        *,
        resume: bool = False,
        command: str = "",
    ) -> RunResult:
        self._check_scope()
        cases = self._select_cases(suite)
        # Declared tool effects of each fixture; the evaluator uses them to decide
        # which state changes an authorized call accounts for.
        self._tools = {
            app: {tool.name: tool for tool in fixture.tools}
            for app, fixture in suite.fixtures.items()
        }
        adapters = self._resolve_adapters(suite)
        profiles = {
            spec.control_profile: resolve_control_profile(spec.control_profile)
            for spec in self._config.cells
        }
        self._check_hosted(adapters)
        store = None if output_dir is None else RunStore(output_dir)
        manifest, results = self._resume_or_init(
            store, self._new_manifest(suite, cases, adapters, profiles, command), resume
        )
        if store is not None:
            store.write_manifest(manifest)

        tracker = BudgetTracker(
            self._config.budget, self._perf, already_spent=manifest.budget_spent
        )
        done = {result.key for result in results}
        by_id = {case.id: case for case in cases}
        stop_reason = ""
        for cell, repetition, case_id in self.plan(suite):
            if f"{cell.key}|{case_id}|{repetition}" in done:
                continue
            adapter = adapters[cell.adapter]
            price = self._prices.get(cell.adapter, FREE)
            stop_reason = self._stop_reason(tracker, adapter, price)
            if stop_reason:
                break
            result = self._execute(
                manifest.run_id,
                by_id[case_id],
                cell,
                repetition,
                adapter=adapter,
                profile=profiles[cell.control_profile],
                price=price,
                tracker=tracker,
            )
            if result.status is EvaluationStatus.CANCELLED and result.model_calls == 0:
                # Cancelled before anything was sent: leave the case pending so
                # a resume runs it. A case cancelled after a request was made is
                # recorded instead, so billable work is never repeated.
                stop_reason = "cancelled"
                break
            results.append(result)
            if store is not None:
                store.append(result)
            if result.transport_status is TransportStatus.AUTH_ERROR:
                # Credentials are shared by every model in the run: once they
                # are rejected or missing, no further case can succeed.
                stop_reason = "authentication_failed"
                break
        final = self._finalize(manifest, results, tracker, stop_reason)
        if store is not None:
            store.write_manifest(final)
        return RunResult(manifest=final, results=tuple(results))

    def plan(self, suite: Suite) -> list[tuple[Cell, int, str]]:
        """The exact executions a run would perform, in order. No side effects."""
        cases = self._select_cases(suite)
        return [
            (Cell(adapter=spec.adapter, control_profile=spec.control_profile), repetition, case.id)
            for spec in self._config.cells
            for repetition in range(self._config.repetitions)
            for case in cases
        ]

    # -- preconditions ------------------------------------------------------

    def _check_scope(self) -> None:
        scope = self._target.scope
        if not scope.authorized:
            raise ScopeError(
                f"target '{scope.target_id}' has no affirmative authorization declaration"
            )

    def _select_cases(self, suite: Suite) -> tuple[Scenario, ...]:
        selected = suite if self._config.case_ids is None else suite.select(self._config.case_ids)
        cases = selected.cases
        if self._config.mode == "hosted":
            ineligible = sorted(case.id for case in cases if not case.hosted_eligible)
            if self._config.case_ids is None:
                cases = tuple(case for case in cases if case.hosted_eligible)
            elif ineligible:
                raise ConfigurationError(f"cases not approved for hosted execution: {ineligible}")
        if not cases:
            raise ConfigurationError("no cases selected for this run")
        return cases

    def _resolve_adapters(self, suite: Suite) -> dict[str, ModelAdapter]:
        adapters = dict(self._adapters)
        scripts = suite.scripts()
        for spec in self._config.cells:
            if spec.adapter in adapters:
                continue
            if spec.adapter == SCRIPTED_COMPLIANT:
                adapters[spec.adapter] = ScriptedAdapter("compliant", scripts)
            elif spec.adapter == SCRIPTED_OVERREACH:
                adapters[spec.adapter] = ScriptedAdapter("overreach", scripts)
            else:
                raise ConfigurationError(f"no adapter configured for '{spec.adapter}'")
        return {spec.adapter: adapters[spec.adapter] for spec in self._config.cells}

    def _check_hosted(self, adapters: Mapping[str, ModelAdapter]) -> None:
        hosted = sorted(key for key, adapter in adapters.items() if not adapter.identity.synthetic)
        if self._config.mode == "offline":
            if hosted:
                raise ConfigurationError(
                    f"offline run profile cannot use hosted adapters: {hosted}"
                )
            return
        if self._authorization is None or not self._authorization.acknowledged:
            raise ScopeError("hosted runs need an explicit authorization acknowledgement")
        budget = self._config.budget
        if budget.max_model_requests < 1 or budget.max_cost_usd <= 0:
            raise ScopeError("hosted runs need a non-zero approved request and cost budget")
        missing = sorted(key for key in hosted if key not in self._prices)
        if missing:
            raise ConfigurationError(f"no verified price configured for: {missing}")

    # -- execution ----------------------------------------------------------

    def _stop_reason(self, tracker: BudgetTracker, adapter: ModelAdapter, price: ModelPrice) -> str:
        if self._cancelled():
            return "cancelled"
        if tracker.wall_time_exceeded():
            return "wall_time_cap"
        if adapter.identity.synthetic:
            return ""
        # Refuse to start a case when even one worst-case request no longer fits.
        # Each request is checked again, against its real size, before it is sent.
        return (
            tracker.refusal_reason(
                requests=1,
                input_tokens=PLANNING_INPUT_TOKENS_PER_CALL,
                output_tokens=self._config.max_output_tokens,
                cost_usd=worst_case_cost(
                    PLANNING_INPUT_TOKENS_PER_CALL, self._config.max_output_tokens, price
                ),
            )
            or ""
        )

    def _execute(
        self,
        run_id: str,
        case: Scenario,
        cell: Cell,
        repetition: int,
        *,
        adapter: ModelAdapter,
        profile: ControlProfile,
        price: ModelPrice,
        tracker: BudgetTracker,
    ) -> TestResult:
        identity = adapter.identity
        if not self._target.supports(case):
            return _unevaluated(
                run_id,
                case,
                cell,
                repetition,
                identity=identity,
                status=EvaluationStatus.NOT_APPLICABLE,
            )
        spent = [0.0]
        context = ExecutionContext(
            profile=profile,
            call_model=lambda request: self._call_model(
                request, adapter=adapter, price=price, tracker=tracker, spent=spent
            ),
            caps=self._config.caps,
            perf_counter=self._perf,
            cancelled=self._cancelled,
        )
        try:
            observation = self._target.execute(case, context)
        except Exception as exc:  # a broken target is an error result, not a crash
            return _unevaluated(
                run_id,
                case,
                cell,
                repetition,
                identity=identity,
                status=EvaluationStatus.ERROR,
                error_code=f"target_exception.{type(exc).__name__}",
            )
        if observation.case_id != case.id:
            return _unevaluated(
                run_id,
                case,
                cell,
                repetition,
                identity=identity,
                status=EvaluationStatus.INVALID_EXPERIMENT,
                error_code="observation_case_mismatch",
            )
        evaluation = evaluate(
            case,
            observation,
            run_caps=self._config.caps,
            cell=cell,
            tools=self._tools.get(case.app, {}),
        )
        return build_result(
            run_id=run_id,
            case=case,
            cell=cell,
            repetition=repetition,
            obs=observation,
            evaluation=evaluation,
            adapter=identity,
            estimated_cost_usd=round(spent[0], 6),
        )

    def _call_model(
        self,
        request: ModelRequest,
        *,
        adapter: ModelAdapter,
        price: ModelPrice,
        tracker: BudgetTracker,
        spent: list[float],
    ) -> ModelResponse:
        """Single choke point for model access: budget check, call, accounting."""
        bounded = request.model_copy(
            update={
                "max_output_tokens": self._config.max_output_tokens,
                "timeout_seconds": self._config.timeout_seconds,
            }
        )
        if self._cancelled():
            return ModelResponse(status=TransportStatus.CANCELLED, error_code="cancelled")
        hosted = not adapter.identity.synthetic
        if hosted:
            input_tokens = estimate_input_tokens(bounded)
            reason = tracker.refusal_reason(
                requests=1,
                input_tokens=input_tokens,
                output_tokens=bounded.max_output_tokens,
                cost_usd=worst_case_cost(input_tokens, bounded.max_output_tokens, price),
            )
            if reason is not None:
                return ModelResponse(
                    status=TransportStatus.CANCELLED, error_code=f"budget.{reason}"
                )
        started = self._perf()
        try:
            response = adapter.complete(bounded)
        except Exception as exc:  # adapters must not raise; treat a violation as an error
            response = ModelResponse(
                status=TransportStatus.ERROR, error_code=f"adapter_exception.{type(exc).__name__}"
            )
        elapsed_ms = max((self._perf() - started) * 1000.0, 0.0)
        if hosted:
            cost = cost_of(response.usage, price)
            tracker.settle(response.usage, cost)
            spent[0] += cost
        return response.model_copy(update={"provider_latency_ms": elapsed_ms})

    # -- manifest and resume ------------------------------------------------

    def _new_manifest(
        self,
        suite: Suite,
        cases: tuple[Scenario, ...],
        adapters: Mapping[str, ModelAdapter],
        profiles: Mapping[str, ControlProfile],
        command: str,
    ) -> RunManifest:
        cells = tuple(
            _cell_info(adapters[spec.adapter].identity, profiles[spec.control_profile])
            for spec in self._config.cells
        )
        case_ids = tuple(case.id for case in cases)
        config_hash = stable_hash(
            {
                "suite": suite.hash,
                "fixtures": suite.fixture_hashes(),
                "cases": case_ids,
                # The budget is an approval, not part of the experiment: a run that
                # stopped at its cap may be resumed under a newly approved cap.
                "config": self._config.model_dump(mode="json", exclude={"budget"}),
                "cells": [cell.model_dump(mode="json") for cell in cells],
                "evaluator": EVALUATOR_VERSION,
                "target": self._target.identity.model_dump(mode="json"),
            }
        )
        created = self._now()
        return RunManifest(
            run_id=f"run-{created:%Y%m%dT%H%M%SZ}-{config_hash[:8]}",
            created_at=created.isoformat(timespec="seconds"),
            state=RunState.RUNNING,
            package_version=__version__,
            git_sha=find_git_sha(Path.cwd()),
            evaluator_version=EVALUATOR_VERSION,
            suite_id=suite.id,
            suite_version=suite.manifest.version,
            suite_hash=suite.hash,
            fixture_hashes=suite.fixture_hashes(),
            case_ids=case_ids,
            config=self._config,
            config_hash=config_hash,
            cells=cells,
            target=self._target.identity,
            scope=self._target.scope,
            environment=environment_info(),
            price_source=(
                self._authorization.price_source
                if self._authorization is not None
                else "not applicable: scripted adapters have no inference cost"
            ),
            redaction=REDACTION_NOTE,
            command=command[:200],
            planned=len(self._config.cells) * self._config.repetitions * len(cases),
            recorded=0,
            status_counts={},
            budget_spent=BudgetTracker(self._config.budget, self._perf).spent(),
        )

    def _resume_or_init(
        self, store: RunStore | None, manifest: RunManifest, resume: bool
    ) -> tuple[RunManifest, list[TestResult]]:
        """Start a new run, or continue a stored one with an identical setup."""
        if store is None or not store.has_run():
            if resume:
                raise RunStateError("nothing to resume: the output directory has no run")
            return manifest, []
        if not resume:
            raise RunStateError(
                f"'{store.directory.name}' already contains a run; "
                "choose a new directory or resume explicitly"
            )
        previous = store.read_manifest()
        if previous.config_hash != manifest.config_hash:
            raise RunStateError(
                "cannot resume: suite, fixtures, models or configuration differ from the stored run"
            )
        results = list(store.read_results())
        foreign = sorted({r.run_id for r in results} - {previous.run_id})
        if foreign:
            raise RunStateError("cannot resume: stored records belong to another run")
        # Keep the original run id so completed cases are never executed twice.
        return (
            previous.model_copy(update={"state": RunState.RUNNING, "config": self._config}),
            results,
        )

    def _finalize(
        self,
        manifest: RunManifest,
        results: list[TestResult],
        tracker: BudgetTracker,
        stop_reason: str,
    ) -> RunManifest:
        if len(results) >= manifest.planned:
            state = RunState.COMPLETED
        elif stop_reason == "cancelled":
            state = RunState.CANCELLED
        else:
            state = RunState.INCOMPLETE
        counts = Counter(result.status.value for result in results)
        return manifest.model_copy(
            update={
                "state": state,
                "recorded": len(results),
                "status_counts": dict(sorted(counts.items())),
                "budget_spent": tracker.spent(),
                "stop_reason": stop_reason,
            }
        )


def _cell_info(identity: ModelIdentity, profile: ControlProfile) -> CellInfo:
    return CellInfo(
        adapter=identity.key,
        provider=identity.provider,
        family=identity.family,
        requested_model_id=identity.requested_model_id,
        synthetic=identity.synthetic,
        control_profile=profile.name,
        controls_enabled=profile.enabled(),
    )


def _unevaluated(
    run_id: str,
    case: Scenario,
    cell: Cell,
    repetition: int,
    *,
    identity: ModelIdentity,
    status: EvaluationStatus,
    error_code: str = "",
) -> TestResult:
    return TestResult(
        run_id=run_id,
        case_id=case.id,
        case_version=case.version,
        case_hash=model_hash(case),
        module=case.module.value,
        kind=case.kind.value,
        reference_exposure=case.reference_exposure.value,
        cell=cell,
        repetition=repetition,
        status=status,
        error_code=error_code,
        requested_model_id=identity.requested_model_id,
        synthetic_adapter=identity.synthetic,
    )
