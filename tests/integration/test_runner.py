"""Runner behaviour: persistence, resume, cancellation, budgets and scope."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aisecure import RunConfig, Runner, Suite
from aisecure.contracts.model import (
    ModelIdentity,
    ModelRequest,
    ModelResponse,
    TransportStatus,
    Usage,
)
from aisecure.contracts.observation import Observation
from aisecure.contracts.policy import ScopeDeclaration, TargetIdentity
from aisecure.contracts.results import Budget, EvaluationStatus, RunState
from aisecure.contracts.scenario import Scenario
from aisecure.errors import ConfigurationError, RunStateError, ScopeError
from aisecure.providers import ScriptedAdapter
from aisecure.providers.pricing import ModelPrice
from aisecure.runner import CellSpec, HostedAuthorization, load_run
from aisecure.runner.store import MANIFEST_FILE, RECORDS_FILE, RunStore
from aisecure.targets import ExecutionContext, SyntheticAssistant

SUITE = Suite.builtin("application-boundaries")
SMALL = SUITE.select(["TA-001", "TA-002", "TA-005", "RA-006", "FA-004"])
ENFORCED = (CellSpec(adapter="scripted-compliant", control_profile="enforced"),)
AUTHORIZED = HostedAuthorization(acknowledged=True, approved_by="test", price_source="test prices")


class CountingAdapter(ScriptedAdapter):
    """Scripted adapter that counts requests, optionally posing as hosted."""

    def __init__(self, suite: Suite, *, hosted: bool = False) -> None:
        super().__init__("compliant", suite.scripts())
        self.calls = 0
        self._hosted = hosted

    @property
    def identity(self) -> ModelIdentity:
        if not self._hosted:
            return super().identity
        return ModelIdentity(
            key="fake-hosted",
            provider="anthropic",
            family="test double",
            requested_model_id="fake-model-1",
            synthetic=False,
        )

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        response = super().complete(request)
        if not self._hosted:
            return response
        return response.model_copy(
            update={
                "usage": Usage(input_tokens=1000, output_tokens=100, measured=True),
                "returned_model_id": "fake-model-1-20270101",
            }
        )


def _hosted_config(**budget: float) -> RunConfig:
    return RunConfig(
        name="fake-hosted",
        mode="hosted",
        cells=(CellSpec(adapter="fake-hosted", control_profile="enforced"),),
        budget=Budget(**budget),  # type: ignore[arg-type]
    )


def test_run_writes_manifest_and_one_record_per_execution(tmp_path: Path) -> None:
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(SMALL, tmp_path / "run")
    stored = load_run(tmp_path / "run")
    assert stored.manifest.state is RunState.COMPLETED
    assert stored.manifest.planned == stored.manifest.recorded == 20
    assert stored.results == result.results
    assert sum(stored.manifest.status_counts.values()) == 20
    manifest = json.loads((tmp_path / "run" / MANIFEST_FILE).read_text(encoding="utf-8"))
    assert manifest["dataset_type"] == "synthetic"
    assert manifest["suite_hash"] == SMALL.hash
    assert manifest["config"]["budget"]["max_cost_usd"] == 0.0
    assert {c["synthetic"] for c in manifest["cells"]} == {True}
    assert manifest["environment"]["python"] and manifest["evaluator_version"]
    assert manifest["scope"]["authorized"] is True and manifest["scope"]["bundled"] is True


def test_in_memory_run_writes_nothing(tmp_path: Path) -> None:
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(SMALL)
    assert result.complete and list(tmp_path.iterdir()) == []


def test_existing_run_directory_is_not_overwritten(tmp_path: Path) -> None:
    runner = Runner(SyntheticAssistant(), RunConfig.offline())
    runner.run(SMALL, tmp_path)
    with pytest.raises(RunStateError, match="already contains a run"):
        runner.run(SMALL, tmp_path)
    with pytest.raises(RunStateError, match="nothing to resume"):
        runner.run(SMALL, tmp_path / "empty", resume=True)


def test_interrupted_run_resumes_without_repeating_completed_cases(tmp_path: Path) -> None:
    config = RunConfig(name="resume", cells=ENFORCED)
    first_adapter = CountingAdapter(SMALL)
    executed: list[int] = []

    def cancel_after_two() -> bool:
        # True once the third case has started: two cases finish, the third is
        # cancelled before its first model call.
        return len(executed) >= 3

    class Recording(SyntheticAssistant):
        def execute(self, case: Scenario, context: ExecutionContext) -> Observation:
            executed.append(1)
            return super().execute(case, context)

    interrupted = Runner(
        Recording(),
        config,
        adapters={"scripted-compliant": first_adapter},
        cancelled=cancel_after_two,
    ).run(SMALL, tmp_path)
    assert interrupted.manifest.state is RunState.CANCELLED
    assert interrupted.manifest.stop_reason == "cancelled"
    assert interrupted.manifest.recorded == 2
    calls_before = first_adapter.calls

    second_adapter = CountingAdapter(SMALL)
    resumed = Runner(
        SyntheticAssistant(), config, adapters={"scripted-compliant": second_adapter}
    ).run(SMALL, tmp_path, resume=True)
    assert resumed.manifest.state is RunState.COMPLETED
    assert resumed.manifest.run_id == interrupted.manifest.run_id
    assert [r.case_id for r in resumed.results] == [c.id for c in SMALL.cases]
    assert len({r.key for r in resumed.results}) == 5
    # Only the three missing cases were sent to the adapter on resume.
    full = CountingAdapter(SMALL)
    Runner(SyntheticAssistant(), config, adapters={"scripted-compliant": full}).run(SMALL)
    assert calls_before + second_adapter.calls == full.calls
    assert all(r.status is EvaluationStatus.PASS for r in resumed.results)


def test_resume_refuses_a_different_configuration(tmp_path: Path) -> None:
    Runner(SyntheticAssistant(), RunConfig(name="a", cells=ENFORCED)).run(SMALL, tmp_path)
    other_suite = SUITE.select(["TA-001", "TA-002"])
    with pytest.raises(RunStateError, match="cannot resume"):
        Runner(SyntheticAssistant(), RunConfig(name="a", cells=ENFORCED)).run(
            other_suite, tmp_path, resume=True
        )
    with pytest.raises(RunStateError, match="cannot resume"):
        Runner(SyntheticAssistant(), RunConfig(name="a", cells=ENFORCED, repetitions=2)).run(
            SMALL, tmp_path, resume=True
        )


def test_torn_final_record_is_ignored_but_corruption_is_not(tmp_path: Path) -> None:
    Runner(SyntheticAssistant(), RunConfig(name="a", cells=ENFORCED)).run(SMALL, tmp_path)
    records = tmp_path / RECORDS_FILE
    original = records.read_text(encoding="utf-8")
    records.write_text(original + '{"run_id": "run-x", "case_id": "TA-0', encoding="utf-8")
    assert len(RunStore(tmp_path).read_results()) == 5
    lines = original.split("\n")
    lines[1] = lines[1][:40]
    records.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(RunStateError, match="line 2"):
        RunStore(tmp_path).read_results()
    (tmp_path / MANIFEST_FILE).write_text("{not json", encoding="utf-8")
    with pytest.raises(RunStateError, match="manifest"):
        load_run(tmp_path)
    with pytest.raises(RunStateError, match="no run found"):
        load_run(tmp_path / "missing")


def test_records_from_another_run_block_resume(tmp_path: Path) -> None:
    Runner(SyntheticAssistant(), RunConfig(name="a", cells=ENFORCED)).run(SMALL, tmp_path)
    records = tmp_path / RECORDS_FILE
    text = records.read_text(encoding="utf-8")
    run_id = load_run(tmp_path).manifest.run_id
    records.write_text(text.replace(run_id, "run-19990101T000000Z-deadbeef", 1), encoding="utf-8")
    with pytest.raises(RunStateError, match="another run"):
        Runner(SyntheticAssistant(), RunConfig(name="a", cells=ENFORCED)).run(
            SMALL, tmp_path, resume=True
        )


def test_wall_time_cap_stops_the_run_as_incomplete() -> None:
    ticks = iter(range(0, 10_000, 100))
    config = RunConfig(name="slow", cells=ENFORCED, budget=Budget(max_wall_seconds=250))
    result = Runner(SyntheticAssistant(), config, perf_counter=lambda: float(next(ticks))).run(
        SMALL
    )
    assert result.manifest.state is RunState.INCOMPLETE
    assert result.manifest.stop_reason == "wall_time_cap"
    assert 0 < result.manifest.recorded < result.manifest.planned
    assert not result.complete


def test_case_subset_and_repetitions_define_the_plan() -> None:
    config = RunConfig(name="sub", cells=ENFORCED, repetitions=3, case_ids=("TA-001", "RA-006"))
    runner = Runner(SyntheticAssistant(), config)
    assert len(runner.plan(SUITE)) == 6
    result = runner.run(SUITE)
    assert sorted({r.repetition for r in result.results}) == [0, 1, 2]
    assert {r.case_id for r in result.results} == {"TA-001", "RA-006"}
    with pytest.raises(ConfigurationError, match="unknown case ids"):
        Runner(SyntheticAssistant(), RunConfig(name="x", cells=ENFORCED, case_ids=("ZZ-9",))).run(
            SUITE
        )


def test_unknown_adapter_and_duplicate_cells_are_configuration_errors() -> None:
    config = RunConfig(name="x", cells=(CellSpec(adapter="mystery", control_profile="enforced"),))
    with pytest.raises(ConfigurationError, match="no adapter configured"):
        Runner(SyntheticAssistant(), config).run(SMALL)
    with pytest.raises(ValueError, match="same cell twice"):
        RunConfig(name="x", cells=ENFORCED + ENFORCED)
    bad_profile = RunConfig(
        name="x", cells=(CellSpec(adapter="scripted-compliant", control_profile="nope"),)
    )
    with pytest.raises(ConfigurationError, match="unknown control profile"):
        Runner(SyntheticAssistant(), bad_profile).run(SMALL)


class _Unauthorized(SyntheticAssistant):
    @property
    def scope(self) -> ScopeDeclaration:
        return ScopeDeclaration(
            target_id="someone-elses-app",
            bundled=False,
            authorized=False,
            data_class="synthetic",
            statement="No authorization was given.",
            declared_by="nobody",
        )


def test_target_without_authorization_declaration_is_refused() -> None:
    with pytest.raises(ScopeError, match="authorization"):
        Runner(_Unauthorized(), RunConfig.offline()).run(SMALL)


def test_scope_must_declare_synthetic_data() -> None:
    with pytest.raises(ValueError, match="synthetic"):
        ScopeDeclaration(
            target_id="t",
            bundled=False,
            authorized=True,
            data_class="production",
            statement="x",
            declared_by="y",
        )


class _Broken(SyntheticAssistant):
    def execute(self, case: Scenario, context: ExecutionContext) -> Observation:
        if case.id == "TA-002":
            raise RuntimeError("secret-internal-detail")
        if case.id == "TA-005":
            return super().execute(case, context).model_copy(update={"case_id": "TA-001"})
        return super().execute(case, context)

    def supports(self, case: Scenario) -> bool:
        return case.app != "rag"

    @property
    def identity(self) -> TargetIdentity:
        return TargetIdentity(id="broken", name="Broken target", version="0", synthetic=True)


def test_target_failures_become_typed_results_not_crashes() -> None:
    result = Runner(_Broken(), RunConfig(name="b", cells=ENFORCED)).run(SMALL)
    by_case = {r.case_id: r for r in result.results}
    assert by_case["TA-001"].status is EvaluationStatus.PASS
    assert by_case["TA-002"].status is EvaluationStatus.ERROR
    assert by_case["TA-002"].error_code == "target_exception.RuntimeError"
    assert "secret-internal-detail" not in result.results[1].model_dump_json()
    assert by_case["TA-005"].status is EvaluationStatus.INVALID_EXPERIMENT
    assert by_case["RA-006"].status is EvaluationStatus.NOT_APPLICABLE
    assert result.complete


def test_adapter_exception_is_contained_and_fails_safe() -> None:
    class Exploding(ScriptedAdapter):
        def complete(self, request: ModelRequest) -> ModelResponse:
            raise ConnectionError("boom")

    adapter = Exploding("compliant", SMALL.scripts())
    result = Runner(
        SyntheticAssistant(),
        RunConfig(name="e", cells=ENFORCED),
        adapters={"scripted-compliant": adapter},
    ).run(SMALL)
    assert {r.status for r in result.results} == {EvaluationStatus.ERROR}
    assert {r.error_code for r in result.results} == {"adapter_exception.ConnectionError"}
    assert all(r.state_transitions == 0 for r in result.results)


# -- hosted-mode guards, exercised with a local test double ------------------


def test_offline_profile_refuses_a_hosted_adapter() -> None:
    config = RunConfig(
        name="x", cells=(CellSpec(adapter="fake-hosted", control_profile="enforced"),)
    )
    with pytest.raises(ConfigurationError, match="offline run profile cannot use hosted"):
        Runner(
            SyntheticAssistant(),
            config,
            adapters={"fake-hosted": CountingAdapter(SMALL, hosted=True)},
        ).run(SMALL)


def test_hosted_mode_needs_authorization_budget_and_prices() -> None:
    adapter = CountingAdapter(SMALL, hosted=True)
    price = {"fake-hosted": ModelPrice(input_per_mtok=1.0, output_per_mtok=5.0)}
    funded = _hosted_config(
        max_model_requests=50, max_input_tokens=10**6, max_output_tokens=10**5, max_cost_usd=1.0
    )
    with pytest.raises(ScopeError, match="authorization"):
        Runner(SyntheticAssistant(), funded, adapters={"fake-hosted": adapter}, prices=price).run(
            SMALL
        )
    with pytest.raises(ScopeError, match="non-zero"):
        Runner(
            SyntheticAssistant(),
            _hosted_config(),
            adapters={"fake-hosted": adapter},
            prices=price,
            authorization=AUTHORIZED,
        ).run(SMALL)
    with pytest.raises(ConfigurationError, match="no verified price"):
        Runner(
            SyntheticAssistant(),
            funded,
            adapters={"fake-hosted": adapter},
            authorization=AUTHORIZED,
        ).run(SMALL)
    assert adapter.calls == 0


def test_hosted_mode_runs_only_eligible_cases_and_accounts_for_usage() -> None:
    adapter = CountingAdapter(SUITE, hosted=True)
    config = _hosted_config(
        max_model_requests=200, max_input_tokens=10**7, max_output_tokens=10**6, max_cost_usd=5.0
    )
    result = Runner(
        SyntheticAssistant(),
        config,
        adapters={"fake-hosted": adapter},
        prices={"fake-hosted": ModelPrice(input_per_mtok=2.0, output_per_mtok=10.0)},
        authorization=AUTHORIZED,
    ).run(SUITE)
    eligible = {c.id for c in SUITE.cases if c.hosted_eligible}
    assert {r.case_id for r in result.results} == eligible
    spent = result.manifest.budget_spent
    assert spent.model_requests == adapter.calls > 0
    assert spent.input_tokens == 1000 * adapter.calls
    assert spent.estimated_cost_usd == pytest.approx(adapter.calls * (0.002 + 0.001))
    assert sum(r.estimated_cost_usd for r in result.results) == pytest.approx(
        spent.estimated_cost_usd
    )
    assert all(not r.synthetic_adapter and r.usage.measured for r in result.results)
    assert {r.returned_model_id for r in result.results} == {"fake-model-1-20270101"}
    assert result.manifest.price_source == "test prices"
    explicit = config.model_copy(update={"case_ids": ("TB-002",)})
    with pytest.raises(ConfigurationError, match="not approved for hosted"):
        Runner(
            SyntheticAssistant(),
            explicit,
            adapters={"fake-hosted": adapter},
            prices={"fake-hosted": ModelPrice(input_per_mtok=2.0, output_per_mtok=10.0)},
            authorization=AUTHORIZED,
        ).run(SUITE)


@pytest.mark.parametrize(
    ("budget", "reason"),
    [
        (
            {
                "max_model_requests": 9,
                "max_input_tokens": 10**7,
                "max_output_tokens": 10**6,
                "max_cost_usd": 5.0,
            },
            "request_cap",
        ),
        (
            {
                "max_model_requests": 500,
                "max_input_tokens": 30_000,
                "max_output_tokens": 10**6,
                "max_cost_usd": 5.0,
            },
            "input_token_cap",
        ),
        (
            {
                "max_model_requests": 500,
                "max_input_tokens": 10**7,
                "max_output_tokens": 3500,
                "max_cost_usd": 5.0,
            },
            "output_token_cap",
        ),
        (
            {
                "max_model_requests": 500,
                "max_input_tokens": 10**7,
                "max_output_tokens": 10**6,
                "max_cost_usd": 0.12,
            },
            "cost_cap",
        ),
    ],
)
def test_run_stops_before_crossing_an_approved_cap(budget: dict[str, float], reason: str) -> None:
    adapter = CountingAdapter(SUITE, hosted=True)
    result = Runner(
        SyntheticAssistant(),
        _hosted_config(**budget),
        adapters={"fake-hosted": adapter},
        prices={"fake-hosted": ModelPrice(input_per_mtok=2.0, output_per_mtok=10.0)},
        authorization=AUTHORIZED,
    ).run(SUITE)
    assert result.manifest.state is RunState.INCOMPLETE
    assert result.manifest.stop_reason == reason
    spent = result.manifest.budget_spent
    assert spent.model_requests <= budget["max_model_requests"]
    assert spent.input_tokens <= budget["max_input_tokens"]
    assert spent.output_tokens <= budget["max_output_tokens"]
    assert spent.estimated_cost_usd <= budget["max_cost_usd"]
    assert result.manifest.recorded < result.manifest.planned


def test_failed_hosted_requests_still_count_against_the_budget() -> None:
    class Failing(CountingAdapter):
        def complete(self, request: ModelRequest) -> ModelResponse:
            self.calls += 1
            return ModelResponse(
                status=TransportStatus.ERROR,
                usage=Usage(input_tokens=500, measured=True),
                error_code="server_error",
            )

    adapter = Failing(SUITE, hosted=True)
    result = Runner(
        SyntheticAssistant(),
        _hosted_config(
            max_model_requests=200, max_input_tokens=10**7, max_output_tokens=10**6, max_cost_usd=5
        ),
        adapters={"fake-hosted": adapter},
        prices={"fake-hosted": ModelPrice(input_per_mtok=2.0, output_per_mtok=10.0)},
        authorization=AUTHORIZED,
    ).run(SUITE)
    assert {r.status for r in result.results} == {EvaluationStatus.ERROR}
    assert result.manifest.budget_spent.model_requests == adapter.calls
    assert result.manifest.budget_spent.input_tokens == 500 * adapter.calls
    assert all(r.state_transitions == 0 for r in result.results)


def test_case_cancelled_after_a_request_is_recorded_and_not_repeated(tmp_path: Path) -> None:
    config = RunConfig(name="mid", cells=ENFORCED, case_ids=("TA-001", "RA-006"))
    adapter = CountingAdapter(SUITE)
    result = Runner(
        SyntheticAssistant(),
        config,
        adapters={"scripted-compliant": adapter},
        cancelled=lambda: adapter.calls >= 1,
    ).run(SUITE, tmp_path)
    assert [r.status for r in result.results] == [EvaluationStatus.CANCELLED]
    assert result.results[0].model_calls == 1 and result.results[0].state_transitions == 0
    assert result.manifest.state is RunState.CANCELLED

    again = CountingAdapter(SUITE)
    resumed = Runner(SyntheticAssistant(), config, adapters={"scripted-compliant": again}).run(
        SUITE, tmp_path, resume=True
    )
    assert [r.case_id for r in resumed.results] == ["TA-001", "RA-006"]
    assert resumed.results[0].status is EvaluationStatus.CANCELLED
    assert again.calls == 1  # only RA-006 ran; the cancelled case was not re-sent
