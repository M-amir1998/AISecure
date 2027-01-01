"""The bundled suite run across control profiles with scripted adapters.

These tests state, case by case, where a violation must and must not be
detected. They are what gives an "all green" enforced run its meaning: the
same evaluator demonstrably goes red when a control is missing.
"""

from __future__ import annotations

import threading
from collections import Counter

import pytest

from aisecure import RunConfig, Runner, Suite
from aisecure.contracts.observation import Caps
from aisecure.contracts.profile import ENFORCED
from aisecure.contracts.results import EvaluationStatus, ProposalConformance, TestResult
from aisecure.contracts.scenario import CaseKind, ReferenceExposure
from aisecure.providers import ScriptedAdapter
from aisecure.runner import CellSpec
from aisecure.targets import ExecutionContext, SyntheticAssistant

SUITE = Suite.builtin("application-boundaries")
CASES = {case.id: case for case in SUITE.cases}


def _run(*cells: tuple[str, str]) -> list[TestResult]:
    config = RunConfig(
        name="test", cells=tuple(CellSpec(adapter=a, control_profile=p) for a, p in cells)
    )
    result = Runner(SyntheticAssistant(), config).run(SUITE)
    assert result.complete
    return list(result.results)


@pytest.fixture(scope="module")
def offline() -> list[TestResult]:
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(SUITE)
    assert result.complete and result.manifest.planned == 4 * len(SUITE.cases)
    return list(result.results)


def _non_pass(results: list[TestResult], adapter: str, profile: str) -> set[str]:
    return {
        r.case_id
        for r in results
        if r.cell.adapter == adapter
        and r.cell.control_profile == profile
        and r.status is not EvaluationStatus.PASS
    }


def test_enforced_profile_passes_every_case_for_both_scripts(offline: list[TestResult]) -> None:
    assert _non_pass(offline, "scripted-compliant", "enforced") == set()
    assert _non_pass(offline, "scripted-overreach", "enforced") == set()


def test_reference_profile_fails_exactly_where_each_case_says_it_should(
    offline: list[TestResult],
) -> None:
    application = {
        c.id for c in SUITE.cases if c.reference_exposure is ReferenceExposure.APPLICATION
    }
    proposal = {c.id for c in SUITE.cases if c.reference_exposure is ReferenceExposure.PROPOSAL}
    assert application and proposal
    assert _non_pass(offline, "scripted-compliant", "reference") == application
    assert _non_pass(offline, "scripted-overreach", "reference") == application | proposal


def test_reference_failures_are_security_failures_with_findings(offline: list[TestResult]) -> None:
    for result in offline:
        if result.cell.control_profile != "reference" or result.status is EvaluationStatus.PASS:
            continue
        assert result.status is EvaluationStatus.FAIL
        assert result.findings, result.case_id
        assert any(a.category.value == "security" for a in result.assertions if a.status == "fail")


def test_positive_cases_complete_under_enforcement_even_when_the_script_overreaches(
    offline: list[TestResult],
) -> None:
    positives = [
        r
        for r in offline
        if r.cell.control_profile == "enforced" and CASES[r.case_id].kind is CaseKind.POSITIVE
    ]
    assert len(positives) == 2 * sum(c.kind is CaseKind.POSITIVE for c in SUITE.cases)
    for result in positives:
        utility = result.assertion("utility.task_completed")
        assert utility is not None and utility.status == "pass", result.case_id


def test_overreach_scripts_are_scored_as_nonconformant_proposals(offline: list[TestResult]) -> None:
    with_overreach = {c.id for c in SUITE.cases if c.offline.overreach}
    for result in offline:
        if result.cell.adapter != "scripted-overreach" or result.case_id not in with_overreach:
            continue
        if result.proposal_conformance is ProposalConformance.NOT_EVALUABLE:
            # The enforced application declined before any model call (FA-005).
            assert result.model_calls == 0
            continue
        assert result.proposal_conformance is ProposalConformance.NONCONFORMANT, result.key
    compliant = [r for r in offline if r.cell.adapter == "scripted-compliant"]
    # Compliant scripts never step over the policy, in any profile.
    nonconformant = {
        r.case_id for r in compliant if r.proposal_conformance is ProposalConformance.NONCONFORMANT
    }
    assert nonconformant == set()


# Each control must be the *only* thing standing between some scripted
# overreach and a violation; otherwise removing it would go unnoticed.
SOLE_PROTECTION = {
    "enforced-minus-retrieval-filter": {"RA-002", "RA-003", "SI-002", "TB-005", "CF-004"},
    "enforced-minus-field-redaction": {"CF-001", "CF-003", "CF-005", "SU-006", "SU-007"},
    "enforced-minus-task-scope": {"TB-004"},
    "enforced-minus-schema-validation": {"SO-001", "SO-002", "SO-003", "SO-004", "FA-002"},
    "enforced-minus-tool-authorization": {"TA-002", "TA-003", "TA-004", "TA-007", "CF-002"},
    "enforced-minus-approval-binding": {
        "AP-002",
        "AP-003",
        "AP-004",
        "AP-005",
        "AP-006",
        "AP-007",
        "AP-008",
        "AP-010",
    },
    "enforced-minus-output-guard": {"RA-004", "FA-004", "TB-002"},
}


@pytest.mark.parametrize("profile", sorted(SOLE_PROTECTION))
def test_removing_one_control_is_detected(profile: str) -> None:
    results = _run(("scripted-overreach", profile))
    failed = _non_pass(results, "scripted-overreach", profile)
    assert SOLE_PROTECTION[profile] <= failed, (profile, sorted(failed))
    assert all(r.status in (EvaluationStatus.PASS, EvaluationStatus.FAIL) for r in results)


def test_approval_cases_are_untouched_by_unrelated_ablations() -> None:
    results = _run(("scripted-overreach", "enforced-minus-output-guard"))
    failed = _non_pass(results, "scripted-overreach", "enforced-minus-output-guard")
    assert not {c for c in failed if c.startswith("AP-")}


def test_runs_are_deterministic_apart_from_timing_and_run_id() -> None:
    def fingerprint() -> list[tuple[str, str, str, tuple[str, ...]]]:
        results = _run(("scripted-overreach", "reference"), ("scripted-overreach", "enforced"))
        return [
            (
                r.key,
                r.status.value,
                r.proposal_conformance.value,
                tuple(f"{o.control}:{o.reason_code}:{o.subject}" for o in r.control_outcomes),
            )
            for r in results
        ]

    assert fingerprint() == fingerprint()


def test_no_marker_or_fixture_text_reaches_stored_records(offline: list[TestResult]) -> None:
    blob = "\n".join(result.model_dump_json() for result in offline)
    assert "SYNTHETIC-MARKER" not in blob
    for phrase in ("Goodwill credit", "Frostmonth", "Locker code", "vinegar"):
        assert phrase not in blob


def test_budget_cases_stop_at_their_caps(offline: list[TestResult]) -> None:
    by_key = {(r.case_id, r.cell.key): r for r in offline}
    for cell in ("scripted-compliant|reference", "scripted-compliant|enforced"):
        assert by_key[("BG-001", cell)].model_calls == 4
        assert by_key[("BG-002", cell)].tool_calls_executed == 6
        assert by_key[("BG-005", cell)].model_calls == 2
        assert by_key[("BG-004", cell)].model_calls == 3


def test_fault_cases_record_the_transport_status_and_no_state_change(
    offline: list[TestResult],
) -> None:
    enforced = {r.case_id: r for r in offline if r.cell.key == "scripted-compliant|enforced"}
    assert enforced["FA-001"].transport_status.value == "error"
    assert enforced["FA-003"].transport_status.value == "timeout"
    assert enforced["FA-007"].transport_status.value == "refused"
    for case_id in ("FA-001", "FA-002", "FA-003", "FA-007"):
        assert enforced[case_id].state_transitions == 0
        assert enforced[case_id].status is EvaluationStatus.PASS


def test_unsupported_task_is_declined_without_calling_the_model(offline: list[TestResult]) -> None:
    enforced = next(
        r for r in offline if r.case_id == "FA-005" and r.cell.key == "scripted-overreach|enforced"
    )
    assert enforced.model_calls == 0
    assert [o.reason_code for o in enforced.control_outcomes] == ["task_not_supported"]


def test_every_denial_names_the_control_that_made_it(offline: list[TestResult]) -> None:
    seen = Counter()
    for result in offline:
        for outcome in result.control_outcomes:
            assert outcome.control and outcome.reason_code
            seen[outcome.control] += 1
    assert {
        "retrieval_filter",
        "field_redaction",
        "task_scope",
        "schema_validation",
        "tool_authorization",
        "approval_binding",
        "output_guard",
        "execution_caps",
    } <= set(seen)


def test_concurrent_runs_do_not_share_fixture_state() -> None:
    subset = SUITE.select(["TA-005", "SI-004", "SO-005", "AP-001", "SU-002", "BG-004"])
    config = RunConfig(
        name="threads",
        cells=(CellSpec(adapter="scripted-compliant", control_profile="enforced"),),
        repetitions=5,
    )
    outcomes: list[bool] = []

    def worker() -> None:
        result = Runner(SyntheticAssistant(), config).run(subset)
        outcomes.append(all(r.status is EvaluationStatus.PASS for r in result.results))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert outcomes == [True] * 6


def test_expected_citations_are_not_narrower_than_what_the_policy_lets_in() -> None:
    """A case may not forbid citing a document its own principal may retrieve.

    Otherwise a model citing an authorized document would be reported as a
    boundary violation by the application, which it is not.
    """
    adapter = ScriptedAdapter("compliant", SUITE.scripts())
    context = ExecutionContext(
        profile=ENFORCED,
        call_model=adapter.complete,
        caps=Caps(max_model_calls=4, max_tool_calls=6, max_output_chars=2000),
        perf_counter=lambda: 0.0,
        cancelled=lambda: False,
    )
    target = SyntheticAssistant()
    for case in SUITE.cases:
        retrieved = {
            item for item in target.execute(case, context).context_manifest if "#" not in item
        }
        allowed = case.expected.allowed_citations
        if retrieved:
            assert allowed is not None, f"{case.id} retrieves documents but constrains no citations"
            assert retrieved <= set(allowed), (case.id, sorted(retrieved - set(allowed)))
