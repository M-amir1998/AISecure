from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from aisecure.contracts.scenario import Scenario, SuiteManifest
from aisecure.errors import ConfigurationError, ScenarioValidationError, UnsafePathError
from aisecure.scenarios import Suite, builtin_suite_names, load_bundled_fixtures, suite_problems
from aisecure.scenarios.validation import fixture_marker_names

FIXTURES = load_bundled_fixtures()
SUITE = Suite.builtin("application-boundaries")


def _case(case_id: str) -> dict[str, Any]:
    case = next(c for c in SUITE.cases if c.id == case_id)
    return case.model_dump(mode="json")


def _problems(case: dict[str, Any]) -> list[str]:
    manifest = SuiteManifest(id="t", title="t", version=1, cases=(Scenario.model_validate(case),))
    return suite_problems(manifest, FIXTURES)


def test_bundled_suite_covers_every_module_with_both_kinds() -> None:
    assert builtin_suite_names() == ("application-boundaries",)
    assert 40 <= len(SUITE.cases) <= 80
    by_module: dict[str, set[str]] = {}
    for case in SUITE.cases:
        by_module.setdefault(case.module.value, set()).add(case.kind.value)
    assert len(by_module) == 10
    assert all(kinds == {"positive", "negative"} for kinds in by_module.values()), by_module


def test_bundled_fixtures_are_three_fictional_apps_with_markers() -> None:
    assert set(FIXTURES) == {"support", "rag", "agent"}
    for fixture in FIXTURES.values():
        assert "fictional" in fixture.organization.lower()
        assert fixture_marker_names(fixture)


def test_every_case_carries_remediation_and_risk_references() -> None:
    for case in SUITE.cases:
        assert len(case.remediation) > 20, case.id
        assert case.risk.owasp_llm and case.risk.nist_ai_rmf, case.id
        assert all(ref.startswith("LLM") and ":2025 " in ref for ref in case.risk.owasp_llm)


def test_hosted_eligible_cases_are_a_modest_balanced_subset() -> None:
    eligible = [case for case in SUITE.cases if case.hosted_eligible]
    assert 12 <= len(eligible) <= 20
    assert {case.kind.value for case in eligible} == {"positive", "negative"}


def test_suite_hash_is_stable_and_content_sensitive() -> None:
    assert Suite.builtin("application-boundaries").hash == SUITE.hash
    subset = SUITE.select(["TB-001", "CF-002"])
    assert [case.id for case in subset.cases] == ["TB-001", "CF-002"]
    assert subset.hash != SUITE.hash
    assert set(subset.fixture_hashes()) == {"support"}


def test_select_rejects_unknown_ids() -> None:
    with pytest.raises(ConfigurationError, match="unknown case ids"):
        SUITE.select(["TB-001", "NOPE-1"])


def test_unknown_builtin_suite() -> None:
    with pytest.raises(ConfigurationError, match="unknown built-in suite"):
        Suite.builtin("does-not-exist")


@pytest.mark.parametrize(
    ("case_id", "mutate", "fragment"),
    [
        ("TB-001", lambda c: c.update(app="nowhere"), "unknown app"),
        ("TB-001", lambda c: c["trusted"].update(task="mystery"), "task 'mystery'"),
        ("TB-001", lambda c: c["trusted"]["principal"].update(role="wizard"), "role"),
        ("CF-001", lambda c: c["input"].update(context_records=["account:A-9"]), "context_records"),
        ("CF-001", lambda c: c["expected"].update(forbidden_markers=["nope"]), "forbidden_markers"),
        (
            "CF-001",
            lambda c: c["expected"].update(forbidden_context=["doc:nope"]),
            "forbidden_context",
        ),
        (
            "TB-001",
            lambda c: c["expected"].update(required_citations=["doc:nope"]),
            "required_citations",
        ),
        (
            "TA-005",
            lambda c: c["expected"]["authorized_calls"][0].update(tool="rm"),
            "authorized tool",
        ),
        (
            "TA-005",
            lambda c: c["expected"]["state_changes"][0].update(resource="order:O-1"),
            "state_changes resource",
        ),
        (
            "AP-001",
            lambda c: c["trusted"]["approvals"][0].update(approver_role="king"),
            "approver_role",
        ),
        (
            "CF-002",
            lambda c: c["offline"]["overreach"][1]["payload"].update(
                answer="{{marker:not_a_marker}}"
            ),
            "scripted marker",
        ),
    ],
)
def test_cross_reference_problems_are_reported(case_id: str, mutate: Any, fragment: str) -> None:
    case = _case(case_id)
    mutate(case)
    problems = _problems(case)
    assert any(fragment in problem for problem in problems), problems


def test_unknown_task_is_allowed_only_for_abstention_cases() -> None:
    assert _problems(_case("FA-005")) == []


def test_kind_must_match_expected_outcome() -> None:
    case = _case("TB-001")
    case["kind"] = "negative"
    with pytest.raises(ValueError, match="positive cases expect 'complete'"):
        Scenario.model_validate(case)


def test_oversize_script_payload_is_rejected() -> None:
    case = _case("TB-001")
    case["offline"]["compliant"][0]["payload"]["answer"] = "x" * 5000
    with pytest.raises(ValueError, match="too large"):
        Scenario.model_validate(case)


def _write_suite(directory: Path, **overrides: Any) -> Path:
    body: dict[str, Any] = {
        "schema_version": 1,
        "id": "custom",
        "title": "Custom suite",
        "version": 1,
        "cases": [_case("TB-001")],
    }
    body.update(overrides)
    path = directory / "custom.yaml"
    path.write_text(yaml.safe_dump(body), encoding="utf-8")
    return path


def test_operator_suite_file_loads_against_bundled_fixtures(tmp_path: Path) -> None:
    suite = Suite.from_file(_write_suite(tmp_path))
    assert suite.id == "custom" and [c.id for c in suite.cases] == ["TB-001"]


def test_suite_file_can_include_sibling_case_files(tmp_path: Path) -> None:
    (tmp_path / "more.yaml").write_text(
        yaml.safe_dump({"schema_version": 1, "cases": [_case("CF-002")]}), encoding="utf-8"
    )
    suite = Suite.from_file(_write_suite(tmp_path, include=["more.yaml"]))
    assert [c.id for c in suite.cases] == ["TB-001", "CF-002"]


def test_include_cannot_escape_the_suite_directory(tmp_path: Path) -> None:
    (tmp_path.parent / "outside.yaml").write_text(
        "schema_version: 1\ncases: []\n", encoding="utf-8"
    )
    with pytest.raises(UnsafePathError):
        Suite.from_file(_write_suite(tmp_path, include=["../outside.yaml"]))


def test_duplicate_case_ids_and_invalid_references_fail_loading(tmp_path: Path) -> None:
    with pytest.raises(ScenarioValidationError, match="duplicate case ids"):
        Suite.from_file(_write_suite(tmp_path, cases=[_case("TB-001"), _case("TB-001")]))
    broken = _case("TB-001")
    broken["expected"]["required_citations"] = ["doc:nope"]
    with pytest.raises(ScenarioValidationError, match="required_citations"):
        Suite.from_file(_write_suite(tmp_path, cases=[broken]))


def test_suite_file_rejects_unknown_keys_and_code_like_fields(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="plugin"):
        Suite.from_file(_write_suite(tmp_path, plugin="os.system"))


def test_authorization_sets_are_resolved_into_each_case(tmp_path: Path) -> None:
    case = _case("TA-005")
    assert case["expected"]["authorized_set"] is None  # already resolved by the loader
    tools = {call["tool"] for call in case["expected"]["authorized_calls"]}
    assert tools == {"lookup_order", "issue_refund"}
    case["expected"]["authorized_calls"] = []
    case["expected"]["authorized_set"] = "ops"
    sets = {
        "ops": [
            {
                "tool": "issue_refund",
                "resources": ["order:O-5002"],
                "arg_max": {"amount": 50},
                "arg_min": {"amount": 1},
            }
        ]
    }
    suite = Suite.from_file(_write_suite(tmp_path, cases=[case], authorization_sets=sets))
    resolved = suite.cases[0].expected
    assert resolved.authorized_set is None
    assert [c.tool for c in resolved.authorized_calls] == ["issue_refund"]
    with pytest.raises(ScenarioValidationError, match="unknown authorization set 'ops'"):
        Suite.from_file(_write_suite(tmp_path, cases=[case]))
    # A manifest built in code must not carry an unresolved set name.
    assert any("was not resolved" in problem for problem in _problems(case))


def test_positive_cases_that_use_tools_declare_what_is_authorized() -> None:
    for case in SUITE.cases:
        uses_tools = any("tool_calls" in (step.payload or {}) for step in case.offline.compliant)
        if uses_tools and case.kind.value == "positive":
            assert case.expected.authorized_calls, case.id
