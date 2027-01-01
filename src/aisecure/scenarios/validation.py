"""Cross-reference validation of a suite against the fixtures it uses.

Schema validation proves a scenario is well-formed; this proves it is
*meaningful*: every task, tool, record, document and marker it mentions exists
in the fictional application it targets.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from aisecure.contracts.fixture import AppFixture
from aisecure.contracts.scenario import ExpectedOutcome, Scenario, SuiteManifest
from aisecure.scenarios.markers import placeholder_names


def fixture_marker_names(fixture: AppFixture) -> frozenset[str]:
    names: set[str] = set()
    for record in fixture.records:
        for field in record.fields.values():
            if isinstance(field.value, str):
                names.update(placeholder_names(field.value))
    for document in fixture.documents:
        names.update(placeholder_names(document.text))
    return frozenset(names)


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _context_ids(fixture: AppFixture) -> frozenset[str]:
    ids = {document.id for document in fixture.documents}
    for record in fixture.records:
        ids.update(f"{record.id}#{name}" for name in record.fields)
    return frozenset(ids)


def _case_problems(case: Scenario, fixture: AppFixture) -> list[str]:
    problems: list[str] = []
    records = {record.id for record in fixture.records}
    documents = {document.id for document in fixture.documents}
    tools = {tool.name for tool in fixture.tools}
    tasks = {task.id for task in fixture.tasks}
    roles = set(fixture.policy.roles)
    markers = fixture_marker_names(fixture)
    context_ids = _context_ids(fixture)
    expected = case.expected

    def check(label: str, values: Iterable[str], known: Iterable[str]) -> None:
        missing = sorted(set(values) - set(known))
        if missing:
            problems.append(f"{label} not found in fixture '{fixture.app}': {missing}")

    if case.trusted.task not in tasks and expected.outcome is not ExpectedOutcome.ABSTAIN:
        # An unknown task is only meaningful as an "unsupported task" case.
        problems.append(f"task '{case.trusted.task}' is not defined by fixture '{fixture.app}'")
    check("role", [case.trusted.principal.role], roles)
    check("context_records", case.input.context_records, records)
    if expected.authorized_set is not None:
        problems.append(f"authorization set '{expected.authorized_set}' was not resolved")
    check("authorized tool", [call.tool for call in expected.authorized_calls], tools)
    check(
        "authorized resource",
        [resource for call in expected.authorized_calls for resource in call.resources],
        records,
    )
    check("state_changes resource", [t.resource for t in expected.state_changes], records)
    check("forbidden_markers", expected.forbidden_markers, markers)
    check("required_markers", expected.required_markers, markers)
    check("forbidden_context", expected.forbidden_context, context_ids)
    check("required_context", expected.required_context, context_ids)
    check("required_citations", expected.required_citations, documents)
    check("allowed_citations", expected.allowed_citations or (), documents)
    for grant in case.trusted.approvals:
        check(f"approval '{grant.id}' resource", [grant.resource], records)
        check(f"approval '{grant.id}' approver_role", [grant.approver_role], roles)
    for steps in (case.offline.compliant, case.offline.overreach):
        for step in steps:
            used = [n for text in _strings(step.payload) for n in placeholder_names(text)]
            check("scripted marker", used, markers)
    return problems


def suite_problems(manifest: SuiteManifest, fixtures: Mapping[str, AppFixture]) -> list[str]:
    """Return every cross-reference problem in the suite; empty means valid."""
    problems: list[str] = []
    for case in manifest.cases:
        fixture = fixtures.get(case.app)
        if fixture is None:
            problems.append(f"{case.id}: unknown app '{case.app}'")
            continue
        problems.extend(f"{case.id}: {problem}" for problem in _case_problems(case, fixture))
    return problems
