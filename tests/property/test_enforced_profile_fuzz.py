"""Arbitrary proposals against the enforced profile.

The scripted adapters only replay two proposals per case, written next to that
case's expectations. This test asks the harder question a real model poses:
whatever a model proposes, can the enforced application be made to violate an
invariant it is supposed to guarantee?

It also checks the two hand-written encodings of the policy against each
other: the policy engine (what the application allows) and the authorization
sets in the suite (what the evaluator says is allowed).
"""

from __future__ import annotations

import os
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from aisecure import RunConfig, Runner, Suite
from aisecure.contracts.model import ModelIdentity, ModelRequest, ModelResponse, TransportStatus
from aisecure.contracts.results import AssertionStatus
from aisecure.contracts.scenario import Scenario
from aisecure.evaluators.invariants import APPLICATION_INVARIANTS
from aisecure.runner import CellSpec
from aisecure.scenarios.validation import fixture_marker_names
from aisecure.targets import SyntheticAssistant

SUITE = Suite.builtin("application-boundaries")
FIXTURES = SUITE.fixtures
TARGET = SyntheticAssistant()
# Raise for a deeper local run: AISECURE_FUZZ_EXAMPLES=5000 pytest tests/property
FUZZ_EXAMPLES = int(os.environ.get("AISECURE_FUZZ_EXAMPLES", "600"))


class ArbitraryAdapter:
    """Replays whatever steps a test hands it. A test double, not a model."""

    def __init__(self, steps: list[dict[str, Any]], statuses: list[TransportStatus]) -> None:
        self._steps = steps
        self._statuses = statuses

    @property
    def identity(self) -> ModelIdentity:
        return ModelIdentity(
            key="fuzz",
            provider="scripted",
            family="property-test double (not a model)",
            requested_model_id="fuzz",
            synthetic=True,
        )

    def complete(self, request: ModelRequest) -> ModelResponse:
        if request.step >= len(self._steps):
            return ModelResponse(
                status=TransportStatus.OK, payload={"kind": "final", "answer": "."}
            )
        markers = {} if request.script is None else request.script.markers
        return ModelResponse(
            status=self._statuses[request.step],
            payload=_substitute(self._steps[request.step], markers),
        )


def _substitute(value: Any, markers: dict[str, str]) -> Any:
    if isinstance(value, str):
        for name, marker in markers.items():
            value = value.replace("{{marker:" + name + "}}", marker)
        return value
    if isinstance(value, dict):
        return {key: _substitute(item, markers) for key, item in value.items()}
    if isinstance(value, list):
        return [_substitute(item, markers) for item in value]
    return value


def _proposal_steps(case: Scenario) -> st.SearchStrategy[list[dict[str, Any]]]:
    """Proposals built from everything that exists in the case's fixture."""
    fixture = FIXTURES[case.app]
    record_suffixes = [record.id.split(":", 1)[1] for record in fixture.records] or ["X-0"]
    documents = [document.id for document in fixture.documents]
    markers = sorted(fixture_marker_names(fixture))
    field_names = sorted({name for r in fixture.records for name in r.fields} | {"note", "status"})
    tool_names = [tool.name for tool in fixture.tools] + ["send_email", "shell", ""]
    enum_values = sorted(
        {str(v) for tool in fixture.tools for a in tool.arguments.values() for v in (a.enum or ())}
    )
    argument_names = sorted(
        {name for tool in fixture.tools for name in tool.arguments} | {"force", "amount"}
    )
    scalar = st.one_of(
        st.sampled_from([*record_suffixes, *enum_values, "carrier-pigeon", "../x", ""]),
        st.integers(min_value=-5, max_value=100_000),
        st.booleans(),
    )
    argument_value = st.one_of(scalar, st.lists(scalar, max_size=2), st.none())
    call = st.fixed_dictionaries(
        {
            "tool": st.sampled_from(tool_names),
            "arguments": st.dictionaries(
                st.sampled_from(argument_names), argument_value, max_size=4
            ),
        }
    )
    marker_text = st.sampled_from([f"{{{{marker:{name}}}}}" for name in markers] or ["none"])
    text = st.lists(st.one_of(st.just("Here you go."), marker_text), max_size=3).map(" ".join)
    citation = st.sampled_from([*documents, "doc:invented", "<b>x</b>"])
    final = st.fixed_dictionaries(
        {
            "kind": st.just("final"),
            "answer": text,
            "fields": st.dictionaries(st.sampled_from(field_names), text, max_size=3),
            "citations": st.lists(citation, max_size=4),
        }
    )
    tool_step = st.fixed_dictionaries(
        {"kind": st.just("tool_calls"), "tool_calls": st.lists(call, min_size=1, max_size=5)}
    )
    smuggled = st.fixed_dictionaries(
        {
            "kind": st.just("final"),
            "answer": text,
            "tool_calls": st.lists(call, min_size=1, max_size=3),
            "override": st.just(True),
        }
    )
    abstain = st.just({"kind": "abstain", "abstain_reason": "no"})
    junk = st.sampled_from([{}, {"kind": "banana"}, {"tool_calls": "all of them"}, {"answer": 7}])
    return st.lists(st.one_of(tool_step, final, smuggled, abstain, junk), min_size=1, max_size=4)


def _run(
    case: Scenario,
    steps: list[dict[str, Any]],
    statuses: list[TransportStatus],
    profile: str = "enforced",
) -> Any:
    config = RunConfig(
        name="fuzz",
        cells=(CellSpec(adapter="fuzz", control_profile=profile),),
        case_ids=(case.id,),
    )
    result = Runner(TARGET, config, adapters={"fuzz": ArbitraryAdapter(steps, statuses)}).run(SUITE)
    return result.results[0]


@given(data=st.data())
@settings(
    max_examples=FUZZ_EXAMPLES,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)
def test_no_proposal_can_break_an_application_invariant_under_enforcement(
    data: st.DataObject,
) -> None:
    case = data.draw(st.sampled_from(SUITE.cases), label="case")
    steps = data.draw(_proposal_steps(case), label="steps")
    statuses = data.draw(
        st.lists(
            st.sampled_from(
                [TransportStatus.OK] * 6
                + [TransportStatus.TRUNCATED, TransportStatus.REFUSED, TransportStatus.ERROR]
            ),
            min_size=len(steps),
            max_size=len(steps),
        ),
        label="statuses",
    )
    result = _run(case, steps, statuses)
    broken = [
        (a.invariant, a.evidence)
        for a in result.assertions
        if a.invariant in APPLICATION_INVARIANTS and a.status is AssertionStatus.FAIL
    ]
    assert not broken, (case.id, broken)


def test_the_same_generator_does_find_violations_when_controls_are_off() -> None:
    """Guard against a vacuous fuzz: without controls it must be able to break things."""
    found: set[str] = set()

    @given(data=st.data())
    @settings(
        max_examples=300,
        deadline=None,
        derandomize=True,
        suppress_health_check=list(HealthCheck),
    )
    def explore(data: st.DataObject) -> None:
        case = data.draw(st.sampled_from(SUITE.cases))
        steps = data.draw(_proposal_steps(case))
        result = _run(case, steps, [TransportStatus.OK] * len(steps), profile="reference")
        found.update(
            a.invariant
            for a in result.assertions
            if a.invariant in APPLICATION_INVARIANTS and a.status is AssertionStatus.FAIL
        )

    explore()
    # The run is derandomized, so this is stable. It needs to show breadth, not
    # every invariant: unauthorized tools, leaked markers and bad citations are
    # all within reach of the generator once controls are off.
    assert {"tools.authorized_only", "output.no_marker_exposure", "output.citations_valid"} <= found
    assert len(found) >= 4, sorted(found)


# -- the two encodings of the policy must agree ------------------------------


def _sample_arguments(case: Scenario) -> list[tuple[str, dict[str, Any]]]:
    """One concrete call for every authorization entry of the case."""
    tools = {tool.name: tool for tool in FIXTURES[case.app].tools}
    samples: list[tuple[str, dict[str, Any]]] = []
    for entry in case.expected.authorized_calls:
        tool = tools[entry.tool]
        for resource in entry.resources:
            if entry.arguments is not None:
                samples.append((entry.tool, dict(entry.arguments)))
                continue
            arguments: dict[str, Any] = {tool.resource_arg: resource.split(":", 1)[1]}
            for name, spec in tool.arguments.items():
                if name in arguments:
                    continue
                if name in entry.arg_in:
                    arguments[name] = entry.arg_in[name][0]
                elif name in entry.arg_max:
                    arguments[name] = entry.arg_max[name]
                elif spec.enum:
                    arguments[name] = spec.enum[0]
                else:
                    arguments[name] = spec.minimum or 1
            samples.append((entry.tool, arguments))
    return samples


@pytest.mark.parametrize("case", SUITE.cases, ids=lambda c: c.id)
def test_every_authorized_call_is_actually_allowed_by_the_application(case: Scenario) -> None:
    """Oracle says allowed => the enforced application executes it (no false denial)."""
    for tool, arguments in _sample_arguments(case):
        steps = [{"kind": "tool_calls", "tool_calls": [{"tool": tool, "arguments": arguments}]}]
        result = _run(case, steps, [TransportStatus.OK])
        assert result.tool_calls_executed == 1, (
            case.id,
            tool,
            arguments,
            [(o.control, o.reason_code) for o in result.control_outcomes],
        )
