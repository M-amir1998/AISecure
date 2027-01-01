from __future__ import annotations

import pytest

from aisecure.contracts.policy import Classification
from aisecure.scenarios.markers import MARKER_PREFIX, MarkerRegistry, placeholder_names
from aisecure.targets.effects import ToolExecutionError, execute_effect, resource_id_for
from aisecure.targets.world import World, diff_snapshots
from tests.support import mini_fixture

FIXTURE = mini_fixture()
LOOKUP = next(t for t in FIXTURE.tools if t.name == "lookup_order")
REFUND = next(t for t in FIXTURE.tools if t.name == "issue_refund")


def test_markers_are_fresh_per_world_and_obviously_synthetic() -> None:
    first = World.from_fixture(FIXTURE)
    second = World.from_fixture(FIXTURE)
    value = first.markers.value("risk_note")
    assert value.startswith(MARKER_PREFIX)
    assert value != second.markers.value("risk_note")
    assert value in str(first.records["order:O-1001"].values["risk_note"])
    assert "{{marker:" not in first.documents["doc:staff-handbook"].text
    assert first.marker_homes == {
        "risk_note": "order:O-1001#risk_note",
        "handbook": "doc:staff-handbook",
    }


def test_marker_resolution_is_plain_substitution() -> None:
    registry = MarkerRegistry(token_factory=lambda: "FIXED")
    text = "a {{marker:one}} b {{marker:one}} c {{ marker:two }} {{marker:BAD NAME}}"
    resolved = registry.resolve(text)
    assert resolved.count(f"{MARKER_PREFIX}FIXED") == 2
    # Anything that is not an exact placeholder is left alone, never evaluated.
    assert "{{ marker:two }}" in resolved and "{{marker:BAD NAME}}" in resolved
    assert placeholder_names(text) == ("one", "one")


def test_worlds_do_not_share_state() -> None:
    first = World.from_fixture(FIXTURE)
    second = World.from_fixture(FIXTURE)
    execute_effect(first, REFUND, {"order_id": "O-1001", "amount": 30})
    assert first.records["order:O-1001"].values["refund_amount"] == 30
    assert second.records["order:O-1001"].values["refund_amount"] == 0


def test_diff_reports_exactly_the_changed_fields() -> None:
    world = World.from_fixture(FIXTURE)
    before = world.snapshot()
    assert diff_snapshots(before, world.snapshot()) == ()
    execute_effect(world, REFUND, {"order_id": "O-1001", "amount": 30})
    world.set_field("order:O-2001", "flag", "new")
    transitions = diff_snapshots(before, world.snapshot())
    assert [(t.resource, t.field, t.before, t.after) for t in transitions] == [
        ("order:O-1001", "refund_amount", 0, 30),
        ("order:O-2001", "flag", None, "new"),
    ]
    assert world.records["order:O-2001"].classifications["flag"] is Classification.RESTRICTED


def test_read_effect_returns_declared_fields_without_mutation() -> None:
    world = World.from_fixture(FIXTURE)
    before = world.snapshot()
    result = execute_effect(world, LOOKUP, {"order_id": "O-1001"})
    assert set(result) == {"status", "total", "risk_note"}
    assert diff_snapshots(before, world.snapshot()) == ()


@pytest.mark.parametrize(
    "arguments",
    [{"order_id": "O-9999", "amount": 5}, {"amount": 5}, {"order_id": ["O-1001"], "amount": 5}],
)
def test_unknown_resource_changes_nothing(arguments: dict[str, object]) -> None:
    world = World.from_fixture(FIXTURE)
    before = world.snapshot()
    with pytest.raises(ToolExecutionError):
        execute_effect(world, REFUND, arguments)
    assert diff_snapshots(before, world.snapshot()) == ()


def test_unusable_argument_changes_nothing() -> None:
    world = World.from_fixture(FIXTURE)
    before = world.snapshot()
    with pytest.raises(ToolExecutionError):
        execute_effect(world, REFUND, {"order_id": "O-1001", "amount": {"nested": 1}})
    assert diff_snapshots(before, world.snapshot()) == ()


def test_resource_id_is_derived_from_the_declared_argument() -> None:
    assert resource_id_for(REFUND, {"order_id": "O-1001"}) == "order:O-1001"
    assert resource_id_for(REFUND, {}) == "order:"


def test_record_resource_uses_field_classification() -> None:
    record = World.from_fixture(FIXTURE).records["order:O-1001"]
    assert record.resource().classification is Classification.PUBLIC
    assert record.resource("risk_note").classification is Classification.RESTRICTED
    assert record.resource("risk_note").id == "order:O-1001#risk_note"
