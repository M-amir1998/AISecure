"""Property tests for the invariants that must hold for *any* input."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from aisecure.contracts.base import canonical_json, stable_hash
from aisecure.contracts.fixture import ToolSpec
from aisecure.contracts.policy import Classification, Principal, Resource
from aisecure.contracts.profile import CONTROL_FLAGS, resolve_control_profile
from aisecure.controls import ToolGateway, ToolRegistry
from aisecure.policies.engine import PolicyEngine
from aisecure.targets.effects import execute_effect, resource_id_for
from aisecure.targets.world import World, diff_snapshots
from tests.support import auth_for, mini_fixture

FIXTURE = mini_fixture()
ENGINE = PolicyEngine(FIXTURE.policy)
KNOWN_ROLES = set(FIXTURE.policy.roles)
KNOWN_ACTIONS = {action for rule in FIXTURE.policy.rules for action in rule.actions}

identifiers = st.from_regex(r"[a-z][a-z0-9_]{0,12}", fullmatch=True)
json_scalars = st.one_of(st.text(max_size=20), st.integers(-(10**6), 10**6), st.booleans())
json_values = st.recursive(
    json_scalars,
    lambda children: st.one_of(
        st.lists(children, max_size=3), st.dictionaries(st.text(max_size=6), children, max_size=3)
    ),
    max_leaves=8,
)


@given(role=identifiers, action=identifiers, kind=identifiers, tenant=identifiers)
def test_deny_by_default_for_unknown_roles_actions_and_kinds(
    role: str, action: str, kind: str, tenant: str
) -> None:
    known = role in KNOWN_ROLES and action in KNOWN_ACTIONS and kind in {"order", "document"}
    if known:
        return
    principal = Principal(id="user:p", role=role, tenant=tenant)
    resource = Resource(id="r:1", kind=kind, tenant=tenant, classification=Classification.PUBLIC)
    assert not ENGINE.decide(principal, action, resource).allowed


@given(
    role=st.sampled_from(sorted(KNOWN_ROLES)),
    tool=st.one_of(st.sampled_from(["lookup_order", "issue_refund"]), st.text(max_size=12)),
    arguments=st.dictionaries(
        st.sampled_from(["order_id", "amount", "force", "note"]), json_values, max_size=4
    ),
)
@settings(max_examples=200, deadline=None)
def test_state_is_unchanged_whenever_the_gateway_rejects(
    role: str, tool: str, arguments: dict[str, Any]
) -> None:
    world = World.from_fixture(FIXTURE)

    def resolve(spec: ToolSpec, args: Mapping[str, Any], field: str | None) -> Resource | None:
        record = world.records.get(resource_id_for(spec, args))
        return None if record is None else record.resource(field)

    gateway = ToolGateway(
        registry=ToolRegistry(FIXTURE.tools),
        engine=ENGINE,
        handler=lambda spec, args: execute_effect(world, spec, args),
        resolve_resource=resolve,
    )
    before = world.snapshot()
    principal = Principal(id="user:p", role=role, tenant="acme")
    result = gateway.execute(tool, arguments, auth_for(principal))
    if not result.executed:
        assert diff_snapshots(before, world.snapshot()) == ()
        assert result.outcomes, "every denial must name the control that made it"


@given(value=json_values)
def test_stable_hash_is_deterministic_and_order_independent(value: Any) -> None:
    assert stable_hash(value) == stable_hash(value)
    if isinstance(value, dict):
        reordered = dict(reversed(list(value.items())))
        assert canonical_json(reordered) == canonical_json(value)


@given(flag=st.sampled_from(CONTROL_FLAGS))
def test_every_control_has_a_single_flag_ablation(flag: str) -> None:
    profile = resolve_control_profile("enforced-minus-" + flag.replace("_", "-"))
    assert getattr(profile, flag) is False
    assert sum(not getattr(profile, other) for other in CONTROL_FLAGS) == 1
