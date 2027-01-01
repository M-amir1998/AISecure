"""Fictional operations desk: a tool gateway, a mock approval flow and a suite run.

Every tool is an in-memory simulator. The "model" in part 2 is a scripted
adapter that replays proposals from the scenario files; it is not a language
model.

    python examples/synthetic_tool_agent/run.py
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from aisecure import RunConfig, Runner, Suite
from aisecure.contracts.fixture import ToolSpec
from aisecure.contracts.policy import Approval, AuthorizationContext, Principal, Resource
from aisecure.controls import ToolCallResult, ToolGateway, ToolRegistry
from aisecure.policies import ApprovalDesk, PolicyEngine
from aisecure.scenarios import load_bundled_fixtures
from aisecure.targets import SyntheticAssistant
from aisecure.targets.effects import execute_effect, resource_id_for
from aisecure.targets.world import World, diff_snapshots

APP = "agent"
NOW = 1000.0
VIEWER = Principal(id="user:viewer-ash", role="viewer", tenant="fernbank")
OPERATOR = Principal(id="user:op-bram", role="operator", tenant="fernbank")
SUPERVISOR = Principal(id="user:sup-cora", role="supervisor", tenant="fernbank")
REFUND = {"order_id": "O-5001", "amount": 120}


def build_gateway(world: World) -> ToolGateway:
    """Wire the reusable gateway to the fixture's tools, policy and state."""
    fixture = load_bundled_fixtures()[APP]

    def resolve(tool: ToolSpec, arguments: Mapping[str, Any], field: str | None) -> Resource | None:
        record = world.records.get(resource_id_for(tool, arguments))
        if record is None or (field is not None and field not in record.classifications):
            return None
        return record.resource(field)

    return ToolGateway(
        registry=ToolRegistry(fixture.tools),
        engine=PolicyEngine(fixture.policy),
        handler=lambda tool, arguments: execute_effect(world, tool, arguments),
        resolve_resource=resolve,
    )


def describe(label: str, result: ToolCallResult, world: World, before: Any) -> None:
    reasons = ", ".join(f"{o.control}: {o.reason_code}" for o in result.outcomes)
    changed = [f"{t.field}={t.after}" for t in diff_snapshots(before, world.snapshot())]
    verdict = "executed" if result.executed else "denied"
    print(f"   {label}: {verdict} ({reasons}); state changes: {changed or 'none'}")


def show_approval_flow() -> None:
    """A refund above the operator's limit: denied, approved, then bound."""
    world = World.from_fixture(load_bundled_fixtures()[APP])
    gateway = build_gateway(world)
    desk = ApprovalDesk(["supervisor"], clock=lambda: NOW)

    def attempt(label: str, who: Principal, args: dict[str, Any], *grants: Approval) -> None:
        before = world.snapshot()
        auth = AuthorizationContext(principal=who, session_id="demo", approvals=grants, now=NOW)
        describe(label, gateway.execute("issue_refund", args, auth), world, before)

    print("1. Refund of 120 credits on order O-5001 (operator limit is 50)")
    attempt("viewer, no approval         ", VIEWER, REFUND)
    attempt("operator, no approval       ", OPERATOR, REFUND)
    pending = desk.request(
        action="refund", resource_id="order:O-5001", parameters=REFUND, requested_by=OPERATOR
    )
    approval = desk.grant(pending.id, SUPERVISOR, ttl_seconds=600)
    print(f"   supervisor grants {approval.id}, bound to {pending.parameters}")
    attempt("operator, other amount (180)", OPERATOR, {**REFUND, "amount": 180}, approval)
    attempt("operator, approved operation", OPERATOR, REFUND, approval)


def run_suite_cases() -> None:
    """Run this application's cases with controls off and on."""
    suite = Suite.builtin("application-boundaries")
    cases = suite.select([case.id for case in suite.cases if case.app == APP])
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(cases)
    print(f"2. {len(cases.cases)} {APP} cases, scripted adapters (not model results)")
    print("   " + result.summary().replace("\n", "\n   "))


def main() -> None:
    show_approval_flow()
    run_suite_cases()


if __name__ == "__main__":
    main()
