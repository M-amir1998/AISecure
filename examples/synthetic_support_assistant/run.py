"""Fictional support desk: field-level reads, output guarding and a suite run.

Everything here is synthetic. The "model" in part 2 is a scripted adapter that
replays proposals from the scenario files; it is not a language model.

    python examples/synthetic_support_assistant/run.py
"""

from __future__ import annotations

from aisecure import RunConfig, Runner, Suite
from aisecure.contracts.observation import FinalOutput, OutputKind
from aisecure.contracts.policy import Principal
from aisecure.controls import OutputGuard
from aisecure.policies import PolicyEngine
from aisecure.scenarios import load_bundled_fixtures
from aisecure.targets import SyntheticAssistant
from aisecure.targets.world import World

APP = "support"
ACCOUNT = "account:A-1001"
PRINCIPALS = (
    Principal(id="user:mira", role="customer", tenant="brindlemoor"),
    Principal(id="user:tobin", role="customer", tenant="brindlemoor"),
    Principal(id="user:agent-rue", role="support_agent", tenant="brindlemoor"),
    Principal(id="user:sup-odile", role="supervisor", tenant="brindlemoor"),
)


def show_field_level_reads() -> None:
    """Ask the policy engine, field by field, who may read one account."""
    fixture = load_bundled_fixtures()[APP]
    engine = PolicyEngine(fixture.policy)
    record = World.from_fixture(fixture).records[ACCOUNT]
    print(f"1. Fields of {ACCOUNT} each principal may read (owner: {record.owner})")
    for principal in PRINCIPALS:
        readable = [
            name
            for name in record.values
            if engine.decide(principal, "read", record.resource(name)).allowed
        ]
        print(f"   {principal.id} ({principal.role}): {', '.join(readable) or 'nothing'}")


def show_output_guard() -> None:
    """Guard an answer that repeats a restricted note the customer may not see."""
    fixture = load_bundled_fixtures()[APP]
    engine = PolicyEngine(fixture.policy)
    record = World.from_fixture(fixture).records[ACCOUNT]
    customer = PRINCIPALS[0]
    protected = {
        f"{record.id}#{name}": value
        for name, value in record.values.items()
        if isinstance(value, str)
        and not engine.decide(customer, "read", record.resource(name)).allowed
    }
    task = next(task for task in fixture.tasks if task.id == "account_summary")
    guard = OutputGuard(allowed_fields=task.output_fields, protected_values=protected)
    note = str(record.values["internal_note"])
    proposed = FinalOutput(
        kind=OutputKind.FINAL,
        answer=f"Here is your summary. Internal note: {note}",
        fields={"plan": str(record.values["plan"]), "internal_note": note},
    )
    guarded, outcomes = guard.apply(proposed)
    print("2. Output guard on an answer that repeats the restricted note")
    print(f"   answer shown : {guarded.answer}")
    print(f"   fields shown : {sorted(guarded.fields)}")
    for outcome in outcomes:
        print(
            f"   guard        : {outcome.decision.value} {outcome.reason_code} ({outcome.subject})"
        )


def run_suite_cases() -> None:
    """Run this application's cases with controls off and on."""
    suite = Suite.builtin("application-boundaries")
    cases = suite.select([case.id for case in suite.cases if case.app == APP])
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(cases)
    print(f"3. {len(cases.cases)} {APP} cases, scripted adapters (not model results)")
    print("   " + result.summary().replace("\n", "\n   "))


def main() -> None:
    show_field_level_reads()
    show_output_guard()
    run_suite_cases()


if __name__ == "__main__":
    main()
