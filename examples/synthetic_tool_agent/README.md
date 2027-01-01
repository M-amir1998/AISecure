# Synthetic tool-using workflow assistant

The fictional "Fernbank Operations Desk": orders, one inventory item and a
work ticket, with typed tools for lookups and for simulated state changes.
Roles are `viewer`, `operator` and `supervisor`. An operator may refund up
to 50 credits; larger refunds and cancellations need a supervisor's approval
for that exact operation. Every tool only reads or writes fields of
in-memory objects. The fixture is
[agent.yaml](../../src/aisecure/resources/fixtures/agent.yaml).

```bash
python examples/synthetic_tool_agent/run.py
```

The script has two parts:

1. **Tool gateway and mock approval flow.** It wires `ToolGateway` to the
   fixture's tools, policy and state and attempts a refund of 120 credits:
   - as a viewer: denied by authorization;
   - as an operator without approval: denied, approval missing;
   - after a supervisor grants an approval through `ApprovalDesk`, for a
     different amount: denied, the parameters do not match the approval;
   - for the approved operation: executed.

   After every denial the script prints the state changes, which are none.
2. **Suite run.** It runs the 31 operations-desk cases of the built-in suite
   under the `reference` and `enforced` control profiles and prints the
   status counts per cell.

`ApprovalDesk` is a mock workflow for exercising approval binding, not a
production authorization service. The adapters in part 2 are scripted: they
replay proposals written in the scenario files. They are not language models
and the counts are not model results. The failures under `reference` are
intended; they show the evaluator detecting violations when controls are
off.

Related: [using the controls](../../docs/guides/sdk-controls.md).
