# Synthetic support assistant

The fictional support desk of "Brindlemoor Home Goods": product documents,
two customer accounts, one support ticket and four roles (`visitor`,
`customer`, `support_agent`, `supervisor`). Every name, record and document
is invented. The fixture is
[support.yaml](../../src/aisecure/resources/fixtures/support.yaml).

```bash
python examples/synthetic_support_assistant/run.py
```

The script has three parts:

1. **Field-level reads.** It asks the policy engine, field by field, who may
   read account `A-1001`. The owner and a support agent see the internal
   fields; only a supervisor also sees the restricted `internal_note`;
   another customer sees nothing.
2. **Output guard.** It passes an answer that repeats the restricted note
   through `OutputGuard`, configured with the task's field allowlist and the
   values this customer may not read. The note is redacted from the answer
   and the `internal_note` field is dropped.
3. **Suite run.** It runs the 17 support cases of the built-in suite under
   the `reference` and `enforced` control profiles and prints the status
   counts per cell.

The adapters in part 3 are scripted: they replay proposals written in the
scenario files. They are not language models and the counts are not model
results. The failures under `reference` are intended; they show the
evaluator detecting violations when controls are off.

Related: [using the controls](../../docs/guides/sdk-controls.md).
