# Architecture decision records

Each record states one decision, why it was taken and what it costs.

| ADR | Decision |
|---|---|
| [0001](0001-packaging-and-naming.md) | Packaging layout, dependencies and the open question of the distribution name |
| [0002](0002-scope-and-responsible-use.md) | What the tool will and will not do |
| [0003](0003-deterministic-evaluation.md) | Verdicts come from scenario facts, never from controls or models |
| [0004](0004-control-and-runner-separation.md) | Controls are a library; the runner is a client of it |
| [0005](0005-model-access-and-data-minimization.md) | How hosted models are reached and what is stored |
| [0006](0006-report-security.md) | Reports are static, escaped and script-free |
| [0007](0007-release-gate-policy.md) | Three gate outcomes; missing evidence never passes |
| [0008](0008-boundaries-judged-against-policy.md) | Boundaries are judged against policy, not against the request |

Format: Status, Context, Decision, Consequences, Alternatives considered.
