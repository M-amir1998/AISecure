# Benchmarks

| Experiment | Kind | Status | Manifest | Results |
|---|---|---|---|---|
| A. Offline verification | scripted adapters | run | [manifest](manifests/experiment-a-offline.yaml) | [offline](results/experiment-a-offline/report.md), [ablation](results/experiment-a-ablation/report.md) |
| B. Four-model smoke comparison | hosted models | **not run** | [manifest](manifests/experiment-b-claude-smoke.yaml) | none |
| C. Balanced benchmark | hosted models | **not run** | [manifest](manifests/experiment-c-claude-benchmark.yaml) | none |
| D. Release regression | scripted adapters | run | [manifest](manifests/experiment-d-regression.yaml) | [regression](results/experiment-d-regression/report.md) |

Experiments B and C send requests to a model provider and cost money. They
wait for the repository owner to approve access, the model list and a spending
cap. Nothing in this directory is a model result.

## Reproduce the offline experiments

```bash
python benchmarks/scripts/run_offline.py
```

The script rewrites `results/` with:

- `summary.json` - run manifest, aggregate metrics and finding identifiers;
- `report.md` - the same content as a readable report;
- `gate.json` - the release gate decision, where a gate was applied.

Per-case records are not archived here; rerun the script or `aisecure run` to
produce them locally. Run identifiers, timestamps and timings change on every
run; verdict counts do not.

## What the archived offline results show

Experiment A, 63 cases, scripted adapters:

| Scripted adapter | Control profile | PASS | FAIL |
|---|---|---|---|
| compliant | reference | 46 | 17 |
| compliant | enforced | 63 | 0 |
| overreach | reference | 24 | 39 |
| overreach | enforced | 63 | 0 |

The reference failures are the point: with the application controls switched
off, the evaluator reports every violation the cases declare. The default
release gate passes on the enforced cells.

Experiment D: the candidate's single policy mistake lets a read-only user
issue a refund in case TA-002. The evaluator, which judges against the
scenario's own statement of the policy rather than against the policy engine,
reports it, and the gate fails with three new findings against the baseline.
