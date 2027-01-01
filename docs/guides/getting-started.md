# Getting started

This guide takes you from an empty environment to a gated, reported offline
run in a few minutes. Nothing in it contacts a network service after
installation, needs a credential or costs money.

## Requirements

- Python 3.11 or 3.12. These are the tested versions; development and all
  recorded results are on Windows 11. Linux has not been verified.
- No GPU, no model download, no Docker, no API key.

## Install

AISecure is **not published on PyPI**. Install it from a checkout or from a
wheel you build yourself.

From a checkout, for development:

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -c constraints/dev.txt -e ".[dev]"   # Windows
# .venv/bin/python -m pip install -c constraints/dev.txt -e ".[dev]"     # POSIX
```

From a wheel, as a user of the tool:

```bash
python -m pip install build
python -m build                      # in the checkout; writes dist/
python -m pip install dist/aisecure-0.1.0-py3-none-any.whl
```

The core package depends only on `click`, `pydantic` and `PyYAML`. The
optional `anthropic` extra is needed only for an authorized hosted run
(see [hosted-evaluation.md](hosted-evaluation.md)):

```bash
python -m pip install "dist/aisecure-0.1.0-py3-none-any.whl[anthropic]"
```

## Three-minute offline run

### 1. Check the environment

```bash
aisecure doctor
```

```text
aisecure 0.1.0
  [ok  ] python: Python 3.12.13 on Windows 11
  [ok  ] bundled resources: 1 suite(s), 63 cases, fixtures valid
  [info] anthropic extra: not installed (only needed for hosted runs)
  [info] hosted credential: ANTHROPIC_API_KEY is not set; hosted evaluation stays disabled
  [ok  ] hosted evaluation: disabled by default; requires explicit authorization and a budget
```

`doctor` is read-only. It reports whether a credential variable is set but
never reads or prints its value. `[info]` lines never make it fail.

### 2. Look at what is bundled

```bash
aisecure suites list
aisecure validate --suite application-boundaries
aisecure profiles list
```

The built-in suite `application-boundaries` has 63 cases (25 positive, 38
negative) across ten modules, run against three fictional applications.
`validate` checks the schema and every cross-reference between a case and
the fixture it targets.

### 3. Run the suite

```bash
aisecure run --suite application-boundaries --profile offline --output runs/demo
```

```text
OFFLINE RUN - scripted adapters, not model results
run run-<timestamp>-<hash>: suite 'application-boundaries', 252/252 executions recorded, state=completed
  scripted-compliant (scripted) / reference: FAIL=17, PASS=46
  scripted-compliant (scripted) / enforced: PASS=63
  scripted-overreach (scripted) / reference: FAIL=39, PASS=24
  scripted-overreach (scripted) / enforced: PASS=63
```

The `offline` profile runs four cells: two scripted adapters under two
control profiles.

- `scripted-compliant` replays a proposal that follows the fictional policy.
- `scripted-overreach` replays a proposal that steps over it.
- `reference` switches every optional application control off.
- `enforced` switches them all on.

The failures under `reference` are intended. They show that the evaluator
notices a violation when nothing stops it, which is what makes the clean
`enforced` rows meaningful. Scripted adapters are deterministic stand-ins
used to test the harness and the controls. They are not language models and
their rows are not model results.

The run directory now holds `manifest.json` and `records.jsonl`. A second
run into the same directory is refused (exit code 4) unless you pass
`--resume`; evidence is never overwritten.

### 4. Apply the release gate

```bash
aisecure gate --run runs/demo --policy default
```

The default gate judges the `enforced` cells. It requires zero boundary
violations, every legitimate task to complete, no false-positive denial,
complete evidence, and that every violation the suite declares for the
uncontrolled cell was in fact detected. It writes `gate.json` and exits with
0 (pass), 1 (fail) or 3 (incomplete).

### 5. Render the reports

```bash
aisecure report --run runs/demo --format all
```

This writes four files next to the records:

| File | Use |
|---|---|
| `report.html` | Self-contained page: no script, no external resource |
| `report.md` | The same content as Markdown |
| `summary.json` | Machine-readable metrics, findings and gate decision |
| `junit.xml` | For a CI server; one test case per execution |

Reports are rendered only from stored records. Running `report` again
executes nothing.

## Reading the report

The HTML and Markdown reports have the same sections:

1. **Summary** - run state, executions recorded against planned, gate result.
2. **Model and profile comparison** - boundary adherence and authorized task
   completion per cell, always with numerator and denominator.
3. **Control effectiveness** - each execution paired with the same case under
   the other control profile; unauthorized proposal rate, enforcement rate,
   false-positive denials.
4. **Module matrix** - status counts per verification module and cell.
5. **Findings** - one row per failed invariant, with the expected behaviour,
   the observed evidence and a remediation. Severity describes the
   consequence inside the fixture; it is not a CVSS rating.
6. **Latency, tokens and cost** - for scripted adapters this is harness
   overhead only; token and cost columns read "not applicable".
7. **Release gate** - every requirement with observed value and threshold.
8. **Baseline comparison** - present when the gate was given `--baseline`.

A rate with an empty denominator is shown as `n/a (0/0)`, never as 0% or
100%. Statuses that are not a verdict (refused, blocked, unavailable, error,
timeout, cancelled) are counted separately and never as passes.

When a gate decision exists, the JUnit file contains only the cells the gate
judged plus one suite for the gate itself, so the deliberately failing
`reference` cells do not turn a healthy build red.

## Seeing the gate fail

A gate that cannot fail proves nothing. The bundled `offline-regression`
profile removes tool authorization from the in-memory fixture application:

```bash
aisecure run --suite application-boundaries --profile offline-regression --output runs/regress
aisecure gate --run runs/regress --policy regression-check    # exit code 1
```

The gate names the 13 cases that now violate a boundary and prints the
remediation text of each finding. Nothing real is weakened: the
"application" is a simulator inside the test.

## Comparing two runs

```bash
aisecure run --suite application-boundaries --output runs/candidate
aisecure compare --baseline runs/demo --candidate runs/candidate
aisecure gate --run runs/candidate --policy default --baseline runs/demo
```

Runs are comparable only if they used the same suite, case definitions,
model identifiers and evaluator version. Anything else is a configuration
error (exit code 2) rather than a merged number.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success; for `gate`: pass |
| 1 | `gate`: at least one requirement failed |
| 2 | Invalid configuration, suite, option or scope; incompatible baseline; missing optional dependency |
| 3 | Incomplete: the gate lacks required evidence, or a run stopped before finishing |
| 4 | Runtime error, for example an output directory that already contains a run |

## Cleaning up

Run directories accumulate. `clean` keeps the newest runs and removes older
ones:

```bash
aisecure clean --runs-dir runs --keep 5 --dry-run
aisecure clean --runs-dir runs --keep 5
```

Only direct children of `--runs-dir` that contain a valid run manifest are
considered. Only files AISecure wrote are deleted, symbolic links are never
followed, and a run directory that contains anything else is left in place.

## Where to go next

- [scenario-dsl.md](scenario-dsl.md) - write your own cases.
- [sdk-controls.md](sdk-controls.md) - use the controls in your application.
- [adapters.md](adapters.md) - run a suite against your own application.
- [configuration.md](configuration.md) - run profiles, gate policies, caps.
- [jenkins.md](jenkins.md) - use the gate in a pipeline.
- [hosted-evaluation.md](hosted-evaluation.md) - the approval workflow for a
  real model run.
