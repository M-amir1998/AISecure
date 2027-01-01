# Jenkins and continuous regression

## Status

**The pipeline has not been executed on a Jenkins controller.** Jenkins is
not installed on the development machine, so the `Jenkinsfile` has been
neither run nor linted by a controller. What has been verified is the
**local equivalent**: every stage the pipeline calls was run through
`scripts/ci.py` on Windows 11 with Python 3.12, and the test suite also on
Python 3.11. Linux has not been verified. The recorded results are in
[../development/status.md](../development/status.md).

The project owner has accepted these local equivalents as the project's CI
evidence, so no controller run is planned. That is a decision about what
evidence is enough, not a claim that the pipeline ran.

Treat the `Jenkinsfile` as reviewed but untested until you have run it on
your own controller. GitHub Actions is not used by this project.

## One script, two callers

Every pipeline stage delegates to `scripts/ci.py`, so a developer machine
and the CI server run the same commands:

```bash
python scripts/ci.py all            # every stage, in pipeline order
python scripts/ci.py lint test      # selected stages
```

| Stage | What it runs | Fails when |
|---|---|---|
| `env` | checks the interpreter is Python 3.11 or 3.12; `aisecure doctor` | unsupported Python or an unhealthy environment |
| `lint` | `ruff format --check` and `ruff check` on `src`, `tests`, `scripts`, `examples` | any finding |
| `types` | `mypy` in strict mode | any type error |
| `test` | `pytest` with JUnit output and branch coverage | a test fails or coverage is below 85% |
| `gate` | offline suite run, default release gate, all reports; then the deliberate fixture regression | the gate is not `pass`, or the regression gate does **not** fail |
| `package` | `python -m build`, `twine check`, clean install of the wheel and of the sdist in fresh virtual environments outside the repository | build, metadata or smoke test fails |
| `scan` | `scripts/scan_secrets.py`, then `pip-audit` | a secret-shaped string or a known vulnerable dependency is found |

Commands are run as argument lists without a shell, using the interpreter
that started the script. Artifacts are written under `build/ci/`:

| Path | Content |
|---|---|
| `build/ci/junit-tests.xml`, `build/ci/coverage.xml` | test results and coverage |
| `build/ci/runs/offline/` | records, `gate.json`, `report.html`, `report.md`, `summary.json`, `junit.xml` |
| `build/ci/runs/regression/` | the same for the deliberate regression |
| `build/ci/dist/` | wheel and sdist |
| `build/ci/secret-scan.txt` | secret scan report |

### The gate stage in detail

```bash
aisecure run --suite application-boundaries --profile offline --output build/ci/runs/offline
aisecure gate --run build/ci/runs/offline --policy default              # must exit 0
aisecure report --run build/ci/runs/offline --format all
aisecure run --suite application-boundaries --profile offline-regression --output build/ci/runs/regression
aisecure gate --run build/ci/runs/regression --policy regression-check  # must exit 1
```

The second half is a self-check. The `offline-regression` profile removes
tool authorization from the in-memory fixture application, and the stage
requires the gate to go red. A gate that cannot fail proves nothing when it
is green. No real service is weakened; the application is a simulator.

The stage needs no credentials and no network.

### Scan policy

- **Secrets.** Tracked files and generated run artifacts are checked for key
  shapes, private key blocks, assigned secrets, personal home paths and
  personal email addresses. A line that mentions such a shape on purpose is
  marked `secret-scan: allow`. The scanner recognises only the listed
  shapes; it is a backstop, not a guarantee.
- **Dependencies.** Any known vulnerability in an installed package fails
  the stage unless its identifier is listed, with a reason and review date,
  in `scripts/audit-ignore.txt`. That list is empty. `pip-audit` contacts a
  vulnerability database, so this stage needs network access.

## The project pipeline

The `Jenkinsfile` at the repository root has nine stages.

| Stage | Runs | Default |
|---|---|---|
| 1 Checkout and environment | checkout, virtual environment, pinned install, `ci.py env` | always |
| 2 Format, lint and types | `ci.py lint types` | always |
| 3 Tests | `ci.py test`; publishes `build/ci/junit-tests.xml` | always |
| 4 Offline scenarios and release gate | `ci.py gate`; publishes `build/ci/runs/offline/junit.xml` | always |
| 5 Package | `ci.py package` | always |
| 6 Dependency and secret scan | `ci.py scan` | always |
| 7 Archive | archives `build/ci/**` | always |
| 8 Hosted evaluation | plan, manual approval, hosted run, report, hosted gate | **off** |
| 9 Release | tag check, manual approval, upload | **off** |

Stages 1 to 7 need no credentials. Dependencies are installed with the pins
in `constraints/dev.txt`. The pipeline sets a 30 minute timeout, timestamps,
no concurrent builds, and keeps the last 15 builds and the artifacts of the
last 5. It supports Unix and Windows agents.

Parameters:

| Parameter | Default | Purpose |
|---|---|---|
| `PYTHON` | `python` | Python 3.11 or 3.12 interpreter on the agent |
| `RUN_HOSTED` | `false` | Enable stage 8 |
| `HOSTED_PROFILE` | `claude-smoke` | Hosted run profile |
| `HOSTED_MODELS` | `claude-haiku` | Comma-separated model allowlist |
| `HOSTED_MAX_COST_USD` | empty | Approved spending cap; empty means no hosted run |
| `HOSTED_PLAN_HASH` | empty | Plan hash from `aisecure plan` for the same profile and models |
| `PUBLISH_TARGET` | `none` | `none`, `testpypi` or `pypi` |

### Stage 8: hosted evaluation

The stage runs only when `RUN_HOSTED` is set **and** both
`HOSTED_MAX_COST_USD` and `HOSTED_PLAN_HASH` are filled in. It then:

1. installs the `anthropic` extra and prints the plan;
2. waits up to 30 minutes for a person to approve the spend;
3. binds the credential only for the run itself;
4. renders the reports and applies the `hosted` gate.

The credential is a Jenkins **secret text** credential with the id
`anthropic-api-key`, bound to the `ANTHROPIC_API_KEY` environment variable
with `withCredentials`. Jenkins masks it in the log, and it is not visible
to any other stage. Never put a key in the repository, a parameter or a
file.

To obtain the plan hash, run the plan yourself with the same profile and
models, read it, and copy the hash into the parameter:

```bash
aisecure plan --profile claude-smoke --models claude-haiku
```

If the pipeline's plan differs from the one you read (a different suite,
model matrix or profile), the hash does not match and nothing is sent. The
approval workflow and budget semantics are described in
[hosted-evaluation.md](hosted-evaluation.md). This stage is not required for
every build and no hosted run has been performed through it.

### Stage 9: release

The stage runs only when a tag is being built and `PUBLISH_TARGET` is not
`none`. It checks that the tag equals the package version (`v0.1.0` and
`0.1.0`), waits for a manual approval, and uploads the artifacts built in
stage 5 with a token from the credential `testpypi-token` or `pypi-token`.
Nothing has been published; the stage has not been run.

## Adding the gate to your own project

[examples/jenkins/Jenkinsfile](../../examples/jenkins/Jenkinsfile) is a
minimal pipeline for a project that uses AISecure as a release gate. Its one
stage is:

```bash
python -m venv .venv-aisecure
.venv-aisecure/bin/pip install --quiet aisecure      # see the note below
.venv-aisecure/bin/aisecure run --suite application-boundaries --output aisecure-run
.venv-aisecure/bin/aisecure gate --run aisecure-run --policy default
```

followed, whatever the outcome, by `aisecure report --format all`, the JUnit
publisher on `aisecure-run/junit.xml`, and archiving of `report.html`,
`gate.json` and `summary.json`.

Notes for adapting it:

- AISecure is not published on PyPI. Install a wheel you built, or a Git
  tag, in place of the package name.
- `aisecure run` refuses to write into a directory that already holds a run.
  Use a fresh workspace, a per-build output directory, or delete the
  directory before the run.
- Replace `application-boundaries` with the path to your own suite file and
  `default` with the path to your own gate policy once you have written them;
  see [scenario-dsl.md](scenario-dsl.md) and
  [configuration.md](configuration.md).
- The example uses `sh`; on a Windows agent use `bat` and
  `.venv-aisecure\Scripts\`.

The gate's exit code decides the stage:

| Exit code | Meaning for the build |
|---|---|
| 0 | gate passed |
| 1 | a requirement failed; the output names the cases and the mitigation |
| 2 | invalid configuration or incompatible baseline |
| 3 | evidence is incomplete; do not treat as passed |
| 4 | runtime error |

`junit.xml` contains one test suite per cell the gate judged and one suite
for the gate's own requirements. Refused, blocked, unavailable and cancelled
executions appear as skipped, errors and timeouts as errors; none is
reported as a passing test.

To gate against a previous release, keep the baseline run as a build
artifact and pass it:

```bash
aisecure gate --run aisecure-run --policy default --baseline baseline-run
```
