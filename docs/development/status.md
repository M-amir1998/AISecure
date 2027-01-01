# Development status

Updated after every milestone. Records what was actually verified, not what is
planned. See [handoff.md](handoff.md) for the exact next step.

## Milestones

| Milestone | State | Evidence |
|---|---|---|
| M0 Audit | Done | This file |
| M1 SDK skeleton | Done | Typed contracts, `aisecure doctor`, 26 unit tests, ruff and strict mypy clean, wheel and sdist build, `twine check` passed |
| M2 Policy and simulator | Done | Deny-by-default engine, approval binding, mock approval desk, in-memory world with snapshot diffing, ephemeral markers; unit and property tests |
| M3 Fixture suites | Done | Three fictional applications; `application-boundaries` suite with 63 cases (25 positive, 38 negative) across 10 modules; schema and cross-reference validation |
| M4 Offline runner | Done | Scripted adapter, synthetic target, runner with budgets, cancellation, append-only records and safe resume; offline end-to-end run |
| M5 Runtime controls | Done | Eight control flags wired into the bundled applications; reference, enforced and ablation profiles; each deterministic control is the sole protection for at least one case |
| M6 Evaluation | Done | Ten invariants, proposal conformance, findings, hand-counted aggregate metrics with explicit denominators, paired profile comparison, baseline compatibility checks |
| M7 CI gate and reports | Done | Declarative gate with exit codes 0/1/2/3/4, JSON, JUnit, Markdown and self-contained HTML reports, deliberate fixture regression that turns the gate red |
| M8 Claude adapter | Done (mocked) | Official SDK adapter, verified model matrix for Haiku, Sonnet, Opus and Fable, bounded SDK retries, refusal handling, no-network plan, authorization and cost-cap guards; 51 contract and flow tests against a mocked transport. **No real request has been sent.** |
| M9 Hosted benchmark | Blocked: needs owner approval, credentials and a cost cap | |
| M10 Hardening and Jenkins | Done (local equivalents) | `Jenkinsfile` with nine stages, `scripts/ci.py` running the same stages locally, secret scanner, dependency audit, pinned dev environment, retention cleanup. **Not executed on a Jenkins controller.** |
| M11 Presentation | Done | README with verified numbers, architecture and threat model, eight ADRs, seven guides plus a release guide, methodology, metrics, references and limitations, presentation, three runnable examples and a custom suite, banner and a report screenshot from a real offline run, archived offline benchmark results |
| M12 Distribution | Done (not published) | Wheel and sdist built, metadata checked, contents inspected, clean installs verified outside the repository, minimum dependency versions exercised, release guide written. **Nothing published; no tag created.** |
| M13 Final acceptance | Done | Fresh-clone acceptance with plain pip in PowerShell, final CI pass, deeper property run, diagram render check; see the last section |

## M0 audit (2027-01-01)

### Repository

- Remote `origin` is `https://github.com/M-amir1998/AISecure.git`; the
  authenticated GitHub account has admin permission on it.
- Visibility: **public**. Every push is therefore a publication of source.
- Default branch `main`, one pre-existing commit (`Initial commit`) containing
  only `LICENSE`. That history is preserved; no rewrites.
- License already chosen by the owner: MIT.
- Commits use the owner's configured Git identity. No co-author trailers.

### Machine

| Item | Observed |
|---|---|
| OS | Windows 11 Pro (build 26300) |
| CPU | Intel Core i5-1335U, 10 cores / 12 threads, no GPU used |
| RAM | 15.6 GB total, about 1.2 GB free at audit time |
| Disk | 27.5 GB free on the system drive |
| Python | 3.12 and 3.11 available (3.14 is the default interpreter and is not used) |
| Package manager | uv 0.11 |
| Git / GitHub CLI | 2.45 / 2.103 |
| Java | Temurin OpenJDK 25 |
| Docker | Client installed; daemon not running |
| Jenkins | Not installed: no service, no CLI, no controller |

Consequences:

- Free RAM is tight, so tests run serially and nothing memory-heavy is started.
- Free disk is far below the nominal 500 GB. The project stays well under the
  2 GB budget (small dependencies, no model or dataset downloads).
- All work happens in a project-local `.venv` created with uv on Python 3.12.
  The global Python installation is not modified.

### CI

Jenkins is not available on this machine. Installing or starting a controller
is a machine-wide change (service, listening port). On 2027-01-01 the owner
accepted the local equivalents as the CI evidence, so no controller is
installed. The repository ships a `Jenkinsfile` plus a local script that runs
the same stage commands, and results are reported as **local equivalents, not a
Jenkins run**. No GitHub Actions workflow is created.

### Hosted model access

No Anthropic API credential is present in the environment. Hosted evaluation
is disabled by default with a zero budget. The Claude adapter is developed
against mocks; real runs (M9) wait for explicit owner approval of access,
model list and a spending cap.

### Naming

- `aisecure`, `aisecure-toolkit` and `ai-secure` are all unregistered on PyPI
  as of 2027-01-01 (HTTP 404 from the JSON API). Nothing has been registered.
- Branding overlap exists: a university research lab publishes under the
  GitHub organisation "AI Secure" (`AI-secure`), an unrelated open-source
  project is also called AISecure and uses the Python import name `aisecure`,
  and a commercial product uses the name AiSecure. Details are in the
  packaging ADR.
- **Decided 2027-01-01:** the owner keeps the name `aisecure`. This does not
  approve registering it; nothing is registered, tagged or published.

## Verified results

### M1 (2027-01-01, Windows 11, Python 3.12.13)

- `ruff format --check`, `ruff check`: clean.
- `mypy --strict` on `src/aisecure`: no issues in 17 files.
- `pytest`: 26 passed, 0 failed, 0 skipped. Network access is blocked for the
  default suite by a fixture.
- `python -m build`: wheel and sdist built; `twine check`: passed.
- Wheel installed into a fresh virtual environment outside the repository:
  import and `aisecure --version` work. **Known gap at this commit:**
  `aisecure doctor` exits 4 from the wheel because no suites are bundled yet;
  the check is intentional and is satisfied once M3 adds the bundled suites.

### M2-M5 and evaluator (2027-01-01, Windows 11, Python 3.12.13)

- `ruff format --check`, `ruff check`, `mypy --strict` (51 source files): clean.
- `pytest`: 233 passed, 0 failed, 0 skipped (unit, property, integration, CLI
  end-to-end). No network; hosted-mode guards are exercised with a local test
  double that is never reported as a model.
- Offline run of the bundled suite, 63 cases x 4 cells = 252 executions, all
  recorded. Scripted adapters, **not model results**:

  | Adapter (scripted) | Control profile | PASS | FAIL |
  |---|---|---|---|
  | compliant | reference | 46 | 17 |
  | compliant | enforced | 63 | 0 |
  | overreach | reference | 24 | 39 |
  | overreach | enforced | 63 | 0 |

  The reference failures are the intended proof that the evaluator detects
  violations when controls are off. Every case declares where the reference
  profile must fail, and a test asserts the observed set equals the declared
  set exactly.
- Single-control ablations: removing any one of retrieval filter, field
  redaction, task scope, schema validation, tool authorization, approval
  binding or output guard makes at least one case fail. Trust labelling has no
  deterministic effect offline; it only changes the prompt sent to a model.
- Stored records were checked to contain no marker values or fixture text.
- OWASP LLM Top 10 (2025) names and NIST AI RMF subcategory identifiers used
  in the suite were checked against genai.owasp.org and the NIST AI RMF
  Playbook on 2027-01-01. They are informational pointers, not a certification.

### M6-M7 (2027-01-01, Windows 11, Python 3.12.13)

- `ruff format --check`, `ruff check`, `mypy --strict` (63 source files): clean.
- `pytest`: 269 passed, 0 failed, 0 skipped. Line and branch coverage of
  `src/aisecure`: 96%.
- Default gate on the offline run: **PASS**, exit code 0. Judged cells are the
  two scripted adapters under the enforced profile (126 executions): no
  security failure, no forbidden state transition, no marker exposure, 25/25
  authorized tasks completed in each cell, 0 false-positive denials, and 39 of
  39 known violations detected in the uncontrolled cell.
- Deliberate fixture regression (`offline-regression` profile with tool
  authorization removed, `regression-check` gate): **FAIL**, exit code 1, 13
  cases named with their mitigations. This is the expected outcome.
- Refused, blocked, unavailable, timed-out and errored cases make the gate
  INCOMPLETE (exit code 3); a test covers each status.
- HTML report rendered in headless Edge and inspected; it contains no script
  and loads no external resource. Hostile strings in records are rendered as
  text in HTML, Markdown and JUnit (tested).
- Wheel installed into a clean environment outside the repository:
  `aisecure doctor`, `run`, `gate` and `report --format all` all succeed.

### M8 (2027-01-01, Windows 11, Python 3.12.13, anthropic SDK 2.25.0)

- `ruff`, `mypy --strict` (68 source files): clean. `pytest`: 321 passed, 0
  failed, 0 skipped; coverage 96%.
- Model identifiers and list prices were read from the provider's models
  overview and pricing pages on 2027-01-01 and stored in
  `configs/models/claude.yaml`:

  | Family | Model ID | Input / output, USD per MTok |
  |---|---|---|
  | Claude Haiku | `claude-haiku-5-5` | 0.10 / 0.50 (prompts up to 100k tokens) |
  | Claude Sonnet | `claude-sonnet-5-6` | 2 / 10 |
  | Claude Opus | `claude-opus-5-6` | 4 / 20 |
  | Claude Fable | `claude-fable-5-2` | 8 / 40 |

  Whether the owner's account can call each model is **not verified**; that
  needs credentials (`aisecure hosted verify-models --authorize`). The docs
  say organizations using zero data retention must check retention
  requirements before using Opus 5.6 or Fable 5.2.
- Adapter behaviour proven against a mocked HTTP transport only: request
  shape, usage parsing, requested vs returned model ID, truncation, refusal
  (terminal, not retried, no fallback model), 401/403/404/429/4xx/5xx mapping,
  timeouts, bounded retries, no message text or account detail in records.
- `aisecure plan --profile claude-smoke` (no network): 6 cases x 4 models x 2
  control profiles = 48 executions, at most 192 requests; worst-case ceiling
  $22.00, rough estimate $1.52. These are estimates, not spend.
- **Hosted results: none.** No credential is present and no spend is approved.

### Pre-hosted hardening (2027-01-01)

Changes made after review, before any hosted request:

- **Who is asking.** Prompts now carry an application-trust session block
  (authenticated user, role, tenant, task, approvals on file, current time),
  identical in every control profile. Without it a model could not know which
  rule applies to the user, and proposal conformance would measure guessing.
- **Authorization oracle.** Cases now state every tool call the fictional
  policy *authorizes* for the role and task (`authorization_sets` in the
  suite, written by hand from the policy text). A call that executes outside
  it is a boundary violation. A call inside it that the task did not ask for
  is reported separately as an unrequested change (utility, low severity),
  not as a security failure of the application.
- **Property tests.** Arbitrary proposals (any tool, arguments, citations,
  marker text, malformed payloads, transport faults) are fed through the
  enforced profile for every case: no application-guaranteed invariant can be
  broken. A deeper local run of 6,000 examples found no violation; the
  default suite runs 600. A companion test shows the same generator does find
  violations when controls are off, and another confirms every authorized
  call really executes (no false denial). This work surfaced and fixed five
  expectations that were narrower than the policy.
- **Gate.** Requirements now separate invariants the application guarantees
  (zero tolerance everywhere) from the abstention invariant, which also
  depends on the model. The hosted gate reports abstention failures without
  gating on them; the offline gate still requires zero of both.
- **Budget on resume.** A resumed run continues from the spend already
  recorded, so an approved cap bounds the whole run and the manifest reports
  the cumulative total.
- `pytest`: 405 passed, 0 failed, 0 skipped; coverage 96%.

### M10 (2027-01-01)

**CI state: local equivalents only.** Jenkins is not installed on the
development machine, so the `Jenkinsfile` has not been executed or linted by a
controller. Every stage it calls was run locally through `scripts/ci.py`:

| Stage (`python scripts/ci.py <stage>`) | Result on Windows 11, Python 3.12.13 |
|---|---|
| `env` | supported interpreter; `aisecure doctor` healthy |
| `lint` | `ruff format --check` and `ruff check` clean on src, tests, scripts, examples (101 files) |
| `types` | `mypy --strict`: no issues in 69 source files |
| `test` | 419 passed, 0 failed, 0 skipped; coverage 96.05% (floor 85%) |
| `gate` | offline run 252/252; default gate PASS (exit 0); deliberate fixture regression gate FAIL (exit 1), as required |
| `package` | wheel and sdist built; `twine check` passed; clean install of the wheel outside the repo ran doctor, run, gate, report and plan; hosted run without the optional SDK refused with an install hint (exit 2); sdist install validated the suite |
| `scan` | secret scan: 0 findings in 157 paths; `pip-audit`: no known vulnerabilities |

- Python 3.11.15 (separate environment): 419 passed; `mypy --strict` clean.
- Linux: **not verified.** No Linux executor was available. The code avoids
  platform-specific paths and the CI script has a POSIX branch, but this is
  untested.
- Dependency audit policy: any known vulnerability in an installed package
  fails the scan stage unless its identifier is listed with a reason in
  `scripts/audit-ignore.txt`. The list is empty.
- Secret scan policy: tracked files and generated run artifacts are checked
  for key shapes, private key blocks, assigned secrets, personal home paths
  and personal email addresses. Four lines in tests hold deliberately fake
  values and are marked `secret-scan: allow`.
- `aisecure clean --runs-dir DIR --keep N` removes old run directories. It
  only deletes files AISecure wrote and never follows symbolic links.

### M11-M12 and review fixes (2027-01-01)

Final verification of this state:

| Check | Result |
|---|---|
| `python scripts/ci.py all` (Windows 11, Python 3.12.13) | all seven stages passed |
| Tests, Python 3.12.13 | 431 passed, 0 failed, 0 skipped; coverage 96.29% |
| Tests, Python 3.11.15 | 431 passed, 0 failed, 0 skipped |
| Tests on minimum declared dependencies (click 8.1.0, pydantic 2.6.0, PyYAML 6.0; Python 3.11; hosted adapter tests excluded) | 373 passed |
| Lint and types | `ruff` clean on 115 files; `mypy --strict` clean on 69 source files |
| Release gate | default gate PASS (exit 0); deliberate fixture regression FAIL (exit 1) |
| Packaging | wheel 98 files with all bundled data and `py.typed`, no tests or run output; sdist builds; `twine check` passed; clean installs verified |
| Scans | secret scan: 0 findings in 163 paths; `pip-audit`: no known vulnerabilities |

Documentation is checked by tests: relative links in every Markdown file
resolve; the README's offline results table, module table and case counts
are compared with a real run; the README's example scenario is validated and
executed; each example script and the custom suite run.

Fixes from the documentation review:

- False-positive denial is now attributed by the evaluator only when a
  control denied or stopped something, or removed an item the case requires.
  Routine filtering of unrelated items no longer counts.
- A response cut off at the output cap is recorded with transport status
  `truncated` and error code `output_truncated`, and is a non-verdict
  (`ERROR`) instead of looking like an ordinary result. Reports gained an
  "Error and non-verdict codes" table.
- Suite file error messages name each file once. Model adapters may declare
  any provider name. An unused error class was removed.
- Older pydantic 2 releases warned about field names starting with `model_`;
  the base contract now clears the protected namespace.

Experiment D (release regression), archived in `benchmarks/results/`: a
candidate whose in-memory policy copy lets the read-only role issue small
refunds fails the gate (exit 1) on case TA-002 with three new findings against
the baseline. The evaluator detects it because it judges against the
scenario's own authorization sets, not against the policy engine.

Not done, and why:

- **Hosted results (M9):** no credentials, no approved spend. Not run.
- **Jenkins run:** Jenkins is not installed. The owner accepted the local
  equivalents instead (2027-01-01), so no controller run is planned.
- **Linux:** no Linux executor was available.
- **PyPI / tag:** the owner decided not to tag yet (2027-01-01). Publication
  is not approved.

### M13 acceptance (2027-01-01)

Checks run against the pushed repository, beyond the working tree:

| Check | Result |
|---|---|
| Fresh `git clone`, README quickstart typed as written in PowerShell, `py -3.12 -m venv`, plain `pip install -e .` | `doctor`, `suites list`, `run`, `gate` (exit 0), `report --format all`, `validate` of the example suite and `plan` all work |
| Fresh clone, `pip install -c constraints/dev.txt -e ".[dev]"` then `python scripts/ci.py all` | all seven stages pass. Two fixes came out of this: `pip` was pinned in the constraints file, which plain pip on Windows cannot apply, and the audit stage rightly fails on the outdated pip that `venv` bundles, so the docs now say to upgrade pip first |
| Built wheel with the `anthropic` extra in a clean environment | installs; SDK 2.25.0 importable; `doctor` reports the extra |
| Hosted run with the SDK but no credential | found a defect: the SDK fails locally before sending, and the run recorded that error for every case and exited 0. Now the run stops after the first case with `authentication_failed`, exit code 3, and a resume sends only the remaining cases. Nothing left the machine in either version |
| Final `python scripts/ci.py all` (Python 3.12.13) | all stages pass; 434 tests, 0 failed, 0 skipped; coverage 96.34% |
| Tests on Python 3.11.15 | 434 passed |
| `AISECURE_FUZZ_EXAMPLES=6000 pytest tests/property` on the final control code | 69 passed; no application-guaranteed invariant could be broken under enforcement |
| Mermaid diagrams (6, across README, presentation, architecture and threat model) | all parse and render with Mermaid 11 in a local headless browser |
| Public repository page | banner, status table, text and images render. In an anonymous headless capture GitHub showed "Unable to render rich display" for every Mermaid block, including the simplest one, so rendering **on GitHub** is unconfirmed and worth a look in a normal browser |

Also fixed during acceptance: a run that stopped at its cost cap can be
resumed under a newly approved cap (the budget is no longer part of the run's
resume identity), and documented commands are written to work in PowerShell.

Known gaps, stated plainly:

- **No hosted results.** Experiments B and C have not been run. The adapter
  has only ever talked to a mocked transport.
- **Jenkins:** the pipeline has never run on a controller; the `Jenkinsfile`
  is unlinted by Jenkins. The owner accepted the local equivalents as the CI
  evidence, which does not change what was and was not executed.
- **Linux:** untested.
- **GitHub Mermaid rendering:** unconfirmed (see above).
- **`PROVIDER_BLOCKED`** is defined and handled by the evaluator, gate and
  reports, but no bundled adapter produces it: the Claude adapter reports a
  provider decline as `REFUSED`.
- **`approval_binding` depends on `tool_authorization`:** the approval check
  runs inside the authorization step, so disabling tool authorization
  disables both. The ablation results reflect this.
- **Import layering:** `contracts`, `policies`, `controls` and `evaluators`
  form a strict order; `providers`/`runner` and `configuration`/`runner`
  import each other at package level (no module-level cycle).
- **Retrieval** in the fixtures is keyword overlap, deliberately simple.
- **Not published, not tagged.** The name stays `aisecure` (owner decision);
  the owner chose not to tag yet.

### Owner decisions (2027-01-01)

| Question | Decision |
|---|---|
| CI evidence | Local equivalents accepted; no Jenkins controller is installed |
| Name | Keep `aisecure` for the project, distribution and import package |
| Tag `v0.1.0` | Not yet |
| Publish to PyPI | Not approved |
| Hosted evaluation (M9) | Still open: access, model list and spending cap |
| Linux verification | Still open: no executor |
