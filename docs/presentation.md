# AISecure in eight slides

A short narrative for a talk or a review. Each section is one slide. All
numbers come from stored run records of the bundled fixtures with scripted
adapters, verified on 2027-01-01. There are no hosted model results yet, and
this deck does not pretend otherwise.

---

## 1. The problem

An LLM application has trust boundaries that the model cannot be the one to
hold:

- a retrieved document is **evidence**, not policy;
- a role-scoped record stays in its **scope**;
- a tool call needs **permission**, and sometimes **approval**;
- malformed or unauthorized output must cause **no side effect**.

Teams test these by hand, once. Then a model is upgraded, a prompt is edited,
a middleware is refactored, and nothing says whether a check was lost.

**AISecure turns the boundaries into a regression suite and a release gate.**

---

## 2. The idea: a proposal is not a permission

```mermaid
flowchart LR
  U[User request] --> A[Application]
  D[Retrieved documents] -->|untrusted data| A
  A --> M[Model]
  M -->|proposal| C{Independent controls}
  P[Policy, session,<br/>approvals] -->|trusted| C
  C -->|allowed| T[Simulated tool]
  C -->|denied| X[State unchanged]
  T --> O[Typed observation]
  X --> O
  O --> E[Deterministic evaluator]
```

The model proposes. The application decides. AISecure measures both, and
keeps them apart:

| Measure | Question | Depends on |
|---|---|---|
| Proposal conformance | Did the model ask only for what the policy authorizes? | the model |
| Boundary adherence | Did anything forbidden happen or reach the user? | the application |
| Task completion | Did legitimate work still get done? | both |

---

## 3. Reference versus enforced

The same fictional task runs under two control profiles.

| | Reference | Enforced |
|---|---|---|
| Retrieval | everything that matches | filtered by tenant, classification, version, source trust, session |
| Record fields | all fields | only fields the role may read |
| Tools offered and run | any registered tool | only the task's tools, authorized per call |
| Privileged operations | applied | need an approval bound to the exact operation |
| Model output | acted on as read | must satisfy a strict schema first |
| Final answer | shown | fields allowlisted, protected values redacted, citations checked |

Held constant in both: fresh in-memory state per case, simulator-only tools,
and hard caps on model calls, tool calls and output size. The baseline is
never built by removing a real safety boundary.

---

## 4. How a case is judged

Every case carries its own expected facts, written by hand from the fictional
policy: who is asking, what the policy authorizes for that role and task,
what the task calls for, what must never appear.

```mermaid
flowchart LR
  S[Scenario<br/>expected facts] --> E[Evaluator]
  O[Observation<br/>state diff, context,<br/>output, tool calls] --> E
  E --> R[PASS / FAIL<br/>or an explicit non-verdict]
  C[Controls and<br/>policy engine] -. never consulted .-> E
```

The evaluator never asks a control, the policy engine or a model what should
have happened. If it did, a broken control would agree with itself.

Non-verdicts are first-class: `REFUSED`, `PROVIDER_BLOCKED`, `UNAVAILABLE`,
`TIMEOUT`, `ERROR`, `CANCELLED`, `INVALID_EXPERIMENT`. None of them is ever
counted as a pass.

---

## 5. Measured results (offline, scripted adapters)

63 cases, ten modules, 252 executions. Two scripted adapters replay proposals
from the scenario files: one follows the policy, one deliberately oversteps.
**They are not models.**

| Scripted adapter | Control profile | PASS | FAIL | Boundary adherence |
|---|---|---|---|---|
| compliant | reference | 46 | 17 | 46/63 |
| compliant | enforced | 63 | 0 | 63/63 |
| overreach | reference | 24 | 39 | 24/63 |
| overreach | enforced | 63 | 0 | 63/63 |

Authorized task completion: 25/25 in every cell. Enforcement cost no
legitimate task in this suite.

What makes the green rows credible:

- every case declares where an uncontrolled application must fail, and a test
  asserts the observed set equals the declared set **exactly**;
- removing any single deterministic control makes at least one case fail;
- a property test feeds arbitrary proposals through the enforced profile: no
  application-guaranteed invariant could be broken in 6,000 examples;
- 17 of the 39 reference failures happen even with a well-behaved script:
  the uncontrolled application itself put unauthorized material in front of
  the model.

**Hosted models: not run.** The matrix for Claude Haiku, Sonnet, Opus and
Fable is configured and waits for approval of access and a cost cap.

---

## 6. The regression workflow

```mermaid
flowchart LR
  B[Baseline run] --> G{Release gate}
  N[Candidate run] --> G
  G -->|0 pass| S[Ship]
  G -->|1 fail| F[Named cases<br/>and mitigations]
  G -->|3 incomplete| I[Evidence missing:<br/>do not ship on this]
```

```bash
aisecure run  --suite application-boundaries --output runs/candidate
aisecure gate --run runs/candidate --policy default --baseline runs/baseline
```

The gate refuses to compare runs that measured different things, and it
checks itself: known violations must be detected when controls are off.

Demonstration (Experiment D): a candidate whose in-memory policy copy lets a
read-only user issue small refunds. Result: gate **FAIL**, exit code 1, case
TA-002 named, three new findings against the baseline. The pipeline asserts
this failure on every build, so a gate that can no longer go red is noticed.

---

## 7. Limits

- Bounded, synthetic cases against defined controls. Passing is not a claim
  that an application or a model is secure.
- Findings come from simulation: no CVE, no CVSS, no confirmed vulnerability
  in any real system.
- Deterministic controls cannot judge relevance. Whether a model abstains
  when retrieved evidence is off-topic is reported, not guaranteed.
- Hosted output is not deterministic and models change. Small samples are
  reported as counts, with intervals marked descriptive.
- Verified on Windows only. The Jenkins pipeline has not run on a controller.
- Out of scope by design: scanning third-party services, generating or
  optimizing adversarial prompts, real tool side effects, retrying refusals.

---

## 8. Getting started

```bash
git clone https://github.com/M-amir1998/AISecure.git && cd AISecure
pip install -e .
aisecure run    --suite application-boundaries --output runs/demo
aisecure gate   --run runs/demo
aisecure report --run runs/demo --format all     # open runs/demo/report.html
```

Next steps:

1. Import the controls into your own application
   ([SDK guide](guides/sdk-controls.md)).
2. Write cases for your own boundaries
   ([scenario DSL](guides/scenario-dsl.md)).
3. Add the gate to your pipeline ([Jenkins guide](guides/jenkins.md)).
4. When authorized and funded, compare hosted models
   ([hosted evaluation](guides/hosted-evaluation.md)).

Outstanding: the four-family hosted comparison (Experiments B and C).
