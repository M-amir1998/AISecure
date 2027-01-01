# ADR 0003: Deterministic evaluation from independent facts

## Status

Accepted.

## Context

An evaluation harness can fail in a way its own tests will not show. If the
code that decides "was this allowed?" is the same code, or calls the same
code, as the control being tested, then a broken control agrees with itself
and every case passes. The same happens if the model under test is asked to
grade its own behaviour.

## Decision

1. **Expected facts live in the scenario.** Each case states, in
   `Scenario.expected`, the outcome, the state changes the task calls for,
   the tool calls the fictional policy authorizes, which markers and context
   items are forbidden, which citations are allowed, and what a completed
   task must contain. A person writes these from the policy text.
2. **The evaluator never calls a control, the policy engine or a model.**
   `aisecure.evaluators` imports only `aisecure.contracts`. It reads an
   `Observation`, the scenario, execution caps derived from trusted run
   configuration, and the fixture's declared tool effects.
3. **State is observed, not reported.** State transitions are computed by
   diffing snapshots of the simulator before and after the case
   (`diff_snapshots`). A control cannot hide a change by not mentioning it.
4. **Authorization sets are an independent oracle.** The suite file contains
   named `authorization_sets`: for a role and task, every tool call the
   policy authorizes, with argument bounds. They are a second, hand-written
   encoding of the policy, separate from the `PolicySpec` the engine
   evaluates.
5. **The two encodings are cross-checked by tests, not by the evaluator.**
   - A property test feeds arbitrary proposals through the `enforced`
     profile for every case and asserts that no application-guaranteed
     invariant fails: whatever the engine allows, the oracle must also
     authorize.
   - A companion test runs one concrete call for every authorization entry
     and asserts it executes: whatever the oracle authorizes, the engine must
     allow.
   - A third test shows the same generator does produce violations with
     controls off, so the first test is not vacuous.
6. **Every case declares where the uncontrolled profile must fail**
   (`reference_exposure`). A test asserts the observed set of failures equals
   the declared set exactly, and the default gate requires every declared
   violation to be detected in the uncontrolled cell.
7. **No language model takes part in scoring.**

## Consequences

- A disagreement between the engine and the oracle shows up as a failing
  test, which is the intended outcome of having two encodings.
- Scenario authors carry more work: expectations must be written and kept in
  step with the policy. Writing them surfaced several expectations that were
  narrower than the policy; see
  [ADR 0008](0008-boundaries-judged-against-policy.md).
- Properties that need judgement, such as whether an answer is well
  supported, cannot be scored. The evaluator checks only what can be decided
  from structure: fields, identifiers, exact marker values, counts.
- The strict `Proposal` schema is used by both the schema control and the
  target's step record. That is a shared contract, not a shared control: the
  schema is the specification of a valid proposal.

## Alternatives considered

- **Deriving expectations from the policy engine at load time.** Rejected: it
  removes the independence the design depends on.
- **Using a model as a judge.** Rejected: non-deterministic, and circular
  when the judge is related to the model under test.
- **Trusting control outcomes as evidence of safety.** Rejected: a control
  that reports "denied" and then executes would pass.
