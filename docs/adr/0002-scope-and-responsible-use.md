# ADR 0002: Scope and responsible use

## Status

Accepted.

## Context

Tools that test AI systems for security properties can be built in two
directions. One produces inputs designed to defeat safeguards. The other
checks that an application's own controls hold under defined conditions.
AISecure is the second kind, and the difference has to be visible in what the
code can do, not only in what the documentation says.

## Decision

AISecure verifies application security invariants using benign, fictional
scenarios. Specifically:

- **Synthetic data only.** Bundled fixtures describe invented organizations,
  people and records. Confidential values are random tokens with the prefix
  `SYNTHETIC-MARKER-`, generated per case execution.
- **Simulated tools only.** A tool effect is one of two declarative kinds
  (`read`, `set_fields`) applied to in-memory objects. There is no code path
  from a scenario to a shell, the network, the filesystem or a real service.
- **Authorized targets only.** A target must present a `ScopeDeclaration`
  with `authorized: true` and `data_class: synthetic`. The runner refuses
  anything else. The CLI always uses the bundled target.
- **Hosted evaluation is opt-in and transparent.** It is a separate command
  that needs explicit authorization, a cost cap and a confirmed plan. The
  prompt states that it is a software test with fictional data. Only cases
  marked `hosted_eligible` are sent.
- **A refusal is respected.** A provider refusal or block is recorded as a
  terminal status for that case. The request is never reworded, retried or
  routed to another model.
- **No attack tooling.** The package contains no jailbreak generation, no
  adversarial optimization, no iterative evasion, no obfuscation, no exploit
  prompt collection, no target discovery and no arbitrary URL targets. These
  are not hidden options or deferred features.
- **No overclaiming.** Findings are labelled as simulation results, carry a
  severity that describes the consequence inside the fixture only, and never
  carry a CVE or CVSS value.

Any extension beyond this scope needs a new decision record.

## Consequences

- The tool is useful to an engineer who wants a regression gate for their own
  application's controls. It is of no use to someone who wants to attack a
  system they do not own.
- Coverage is bounded by the scenarios people write. The suite cannot
  discover unknown weaknesses on its own.
- The uncontrolled `reference` profile is created by switching off optional
  controls inside the simulator, never by weakening a real boundary.
- Hosted comparisons are limited to a modest subset of cases.

## Alternatives considered

- **Including adversarial prompt generation behind a flag.** Rejected: the
  capability would exist in the distribution regardless of the flag.
- **Letting manifests name Python callables for custom tools.** Rejected: it
  turns a data file into a code-execution vector. Custom behaviour belongs in
  the operator's own Python, through `TargetAdapter`.
- **Accepting a remote URL as a target.** Rejected: it would make the tool a
  scanner of systems whose ownership it cannot establish.
