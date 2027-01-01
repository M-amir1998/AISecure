# ADR 0004: Separation of controls, targets, runner and evaluator

## Status

Accepted.

## Context

Two audiences use this code. Some want a test runner for their release
pipeline. Others want the runtime controls themselves, inside their own
application, with no interest in scenarios. A design that couples the two
forces the second group to import a test framework into production code and
makes the controls hard to reason about in isolation.

## Decision

- **Controls are a library.** `aisecure.policies` and `aisecure.controls`
  depend only on `aisecure.contracts` (and controls on policies). They take
  explicit arguments: a `PolicyEngine`, a `ToolRegistry`, a handler callable,
  a resource resolver, an `AuthorizationContext`. They hold no global state
  and know nothing about scenarios, suites or runs.
- **Which controls run is a value, not a code path scattered through the
  application.** A `ControlProfile` carries eight flags. The bundled target
  reads the flags at each decision point. The uncontrolled baseline and every
  ablation are the same application with a different profile.
- **A target is an adapter.** `TargetAdapter.execute(case, context)` returns
  an `Observation`. The bundled `SyntheticAssistant` is one implementation.
- **The runner owns what is not the application's business.** Budget
  reservation and accounting, cancellation, persistence, resume and the
  execution plan live in `aisecure.runner`. A target reaches a model only
  through `ExecutionContext.call_model`, a single choke point the runner
  controls.
- **The evaluator is a pure function** of the case, the observation, the
  caps and the declared tool effects.
- **Boundaries that must always hold are not flags.** Fresh state per case,
  in-memory tools, the tool registry, execution caps and the refusal to act
  on an unreadable response are unconditional.
- **Dependencies are injected.** Clocks, the performance counter, the
  cancellation callback, model adapters and prices are constructor
  arguments, so tests use fakes instead of sleeping or patching.

## Consequences

- The controls can be imported and used without the runner.
- Ablation studies need no special code: `enforced-minus-<control>` is
  resolved to a profile with one flag off.
- The gateway runs checks in a fixed order (registry, task scope, argument
  schema, authorization with approval binding, handler, field filtering of
  read results). Approval binding is part of the authorization step, so it
  has no effect when authorization is off.
- Because a target can be arbitrary operator code, the runner contains its
  exceptions and records them as `ERROR` results with a class name only.
- The bundled target is deliberately simple: keyword retrieval, a bounded
  single-conversation loop and three small fixtures.

## Alternatives considered

- **One class per fictional application with controls inlined.** Rejected:
  the reference and enforced variants would drift apart, and the controls
  would not be reusable.
- **Letting the target manage its own budget.** Rejected: a target could
  then exceed an approved cap, and every target would reimplement accounting.
- **A plugin registry for controls.** Rejected as unnecessary: controls are
  plain classes and functions that an application composes directly.
