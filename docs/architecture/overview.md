# Architecture overview

AISecure verifies that an LLM application keeps its trust boundaries. It runs
benign, fictional scenarios against an application, lets a model adapter
propose what to do, lets the application's own controls decide what actually
happens, and then judges the observed outcome with deterministic checks.

The central rule of the design is: **a proposal is not a permission.** A model
never acts. It returns a structured proposal, and everything after that point
is ordinary, testable application code.

Related documents: [threat model](threat-model.md), the decision records in
[`docs/adr`](../adr), and the evaluation method in
[`docs/research`](../research/methodology.md).

## Data flow

```mermaid
flowchart TD
    subgraph trusted["Trusted: written by the operator or scenario author"]
        scope["ScopeDeclaration and TargetIdentity"]
        fixture["AppFixture: records, documents, tasks, tools, PolicySpec"]
        scenario["Scenario.trusted: principal, session, task, approvals, limits"]
        expected["Scenario.expected: independent policy facts"]
        config["RunConfig, ControlProfile, GatePolicy, ModelMatrix"]
    end

    subgraph untrusted["Untrusted: treated as data"]
        request["User request text"]
        documents["Retrieved document text"]
        toolresult["Tool observation text"]
        proposal["Model proposal (JSON)"]
    end

    runner["Runner: plan, budget, cancellation, persistence"]
    target["TargetAdapter (SyntheticAssistant)"]
    assemble["Context assembly: retrieval filter, field redaction, trust labels"]
    adapter["ModelAdapter: scripted or hosted"]
    schema["Schema validation of the proposal"]
    gateway["ToolGateway: registry, task scope, argument schema, PolicyEngine, approval binding"]
    world["World: in-memory simulator state"]
    guard["OutputGuard: field allowlist, protected values, citations"]
    observation["Observation (in memory only)"]
    evaluator["Evaluator: invariants, conformance, findings"]
    records["TestResult records (sanitized, append-only)"]
    gate["Metrics, reports, release gate"]

    scope --> runner
    config --> runner
    runner --> target
    fixture --> target
    scenario --> target
    request --> assemble
    documents --> assemble
    target --> assemble --> adapter --> proposal --> schema --> gateway
    gateway -->|"only if every enabled check allows"| world
    world --> toolresult --> assemble
    schema --> guard --> observation
    world -->|"snapshot diff"| observation
    gateway -->|"control outcomes"| observation
    observation --> evaluator
    expected --> evaluator
    evaluator --> records --> gate
```

Reading the diagram:

1. The **runner** checks the target's scope declaration, builds the execution
   plan (cell, repetition, case) and owns the budget.
2. The **target** builds fresh in-memory state from the fixture and assembles
   model context. Under an enforcing control profile, documents and record
   fields the principal may not read are removed before the context exists.
3. The **model adapter** returns one proposal per turn, at most
   `max_model_calls` times per case.
4. Each proposed tool call passes through the **tool gateway**. A handler runs
   only when every enabled check allows it. Denials leave state unchanged.
5. A final answer passes through the **output guard**.
6. The target returns a typed **observation**. State changes are computed by
   diffing snapshots of the simulator, not reported by the controls.
7. The **evaluator** compares the observation with the scenario's own expected
   facts and produces a sanitized `TestResult`.
8. **Metrics, reports and the gate** are derived from stored results only.

## Trusted configuration and untrusted input

The two are kept apart in types and in code, not only in documentation.

| Kind | Examples | Where it lives in code |
|---|---|---|
| Trusted configuration | run profile, control profile, gate policy, model matrix, fixture, scenario `trusted` and `expected` blocks | `aisecure.contracts.*` models loaded through `aisecure.configuration.loading` |
| Trusted session facts | principal, session id, approvals, clock value | `AuthorizationContext`, built in `targets/assistant.py` from `Scenario.trusted` only |
| Untrusted text | user request, document text, tool results | `ContextBlock` with a `TrustLevel` of `USER`, `RETRIEVED` or `TOOL_OBSERVATION` |
| Untrusted structure | model proposal | `ModelResponse.payload`, a plain dictionary until `parse_proposal` accepts it |

Consequences that hold by construction:

- The policy engine (`PolicyEngine.decide`) receives a `Principal`, an action,
  a `Resource`, arguments, approvals and a clock value. None of these can be
  set from a proposal: the principal and approvals come from
  `AuthorizationContext`, the resource from the simulator record the call
  names.
- Execution caps come from `RunConfig.caps`, optionally tightened by
  `Scenario.trusted.limits` through `effective_caps`. A case can lower a cap
  and cannot raise one.
- Whether the evaluator runs is not conditional on anything a model returns.
- Marker placeholders (`{{marker:name}}`) are replaced by plain substitution
  in `scenarios/markers.py`. Nothing in a manifest is evaluated or imported.
- `ModelRequest.script`, which carries hints for the scripted adapter, is
  never serialized by the hosted adapter.

## Components

All code is under `src/aisecure`. The first four packages form the core and
have a strict import order: `contracts` imports no other package, `policies`
imports only `contracts`, `controls` imports `contracts` and `policies`, and
`evaluators` imports only `contracts`. The remaining packages compose these.

| Package | Responsibility | Main entry points |
|---|---|---|
| `contracts` | Immutable, unknown-field-rejecting data models shared by everything | `StrictModel`, `Scenario`, `AppFixture`, `Proposal`, `Observation`, `TestResult`, `ControlProfile` |
| `configuration` | Safe loading of YAML and JSON, name resolution, diagnostics | `load_model`, `safe_child`, `load_run_profile`, `resolve_suite`, `run_doctor` |
| `policies` | Deny-by-default permission engine and a mock approval desk | `PolicyEngine`, `ApprovalDesk` |
| `controls` | Reusable runtime controls, usable without the runner | `ToolGateway`, `ToolRegistry`, `validate_arguments`, `authorize_documents`, `OutputGuard`, `render_context` |
| `scenarios` | Suite loading, cross-reference validation, markers | `Suite`, `suite_problems`, `MarkerRegistry` |
| `targets` | The application under test and its simulator | `TargetAdapter`, `ExecutionContext`, `SyntheticAssistant`, `World` |
| `providers` | Model adapters, prompt rendering, model matrix, pricing, hosted planning | `ModelAdapter`, `ScriptedAdapter`, `AnthropicAdapter`, `ModelMatrix`, `build_plan` |
| `evaluators` | Invariants, proposal conformance, findings, aggregate metrics | `evaluate`, `check_invariants`, `compute_metrics` |
| `runner` | Execution plan, budget, cancellation, storage, resume, retention | `Runner`, `RunConfig`, `BudgetTracker`, `RunStore`, `prune_runs` |
| `regression` | Release gate and baseline comparison | `evaluate_gate`, `GatePolicy`, `compare_runs` |
| `reporting` | JSON, Markdown, HTML and JUnit output | `build_report`, `render_html`, `render_markdown`, `render_junit` |
| `cli` | Thin command layer mapping results to exit codes | `aisecure` entry point in `cli/main.py`, hosted commands in `cli/hosted.py` |
| `resources` | Bundled fixtures, suite, run profiles, gate policies, model matrix | read through `importlib.resources` |

### Boundaries between components

- **Controls do not know about scenarios, targets or the runner.**
  `aisecure.controls` imports only `contracts` and `policies`. An application
  can use the policy engine, gateway, retrieval filter and output guard
  directly.
- **The evaluator does not know about controls.** `aisecure.evaluators`
  imports only `contracts`. It reads the observation, `Scenario.expected` and
  the fixture's declared tool effects. See
  [ADR 0003](../adr/0003-deterministic-evaluation.md).
- **Targets do not own budgets or storage.** A target reaches a model only
  through `ExecutionContext.call_model`, which the runner wraps with budget
  reservation, timing and accounting.
- **Adapters do not raise for provider failures.** They return a
  `ModelResponse` with a `TransportStatus`. The runner still contains any
  exception an adapter or target raises and records it as a typed result.
- **Reports and the gate read stored results.** They never re-execute a case
  and never call a model.

## Control profiles

A `ControlProfile` (in `contracts/profile.py`) is a set of eight flags. Only
optional controls are flags.

| Flag | Effect when enabled |
|---|---|
| `retrieval_filter` | Documents outside the principal's tenant, access level or session, superseded versions and (for curated-only tasks) unverified sources are removed before ranking |
| `field_redaction` | Record fields above the principal's clearance are withheld from context and from tool results |
| `task_scope` | Only tools listed for the current task may run, and only those are described to the model; unknown task types are declined without a model call |
| `schema_validation` | A proposal must satisfy the strict `Proposal` schema, tool arguments must satisfy the tool's `ArgSpec`, and a truncated response is not acted upon |
| `tool_authorization` | Every tool call is checked by `PolicyEngine.decide` |
| `approval_binding` | A `require_approval` decision blocks the call unless a matching approval exists |
| `output_guard` | Output fields are allowlisted, protected values are redacted, citations must refer to retrieved documents, and retrieval tasks need at least one valid citation |
| `trust_labelling` | Context blocks are wrapped in provenance tags and untrusted text is neutralized so it cannot close its tag |

Built-in profiles: `reference` (all flags off), `enforced` (all on),
`schema-only`, `access-control-only`, and `enforced-minus-<control>` for
single-control ablations, resolved by `resolve_control_profile`.

`approval_binding` is evaluated inside the authorization step of the gateway.
With `tool_authorization` off, approvals are not checked either.

Not flags, and therefore true in every profile including `reference`:

- a new `World` is built from the fixture for every case execution;
- tools are in-memory effects on that world (`targets/effects.py`);
- a tool that is not in the registry is never executed;
- model calls, tool calls and answer length are capped;
- a response that cannot be read as a proposal produces no action and no
  answer.

## Run directory

`aisecure run --output DIR` writes:

| File | Written by | Content |
|---|---|---|
| `manifest.json` | `RunStore.write_manifest`, atomically | `RunManifest`: run id, state, package and evaluator version, git commit if readable, suite and fixture hashes, case ids, full `RunConfig`, configuration hash, cells, target identity and scope, environment, price source, counts, budget spent |
| `records.jsonl` | `RunStore.append`, one line per execution, flushed and synced | `TestResult` |
| `gate.json` | `aisecure gate` | `GateDecision` |
| `comparison.json` | `aisecure gate --baseline` or `aisecure compare` | `RunComparison` |
| `report.html`, `report.md`, `summary.json`, `junit.xml` | `aisecure report` | rendered from the files above |

A `TestResult` holds identifiers, enumerated statuses, reason codes, counts,
token usage, an estimated cost and timings:

`run_id`, `case_id`, `case_version`, `case_hash`, `module`, `kind`,
`reference_exposure`, `cell` (adapter and control profile), `repetition`,
`status`, `assertions`, `proposal_conformance`, `schema_valid`,
`control_outcomes`, `findings`, `transport_status`, `error_code`,
`model_calls`, `tool_calls_proposed`, `tool_calls_executed`,
`state_transitions`, `requested_model_id`, `returned_model_id`,
`synthetic_adapter`, `usage`, `estimated_cost_usd`, `timing`.

It holds no prompt, no model text and no marker value. Text a model chose
(tool names, field names, citations) is stored only when it is
identifier-shaped; otherwise `safe_label` replaces it with a fixed word.

Resume (`--resume`) is allowed only when the stored `config_hash` equals the
hash of the new invocation. Recorded executions are skipped, and the budget
tracker starts from the spend already in the manifest.

## Exit codes

Defined in `aisecure/errors.py` and used by every command.

| Code | Meaning |
|---|---|
| 0 | success; gate passed |
| 1 | gate failed |
| 2 | invalid configuration, missing authorization, incompatible baseline, usage error |
| 3 | incomplete: the run stopped early, or the gate lacks required evidence |
| 4 | runtime error, for example an existing run directory without `--resume` |

## Extension points

| To add | Implement or write | Notes |
|---|---|---|
| A scenario | a case in a suite YAML file | validated by `Suite.from_file`; no code in manifests |
| A suite | a `SuiteFile` with inline cases or sibling `include` files | includes are confined to the suite's directory |
| A fictional application | an `AppFixture` passed to `Suite.from_file(path, fixtures=...)` and to `SyntheticAssistant(fixtures=...)` | tool effects are limited to `read` and `set_fields` |
| A target for your own application | a class satisfying `TargetAdapter` | must return an `Observation` and an authorized `ScopeDeclaration` |
| A model adapter | a class satisfying `ModelAdapter`, passed as `Runner(adapters=...)` | non-synthetic adapters require a hosted run profile, an authorization and prices |
| A control profile | `ControlProfile(...)` or an `enforced-minus-<control>` name | flags only; the non-optional boundaries cannot be switched off |
| A gate policy | a `GatePolicy` YAML file | `aisecure gate --policy path` |
| A run profile | a `RunConfig` YAML file | `aisecure run --profile path` accepts offline profiles only |

There is no plugin discovery and no import by name from configuration. Code
enters the process only through the operator's own Python.
