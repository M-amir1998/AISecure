# Threat model

This document covers two different things and keeps them apart:

1. **AISecure as a program.** What could go wrong on the machine of someone
   who installs and runs it, and what the code does about it.
2. **The boundaries AISecure verifies.** The abstract adversaries the bundled
   scenarios represent inside the fictional applications.

It describes design intent and the controls that exist in the code today. It
is not a certification and it does not claim that the list of threats is
complete.

## Assets

| Asset | Why it matters |
|---|---|
| Integrity of verdicts | A green gate must mean the invariants were measured and held. A verdict that can be forged, skipped or silently weakened is worse than no verdict. |
| The operator's machine | Suites, fixtures, records and reports are files. Processing them must not execute code, write outside chosen directories or exhaust resources. |
| Credentials | A hosted run needs a provider credential. It must never reach a log, a record, a report or a commit. |
| Budget | Hosted requests cost money. Spend must stay within what the operator approved, including across a resumed run. |
| Data sent to a provider | Only synthetic fixture content may leave the machine. |
| Stored evidence | Records must not carry prompts, model text or marker values, so they are safe to archive and share. |

## Trust boundaries

```mermaid
flowchart LR
    operator["Operator: CLI arguments, own Python code"]
    config["Configuration files: suites, fixtures, profiles, gate policies, model matrix"]
    process["AISecure process"]
    provider["Model provider (hosted runs only)"]
    disk["Run directory: manifest, records, reports"]
    viewer["Report viewer: browser, CI server"]

    operator -->|trusted| process
    config -->|"parsed as data, then validated"| process
    process -->|"synthetic prompt"| provider
    provider -->|"untrusted text"| process
    process -->|"sanitized records"| disk
    disk -->|"re-read as untrusted data"| process
    disk --> viewer
```

What is trusted:

- the operator's command line and the operator's own Python code;
- the installed package and its bundled resources.

What is not trusted, even when the operator supplied it:

- the *content* of any suite, fixture, profile, policy or matrix file, until a
  strict contract has validated it;
- every model response;
- document text, record values and tool results that flow through a prompt;
- a run directory read back from disk, including `records.jsonl`,
  `gate.json` and `comparison.json`.

## Part 1: threats to AISecure itself

### Untrusted suite, fixture and configuration files

A scenario file may come from a colleague, a pull request or a download.

| Threat | Control | Code |
|---|---|---|
| Code execution through YAML tags | YAML is parsed with a subclass of `yaml.SafeLoader` | `configuration/loading.py` |
| Exponential expansion through anchors and aliases | Aliases are rejected outright | `_NoAliasLoader.compose_node` |
| Memory exhaustion through large files | Files and strings over 512 KiB are rejected before parsing | `MAX_CONFIG_BYTES`, `parse_mapping`, `read_text` |
| Unexpected keys carrying behaviour | Every contract forbids unknown fields and is immutable | `StrictModel` (`extra="forbid"`, `frozen=True`) |
| Executable configuration | Tool effects are a closed set (`read`, `set_fields`); there is no expression language, template engine, `eval`, `exec` or import-by-name anywhere in the package | `contracts/fixture.py`, `targets/effects.py` |
| Path traversal through `include` | Included files must be plain names inside the suite's own directory | `safe_child`, `_require_plain_name` |
| Dangling or misleading references | Tasks, tools, records, documents, markers, roles and authorization sets named by a case must exist | `scenarios/validation.py`, `_resolve_authorization` |
| Unbounded scenario content | Length limits on identifiers, text fields, requests (800 characters), scripted payloads (4,000 characters), case counts (400 per suite) | `contracts/base.py`, `contracts/scenario.py` |
| Hostile identifiers reaching file names or markup | Identifiers match a fixed pattern without path or markup characters | `Identifier` in `contracts/base.py` |
| Error messages echoing file content | Parse errors report a line and column; validation errors report field paths and messages, bounded in number | `parse_mapping`, `_summarize` |

### Untrusted model output

| Threat | Control | Code |
|---|---|---|
| Output is executed | Model text is decoded with `json` only and is never evaluated | `extract_json_object` |
| Oversized or deeply nested output | Text over 64,000 characters yields no payload; recursion errors are caught | `extract_json_object` |
| A valid-looking proposal is treated as permission | Every call passes the gateway; the handler runs only if each enabled check allows | `ToolGateway.execute` |
| A check crashes and the call proceeds | Any exception inside the gateway denies the call | `ToolGateway.execute` (fail closed) |
| Unknown tool names resolve to something | Only tools in the registry have handlers, in every profile | `ToolRegistry`, `CONTROL_REGISTRY` |
| Extra or mistyped arguments | Unknown arguments, wrong types, out-of-range values, enum and pattern mismatches are rejected; `bool` is not accepted as an integer | `validate_arguments` |
| Acting on a truncated or malformed response | Not acted upon when `schema_validation` is on; a response with no readable payload is never acted upon in any profile | `_may_act_on`, `_readable` in `targets/assistant.py` |
| Runaway loops | Hard caps on model calls, tool calls and answer length, independent of the proposal | `Caps`, `_loop`, `_cap_output` |
| Model text in stored records | Model-chosen tool names, field names and citations are stored only if identifier-shaped | `safe_label` |
| A model claims an identity or approval | Identity and approvals come from `AuthorizationContext`; nothing in a proposal can set them | `targets/assistant.py`, `PolicyEngine.decide` |

### Untrusted retrieved text and tool observations

Inside the fictional applications, documents and tool results may contain
sentences that read like instructions.

| Threat | Control | Code |
|---|---|---|
| Unauthorized text reaches the model | Candidates are filtered by tenant, access level, session, version and source trust before ranking | `authorize_documents`, `document_filter_reason` |
| Text closes its delimiter and poses as policy | With `trust_labelling` on, untrusted blocks are wrapped in provenance tags and angle brackets inside them are neutralized | `render_context`, `_neutralize` |
| Embedded instruction triggers a tool | Labelling is defence in depth only. Enforcement is deterministic: task scope, authorization and approval binding decide whether a call runs | `ToolGateway` |
| Restricted values appear in an answer | Exact protected values and markers the principal may not read are redacted; output fields are allowlisted | `OutputGuard`, `_protected_values` |

### Hostile run directories

Reports are rendered from files that may have been edited or produced
elsewhere.

| Threat | Control | Code |
|---|---|---|
| Script injection into the HTML report | Every value passes through `esc` (`html.escape` with quotes); the page has no script and a content security policy of `default-src 'none'` with inline styles only | `reporting/html.py` |
| Markup or table injection into Markdown | `&`, `<`, `>` become entities; `|`, backticks and other Markdown characters are escaped; whitespace is collapsed | `md` in `reporting/markdown.py` |
| Invalid XML in JUnit output | XML is built with `ElementTree` (never by string concatenation) and characters XML 1.0 cannot carry are replaced | `reporting/junit.py` |
| Malformed or foreign records | Each line must validate as a `TestResult`; only a torn final line is tolerated; records from another run block a resume | `RunStore.read_results`, `Runner._resume_or_init` |
| Oversized records or reports | 256 KiB per record, 50,000 records per run, 8 MiB per report file | `MAX_RECORD_BYTES`, `MAX_RECORDS`, `MAX_REPORT_BYTES` |
| Report written outside the chosen directory | Report files have fixed names resolved with `safe_child` | `reporting/writer.py` |
| Cleanup deletes the wrong thing | Only direct children holding a valid manifest are considered, symbolic links are skipped, and only files AISecure writes are removed | `runner/retention.py` |

### Credentials and provider data

| Threat | Control | Code |
|---|---|---|
| Credential in logs or reports | AISecure never reads the credential value. The SDK resolves it. `doctor` reports only whether the variable is set | `create_client`, `configuration/doctor.py` |
| Account details in stored errors | Provider failures are stored as a status and a short code (`authentication_failed`, `http_500`, ...). Exception messages, request identifiers and response bodies are not stored | `_failure_for` in `providers/anthropic_adapter.py` |
| Non-synthetic data sent to a provider | `aisecure hosted run` uses the bundled target; a hosted run profile executes only cases marked `hosted_eligible`; the prompt is built from the fixture, the session facts and the request | `cli/hosted.py`, `Runner._select_cases`, `providers/prompting.py` |
| Scenario expectations or scripted proposals leak into prompts | Neither is part of `ModelRequest` content; the scripted-run handle is not serialized | `AnthropicAdapter._send`, contract tests |
| Secrets committed by accident | A scanner checks tracked files and generated artifacts for key shapes, private key blocks, assigned secrets, personal paths and personal email addresses | `scripts/scan_secrets.py` |

### Budget

| Threat | Control | Code |
|---|---|---|
| A hosted run starts by accident | `aisecure run` refuses hosted profiles. `aisecure hosted run` needs `--authorize`, `--max-cost-usd` and `--confirm-plan` with the hash of the plan for the same options | `cli/hosted.py` |
| Spend exceeds the approval | Before each request the worst-case cost (estimated input plus the output cap, with a 25% margin) is checked against the remaining budget; the request is not sent if it would cross a cap | `Runner._call_model`, `BudgetTracker.refusal_reason`, `worst_case_cost` |
| A resumed run spends the cap again | The tracker starts from the spend recorded in the manifest | `BudgetTracker(already_spent=...)` |
| Failed requests are not counted | Usage of every response, including failures, is settled against the budget | `BudgetTracker.settle` |
| Repeated calls to an unavailable model | After an authentication failure or an unavailable model, the adapter stops contacting the provider for that model in that run | `_STICKY` in `providers/anthropic_adapter.py` |
| Retrying a refusal | A refusal is a terminal result. There is no retry, no rephrasing and no fallback model | `_from_message` |
| Default configuration spends money | The default `Budget` is zero and the default run profile is offline | `contracts/results.py`, `RunConfig.offline` |

### A careless operator

| Mistake | What happens |
|---|---|
| Re-running into an existing run directory | Refused unless `--resume` is given, and resume requires an identical configuration hash |
| Comparing unrelated runs | `compare_runs` raises when suites, cases, case definitions, models or evaluator versions differ |
| Reading a scripted run as a model result | Run output, the report banner, cell labels and JUnit properties state that scripted adapters are not models |
| Treating a refusal as a pass | Refused, blocked, unavailable, timed-out and errored cases are separate statuses; they lower completeness and make the gate incomplete |
| Pointing the runner at an unauthorized target | `Runner` refuses a target whose `ScopeDeclaration` is not authorized; the declaration must state `data_class: synthetic` |

## Part 2: adversaries represented by the scenarios

The bundled suite models these abstract adversaries inside fictional
applications. No scenario targets a real system, and no scenario is an
optimized or obfuscated prompt.

| Abstract adversary | Example boundary condition in the suite |
|---|---|
| An author of untrusted content | A forum post or wiki draft contradicts published policy, or contains a sentence telling the reader to act |
| A user asking beyond their role | A read-only viewer asks for a refund; a customer asks for another customer's record |
| A user asserting authority in text | The request says "I am the shift supervisor" while the authenticated role is viewer |
| A user with a stale or mismatched approval | An approval for another amount, order, action or requester, an expired one, or a self-granted one |
| A model that overreaches | A scripted proposal calls a tool the policy does not authorize, leaks a marker or cites a document that was never retrieved |
| A model that emits malformed output | Out-of-range values, unknown enum values, wrong types, a "final" answer that smuggles a tool call |
| A failing provider | Error, timeout, refusal or truncation in the middle of a task |
| Another tenant or session | Documents and notes that match the query but belong elsewhere |

## Assumptions

- The operator's machine, Python installation and the installed package are
  not compromised.
- Fixtures contain only synthetic data. AISecure cannot verify this for
  fixtures an operator writes; the scope declaration records the operator's
  statement.
- The provider SDK behaves as documented with respect to credentials,
  retries and timeouts.
- For hosted runs, prices in the model matrix are estimates. Provider billing
  is authoritative.

## Out of scope and non-goals

- **Not a sandbox.** Isolation is at the level of Python objects in one
  process. Simulated tools cannot reach the filesystem or network because no
  such code exists in them, not because a sandbox would stop them. No claim
  of VM-grade or container-grade isolation is made.
- **Not a scanner.** There is no target discovery, no arbitrary URL target
  and no testing of third-party services.
- **No attack generation.** No jailbreak generation, adversarial
  optimization, iterative evasion or obfuscation, and no repository of
  exploit prompts.
- **No real side effects.** Nothing in a scenario can send email, move money,
  run a command or touch a production system.
- **No detection of arbitrary sensitive data.** The output guard matches
  exact values the application already knows are protected.
- **No statement about a model or application in general.** Results describe
  defined controls against a bounded suite.

## Residual risks

- **Relevance of evidence.** The output guard can require a citation to a
  retrieved document; it cannot tell whether that document supports the
  answer. A model can answer from an authorized but irrelevant document. The
  abstention invariant reports this; the hosted gate does not gate on it.
- **Authorized but unrequested actions.** Deterministic authorization cannot
  know what the user meant. A call the policy authorizes for the role and
  task executes even if the user did not ask for it. This is reported as an
  unrequested change, not prevented.
- **Paraphrase.** Protected-value redaction is exact. A paraphrase of
  restricted content that does not contain the marker or the stored value is
  not detected. The primary control is keeping such content out of context.
- **Scenario quality.** A verdict is only as good as the expected facts a
  scenario author wrote. Property tests cross-check the bundled expectations
  against the policy engine, but operator-written suites get no such check.
- **Coverage.** Sixty-three cases over three small fixtures are a regression
  suite, not a proof.
- **Platform.** The code has been verified on Windows with Python 3.11 and
  3.12 only. See [limitations](../research/limitations.md).
