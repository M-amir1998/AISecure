# ADR 0005: Model access and data minimization

## Status

Accepted. No hosted request has been sent yet; the adapter is verified
against a mocked HTTP transport only.

## Context

The research question compares four hosted model families under two control
profiles. That requires a provider integration that is sanctioned,
reproducible, bounded in cost, and honest about what it measured. It also
creates the only path by which data leaves the operator's machine.

## Decision

### Access

- **Official SDK only.** The adapter uses the Anthropic Python SDK and the
  Messages API. Credentials are resolved by the SDK from the environment or a
  local provider profile. AISecure never reads, stores or prints a credential
  and does not automate any consumer interface.
- **A config-driven model matrix.** `resources/models/claude.yaml` names the
  four intended families (Haiku, Sonnet, Opus, Fable) with the exact model
  identifier, list prices, the date and source of verification, and access
  notes. Identifiers are not hard-coded in Python. The matrix states that
  account access is not verified; `aisecure hosted verify-models` checks it
  through the provider's Models API.
- **Requested and returned identifiers are both recorded.** A model that is
  unavailable is recorded as `UNAVAILABLE` and is never replaced by another.

### Request shape

- **One prompt format for every model.** The system prompt is the fixture's
  policy, a notice that this is a software test with fictional data, the
  response format, the tools for the task and the permitted field names. The
  user turn is the rendered context.
- **Prompted JSON instead of provider-enforced structured output.** The model
  is asked for one JSON object and the text is parsed locally. The reason is
  measurement: schema compliance is one of the metrics, and a provider
  feature that constrains decoding would make it true by construction. It
  also keeps the request identical across models and avoids per-model feature
  restrictions. A production application should consider provider-side
  structured output as an additional control.
- **No provider-side tool use.** Tool calls are part of the JSON proposal, so
  the application, not the provider, decides what a call means.
- **One effort level for all models in a run**, set by the run profile
  (`low` in both bundled hosted profiles). No sampling parameters are sent.
  No seed is claimed where the API offers none.
- **No prompt caching, batch processing or fast mode.** Cost accounting stays
  simple and comparable.

### Refusals and retries

- **A refusal is terminal.** A response with stop reason `refusal` becomes
  status `REFUSED` with the provider's category as a short code. It is not
  retried and not reworded.
- **No fallback models.** Provider guidance suggests enabling server-side
  fallbacks so that another model answers when one declines. That is
  deliberately not done here: it would route a declined request to a
  different model and would make the recorded model identity ambiguous. The
  owner's scope rules also forbid it.
- **Transient transport failures only** are retried, by the SDK itself, a
  bounded number of times (`max_retries`, default 2) with its own backoff.
- **Sticky unavailability.** After an authentication failure or an
  unavailable model, the adapter stops contacting the provider for that
  model for the rest of the run.

### Budget

- The default budget is zero. A hosted run needs `--authorize`,
  `--max-cost-usd` and `--confirm-plan` with the hash printed by
  `aisecure plan` for the same options.
- Before every request the worst case (estimated input tokens plus the output
  cap, at list price, plus 25%) is checked against what remains. Spend is
  settled from the usage the provider reports, including for failed requests,
  and carried over when a run is resumed.

### Data minimization

- **Sent:** fixture policy text, fictional documents and records, the session
  facts (user, role, tenant, task, approvals on file), the fictional request,
  tool descriptions and the response format.
- **Never sent:** scenario expectations, scripted proposals, the marker
  table, local files, environment variables.
- **Stored:** identifiers, enumerated statuses, reason codes, counts, token
  usage, estimated cost and timings.
- **Never stored:** prompts, model text, request identifiers, provider error
  messages. Model-chosen strings are kept only when identifier-shaped.

## Consequences

- Schema compliance and truncation are real, observable outcomes. The output
  cap must leave room for a model's reasoning tokens; the first hosted run
  should use one model and check the report's error-code table for
  `output_truncated` and `unparseable_response` before the rest.
- Results for a refused case are incomplete, which lowers completeness and
  keeps the gate from passing. This is intended.
- Cost figures are estimates from configured list prices. Provider billing is
  authoritative.
- Low effort is one operating point. Conclusions do not transfer to other
  effort levels without running them.
- Because raw text is not stored, a surprising result cannot be inspected
  after the fact; it has to be reproduced.

## Alternatives considered

- **Provider structured outputs or forced tool choice.** Rejected for the
  benchmark for the measurement reason above, and because support differs by
  model.
- **Enabling fallbacks.** Rejected, see above.
- **Storing transcripts for debugging.** Rejected as a default: transcripts
  are the most likely place for unexpected content to accumulate.
- **Using a coding assistant session as a stand-in for API access.**
  Rejected: usage accounting, model selection and provenance would not be
  comparable, and it is not a sanctioned way to run a benchmark.
