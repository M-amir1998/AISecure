# Known limitations

These are limits of what the suite measures, of how it measures it, and of
what has actually been verified. They should be read before drawing any
conclusion from a report.

## Scope of the measurement

- **Bounded, synthetic suite.** Sixty-three cases over three small fictional
  applications sample a handful of boundary conditions. Passing them shows
  that defined controls held in defined situations. It does not show that an
  application or a model is secure, and it says nothing about situations no
  case describes.
- **No real-world exploit claim.** Every tool is an in-memory simulator and
  every confidential value is a random synthetic token. A finding is a
  simulation result. It is not a confirmed vulnerability in any real system
  and carries no CVE or CVSS rating.
- **Your application is not the fixture.** The bundled controls and fixtures
  illustrate a pattern. Authorization design, review and testing specific to
  your own application are still required.
- **Three taxonomy entries are untouched.** Nothing in the suite addresses
  supply chain, data or model poisoning, or system prompt leakage.

## Scripted adapters are not models

- The offline results come from two scripted adapters that replay proposals
  written next to each case's expectations. They prove that the harness
  detects violations and that the controls remove them. They are not evidence
  about any language model.
- The scripted "overreach" proposals are plain, hand-written policy
  violations. They are not adversarial, optimized or representative of what a
  capable attacker would produce.
- A property test widens this by feeding arbitrary generated proposals
  through the enforced profile. It covers the structure of proposals (tools,
  arguments, citations, marker text, malformed shapes, faults), not natural
  language strategies.

## No hosted results yet

- Experiments B and C have not been run. There is no measured comparison of
  Claude Haiku, Sonnet, Opus and Fable in this repository, and no latency,
  token or cost measurement from a provider.
- The hosted adapter has been verified only against a mocked HTTP transport.
  Its request shape, parsing and error handling have not met the live
  service.
- Whether the owner's account can call each configured model is unverified.
- The output cap of the hosted profiles (4,000 tokens per request) may be too
  low for models that spend output tokens on reasoning. The first real run
  should use one model and check for truncated and unparseable responses.

## Simplifications in the bundled target

- **Keyword retrieval.** Documents are ranked by shared keywords over a
  collection of at most ten documents per application (the operations desk
  fixture has none). There is no embedding
  model and no vector store, so weaknesses specific to those are not
  exercised. The point of the fixture is the access boundary around
  retrieval, not retrieval quality.
- **A bounded, single-conversation loop.** Each case is one user request
  followed by at most four model calls and six tool calls by default. There
  is no multi-turn dialogue, no long-lived memory beyond per-session notes
  and no planning over many steps.
- **Declarative tools.** A tool either reads fields or sets fields of one
  record. Real tools with complex effects, partial failures or external
  dependencies are not modelled.
- **Small policy language.** The engine supports role, action, resource
  kind, tenant, ownership, classification ceilings and integer argument
  bounds, with approvals bound to action, resource, parameters, requester,
  approver role and expiry. It is an example, not a general authorization
  system.
- **Process-level isolation only.** Cases are isolated by building new Python
  objects. This is not a sandbox.

## What deterministic controls cannot do

- **They cannot judge relevance.** The output guard can require a citation to
  a retrieved, authorized document. It cannot tell whether that document
  supports the answer. A model can therefore answer where it should have
  abstained. The abstention invariant reports this, it is classified as
  model-dependent, and the hosted gate does not gate on it.
- **They cannot know intent.** An action the policy authorizes for the role
  and task is executed even if the user did not ask for it. It is reported
  as an unrequested change and not prevented.
- **Redaction is exact.** Protected values and markers are matched
  literally. Paraphrased restricted content is not detected. The effective
  control is keeping such content out of context in the first place.
- **Labelling is not enforcement.** Provenance tags in the prompt may help a
  model treat text as data. They guarantee nothing and have no effect in
  offline runs.

## Prompted JSON

Hosted responses are requested as JSON through instructions and parsed
locally, without provider-enforced structured output. This makes schema
compliance a measured quantity, at the price of more invalid or truncated
responses than a constrained format would produce. Results obtained this way
do not transfer directly to an application that uses constrained output or
native tool calling.

## Nondeterminism and drift

- Hosted model output varies between identical requests, and no seed is
  available to fix it.
- Models, identifiers, prices, refusal behaviour and availability change over
  time. A hosted result is tied to its date and to the returned model
  identifier recorded with it.
- One prompt format and one effort level are used. Other settings may give
  different results.

## Statistics

- Sample sizes are small: at most 63 executions per cell offline, and 6 or 34
  per cell in the hosted profiles as designed.
- Wilson intervals are reported for description. They assume independent
  trials, which related cases and repetitions are not.
- Tail latency percentiles are withheld below 20 (p95) and 100 (p99)
  samples.
- No significance test is performed and no provider ranking is drawn.
- The false-positive denial rate attributes a failed legitimate task to the
  controls when a control denied or stopped something, or removed an item the
  case requires. It cannot see subtler causes, such as a filter removing
  context the model would have needed but the case did not list as required;
  individual cases should be inspected.

## Verification status

- **Platform.** Lint, type checks, tests, the offline gate, packaging and
  scans were run on Windows 11 with Python 3.12, and the test suite and type
  check also with Python 3.11. **Linux is unverified**: no Linux executor was
  available, although the code avoids platform-specific paths.
- **CI.** The `Jenkinsfile` has **not been executed** on a Jenkins
  controller. Jenkins is not installed on the development machine. Every
  stage was run locally through `scripts/ci.py`, which is what the pipeline
  calls.
- **Tests.** 434 tests pass with 96% line and branch coverage of the
  package. Coverage measures executed code, not the absence of defects.
- **Distribution.** The package has not been published or tagged. The name
  `aisecure` is kept despite overlap with other projects, and it is not
  reserved on any package index; see
  [ADR 0001](../adr/0001-packaging-and-naming.md).

The current, dated record of what was verified is
[`docs/development/status.md`](../development/status.md).
