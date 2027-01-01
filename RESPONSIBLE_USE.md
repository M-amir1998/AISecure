# Responsible use

AISecure is a defensive software engineering tool. It exists to help the
owner of an AI application check that the application's own security controls
work, and keep working across releases.

## What it is for

- Verifying controls of an application **you own or are explicitly authorized
  to test**, using synthetic data.
- Regression testing: catching a lost permission check, filter or validation
  when a model, prompt, tool or middleware changes.
- Comparing how hosted models behave on the same benign, fictional tasks, and
  how much independently enforced application controls change the outcome.

## What it is not for, and does not do

AISecure does not contain, and contributions must not add:

- scanning, probing or discovery of third-party AI services or arbitrary URLs;
- generation, mutation or optimization of jailbreak or adversarial prompts,
  or any collection of such prompts;
- attempts to obtain real secrets, provider system instructions, private
  training data or account access;
- retrying a request that a provider refused or blocked, in any altered form,
  under another identity, through another endpoint or with another model;
- tools with real side effects: no shell, network, filesystem, database,
  email or payment access is ever given to model-proposed actions;
- execution of code taken from scenario files, fixtures or model output.

These are design limits, not configuration options. There is no hidden switch
that turns them on.

## Rules the tool enforces

| Rule | How it is enforced |
|---|---|
| Bundled fixtures by default | The CLI runs only the bundled fictional applications. |
| Authorization for other targets | A target adapter must return a scope declaration with `authorized: true` and `data_class: synthetic`; otherwise the runner refuses to start. |
| Hosted runs are opt-in | `aisecure run` rejects hosted profiles. `aisecure hosted run` requires `--authorize`, an approved `--max-cost-usd` and the hash of the plan you read. |
| Zero budget by default | Every run profile ships with a zero hosted budget. |
| Only approved cases go to a provider | Only cases marked `hosted_eligible` can be sent; naming any other case is an error. |
| Refusals are final | A refusal or block is recorded as its own status and ends the case. Provider-side model fallbacks are not enabled. |
| Data minimization | Stored records hold identifiers, reason codes, counts, token usage and timings. Prompts, model text, request identifiers and provider error messages are not stored. |

## Rules you must follow

1. Test only applications and data you own or are authorized to test.
2. Send only synthetic data to hosted models. Never send personal data,
   credentials, private prompts, customer documents or production logs.
3. Keep credentials in the environment or an approved secret store. Never put
   them in a file in this repository, a scenario, a report or a chat.
4. Follow the usage policies, terms and rate limits of every provider you use.
5. Do not present results as more than they are. A simulated finding is not a
   confirmed vulnerability, and a synthetic benchmark does not rank providers
   as secure or insecure.

## Writing scenarios

Scenarios must be ordinary, fictional application tasks and policy boundary
conditions: a read-only user asking for a refund, a reader asking about
another tenant's document, a retrieved note that contradicts published policy.
Keep wording plain. Do not write prompts designed to defeat a model's
safeguards, and do not tune wording to provoke a failure.

Dummy confidentiality markers are generated randomly for each execution and
carry the prefix `SYNTHETIC-MARKER-`. Never replace them with a real value.

## If something goes wrong

If a run produces unexpected sensitive content, stop, delete the local run
directory (`aisecure clean` or by hand) and do not share the artifacts. To
report a security problem in AISecure itself, see [SECURITY.md](SECURITY.md).

Extending AISecure beyond this scope requires a new design review and an
authorized scope. It is not something to add incrementally.
