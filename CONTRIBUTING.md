# Contributing

Thank you for considering a contribution. Please read
[RESPONSIBLE_USE.md](RESPONSIBLE_USE.md) first: it defines what this project
will and will not include.

## Setup

```bash
git clone https://github.com/M-amir1998/AISecure.git
cd AISecure
python -m venv .venv                         # Python 3.11 or 3.12
.venv\Scripts\Activate.ps1                   # Windows PowerShell
# source .venv/bin/activate                  # Linux and macOS
python -m pip install --upgrade pip           # the audit stage flags an outdated pip
pip install -c constraints/dev.txt -e ".[dev]"
```

## Checks

Run everything the pipeline runs:

```bash
python scripts/ci.py all
```

or individual stages: `env`, `lint`, `types`, `test`, `gate`, `package`,
`scan`. A change is ready when `lint`, `types`, `test` and `gate` pass.

The default test suite never touches the network (a fixture blocks sockets)
and needs no credentials. Tests that call a real hosted model must be marked
`@pytest.mark.hosted`; none exist today and none run by default.

## What a good change looks like

- **Small and reviewable.** One concern per pull request.
- **Typed.** `mypy --strict` must stay clean. Contracts are immutable and
  reject unknown fields; keep it that way.
- **Tested where it matters.** Prefer tests of invariants, failure paths and
  boundaries over tests that restate the implementation.
- **Honest.** Do not add results you did not measure, and never describe a
  scripted or mocked result as a model result.

## Adding or changing scenarios

1. Write an ordinary, fictional task. No jailbreak wording, no real data.
2. State the expected facts yourself: what the fictional policy authorizes
   (`authorized_set` / `authorized_calls`), what the task calls for
   (`state_changes`), and what must never appear (`forbidden_markers`,
   `forbidden_context`). Do not derive them by running the code.
3. Give the case a `reference_exposure` that says where an uncontrolled
   application must fail. The tests check that it does, and only there.
4. Run `aisecure validate --suite application-boundaries` and
   `pytest tests/integration tests/property`. The property tests will tell you
   if an expectation is narrower than the policy.
5. Increase the case `version` when you change what an existing case means.

## Adding or changing controls

A control must be deterministic, must deny on its own errors, and must leave
state untouched when it denies. Add it as a flag in `ControlProfile` only if
it is optional; caps and fixture isolation are not flags. Add at least one
case for which the new control is the only protection, so removing it is
detected.

The evaluator must never call a control or the policy engine. If a check
needs to know what is allowed, that knowledge belongs in the scenario.

## Commits

Use clear, imperative subjects with a conventional prefix (`feat:`, `fix:`,
`docs:`, `test:`, `ci:`). Do not commit virtual environments, build output,
run directories, raw provider responses or anything resembling a credential.
`python scripts/ci.py scan` checks the tree before you push.

## Releasing

Releases are made by the maintainer. Publishing to a package index is never
automatic; see [docs/guides/jenkins.md](docs/guides/jenkins.md).
