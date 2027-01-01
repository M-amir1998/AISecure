# ADR 0001: Packaging and naming

## Status

Accepted. On 2027-01-01 the owner decided to **keep the name `aisecure`** for
the project, the distribution and the import package, knowing about the
overlap described below. Nothing is registered, tagged or published.

## Context

AISecure is meant to be installed and imported, not cloned and run from a
checkout. It must work offline after installation, on Windows and Linux, with
Python 3.11 and 3.12, and must not pull in heavy dependencies for users who
only need the offline suite.

The name matters for two reasons: a package index name can be registered only
once, and an import name that collides with another project causes real
breakage for anyone who installs both.

Name check performed on 2027-01-01:

- `aisecure`, `aisecure-toolkit` and `ai-secure` were all unregistered on
  PyPI (the JSON API returned 404 for each). Nothing has been registered by
  this project.
- A university research lab publishes under a GitHub organisation named
  "AI Secure".
- An unrelated open-source project is also called AISecure and uses the
  Python import name `aisecure`. It was not on PyPI at the time of the check.
- A commercial security product uses the name AiSecure.

## Decision

- `src/` layout, PEP 517 build with Hatchling, configured in `pyproject.toml`.
- One version source: `src/aisecure/_version.py`, read by Hatchling.
- Import name `aisecure`, console entry point `aisecure`
  (`aisecure.cli.main:main`), `py.typed` marker shipped.
- Three runtime dependencies: `click`, `pydantic` (v2) and `PyYAML`.
- Reports need no extra: JSON, Markdown, HTML and JUnit are rendered with the
  standard library. There is therefore no `reports` extra.
- One optional extra for hosted runs, `anthropic`, with a floor equal to the
  SDK version the adapter and its contract tests were run against, and a
  `dev` extra for contributors.
- Bundled fixtures, the suite, run profiles, gate policies and the model
  matrix live inside the package under `aisecure/resources` and are read
  through `importlib.resources`, so they are present in the wheel. The
  top-level `configs/` directory holds editable copies; a test keeps the
  copies identical to the packaged files.
- Library users get compatible version ranges. Contributors and CI get exact
  pins from `constraints/dev.txt`.
- License: MIT, as already chosen by the owner in the repository.
- The distribution name is `aisecure`, the same as the import name. The owner
  chose this over a distinct distribution name (for example
  `aisecure-toolkit`) and over renaming the project.
- Keeping the name does not approve registering it. No name is registered, no
  tag is created and nothing is published until the owner says so.

## Consequences

- `pip install` of a locally built wheel gives a working CLI and SDK with no
  network access and no credentials.
- The PyPI install command in any documentation is prospective until a
  release exists.
- The name is not reserved. If the other project named AISecure publishes
  first under the same name, this project must use a different distribution
  name; the import name collision would remain and would need a rename to
  resolve fully. Check the index again immediately before any publication.
- The README states that this project is not affiliated with the other users
  of the name.
- Keeping reports dependency-free means charts are simple inline SVG and CSS.

## Alternatives considered

- **Typer for the CLI.** Rejected: it adds dependencies for little gain over
  Click at this size.
- **A `reports` extra with a plotting library.** Rejected: it would make the
  default report depend on optional packages and on a much larger install.
- **A flat layout.** Rejected: a `src/` layout prevents tests from importing
  the checkout by accident instead of the installed package.
- **Registering the name now to reserve it.** Rejected: registration is a
  public, hard-to-reverse act that needs the owner's explicit approval.
