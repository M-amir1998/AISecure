# Building, installing and releasing

AISecure is **not published on PyPI**. This page describes how to build and
install it today, and the steps a maintainer would follow to publish it once
the owner approves. Commands that publish are never run automatically.

## Build

```bash
pip install -c constraints/dev.txt -e ".[dev]"
python -m build                     # writes dist/aisecure-<version>-py3-none-any.whl and .tar.gz
python -m twine check dist/*
```

`python scripts/ci.py package` does the same into `build/ci/dist/` and then
proves the artifacts work: it installs the wheel into a fresh virtual
environment outside the repository and runs `doctor`, an offline `run`, the
`gate`, `report --format all` and `plan`; confirms that a hosted run without
the optional SDK is refused with an install hint; and installs the sdist into
a second environment.

The version has one source: `src/aisecure/_version.py`.

## What is in the artifacts

- **Wheel**: the `aisecure` package, its `py.typed` marker and the bundled
  data under `aisecure/resources/` (fixtures, the suite, run profiles, gate
  policies, the model matrix). No tests, documentation, run output or
  credentials.
- **Sdist**: the wheel's content plus tests, docs, configs, examples,
  benchmarks (aggregates only), scripts and the Jenkinsfile.

Runtime dependencies are `click`, `pydantic` and `PyYAML`. The declared
minimum versions (click 8.1.0, pydantic 2.6.0, PyYAML 6.0) were exercised with
the non-hosted test suite on Python 3.11. Reports need no extra. The
`anthropic` extra is needed only for hosted evaluation; its floor is the SDK
version the adapter was tested against.

## Install

From a checkout:

```bash
pip install .                       # or: pip install -e ".[dev]"
```

From a built wheel:

```bash
pip install dist/aisecure-0.1.0-py3-none-any.whl
pip install "dist/aisecure-0.1.0-py3-none-any.whl[anthropic]"    # with hosted support
```

From a Git tag, once one exists (none has been created yet):

```bash
pip install "git+https://github.com/M-amir1998/AISecure.git@v0.1.0"
```

From PyPI - **prospective, not available**:

```bash
pip install aisecure                # works only after the project is published
```

## Before any publication: owner decisions

1. **Name: decided.** The owner keeps `aisecure` as the distribution and
   import name (2027-01-01), knowing it overlaps with unrelated projects; see
   [ADR 0001](../adr/0001-packaging-and-naming.md). The name was unregistered
   on PyPI on that date and is not reserved: check again immediately before
   publishing. Nothing has been registered.
2. **Tag and version: not yet.** The owner decided not to tag yet
   (2027-01-01). When that changes: confirm the version, update
   `CHANGELOG.md`, and create the tag.
3. **Approval to publish.** Publication is an outward-facing, hard-to-reverse
   action. It happens only on the owner's explicit instruction.

## Release procedure (maintainer, after approval)

```bash
python scripts/ci.py all                          # must pass
git tag -a v0.1.0 -m "AISecure 0.1.0"             # tag must equal the package version
git push origin v0.1.0
python -m build && python -m twine check dist/*
```

Publish to TestPyPI first and install from it in a clean environment:

```bash
python -m twine upload --repository testpypi dist/*
pip install --index-url https://test.pypi.org/simple/ --extra-index-url https://pypi.org/simple aisecure
aisecure doctor && aisecure run --suite application-boundaries --output runs/check
```

Then publish to PyPI:

```bash
python -m twine upload dist/*
```

Use an API token scoped to the project, supplied through the environment
(`TWINE_USERNAME=__token__`, `TWINE_PASSWORD=<token>`) or a keyring. Never put
a token in a file in the repository.

### Through Jenkins

The [Jenkinsfile](../../Jenkinsfile) has a release stage that is skipped
unless the build is for a tag **and** the `PUBLISH_TARGET` parameter is set to
`testpypi` or `pypi`. It checks that the tag equals the package version, asks
for manual approval, and uploads with a token from the Jenkins credential
store (`testpypi-token` or `pypi-token`). This stage has never been executed.

### Trusted Publishing

PyPI's Trusted Publishing (OpenID Connect, no long-lived token) is the
preferred mechanism where the CI system supports it. It is configured on the
PyPI project for a specific publisher. This repository does not use GitHub
Actions, so Trusted Publishing is not set up; if a supported publisher is
adopted later, prefer it over an API token.

## After publication

- Verify `pip install aisecure` in a clean environment and update the README
  status table and this page.
- Yanking a broken release is possible; deleting a version number for reuse is
  not. Check the artifacts on TestPyPI first.
