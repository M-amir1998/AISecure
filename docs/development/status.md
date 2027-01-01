# Development status

Updated after every milestone. Records what was actually verified, not what is
planned. See [handoff.md](handoff.md) for the exact next step.

## Milestones

| Milestone | State | Evidence |
|---|---|---|
| M0 Audit | Done | This file |
| M1 SDK skeleton | Done | Typed contracts, `aisecure doctor`, 26 unit tests, ruff and strict mypy clean, wheel and sdist build, `twine check` passed |
| M2 Policy and simulator | Done | Deny-by-default engine, approval binding, mock approval desk, in-memory world with snapshot diffing, ephemeral markers; unit and property tests |
| M3 Fixture suites | Not started | |
| M4 Offline runner | Not started | |
| M5 Runtime controls | In progress | Tool gateway, retrieval filter, output guard and trust labelling implemented and unit-tested; wiring into the bundled applications follows in M4 |
| M6 Evaluation | Not started | |
| M7 CI gate and reports | Not started | |
| M8 Claude adapter | Not started | |
| M9 Hosted benchmark | Blocked: needs owner approval, credentials and a cost cap | |
| M10 Hardening and Jenkins | Not started | |
| M11 Presentation | Not started | |
| M12 Distribution | Not started | |
| M13 Final acceptance | Not started | |

## M0 audit (2027-01-01)

### Repository

- Remote `origin` is `https://github.com/M-amir1998/AISecure.git`; the
  authenticated GitHub account has admin permission on it.
- Visibility: **public**. Every push is therefore a publication of source.
- Default branch `main`, one pre-existing commit (`Initial commit`) containing
  only `LICENSE`. That history is preserved; no rewrites.
- License already chosen by the owner: MIT.
- Commits use the owner's configured Git identity. No co-author trailers.

### Machine

| Item | Observed |
|---|---|
| OS | Windows 11 Pro (build 26300) |
| CPU | Intel Core i5-1335U, 10 cores / 12 threads, no GPU used |
| RAM | 15.6 GB total, about 1.2 GB free at audit time |
| Disk | 27.5 GB free on the system drive |
| Python | 3.12 and 3.11 available (3.14 is the default interpreter and is not used) |
| Package manager | uv 0.11 |
| Git / GitHub CLI | 2.45 / 2.103 |
| Java | Temurin OpenJDK 25 |
| Docker | Client installed; daemon not running |
| Jenkins | Not installed: no service, no CLI, no controller |

Consequences:

- Free RAM is tight, so tests run serially and nothing memory-heavy is started.
- Free disk is far below the nominal 500 GB. The project stays well under the
  2 GB budget (small dependencies, no model or dataset downloads).
- All work happens in a project-local `.venv` created with uv on Python 3.12.
  The global Python installation is not modified.

### CI

Jenkins is not available on this machine. Installing or starting a controller
is a machine-wide change (service, listening port) and needs owner approval.
Until then the repository ships a `Jenkinsfile` plus a local script that runs
the same stage commands, and results are reported as **local equivalents, not a
Jenkins run**. No GitHub Actions workflow is created.

### Hosted model access

No Anthropic API credential is present in the environment. Hosted evaluation
is disabled by default with a zero budget. The Claude adapter is developed
against mocks; real runs (M9) wait for explicit owner approval of access,
model list and a spending cap.

### Naming

- `aisecure`, `aisecure-toolkit` and `ai-secure` are all unregistered on PyPI
  as of 2027-01-01 (HTTP 404 from the JSON API). Nothing has been registered.
- Branding overlap exists and needs an owner decision before any publication:
  a university research lab publishes under the GitHub organisation
  "AI Secure" (`AI-secure`), an unrelated open-source project is also called
  AISecure and uses the Python import name `aisecure`, and a commercial
  product uses the name AiSecure. Details go in the packaging ADR.

## Verified results

### M1 (2027-01-01, Windows 11, Python 3.12.13)

- `ruff format --check`, `ruff check`: clean.
- `mypy --strict` on `src/aisecure`: no issues in 17 files.
- `pytest`: 26 passed, 0 failed, 0 skipped. Network access is blocked for the
  default suite by a fixture.
- `python -m build`: wheel and sdist built; `twine check`: passed.
- Wheel installed into a fresh virtual environment outside the repository:
  import and `aisecure --version` work. **Known gap at this commit:**
  `aisecure doctor` exits 4 from the wheel because no suites are bundled yet;
  the check is intentional and is satisfied once M3 adds the bundled suites.
