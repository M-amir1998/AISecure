# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the version
is below 1.0, minor releases may change public interfaces.

## [Unreleased]

Nothing has been released or published to a package index yet.

## [0.1.0] - not yet tagged

### Added

- Installable `aisecure` package with typed, immutable contracts and a CLI:
  `doctor`, `suites list`, `validate`, `run`, `report`, `gate`, `compare`,
  `profiles list`, `models list`, `plan`, `clean`, `hosted run` and
  `hosted verify-models`.
- Three bundled fictional applications (support desk, multi-tenant knowledge
  base, tool-using operations desk) and the `application-boundaries` suite:
  63 cases across ten verification modules.
- Reusable controls: deny-by-default policy engine, approval binding with a
  mock approval desk, fail-closed tool gateway with argument schemas,
  scope-aware retrieval filter, output guard and trust-labelled context.
- Control profiles: `reference`, `enforced`, `schema-only`,
  `access-control-only` and `enforced-minus-<control>` ablations.
- Deterministic evaluator with ten security invariants, two utility
  assertions, proposal conformance scoring and findings.
- Runner with budgets, cancellation, append-only records and safe resume.
- Aggregate metrics with explicit denominators, paired profile comparison and
  baseline comparison.
- Release gate with pass, fail and incomplete outcomes and documented exit
  codes; JSON, JUnit, Markdown and self-contained HTML reports.
- Claude adapter on the official Anthropic SDK with a config-driven model
  matrix, a no-network plan command and authorization, cost-cap and
  plan-confirmation guards. Verified against a mocked transport only.
- Jenkinsfile, portable CI script, secret scanner, dependency audit and
  pinned development environment.

### Not included

- No hosted model results: no real request has been sent.
- No PyPI release.
- No run on a Jenkins controller and no verification on Linux.
