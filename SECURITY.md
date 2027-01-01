# Security policy

## Supported versions

AISecure is in alpha. Only the latest commit on `main` and the latest tagged
release receive fixes.

## Reporting a vulnerability

Please report suspected vulnerabilities in AISecure **privately**:

1. Open the repository's **Security** tab on GitHub and choose
   **Report a vulnerability** (private vulnerability reporting), or
2. if that is unavailable, open a public issue that says only that you have a
   security report and asks for a private channel. Do not include details.

Include the version or commit, your platform and Python version, what you
observed, and the smallest input that reproduces it. Use synthetic data only;
never include real credentials, personal data or proprietary content.

You can expect an acknowledgement within seven days. This is a small project
maintained on a best-effort basis; there is no bounty programme.

## What counts

In scope - defects in AISecure's own code, for example:

- a scenario, fixture, policy or suite file that causes code execution, reads
  or writes outside its directory, or exhausts memory despite the size caps;
- report output (HTML, Markdown, JUnit) that executes or injects content from
  untrusted input;
- a credential, prompt, model text or marker value written to stored records,
  logs or reports;
- a release gate that passes on failing or missing evidence;
- a hosted request sent without the required authorization, or beyond an
  approved budget.

Out of scope:

- "findings" the tool reports against its own fictional fixtures. Those are
  simulation results, working as designed;
- behaviour of a hosted model or of a provider's safeguards. Report those to
  the provider;
- vulnerabilities in an application you tested with AISecure. Those belong to
  that application's owner.

## Handling of secrets

AISecure reads provider credentials only through the provider's SDK, from the
environment or the provider's own credential store. It never logs, stores or
prints them. `aisecure doctor` reports only whether a credential variable is
set. The repository is checked by a secret scanner in CI
(`python scripts/ci.py scan`).

## Known limits of isolation

Bundled tools are in-memory simulators inside the Python process. This is a
design that makes real side effects impossible for the bundled fixtures; it is
not a sandbox. A custom target adapter runs with your process's privileges,
which is why a target must carry an explicit authorization declaration. See
[docs/architecture/threat-model.md](docs/architecture/threat-model.md).
