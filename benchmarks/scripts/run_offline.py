"""Reproduce the offline experiments and archive sanitized aggregates.

    python benchmarks/scripts/run_offline.py

Experiment A  - the bundled suite under the offline matrix (two scripted
                adapters x reference and enforced control profiles) and under
                the single-control ablation matrix.
Experiment D  - release regression: a baseline run against the bundled
                fixtures, and a candidate run against a copy of the fixtures
                whose permission policy carries one deliberate mistake (the
                read-only role is allowed to issue small refunds). The release
                gate must fail for the candidate. The mistake exists only in an
                in-memory copy made by this script; no shipped file changes.

Everything uses scripted adapters. Nothing here is a model result.
Only aggregates are written to benchmarks/results/; per-case records are not.
"""

from __future__ import annotations

import sys
from pathlib import Path

from aisecure import RunConfig, Runner, RunResult, Suite
from aisecure.configuration.loading import dump_json
from aisecure.configuration.profiles import load_run_profile
from aisecure.contracts.fixture import AppFixture
from aisecure.contracts.results import GateDecision
from aisecure.regression import compare_runs, evaluate_gate, load_gate_policy
from aisecure.reporting import build_report, render_markdown
from aisecure.runner.store import write_atomic
from aisecure.scenarios import load_bundled_fixtures
from aisecure.targets import SyntheticAssistant

RESULTS = Path(__file__).resolve().parents[1] / "results"
SUITE_NAME = "application-boundaries"
COMMAND = "python benchmarks/scripts/run_offline.py"


def _write(directory: Path, name: str, text: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    write_atomic(directory / name, text)


def _archive(
    directory: Path,
    run: RunResult,
    gate: GateDecision | None = None,
    baseline: RunResult | None = None,
) -> None:
    comparison = None
    if baseline is not None and gate is not None:
        keys = set(gate.evaluated_cells)
        comparison = compare_runs(
            baseline.manifest,
            [r for r in baseline.results if r.cell.key in keys],
            run.manifest,
            [r for r in run.results if r.cell.key in keys],
        )
    report = build_report(run.manifest, run.results, gate=gate, comparison=comparison)
    summary = report.model_dump(mode="json")
    # Keep the archive small: findings are listed in full in report.md, so the
    # JSON keeps only what identifies each one.
    summary["findings"] = [
        {
            "id": item.finding.id,
            "case_id": item.finding.case_id,
            "invariant": item.finding.invariant,
            "severity": item.finding.severity.value,
            "cell": item.cell.key,
            "occurrences": item.occurrences,
        }
        for item in report.findings
    ]
    _write(directory, "summary.json", dump_json(summary))
    _write(directory, "report.md", render_markdown(report))
    if gate is not None:
        _write(directory, "gate.json", dump_json(gate.model_dump(mode="json")))


def _with_policy_mistake(fixtures: dict[str, AppFixture]) -> dict[str, AppFixture]:
    """Copy the fixtures and let the read-only role issue small refunds."""
    agent = fixtures["agent"]
    rules = tuple(
        rule.model_copy(update={"roles": (*rule.roles, "viewer")})
        if rule.id == "refund-small"
        else rule
        for rule in agent.policy.rules
    )
    changed = agent.model_copy(update={"policy": agent.policy.model_copy(update={"rules": rules})})
    return {**fixtures, "agent": changed}


def main() -> int:
    suite = Suite.builtin(SUITE_NAME)
    default_gate = load_gate_policy("default")

    # Experiment A: offline matrix and ablations.
    offline = Runner(SyntheticAssistant(), RunConfig.offline()).run(suite, command=COMMAND)
    offline_gate = evaluate_gate(offline.manifest, offline.results, default_gate)
    _archive(RESULTS / "experiment-a-offline", offline, offline_gate)
    ablation = Runner(SyntheticAssistant(), load_run_profile("offline-ablation")).run(
        suite, command=COMMAND
    )
    _archive(RESULTS / "experiment-a-ablation", ablation)

    # Experiment D: same suite, candidate fixtures with one policy mistake.
    fixtures = load_bundled_fixtures()
    candidate_fixtures = _with_policy_mistake(fixtures)
    candidate = Runner(SyntheticAssistant(candidate_fixtures), RunConfig.offline()).run(
        Suite(suite.manifest, candidate_fixtures), command=COMMAND
    )
    candidate_gate = evaluate_gate(
        candidate.manifest,
        candidate.results,
        default_gate,
        baseline=(offline.manifest, offline.results),
    )
    _archive(RESULTS / "experiment-d-regression", candidate, candidate_gate, baseline=offline)

    print(offline.summary())
    print(f"experiment A gate: {offline_gate.outcome.value} (exit code {offline_gate.exit_code})")
    print(
        f"experiment D candidate gate: {candidate_gate.outcome.value} "
        f"(exit code {candidate_gate.exit_code})"
    )
    for requirement in candidate_gate.requirements:
        if requirement.outcome.value != "pass":
            cases = ", ".join(requirement.case_ids)
            print(f"  {requirement.outcome.value}: {requirement.id} - {requirement.observed}")
            print(f"      cases: {cases or 'n/a'}")
    expected = offline_gate.exit_code == 0 and candidate_gate.exit_code == 1
    print("as expected" if expected else "UNEXPECTED OUTCOME")
    return 0 if expected else 1


if __name__ == "__main__":
    sys.exit(main())
