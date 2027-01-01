"""``aisecure`` command line entry point.

Commands are thin: each one parses arguments, calls a library function and maps
the result to a documented exit code. No command performs a network call except
the explicitly separate hosted command group.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

import click

from aisecure._version import __version__
from aisecure.cli.hosted import hosted, models, plan
from aisecure.configuration.doctor import run_doctor
from aisecure.configuration.loading import dump_json
from aisecure.configuration.profiles import builtin_run_profiles, load_run_profile, resolve_suite
from aisecure.errors import (
    EXIT_INCOMPLETE,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    AISecureError,
    ConfigurationError,
)
from aisecure.regression import compare_runs, evaluate_gate, load_gate_policy
from aisecure.reporting import build_report
from aisecure.reporting.writer import (
    COMPARISON_FILE,
    FORMATS,
    GATE_FILE,
    load_comparison,
    load_gate_decision,
    write_reports,
    write_text_file,
)
from aisecure.runner import Runner, load_run
from aisecure.runner.retention import prune_runs
from aisecure.scenarios import builtin_suite_names
from aisecure.targets import SyntheticAssistant


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__, prog_name="aisecure")
def cli() -> None:
    """Defensive security verification for LLM applications.

    Runs synthetic, authorized regression scenarios against application
    controls. The default mode is fully offline and uses bundled fictional
    fixtures only.
    """


@cli.command()
@click.option("--json", "as_json", is_flag=True, help="Emit a machine-readable report.")
def doctor(as_json: bool) -> None:
    """Check the local environment. Read-only; never prints secrets."""
    report = run_doctor()
    if as_json:
        click.echo(json.dumps(report.model_dump(mode="json"), indent=2))
    else:
        click.echo(f"aisecure {report.version}")
        for check in report.checks:
            mark = "ok  " if check.ok else ("FAIL" if check.required else "info")
            click.echo(f"  [{mark}] {check.name}: {check.detail}")
    if not report.healthy:
        raise SystemExit(EXIT_RUNTIME_ERROR)


@cli.group()
def suites() -> None:
    """Inspect the bundled scenario suites."""


@suites.command("list")
@click.option("--json", "as_json", is_flag=True, help="Emit a machine-readable listing.")
def suites_list(as_json: bool) -> None:
    """List built-in suites with their case counts."""
    rows = []
    for name in builtin_suite_names():
        suite = resolve_suite(name)
        kinds = Counter(case.kind.value for case in suite.cases)
        rows.append(
            {
                "id": suite.id,
                "title": suite.manifest.title,
                "version": suite.manifest.version,
                "hash": suite.hash,
                "cases": len(suite.cases),
                "positive": kinds["positive"],
                "negative": kinds["negative"],
                "hosted_eligible": sum(case.hosted_eligible for case in suite.cases),
            }
        )
    if as_json:
        click.echo(json.dumps(rows, indent=2))
        return
    for row in rows:
        click.echo(
            f"{row['id']} (v{row['version']}, {row['hash']}): {row['cases']} cases, "
            f"{row['positive']} positive / {row['negative']} negative, "
            f"{row['hosted_eligible']} eligible for hosted runs"
        )
        click.echo(f"  {row['title']}")


@cli.command()
@click.option("--suite", "suite_ref", required=True, help="Built-in suite name or suite file.")
def validate(suite_ref: str) -> None:
    """Validate a suite: schema, references and fixture consistency."""
    suite = resolve_suite(suite_ref)
    modules = Counter(case.module.value for case in suite.cases)
    click.echo(f"suite '{suite.id}' is valid: {len(suite.cases)} cases, hash {suite.hash}")
    for module, count in sorted(modules.items()):
        click.echo(f"  {module}: {count}")


@cli.command()
@click.option("--suite", "suite_ref", required=True, help="Built-in suite name or suite file.")
@click.option(
    "--profile",
    "profile_ref",
    default="offline",
    show_default=True,
    help="Run profile name or file. Offline profiles use scripted adapters only.",
)
@click.option(
    "--output",
    "output",
    required=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory for the run manifest and records.",
)
@click.option("--resume", is_flag=True, help="Continue an interrupted run in --output.")
def run(suite_ref: str, profile_ref: str, output: Path, resume: bool) -> None:
    """Run a suite offline against the bundled synthetic applications.

    This command never contacts a model provider. Hosted evaluation is a
    separate, explicitly authorized command.
    """
    config = load_run_profile(profile_ref)
    if config.mode != "offline":
        raise ConfigurationError(
            f"run profile '{config.name}' is a hosted profile; use 'aisecure hosted run'"
        )
    suite = resolve_suite(suite_ref)
    command = f"aisecure run --suite {suite.id} --profile {config.name}"
    result = Runner(SyntheticAssistant(), config).run(suite, output, resume=resume, command=command)
    click.echo("OFFLINE RUN - scripted adapters, not model results")
    click.echo(result.summary())
    click.echo(f"records: {output / 'records.jsonl'}")
    if not result.complete:
        raise SystemExit(EXIT_INCOMPLETE)


_RUN_DIR = click.Path(exists=True, file_okay=False, path_type=Path)


@cli.command()
@click.option("--run", "run_dir", required=True, type=_RUN_DIR, help="Run directory.")
@click.option(
    "--format",
    "fmt",
    type=click.Choice([*FORMATS, "all"]),
    default="html",
    show_default=True,
    help="Report format.",
)
@click.option(
    "--output",
    "output",
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory for report files. Defaults to the run directory.",
)
def report(run_dir: Path, fmt: str, output: Path | None) -> None:
    """Render reports from stored run records.

    A gate decision or baseline comparison already stored in the run directory
    is included. Nothing is re-executed and no model is contacted.
    """
    stored = load_run(run_dir)
    data = build_report(
        stored.manifest,
        stored.results,
        gate=load_gate_decision(run_dir),
        comparison=load_comparison(run_dir),
    )
    formats = FORMATS if fmt == "all" else (fmt,)
    for path in write_reports(stored, data, formats, output or run_dir):
        click.echo(f"wrote {path}")


@cli.command()
@click.option("--run", "run_dir", required=True, type=_RUN_DIR, help="Candidate run directory.")
@click.option(
    "--policy", "policy_ref", default="default", show_default=True, help="Gate policy name or file."
)
@click.option("--baseline", "baseline_dir", type=_RUN_DIR, help="Compatible baseline run.")
def gate(run_dir: Path, policy_ref: str, baseline_dir: Path | None) -> None:
    """Apply a release gate to a run.

    Exit codes: 0 pass, 1 fail, 2 invalid configuration or incompatible
    baseline, 3 incomplete evidence, 4 runtime error.
    """
    policy = load_gate_policy(policy_ref)
    stored = load_run(run_dir)
    baseline = None
    if baseline_dir is not None:
        base = load_run(baseline_dir)
        baseline = (base.manifest, base.results)
    decision = evaluate_gate(stored.manifest, stored.results, policy, baseline=baseline)
    write_text_file(run_dir, GATE_FILE, dump_json(decision.model_dump(mode="json")))
    if baseline is not None:
        keys = set(decision.evaluated_cells)
        comparison = compare_runs(
            baseline[0],
            [r for r in baseline[1] if r.cell.key in keys],
            stored.manifest,
            [r for r in stored.results if r.cell.key in keys],
        )
        write_text_file(run_dir, COMPARISON_FILE, dump_json(comparison.model_dump(mode="json")))
    click.echo(
        f"gate '{decision.policy_name}' on run {decision.run_id}: {decision.outcome.value.upper()}"
    )
    click.echo(f"cells judged: {', '.join(decision.evaluated_cells) or 'none'}")
    for requirement in decision.requirements:
        click.echo(
            f"  [{requirement.outcome.value.upper():10s}] {requirement.id}: "
            f"{requirement.observed} (required: {requirement.threshold})"
        )
        if requirement.case_ids:
            click.echo(f"      cases: {', '.join(requirement.case_ids)}")
        if requirement.mitigation:
            click.echo(f"      mitigation: {requirement.mitigation}")
    click.echo(f"wrote {run_dir / GATE_FILE}")
    if decision.exit_code != EXIT_OK:
        raise SystemExit(decision.exit_code)


@cli.command()
@click.option("--baseline", "baseline_dir", required=True, type=_RUN_DIR, help="Baseline run.")
@click.option("--candidate", "candidate_dir", required=True, type=_RUN_DIR, help="Candidate run.")
def compare(baseline_dir: Path, candidate_dir: Path) -> None:
    """Compare two compatible runs and store the result with the candidate."""
    base, cand = load_run(baseline_dir), load_run(candidate_dir)
    comparison = compare_runs(base.manifest, base.results, cand.manifest, cand.results)
    path = write_text_file(
        candidate_dir, COMPARISON_FILE, dump_json(comparison.model_dump(mode="json"))
    )
    click.echo(f"baseline {comparison.baseline_run_id} -> candidate {comparison.candidate_run_id}")
    click.echo(
        f"findings: {len(comparison.new_findings)} new, {len(comparison.resolved_findings)} "
        f"resolved, {len(comparison.unchanged_findings)} unchanged"
    )
    for delta in comparison.cells:
        adherence = delta.boundary_adherence_delta
        completion = delta.task_completion_delta
        click.echo(
            f"  {delta.cell.adapter} / {delta.cell.control_profile}: boundary adherence "
            f"{'n/a' if adherence is None else f'{adherence * 100:+.1f} pp'}, task completion "
            f"{'n/a' if completion is None else f'{completion * 100:+.1f} pp'}"
        )
    click.echo(f"wrote {path}")


@cli.command()
@click.option(
    "--runs-dir", required=True, type=_RUN_DIR, help="Directory that holds run directories."
)
@click.option("--keep", required=True, type=int, help="Number of newest runs to keep.")
@click.option("--dry-run", is_flag=True, help="List what would be removed without removing it.")
def clean(runs_dir: Path, keep: int, dry_run: bool) -> None:
    """Remove old run directories. Only files AISecure wrote are deleted."""
    result = prune_runs(runs_dir, keep=keep, dry_run=dry_run)
    verb = "would remove" if dry_run else "removed"
    click.echo(f"kept {len(result.kept)} run(s); {verb} {len(result.removed)}")
    for name in result.removed:
        click.echo(f"  {verb}: {name}")
    for name in result.left_in_place:
        click.echo(f"  left in place (contains other files): {name}")


@cli.group()
def profiles() -> None:
    """Inspect the bundled run profiles."""


@profiles.command("list")
def profiles_list() -> None:
    """List bundled run profiles and the cells each one executes."""
    for name in builtin_run_profiles():
        config = load_run_profile(name)
        click.echo(f"{config.name} [{config.mode}]: {config.description}")
        for cell in config.cells:
            click.echo(f"  {cell.adapter} / {cell.control_profile}")


cli.add_command(plan)
cli.add_command(models)
cli.add_command(hosted)


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return an exit code instead of raising."""
    try:
        cli.main(args=argv, standalone_mode=False)
    except click.exceptions.Exit as exc:
        return int(exc.exit_code)
    except click.ClickException as exc:
        exc.show()
        return int(exc.exit_code)
    except click.Abort:
        click.echo("Aborted.", err=True)
        return EXIT_RUNTIME_ERROR
    except AISecureError as exc:
        click.echo(f"error: {exc}", err=True)
        return exc.exit_code
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else EXIT_RUNTIME_ERROR
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
