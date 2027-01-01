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
from aisecure.configuration.doctor import run_doctor
from aisecure.configuration.profiles import builtin_run_profiles, load_run_profile, resolve_suite
from aisecure.errors import (
    EXIT_INCOMPLETE,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    AISecureError,
    ConfigurationError,
)
from aisecure.runner import Runner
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
