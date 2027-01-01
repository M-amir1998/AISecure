"""``aisecure`` command line entry point.

Commands are thin: each one parses arguments, calls a library function and maps
the result to a documented exit code. No command performs a network call except
the explicitly separate hosted command group.
"""

from __future__ import annotations

import json
import sys

import click

from aisecure._version import __version__
from aisecure.configuration.doctor import run_doctor
from aisecure.errors import EXIT_OK, EXIT_RUNTIME_ERROR, AISecureError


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
