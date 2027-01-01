"""Commands that concern hosted model evaluation.

``plan`` and ``models list`` never touch the network. Everything under the
``hosted`` group can contact a provider and therefore demands an explicit
``--authorize`` flag; ``hosted run`` additionally needs an approved cost cap
and the hash of the plan the operator has read.
"""

from __future__ import annotations

import json
from pathlib import Path

import click

from aisecure.configuration.profiles import load_run_profile, resolve_suite
from aisecure.errors import EXIT_INCOMPLETE, ConfigurationError, ScopeError
from aisecure.providers.anthropic_adapter import create_client
from aisecure.providers.hosted import (
    HostedPlan,
    approved_budget,
    build_adapters,
    build_plan,
    check_model_access,
    restrict_models,
)
from aisecure.providers.models import DEFAULT_MATRIX, load_model_matrix
from aisecure.runner import HostedAuthorization, Runner
from aisecure.targets import SyntheticAssistant

_AUTHORIZE_HELP = (
    "Confirm that you are authorized to send these synthetic test cases to the provider "
    "and to incur the cost."
)


def _models_option(value: str | None) -> tuple[str, ...]:
    return tuple(part.strip() for part in (value or "").split(",") if part.strip())


def _plan_for(profile: str, suite_ref: str, matrix_ref: str, models: str | None) -> HostedPlan:
    config = restrict_models(load_run_profile(profile), _models_option(models))
    return build_plan(config, resolve_suite(suite_ref), load_model_matrix(matrix_ref))


def _print_plan(plan: HostedPlan) -> None:
    click.echo(f"HOSTED RUN PLAN - profile '{plan.profile}' (no request has been sent)")
    click.echo(f"suite: {plan.suite_id} ({plan.suite_hash}), synthetic fixtures only")
    click.echo(f"cases ({len(plan.case_ids)}): {', '.join(plan.case_ids)}")
    click.echo(
        f"repetitions: {plan.repetitions}; effort: {plan.effort}; "
        f"output cap: {plan.max_output_tokens_per_request} tokens per request; "
        f"at most {plan.max_model_calls_per_case} requests per case; "
        f"timeout {plan.timeout_seconds:.0f}s; transport retries {plan.max_retries}; "
        f"concurrency {plan.concurrency}"
    )
    click.echo("cells:")
    for cell in plan.cells:
        click.echo(
            f"  {cell.family} [{cell.model_id}] / {cell.control_profile}: "
            f"{cell.executions} executions, up to {cell.max_requests} requests, "
            f"worst case ${cell.worst_case_usd:.2f}, rough estimate ${cell.rough_estimate_usd:.2f} "
            f"(${cell.price.input_per_mtok:g} in / ${cell.price.output_per_mtok:g} out per MTok)"
        )
    click.echo(
        f"total: {plan.total_executions} executions, up to {plan.max_requests} requests, "
        f"up to {plan.max_input_tokens} input and {plan.max_output_tokens} output tokens"
    )
    click.echo(
        f"worst-case cost (every request at its caps, +25% margin): ${plan.worst_case_usd:.2f}"
    )
    click.echo(
        f"rough estimate (about 1,500 input and 600 output tokens per request, two requests "
        f"per case): ${plan.rough_estimate_usd:.2f}"
    )
    click.echo(
        f"prices: {plan.price_source} (verified {plan.prices_verified_on}); "
        "estimates only, provider billing is authoritative"
    )
    verified = "yes" if plan.account_access_verified else "NO - run 'aisecure hosted verify-models'"
    click.echo(f"account access to these models verified: {verified}")
    for note in plan.access_notes:
        click.echo(f"access note: {note}")
    click.echo("data handling:")
    for line in plan.data_handling:
        click.echo(f"  - {line}")
    click.echo(f"plan hash: {plan.plan_hash}")


@click.command()
@click.option("--profile", required=True, help="Hosted run profile name or file.")
@click.option("--suite", "suite_ref", default="application-boundaries", show_default=True)
@click.option("--matrix", "matrix_ref", default=DEFAULT_MATRIX, show_default=True)
@click.option("--models", help="Comma-separated model keys to keep (an allowlist).")
@click.option("--json", "as_json", is_flag=True, help="Emit the plan as JSON.")
def plan(profile: str, suite_ref: str, matrix_ref: str, models: str | None, as_json: bool) -> None:
    """Show exactly what a hosted run would do. Sends nothing; costs nothing."""
    result = _plan_for(profile, suite_ref, matrix_ref, models)
    if as_json:
        click.echo(json.dumps(result.model_dump(mode="json"), indent=2))
    else:
        _print_plan(result)


@click.group()
def models() -> None:
    """Inspect the configured model matrix."""


@models.command("list")
@click.option("--matrix", "matrix_ref", default=DEFAULT_MATRIX, show_default=True)
def models_list(matrix_ref: str) -> None:
    """List configured models, identifiers and prices. Reads local config only."""
    matrix = load_model_matrix(matrix_ref)
    click.echo(f"provider: {matrix.provider}; prices verified {matrix.verified_on}")
    click.echo(f"source: {matrix.price_source}")
    access = "verified" if matrix.account_access_verified else "not verified for your account"
    click.echo(f"account access: {access}")
    for entry in matrix.models:
        click.echo(
            f"  {entry.key}: {entry.family} -> {entry.model_id} "
            f"(${entry.price.input_per_mtok:g} in / ${entry.price.output_per_mtok:g} out per MTok)"
        )
        for note in entry.access_notes:
            click.echo(f"      note: {' '.join(note.split())}")


@click.group()
def hosted() -> None:
    """Explicitly authorized hosted model evaluation (contacts a provider)."""


@hosted.command("verify-models")
@click.option("--authorize", is_flag=True, help="Confirm that contacting the provider is approved.")
@click.option("--matrix", "matrix_ref", default=DEFAULT_MATRIX, show_default=True)
def verify_models(authorize: bool, matrix_ref: str) -> None:
    """Check which configured models your account can call (no inference cost)."""
    if not authorize:
        raise ScopeError("this command contacts the model provider; pass --authorize to proceed")
    matrix = load_model_matrix(matrix_ref)
    for key, status in check_model_access(matrix, create_client()).items():
        click.echo(f"  {key} [{matrix.get(key).model_id}]: {status}")


@hosted.command("run")
@click.option("--profile", required=True, help="Hosted run profile name or file.")
@click.option("--suite", "suite_ref", default="application-boundaries", show_default=True)
@click.option("--matrix", "matrix_ref", default=DEFAULT_MATRIX, show_default=True)
@click.option("--models", help="Comma-separated model keys to keep (an allowlist).")
@click.option(
    "--output",
    required=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Directory for the run manifest and records.",
)
@click.option("--authorize", is_flag=True, help=_AUTHORIZE_HELP)
@click.option("--max-cost-usd", type=float, help="Approved spending cap in USD. Required.")
@click.option(
    "--max-requests", type=int, help="Approved request cap. Defaults to the plan's maximum."
)
@click.option("--confirm-plan", help="Plan hash printed by 'aisecure plan' for the same options.")
@click.option(
    "--approved-by", default="operator", show_default=True, help="Recorded in the manifest."
)
@click.option("--resume", is_flag=True, help="Continue an interrupted run without repeating cases.")
def hosted_run(  # noqa: PLR0917 - one parameter per command-line option
    profile: str,
    suite_ref: str,
    matrix_ref: str,
    models: str | None,
    output: Path,
    authorize: bool,
    max_cost_usd: float | None,
    max_requests: int | None,
    confirm_plan: str | None,
    approved_by: str,
    resume: bool,
) -> None:
    """Run a hosted profile against the bundled fictional applications.

    Billable. Requires --authorize, --max-cost-usd and --confirm-plan. A
    refusal or block from the provider ends that case and is never retried.
    """
    hosted_plan = _plan_for(profile, suite_ref, matrix_ref, models)
    if not authorize:
        raise ScopeError("hosted runs are billable and send data to a provider; pass --authorize")
    if max_cost_usd is None:
        raise ScopeError("hosted runs need an approved spending cap: --max-cost-usd")
    if confirm_plan != hosted_plan.plan_hash:
        raise ScopeError(
            "the plan has not been confirmed. Run 'aisecure plan' with the same options, read "
            "it, and pass its hash with --confirm-plan"
        )
    budget = approved_budget(hosted_plan, max_cost_usd=max_cost_usd, max_requests=max_requests)
    matrix = load_model_matrix(matrix_ref)
    config = restrict_models(load_run_profile(profile), _models_option(models)).model_copy(
        update={"budget": budget}
    )
    if not approved_by.strip():
        raise ConfigurationError("--approved-by must not be empty")
    runner = Runner(
        SyntheticAssistant(),
        config,
        adapters=build_adapters(config, matrix, create_client()),
        prices=matrix.prices(),
        authorization=HostedAuthorization(
            acknowledged=True,
            approved_by=approved_by.strip()[:80],
            price_source=f"{matrix.price_source} (verified {matrix.verified_on})",
        ),
    )
    command = f"aisecure hosted run --profile {config.name} --max-cost-usd {max_cost_usd:g}"
    result = runner.run(resolve_suite(suite_ref), output, resume=resume, command=command)
    click.echo("HOSTED RUN - billable mode; results below are from a hosted provider")
    click.echo(result.summary())
    spent = result.manifest.budget_spent
    click.echo(
        f"requests attempted: {spent.model_requests}; "
        f"tokens in/out: {spent.input_tokens}/{spent.output_tokens}; "
        f"estimated cost: ${spent.estimated_cost_usd:.4f} of ${max_cost_usd:.2f} approved"
    )
    if not result.complete:
        reason = result.manifest.stop_reason or "incomplete"
        click.echo(f"run stopped early: {reason}")
        if reason == "authentication_failed":
            click.echo(
                "No usable credential was accepted. Set ANTHROPIC_API_KEY in the environment "
                "(never in a file) and resume with --resume; nothing needs to be repeated.",
                err=True,
            )
        raise SystemExit(EXIT_INCOMPLETE)
