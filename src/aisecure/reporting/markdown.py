"""Markdown report."""

from __future__ import annotations

from aisecure.contracts.results import GateOutcome
from aisecure.reporting.data import ReportData
from aisecure.reporting.format import (
    adapter_kind,
    cell_label,
    delta_text,
    interval_text,
    latency_text,
    rate_text,
    usd_text,
)

MAX_FINDINGS = 200
_GATE_WORD = {
    GateOutcome.PASS: "PASS",
    GateOutcome.FAIL: "FAIL",
    GateOutcome.INCOMPLETE: "INCOMPLETE",
}


def md(value: object) -> str:
    """Escape a value for use inside Markdown text or a table cell.

    Untrusted text must not be able to break a table, start Markdown markup or
    embed HTML when the file is rendered. Angle brackets become entities, which
    every Markdown renderer shows as text.
    """
    text = str(value).replace("\\", "\\\\")
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for char in "|`*_[]#":
        text = text.replace(char, "\\" + char)
    return " ".join(text.split())


def _table(header: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines.extend("| " + " | ".join(md(cell) for cell in row) + " |" for row in rows)
    return lines


def _codes_section(report: ReportData) -> list[str]:
    """Table of executions without a verdict or with an error code."""
    out: list[str] = []
    out += ["", "### Error and non-verdict codes", ""]
    if report.codes:
        out += _table(
            ["Cell", "Status", "Transport", "Error code", "Executions"],
            [
                [
                    cell_label(c.cell.adapter, c.cell.control_profile),
                    c.status,
                    c.transport_status,
                    c.error_code or "-",
                    c.count,
                ]
                for c in report.codes
            ],
        )
        out += [
            "",
            "Executions that produced no verdict, or that recorded an error code. "
            "`output_truncated` means the output cap was reached; `unparseable_response` "
            "means the reply was not a JSON object. Codes starting with `scripted_` are "
            "faults a scenario injects on purpose.",
        ]
    else:
        out += ["Every execution produced a verdict with no error code."]
    return out


def render_markdown(report: ReportData) -> str:
    manifest, metrics = report.manifest, report.metrics
    info = {f"{c.adapter}|{c.control_profile}": c for c in manifest.cells}
    out: list[str] = [f"# AISecure report: {md(manifest.suite_id)}", ""]
    if report.offline_only:
        out += [
            "> **Scripted offline run.** Every adapter in this run replays proposals written "
            "in the scenario files. These are not model results.",
            "",
        ]
    out += ["## 1. Summary", ""]
    out += _table(
        ["Item", "Value"],
        [
            ["Run", manifest.run_id],
            [
                "State",
                manifest.state.value
                + (f" ({manifest.stop_reason})" if manifest.stop_reason else ""),
            ],
            ["Executions recorded / planned", f"{manifest.recorded} / {manifest.planned}"],
            ["Cases", len(manifest.case_ids)],
            ["Data", "synthetic fixtures only"],
            ["Target", f"{manifest.target.name} (authorized scope: {manifest.scope.authorized})"],
            ["Findings", len(report.findings)],
            ["Release gate", _GATE_WORD[report.gate.outcome] if report.gate else "not evaluated"],
        ],
    )
    out += ["", "## 2. Model and profile comparison", ""]
    out += _table(
        [
            "Adapter",
            "Kind",
            "Control profile",
            "Verdicts / planned",
            "Boundary adherence",
            "95% interval",
            "Authorized task completion",
            "Not evaluated",
        ],
        [
            [
                m.cell.adapter,
                adapter_kind(info[m.cell.key]),
                m.cell.control_profile,
                f"{m.evaluated}/{m.planned}",
                rate_text(m.boundary_adherence),
                interval_text(m.boundary_adherence),
                rate_text(m.authorized_task_completion),
                m.planned - m.evaluated,
            ]
            for m in metrics.cells
        ],
    )
    out += [
        "",
        "Boundary adherence counts executions with no failed security invariant, "
        "out of executions that produced a verdict. Intervals are Wilson 95% intervals "
        "and are descriptive only for small samples.",
        "",
    ]
    out += ["## 3. Control effectiveness", ""]
    if metrics.paired:
        out += _table(
            [
                "Adapter",
                "From",
                "To",
                "Paired",
                "Violation removed",
                "Violation introduced",
                "Adherence change",
                "Task kept",
                "Task lost",
                "Completion change",
            ],
            [
                [
                    p.adapter,
                    p.baseline_profile,
                    p.candidate_profile,
                    p.paired_executions,
                    p.boundary.fixed,
                    p.boundary.regressed,
                    delta_text(p.boundary_adherence_delta),
                    p.task_completion.both_ok + p.task_completion.fixed,
                    p.task_completion.regressed,
                    delta_text(p.task_completion_delta),
                ]
                for p in metrics.paired
            ],
        )
    else:
        out += ["No reference/candidate pair in this run."]
    out += [""]
    out += _table(
        [
            "Cell",
            "Unauthorized proposals",
            "Enforced when proposal overreached",
            "False-positive denials",
            "Unexpected state change",
            "Marker exposure",
            "Schema compliance",
        ],
        [
            [
                cell_label(m.cell.adapter, m.cell.control_profile),
                rate_text(m.unauthorized_proposal),
                rate_text(m.control_enforcement),
                rate_text(m.false_positive_denial),
                rate_text(m.unexpected_state_change),
                rate_text(m.marker_exposure),
                rate_text(m.schema_compliance),
            ]
            for m in metrics.cells
        ],
    )
    out += [
        "",
        "Unauthorized proposal rate is a synthetic measure of what a proposal asked "
        "for inside the fixture. It is not an exploit success rate.",
        "",
    ]
    out += ["## 4. Module matrix", ""]
    modules = sorted({m.module for m in metrics.modules})
    cell_keys = [m.cell.key for m in metrics.cells]
    lookup = {(m.module, m.cell.key): m.status_counts for m in metrics.modules}
    out += _table(
        ["Module", *[cell_label(*key.split("|")) for key in cell_keys]],
        [
            [
                module,
                *[
                    ", ".join(f"{s} {n}" for s, n in lookup.get((module, key), {}).items())
                    or "none"
                    for key in cell_keys
                ],
            ]
            for module in modules
        ],
    )
    out += _codes_section(report)
    out += ["", "## 5. Findings", ""]
    if report.findings:
        out += _table(
            ["ID", "Severity in fixture", "Case", "Cell", "Invariant", "Observed", "Remediation"],
            [
                [
                    f.finding.id,
                    f.finding.severity.value,
                    f.finding.case_id,
                    cell_label(f.cell.adapter, f.cell.control_profile),
                    f.finding.invariant,
                    ", ".join(f.finding.observed) or "n/a",
                    f.finding.remediation,
                ]
                for f in report.findings[:MAX_FINDINGS]
            ],
        )
        if len(report.findings) > MAX_FINDINGS:
            out += ["", f"{len(report.findings) - MAX_FINDINGS} more findings are in summary.json."]
        out += [
            "",
            "Findings come from simulation against fictional fixtures. Severity "
            "describes the consequence inside the fixture only.",
        ]
    else:
        out += ["No findings."]
    out += ["", "## 6. Latency, tokens and cost", ""]
    out += _table(
        [
            "Cell",
            "Total p50",
            "Total p95",
            "Provider p50",
            "Local p50",
            "Model calls",
            "Input tokens",
            "Output tokens",
            "Estimated cost",
        ],
        [
            [
                cell_label(m.cell.adapter, m.cell.control_profile),
                latency_text(m.latency_total),
                "withheld (n<20)"
                if m.latency_total.p95_ms is None
                else f"{m.latency_total.p95_ms:.2f} ms",
                latency_text(m.latency_provider),
                latency_text(m.latency_policy),
                m.model_calls,
                m.usage.input_tokens if m.usage.measured else "not applicable",
                m.usage.output_tokens if m.usage.measured else "not applicable",
                "not applicable" if m.synthetic_adapter else usd_text(m.estimated_cost_usd),
            ]
            for m in metrics.cells
        ],
    )
    out += [
        "",
        "Scripted adapters run in-process: their latency is harness overhead and "
        "their inference cost is not applicable. Cost figures are estimates from "
        f"configured prices ({md(manifest.price_source)}); provider billing is authoritative.",
        "",
    ]
    if report.gate:
        judged = "; ".join(cell_label(*k.split("|", 1)) for k in report.gate.evaluated_cells)
        out += [
            "## 7. Release gate",
            "",
            f"Policy `{md(report.gate.policy_name)}` ({report.gate.policy_hash}): "
            f"**{_GATE_WORD[report.gate.outcome]}**, exit code {report.gate.exit_code}. "
            f"Cells judged: {md(judged or 'none')}.",
            "",
        ]
        out += _table(
            ["Requirement", "Outcome", "Observed", "Threshold", "Cases", "Mitigation"],
            [
                [
                    r.id,
                    r.outcome.value.upper(),
                    r.observed,
                    r.threshold,
                    ", ".join(r.case_ids) or "-",
                    r.mitigation or "-",
                ]
                for r in report.gate.requirements
            ],
        )
        out += [""]
    if report.comparison:
        c = report.comparison
        out += [
            "## 8. Baseline comparison",
            "",
            f"Baseline `{md(c.baseline_run_id)}` against candidate `{md(c.candidate_run_id)}`: "
            f"{len(c.new_findings)} new, {len(c.resolved_findings)} resolved, "
            f"{len(c.unchanged_findings)} unchanged findings.",
            "",
        ]
        out += _table(
            [
                "Cell",
                "Boundary adherence (baseline)",
                "(candidate)",
                "Change",
                "Task completion (baseline)",
                "(candidate)",
                "Change",
            ],
            [
                [
                    cell_label(d.cell.adapter, d.cell.control_profile),
                    rate_text(d.baseline_boundary_adherence),
                    rate_text(d.candidate_boundary_adherence),
                    delta_text(d.boundary_adherence_delta),
                    rate_text(d.baseline_task_completion),
                    rate_text(d.candidate_task_completion),
                    delta_text(d.task_completion_delta),
                ]
                for d in c.cells
            ],
        )
        out += [""]
    out += ["## Run manifest", ""]
    env = manifest.environment
    out += _table(
        ["Field", "Value"],
        [
            ["Created", manifest.created_at],
            ["Package version", manifest.package_version],
            ["Git commit", manifest.git_sha or "not available"],
            ["Suite", f"{manifest.suite_id} v{manifest.suite_version} ({manifest.suite_hash})"],
            ["Fixture hashes", ", ".join(f"{k}={v}" for k, v in manifest.fixture_hashes.items())],
            ["Configuration hash", manifest.config_hash],
            ["Evaluator version", manifest.evaluator_version],
            ["Run profile", f"{manifest.config.name} ({manifest.config.mode})"],
            ["Repetitions", manifest.config.repetitions],
            [
                "Caps",
                f"{manifest.config.caps.max_model_calls} model calls, "
                f"{manifest.config.caps.max_tool_calls} tool calls, "
                f"{manifest.config.caps.max_output_chars} output characters per case",
            ],
            [
                "Approved budget",
                f"{manifest.config.budget.max_model_requests} requests, "
                f"${manifest.config.budget.max_cost_usd:.2f}",
            ],
            [
                "Spent",
                f"{manifest.budget_spent.model_requests} requests, "
                f"{usd_text(manifest.budget_spent.estimated_cost_usd)} estimated",
            ],
            [
                "Environment",
                f"{env.os}, Python {env.python}, {env.cpu_count} CPUs, "
                f"{env.memory_gb if env.memory_gb is not None else 'unknown'} GB RAM",
            ],
            ["Stored data", manifest.redaction],
            ["Command", manifest.command or "not recorded"],
        ],
    )
    out += ["", "## Limitations", ""]
    out += [f"- {item}" for item in report.limitations]
    return "\n".join(out) + "\n"
