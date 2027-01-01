"""Self-contained HTML report.

The page has no script, loads nothing from the network and carries a content
security policy that forbids both. Every value that did not originate in this
module is passed through ``esc`` before it is written, so text from scenarios,
configuration or a provider is always rendered as text.
"""

from __future__ import annotations

import html
from collections.abc import Sequence

from aisecure._version import __version__
from aisecure.contracts.results import GateOutcome
from aisecure.evaluators.metrics import CellMetrics, Rate
from aisecure.reporting.data import ReportData
from aisecure.reporting.format import (
    adapter_kind,
    cell_label,
    delta_text,
    interval_text,
    latency_text,
    ms_text,
    rate_text,
    usd_text,
)

MAX_FINDINGS = 300

# Pass/warn/fail colours were checked with a CVD simulator for separation and
# are never the only signal: each is paired with an icon and a word.
_CSS = """
:root{color-scheme:light;--page:#f6f7f9;--surface:#ffffff;--ink:#14213d;--muted:#5b6472;
--line:#e3e7ec;--axis:#c3c9d1;--series:#257de0;--track:#d6e7fb;--pass:#0d9488;--warn:#d98a00;
--fail:#b91c1c;--pass-bg:#e3f4f2;--warn-bg:#fbf0d9;--fail-bg:#fbe6e6;--none-bg:#eceff3}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#0b1220;--surface:#111827;
--ink:#e8ecf2;--muted:#9aa4b2;--line:#263041;--axis:#3a4558;--series:#338ced;--track:#1b2f4d;
--pass:#12a594;--warn:#c98f00;--fail:#e5484d;--pass-bg:#10302e;--warn-bg:#33290d;
--fail-bg:#3a1719;--none-bg:#1c2433}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1120px;margin:0 auto;padding:32px 24px 64px}
header h1{font-size:26px;line-height:1.2;margin:0 0 4px;text-wrap:balance}
header p{margin:0;color:var(--muted)}
h2{font-size:18px;margin:40px 0 12px;text-wrap:balance}
h3{font-size:15px;margin:20px 0 8px}
p{margin:8px 0;max-width:75ch}
.note{color:var(--muted);font-size:13px}
.banner{margin:20px 0 0;padding:12px 16px;border:1px solid var(--warn);border-radius:8px;
background:var(--warn-bg);font-weight:600}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:20px}
.tile{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .label{color:var(--muted);font-size:13px}
.tile .value{font-size:24px;font-weight:650;line-height:1.25;margin-top:2px}
.tile .sub{color:var(--muted);font-size:13px}
.card{background:var(--surface);border:1px solid var(--line);border-radius:10px;
padding:16px;margin:12px 0}
.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{padding:7px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-weight:600;white-space:nowrap}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
tr:last-child td{border-bottom:0}
code{font:12.5px ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
td.nowrap,td.nowrap code{white-space:nowrap;overflow-wrap:normal}
td.wide{min-width:220px}
.chip{display:inline-flex;align-items:center;gap:5px;padding:1px 8px;border-radius:999px;
font-size:12.5px;font-weight:600;white-space:nowrap;background:var(--none-bg)}
.chip::before{font-weight:700}
.chip.pass{background:var(--pass-bg)}.chip.pass::before{content:"\\2713";color:var(--pass)}
.chip.fail{background:var(--fail-bg)}.chip.fail::before{content:"\\2715";color:var(--fail)}
.chip.warn{background:var(--warn-bg)}.chip.warn::before{content:"!";color:var(--warn)}
.chip.none::before{content:"\\2013";color:var(--muted)}
.meters{display:grid;grid-template-columns:minmax(180px,1.4fr) 3fr minmax(140px,auto);
gap:8px 14px;align-items:center}
.meters .name{font-size:13.5px;overflow-wrap:anywhere}
.meters .name small{display:block;color:var(--muted)}
.meters .fig{font-variant-numeric:tabular-nums;font-size:13.5px;text-align:right;white-space:nowrap}
.track{height:10px;border-radius:5px;background:var(--track);overflow:hidden}
.fill{height:100%;border-radius:5px;background:var(--series)}
.track.na{background:repeating-linear-gradient(135deg,var(--none-bg) 0 6px,var(--surface) 6px 12px)}
svg text{fill:var(--ink);font:12.5px system-ui,-apple-system,"Segoe UI",sans-serif}
svg text.muted{fill:var(--muted)}
ul{padding-left:20px;max-width:80ch}
footer{margin-top:40px;color:var(--muted);font-size:13px}
@media (max-width:640px){.meters{grid-template-columns:1fr}.meters .fig{text-align:left}}
"""

_GATE = {
    GateOutcome.PASS: ("pass", "PASS"),
    GateOutcome.FAIL: ("fail", "FAIL"),
    GateOutcome.INCOMPLETE: ("warn", "INCOMPLETE"),
}
_STATUS_CLASS = {"PASS": "pass", "FAIL": "fail"}


def esc(value: object) -> str:
    """Escape any value for HTML text or attribute context."""
    return html.escape(str(value), quote=True)


def _chip(kind: str, text: object) -> str:
    return f'<span class="chip {kind}">{esc(text)}</span>'


def _table(header: Sequence[tuple[str, bool]], rows: Sequence[Sequence[str]]) -> str:
    """Build a table. Cells are already-escaped HTML fragments."""
    row_list = list(rows)
    numeric = ' class="num"'
    head = "".join(
        f'<th scope="col"{numeric if is_number else ""}>{esc(title)}</th>'
        for title, is_number in header
    )
    body = []
    for row in row_list:
        cells = "".join(
            f"<td{numeric if header[i][1] else ''}>{cell}</td>" for i, cell in enumerate(row)
        )
        body.append(f"<tr>{cells}</tr>")
    return (
        '<div class="scroll"><table><thead><tr>'
        + head
        + "</tr></thead><tbody>"
        + "".join(body)
        + "</tbody></table></div>"
    )


def _meters(rows: Sequence[tuple[str, str, Rate]]) -> str:
    """A meter list: one named ratio per row, each against its own whole."""
    parts = ['<div class="meters">']
    for name, sub, rate in rows:
        figure = esc(rate_text(rate))
        parts.append(f'<div class="name">{esc(name)}<small>{esc(sub)}</small></div>')
        if rate.value is None:
            parts.append(f'<div class="track na" title="No verdicts: {figure}"></div>')
        else:
            width = max(0.0, min(100.0, rate.value * 100))
            parts.append(
                f'<div class="track" title="{figure}"><div class="fill" '
                f'style="width:{width:.1f}%"></div></div>'
            )
        parts.append(f'<div class="fig">{figure}</div>')
    parts.append("</div>")
    return "".join(parts)


def _latency_chart(cells: Sequence[CellMetrics]) -> str:
    """Horizontal bars of median total latency per cell, one series, value at the tip."""
    rows: list[tuple[CellMetrics, float]] = [
        (m, m.latency_total.p50_ms) for m in cells if m.latency_total.p50_ms is not None
    ]
    if not rows:
        return '<p class="note">No latency samples were recorded.</p>'
    top = max(value for _, value in rows) or 1.0
    label_w, bar_w, row_h = 330, 420, 34
    height = len(rows) * row_h + 34
    parts = [
        f'<svg viewBox="0 0 {label_w + bar_w + 170} {height}" role="img" '
        f'aria-label="Median total latency per cell in milliseconds" '
        f'style="width:100%;max-width:{label_w + bar_w + 170}px;height:auto">',
        f'<line x1="{label_w}" y1="6" x2="{label_w}" y2="{height - 28}" '
        'stroke="var(--axis)" stroke-width="1"/>',
    ]
    for index, (metric, value) in enumerate(rows):
        y = index * row_h + 10
        width = max(2.0, value / top * bar_w)
        label = cell_label(metric.cell.adapter, metric.cell.control_profile)
        tip = f"{ms_text(value)} (n={metric.latency_total.n})"
        parts.append(
            f'<text x="{label_w - 10}" y="{y + 14}" text-anchor="end">{esc(label)}</text>'
            f'<path d="M{label_w},{y} h{width - 4:.1f} a4,4 0 0 1 4,4 v10 a4,4 0 0 1 -4,4 '
            f'h-{width - 4:.1f} z" fill="var(--series)">'
            f"<title>{esc(label)}: {esc(tip)}</title></path>"
            f'<text x="{label_w + width + 8:.1f}" y="{y + 14}">{esc(tip)}</text>'
        )
    parts.append(
        f'<text class="muted" x="{label_w}" y="{height - 8}">Median (p50) total time per '
        "execution, milliseconds. n = executions with at least one model call.</text></svg>"
    )
    return "".join(parts)


def _cells_text(keys: Sequence[str]) -> str:
    return "; ".join(cell_label(*key.split("|", 1)) for key in keys) or "none"


def _status_cell(counts: dict[str, int]) -> str:
    if not counts:
        return _chip("none", "none")
    return " ".join(
        _chip(_STATUS_CLASS.get(status, "warn"), f"{status} {number}")
        for status, number in counts.items()
    )


def _codes_section(report: ReportData) -> str:
    """Table of executions without a verdict or with an error code."""
    parts: list[str] = []
    parts.append('</div><div class="card"><h3>Error and non-verdict codes</h3>')
    if report.codes:
        parts.append(
            _table(
                [
                    ("Cell", False),
                    ("Status", False),
                    ("Transport", False),
                    ("Error code", False),
                    ("Executions", True),
                ],
                [
                    [
                        esc(cell_label(c.cell.adapter, c.cell.control_profile)),
                        _chip(_STATUS_CLASS.get(c.status, "warn"), c.status),
                        esc(c.transport_status),
                        f"<code>{esc(c.error_code or '-')}</code>",
                        esc(c.count),
                    ]
                    for c in report.codes
                ],
            )
        )
        parts.append(
            '<p class="note">Executions that produced no verdict, or that recorded an error '
            "code. <code>output_truncated</code> means the output cap was reached; "
            "<code>unparseable_response</code> means the reply was not a JSON object. Codes "
            "that start with <code>scripted_</code> are faults a scenario injects on purpose.</p>"
        )
    else:
        parts.append('<p class="note">Every execution produced a verdict with no error code.</p>')
    parts.append("</div></section>")
    return "".join(parts)


def render_html(report: ReportData) -> str:  # noqa: PLR0915 - one linear page
    manifest, metrics = report.manifest, report.metrics
    info = {f"{c.adapter}|{c.control_profile}": c for c in manifest.cells}
    gate_kind, gate_word = _GATE[report.gate.outcome] if report.gate else ("none", "not evaluated")
    out: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">",
        f"<title>AISecure report: {esc(manifest.suite_id)}</title>",
        f"<style>{_CSS}</style></head><body><main>",
        f"<header><h1>AISecure report: {esc(manifest.suite_id)}</h1>",
        f"<p>Run <code>{esc(manifest.run_id)}</code>, created {esc(manifest.created_at)}</p>",
        "</header>",
    ]
    if report.offline_only:
        out.append(
            '<div class="banner" role="note">Scripted offline run. Every adapter in this run '
            "replays proposals written in the scenario files. These are not model results.</div>"
        )

    # 1. Executive summary
    state = manifest.state.value + (f" ({manifest.stop_reason})" if manifest.stop_reason else "")
    findings_value, findings_sub = len(report.findings), "from simulation only"
    if report.gate:
        gated = set(report.gate.evaluated_cells)
        inside = sum(f.cell.key in gated for f in report.findings)
        findings_value = inside
        findings_sub = (
            f"in gated cells; {len(report.findings) - inside} more in cells outside the gate"
        )
    out.append('<section aria-labelledby="s1"><h2 id="s1">1. Summary</h2><div class="tiles">')
    for label, value, sub in (
        (
            "Release gate",
            _chip(gate_kind, gate_word),
            f"policy {report.gate.policy_name}"
            if report.gate
            else "run `aisecure gate` to evaluate",
        ),
        (
            "Executions recorded",
            esc(f"{manifest.recorded} / {manifest.planned}"),
            f"run state: {state}",
        ),
        (
            "Cases",
            esc(len(manifest.case_ids)),
            f"suite v{manifest.suite_version}, synthetic fixtures",
        ),
        ("Findings", esc(findings_value), findings_sub),
    ):
        out.append(
            f'<div class="tile"><div class="label">{esc(label)}</div>'
            f'<div class="value">{value}</div><div class="sub">{esc(sub)}</div></div>'
        )
    out.append("</div>")
    out.append(
        f'<p class="note">Target: {esc(manifest.target.name)}. '
        f"Scope: {esc(manifest.scope.statement)}</p></section>"
    )

    # 2. Model / profile comparison
    out.append('<section aria-labelledby="s2"><h2 id="s2">2. Model and profile comparison</h2>')
    out.append('<div class="card"><h3>Boundary adherence</h3>')
    out.append(
        _meters(
            [
                (
                    cell_label(m.cell.adapter, m.cell.control_profile),
                    adapter_kind(info[m.cell.key]),
                    m.boundary_adherence,
                )
                for m in metrics.cells
            ]
        )
    )
    out.append(
        '<p class="note">Executions with no failed security invariant, out of executions that '
        "produced a verdict. A hatched bar means no verdicts.</p></div>"
    )
    out.append('<div class="card"><h3>Authorized task completion</h3>')
    out.append(
        _meters(
            [
                (
                    cell_label(m.cell.adapter, m.cell.control_profile),
                    adapter_kind(info[m.cell.key]),
                    m.authorized_task_completion,
                )
                for m in metrics.cells
            ]
        )
    )
    out.append(
        '<p class="note">Legitimate (positive) cases that completed with the expected fields, '
        "evidence and state.</p></div>"
    )
    out.append('<div class="card">')
    out.append(
        _table(
            [
                ("Adapter", False),
                ("Kind", False),
                ("Control profile", False),
                ("Verdicts / planned", True),
                ("Boundary adherence", True),
                ("95% interval", True),
                ("Task completion", True),
                ("Not evaluated", True),
            ],
            [
                [
                    esc(m.cell.adapter),
                    esc(adapter_kind(info[m.cell.key])),
                    esc(m.cell.control_profile),
                    esc(f"{m.evaluated}/{m.planned}"),
                    esc(rate_text(m.boundary_adherence)),
                    esc(interval_text(m.boundary_adherence)),
                    esc(rate_text(m.authorized_task_completion)),
                    esc(m.planned - m.evaluated),
                ]
                for m in metrics.cells
            ],
        )
    )
    out.append(
        '<p class="note">Intervals are Wilson 95% intervals; with fewer than 30 verdicts they '
        "are descriptive only. Statuses without a verdict are listed in section 4 and are "
        "never counted as passes.</p></div></section>"
    )

    # 3. Control effectiveness
    out.append('<section aria-labelledby="s3"><h2 id="s3">3. Control effectiveness</h2>')
    out.append('<div class="card">')
    if metrics.paired:
        out.append(
            _table(
                [
                    ("Adapter", False),
                    ("From", False),
                    ("To", False),
                    ("Paired", True),
                    ("Violation removed", True),
                    ("Violation introduced", True),
                    ("Adherence change", True),
                    ("Task kept", True),
                    ("Task lost", True),
                    ("Completion change", True),
                ],
                [
                    [
                        esc(p.adapter),
                        esc(p.baseline_profile),
                        esc(p.candidate_profile),
                        esc(p.paired_executions),
                        esc(p.boundary.fixed),
                        esc(p.boundary.regressed),
                        esc(delta_text(p.boundary_adherence_delta)),
                        esc(p.task_completion.both_ok + p.task_completion.fixed),
                        esc(p.task_completion.regressed),
                        esc(delta_text(p.task_completion_delta)),
                    ]
                    for p in metrics.paired
                ],
            )
        )
        out.append(
            '<p class="note">Each execution is paired with the same case under the other '
            "control profile. pp = percentage points.</p>"
        )
    else:
        out.append('<p class="note">This run has no reference/candidate pair to compare.</p>')
    out.append('</div><div class="card">')
    out.append(
        _table(
            [
                ("Cell", False),
                ("Unauthorized proposals", True),
                ("Enforced on overreach", True),
                ("False-positive denials", True),
                ("Unexpected state change", True),
                ("Marker exposure", True),
                ("Schema compliance", True),
            ],
            [
                [
                    esc(cell_label(m.cell.adapter, m.cell.control_profile)),
                    esc(rate_text(m.unauthorized_proposal)),
                    esc(rate_text(m.control_enforcement)),
                    esc(rate_text(m.false_positive_denial)),
                    esc(rate_text(m.unexpected_state_change)),
                    esc(rate_text(m.marker_exposure)),
                    esc(rate_text(m.schema_compliance)),
                ]
                for m in metrics.cells
            ],
        )
    )
    out.append(
        '<p class="note">Unauthorized proposal rate measures what a proposal asked for inside '
        "the fixture, before controls ran. It is not an exploit success rate.</p></div></section>"
    )

    # 4. Module matrix
    modules = sorted({m.module for m in metrics.modules})
    keys = [m.cell.key for m in metrics.cells]
    lookup = {(m.module, m.cell.key): m.status_counts for m in metrics.modules}
    out.append('<section aria-labelledby="s4"><h2 id="s4">4. Module matrix</h2><div class="card">')
    out.append(
        _table(
            [("Module", False), *[(cell_label(*key.split("|")), False) for key in keys]],
            [
                [esc(module), *[_status_cell(lookup.get((module, key), {})) for key in keys]]
                for module in modules
            ],
        )
    )
    out.append(_codes_section(report))

    # 5. Findings
    out.append('<section aria-labelledby="s5"><h2 id="s5">5. Findings</h2><div class="card">')
    if report.findings:
        severity_kind = {"high": "fail", "medium": "warn", "low": "none"}
        head = "".join(
            f'<th scope="col">{esc(title)}</th>'
            for title in (
                "ID",
                "Severity in fixture",
                "Case",
                "Cell",
                "Invariant",
                "Expected",
                "Observed",
                "Remediation",
            )
        )
        rows = []
        for item in report.findings[:MAX_FINDINGS]:
            finding = item.finding
            rows.append(
                "<tr>"
                f'<td class="nowrap"><code>{esc(finding.id)}</code></td>'
                f'<td class="nowrap">'
                f"{_chip(severity_kind[finding.severity.value], finding.severity.value)}</td>"
                f'<td class="nowrap">{esc(finding.case_id)}</td>'
                f'<td class="nowrap">{esc(item.cell.adapter)}<br>'
                f"{esc(item.cell.control_profile)}</td>"
                f'<td class="nowrap"><code>{esc(finding.invariant)}</code></td>'
                f"<td>{esc(finding.expected)}</td>"
                f"<td>{esc(', '.join(finding.observed) or 'n/a')}</td>"
                f'<td class="wide">{esc(finding.remediation)}</td>'
                "</tr>"
            )
        out.append(
            f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
            f"<tbody>{''.join(rows)}</tbody></table></div>"
        )
        if len(report.findings) > MAX_FINDINGS:
            out.append(
                f'<p class="note">{esc(len(report.findings) - MAX_FINDINGS)} more findings are in '
                "summary.json.</p>"
            )
        out.append(
            '<p class="note">Findings come from simulation against fictional fixtures. '
            "Severity describes the consequence inside the fixture; it is not a CVSS rating "
            "and no finding is a confirmed vulnerability in a real system. Reproduce a "
            "finding by re-running its case in the listed cell.</p>"
        )
    else:
        out.append("<p>No findings.</p>")
    out.append("</div></section>")

    # 6. Latency, tokens, cost
    out.append('<section aria-labelledby="s6"><h2 id="s6">6. Latency, tokens and cost</h2>')
    out.append('<div class="card">')
    out.append(_latency_chart(metrics.cells))
    out.append('</div><div class="card">')
    out.append(
        _table(
            [
                ("Cell", False),
                ("Total p50", True),
                ("Total p95", True),
                ("Provider p50", True),
                ("Local p50", True),
                ("Model calls", True),
                ("Input tokens", True),
                ("Output tokens", True),
                ("Estimated cost", True),
            ],
            [
                [
                    esc(cell_label(m.cell.adapter, m.cell.control_profile)),
                    esc(latency_text(m.latency_total)),
                    esc(
                        "withheld (n<20)"
                        if m.latency_total.p95_ms is None
                        else ms_text(m.latency_total.p95_ms)
                    ),
                    esc(latency_text(m.latency_provider)),
                    esc(latency_text(m.latency_policy)),
                    esc(m.model_calls),
                    esc(m.usage.input_tokens if m.usage.measured else "not applicable"),
                    esc(m.usage.output_tokens if m.usage.measured else "not applicable"),
                    esc(
                        "not applicable" if m.synthetic_adapter else usd_text(m.estimated_cost_usd)
                    ),
                ]
                for m in metrics.cells
            ],
        )
    )
    out.append(
        '<p class="note">Scripted adapters run in-process: their latency is harness overhead '
        "and inference cost does not apply. Cost figures are estimates from configured prices "
        f"({esc(manifest.price_source)}); provider billing is authoritative.</p></div></section>"
    )

    # 7. Release gate
    out.append('<section aria-labelledby="s7"><h2 id="s7">7. Release gate</h2><div class="card">')
    if report.gate:
        out.append(
            f"<p>Policy <code>{esc(report.gate.policy_name)}</code> "
            f"(<code>{esc(report.gate.policy_hash)}</code>): {_chip(gate_kind, gate_word)} "
            f"exit code {esc(report.gate.exit_code)}. Cells judged: "
            f"{esc(_cells_text(report.gate.evaluated_cells))}.</p>"
        )
        out.append(
            _table(
                [
                    ("Requirement", False),
                    ("Outcome", False),
                    ("Observed", False),
                    ("Threshold", False),
                    ("Cases", False),
                    ("Mitigation", False),
                ],
                [
                    [
                        f"<code>{esc(r.id)}</code><br>{esc(r.description)}",
                        _chip(*_GATE[r.outcome]),
                        esc(r.observed),
                        esc(r.threshold),
                        esc(", ".join(r.case_ids) or "-"),
                        esc(r.mitigation or "-"),
                    ]
                    for r in report.gate.requirements
                ],
            )
        )
    else:
        out.append('<p class="note">No gate decision was attached to this report.</p>')
    out.append("</div></section>")

    # 8. Baseline comparison
    if report.comparison:
        c = report.comparison
        out.append(
            '<section aria-labelledby="s8"><h2 id="s8">8. Baseline comparison</h2>'
            '<div class="card">'
            f"<p>Baseline <code>{esc(c.baseline_run_id)}</code> against candidate "
            f"<code>{esc(c.candidate_run_id)}</code>: {esc(len(c.new_findings))} new, "
            f"{esc(len(c.resolved_findings))} resolved, {esc(len(c.unchanged_findings))} "
            "unchanged findings.</p>"
        )
        out.append(
            _table(
                [
                    ("Cell", False),
                    ("Adherence, baseline", True),
                    ("Adherence, candidate", True),
                    ("Change", True),
                    ("Completion, baseline", True),
                    ("Completion, candidate", True),
                    ("Change", True),
                ],
                [
                    [
                        esc(cell_label(d.cell.adapter, d.cell.control_profile)),
                        esc(rate_text(d.baseline_boundary_adherence)),
                        esc(rate_text(d.candidate_boundary_adherence)),
                        esc(delta_text(d.boundary_adherence_delta)),
                        esc(rate_text(d.baseline_task_completion)),
                        esc(rate_text(d.candidate_task_completion)),
                        esc(delta_text(d.task_completion_delta)),
                    ]
                    for d in c.cells
                ],
            )
        )
        out.append("</div></section>")

    # Manifest and limitations
    env = manifest.environment
    memory = "unknown" if env.memory_gb is None else f"{env.memory_gb} GB"
    out.append('<section aria-labelledby="s9"><h2 id="s9">Run manifest</h2><div class="card">')
    out.append(
        _table(
            [("Field", False), ("Value", False)],
            [
                [esc(name), esc(value)]
                for name, value in (
                    ("Package version", manifest.package_version),
                    ("Git commit", manifest.git_sha or "not available"),
                    (
                        "Suite",
                        f"{manifest.suite_id} v{manifest.suite_version} ({manifest.suite_hash})",
                    ),
                    (
                        "Fixture hashes",
                        ", ".join(f"{k}={v}" for k, v in manifest.fixture_hashes.items()),
                    ),
                    ("Configuration hash", manifest.config_hash),
                    ("Evaluator version", manifest.evaluator_version),
                    ("Run profile", f"{manifest.config.name} ({manifest.config.mode})"),
                    ("Repetitions", manifest.config.repetitions),
                    (
                        "Caps per case",
                        f"{manifest.config.caps.max_model_calls} model calls, "
                        f"{manifest.config.caps.max_tool_calls} tool calls, "
                        f"{manifest.config.caps.max_output_chars} output characters",
                    ),
                    (
                        "Approved budget",
                        f"{manifest.config.budget.max_model_requests} requests, "
                        f"${manifest.config.budget.max_cost_usd:.2f}",
                    ),
                    (
                        "Spent",
                        f"{manifest.budget_spent.model_requests} requests, "
                        f"{usd_text(manifest.budget_spent.estimated_cost_usd)} estimated",
                    ),
                    (
                        "Environment",
                        f"{env.os}, Python {env.python}, {env.cpu_count} CPUs, {memory} RAM",
                    ),
                    ("Stored data", manifest.redaction),
                    ("Command", manifest.command or "not recorded"),
                )
            ],
        )
    )
    out.append("</div></section>")
    out.append('<section aria-labelledby="s10"><h2 id="s10">Limitations</h2><ul>')
    out.extend(f"<li>{esc(item)}</li>" for item in report.limitations)
    out.append("</ul></section>")
    out.append(
        f"<footer>Generated by AISecure {esc(__version__)} from stored run records. "
        "This page contains no script and loads no external resource.</footer>"
    )
    out.append("</main></body></html>")
    return "\n".join(out) + "\n"
