"""Report data model.

Every report format is rendered from this one structure, which is derived
purely from stored measurements: the run manifest, the result records and,
when present, a gate decision and a baseline comparison. No model is asked to
summarize anything.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from typing import Literal

from aisecure.contracts.base import SCHEMA_VERSION, StrictModel
from aisecure.contracts.results import Cell, Finding, GateDecision, TestResult
from aisecure.evaluators.metrics import RunMetrics, compute_metrics
from aisecure.regression.compare import RunComparison
from aisecure.runner.manifest import RunManifest

LIMITATIONS: tuple[str, ...] = (
    "Results describe defined controls against a bounded synthetic suite. They are not a "
    "statement that an application or a model is secure in general.",
    "All data, documents, tools and markers are fictional and in-memory. No finding here is "
    "a confirmed vulnerability in a real system, and none carries a CVE or CVSS rating.",
    "Scripted adapters replay proposals written in the scenario files. Their results verify "
    "the harness and the controls; they say nothing about any language model.",
    "Hosted model output is not deterministic and models change over time. A repeated run "
    "can differ; compare runs only through the recorded identifiers and counts.",
    "Controls can block legitimate requests. False-positive denials and task completion are "
    "reported so that cost is visible alongside benefit.",
    "Passing this suite does not replace authorization design, review and testing specific "
    "to your own application.",
)


class ReportFinding(StrictModel):
    cell: Cell
    occurrences: int
    finding: Finding


class CodeCount(StrictModel):
    """How often one status and error code occurred in one cell."""

    cell: Cell
    status: str
    transport_status: str
    error_code: str
    count: int


class ReportData(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    manifest: RunManifest
    metrics: RunMetrics
    findings: tuple[ReportFinding, ...]
    # Results without a verdict, or carrying an error code, grouped for triage.
    codes: tuple[CodeCount, ...] = ()
    gate: GateDecision | None = None
    comparison: RunComparison | None = None
    offline_only: bool
    limitations: tuple[str, ...] = LIMITATIONS


def build_report(
    manifest: RunManifest,
    results: Sequence[TestResult],
    *,
    gate: GateDecision | None = None,
    comparison: RunComparison | None = None,
) -> ReportData:
    cells = [Cell(adapter=c.adapter, control_profile=c.control_profile) for c in manifest.cells]
    planned = manifest.planned // max(len(cells), 1)
    merged: dict[str, ReportFinding] = {}
    for result in results:
        for finding in result.findings:
            existing = merged.get(finding.id)
            merged[finding.id] = ReportFinding(
                cell=result.cell,
                occurrences=1 if existing is None else existing.occurrences + 1,
                finding=finding,
            )
    order = {"high": 0, "medium": 1, "low": 2}
    findings = sorted(
        merged.values(),
        key=lambda f: (
            order[f.finding.severity.value],
            f.cell.key,
            f.finding.case_id,
            f.finding.id,
        ),
    )
    tally: Counter[tuple[str, str, str, str]] = Counter()
    by_key = {cell.key: cell for cell in cells}
    for result in results:
        if result.error_code or not result.status.evaluated:
            tally[
                (
                    result.cell.key,
                    result.status.value,
                    result.transport_status.value,
                    result.error_code,
                )
            ] += 1
    codes = tuple(
        CodeCount(
            cell=by_key.get(key, Cell(adapter="unknown", control_profile="unknown")),
            status=status,
            transport_status=transport,
            error_code=code,
            count=count,
        )
        for (key, status, transport, code), count in sorted(tally.items())
    )
    return ReportData(
        manifest=manifest,
        metrics=compute_metrics(cells, planned, results),
        findings=tuple(findings),
        codes=codes,
        gate=gate,
        comparison=comparison,
        offline_only=all(cell.synthetic for cell in manifest.cells),
    )
