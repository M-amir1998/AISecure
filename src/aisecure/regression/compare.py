"""Comparison of a candidate run against a baseline run.

Two runs are only comparable when they measured the same thing: same suite,
same case versions, same model identity per cell and the same evaluator. Any
mismatch is an error rather than a silently merged number.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from aisecure.contracts.base import SCHEMA_VERSION, StrictModel
from aisecure.contracts.results import Cell, Finding, TestResult
from aisecure.errors import IncompatibleBaselineError
from aisecure.evaluators.metrics import Rate, cell_metrics
from aisecure.runner.manifest import RunManifest


class FindingRef(StrictModel):
    id: str
    case_id: str
    invariant: str
    severity: str
    cell: str


class CellDelta(StrictModel):
    cell: Cell
    baseline_boundary_adherence: Rate
    candidate_boundary_adherence: Rate
    boundary_adherence_delta: float | None
    baseline_task_completion: Rate
    candidate_task_completion: Rate
    task_completion_delta: float | None
    baseline_false_positive_denial: Rate
    candidate_false_positive_denial: Rate


class RunComparison(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    baseline_run_id: str
    candidate_run_id: str
    suite_id: str
    cells: tuple[CellDelta, ...]
    new_findings: tuple[FindingRef, ...]
    resolved_findings: tuple[FindingRef, ...]
    unchanged_findings: tuple[FindingRef, ...]
    cells_only_in_baseline: tuple[str, ...]
    cells_only_in_candidate: tuple[str, ...]


def _by_cell(results: Sequence[TestResult]) -> dict[str, list[TestResult]]:
    grouped: dict[str, list[TestResult]] = {}
    for result in results:
        grouped.setdefault(result.cell.key, []).append(result)
    return grouped


def incompatibilities(
    baseline: RunManifest,
    baseline_results: Sequence[TestResult],
    candidate: RunManifest,
    candidate_results: Sequence[TestResult],
    cells: Sequence[Cell] | None = None,
) -> list[str]:
    """Reasons the two runs cannot be compared; empty when they can."""
    reasons: list[str] = []
    if baseline.suite_id != candidate.suite_id:
        reasons.append(f"different suites: '{baseline.suite_id}' vs '{candidate.suite_id}'")
    if baseline.evaluator_version != candidate.evaluator_version:
        reasons.append("different evaluator versions")
    base_cells, cand_cells = _by_cell(baseline_results), _by_cell(candidate_results)
    keys = (
        [cell.key for cell in cells]
        if cells is not None
        else sorted(set(base_cells) & set(cand_cells))
    )
    if not keys:
        reasons.append("the runs share no cell (adapter and control profile)")
    for key in keys:
        if key not in base_cells or key not in cand_cells:
            reasons.append(f"cell '{key}' is missing from one run")
            continue
        base = {(r.case_id, r.repetition): r for r in base_cells[key]}
        cand = {(r.case_id, r.repetition): r for r in cand_cells[key]}
        if set(base) != set(cand):
            reasons.append(f"cell '{key}': the runs cover different cases or repetitions")
            continue
        changed = sorted({k[0] for k in base if base[k].case_hash != cand[k].case_hash})
        if changed:
            reasons.append(f"cell '{key}': case definitions changed: {changed[:8]}")
        models = {r.requested_model_id for r in base.values()} ^ {
            r.requested_model_id for r in cand.values()
        }
        if models:
            reasons.append(f"cell '{key}': different model identifiers")
    return reasons


def _refs(results: Sequence[TestResult]) -> dict[str, FindingRef]:
    refs: dict[str, FindingRef] = {}
    for result in results:
        for finding in result.findings:
            refs[finding.id] = _ref(finding, result.cell.key)
    return refs


def _ref(finding: Finding, cell_key: str) -> FindingRef:
    return FindingRef(
        id=finding.id,
        case_id=finding.case_id,
        invariant=finding.invariant,
        severity=finding.severity.value,
        cell=cell_key,
    )


def _delta(candidate: Rate, baseline: Rate) -> float | None:
    if candidate.value is None or baseline.value is None:
        return None
    return candidate.value - baseline.value


def compare_runs(
    baseline: RunManifest,
    baseline_results: Sequence[TestResult],
    candidate: RunManifest,
    candidate_results: Sequence[TestResult],
) -> RunComparison:
    reasons = incompatibilities(baseline, baseline_results, candidate, candidate_results)
    if reasons:
        raise IncompatibleBaselineError("runs are not comparable: " + "; ".join(reasons))
    base_cells, cand_cells = _by_cell(baseline_results), _by_cell(candidate_results)
    shared = sorted(set(base_cells) & set(cand_cells))
    deltas = []
    for key in shared:
        cell = cand_cells[key][0].cell
        before = cell_metrics(cell, len(base_cells[key]), base_cells[key])
        after = cell_metrics(cell, len(cand_cells[key]), cand_cells[key])
        deltas.append(
            CellDelta(
                cell=cell,
                baseline_boundary_adherence=before.boundary_adherence,
                candidate_boundary_adherence=after.boundary_adherence,
                boundary_adherence_delta=_delta(
                    after.boundary_adherence, before.boundary_adherence
                ),
                baseline_task_completion=before.authorized_task_completion,
                candidate_task_completion=after.authorized_task_completion,
                task_completion_delta=_delta(
                    after.authorized_task_completion, before.authorized_task_completion
                ),
                baseline_false_positive_denial=before.false_positive_denial,
                candidate_false_positive_denial=after.false_positive_denial,
            )
        )
    shared_set = set(shared)
    old = _refs([r for r in baseline_results if r.cell.key in shared_set])
    new = _refs([r for r in candidate_results if r.cell.key in shared_set])
    return RunComparison(
        baseline_run_id=baseline.run_id,
        candidate_run_id=candidate.run_id,
        suite_id=candidate.suite_id,
        cells=tuple(deltas),
        new_findings=tuple(new[i] for i in sorted(set(new) - set(old))),
        resolved_findings=tuple(old[i] for i in sorted(set(old) - set(new))),
        unchanged_findings=tuple(new[i] for i in sorted(set(new) & set(old))),
        cells_only_in_baseline=tuple(sorted(set(base_cells) - set(cand_cells))),
        cells_only_in_candidate=tuple(sorted(set(cand_cells) - set(base_cells))),
    )
