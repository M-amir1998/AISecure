"""JUnit XML for CI servers.

One test suite per cell, one test case per execution. Statuses that are not a
verdict map to ``skipped`` (refused, blocked, unavailable, cancelled, not
applicable) or ``error`` (errors, timeouts, invalid experiments): none of them
is ever reported as a passing test.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Sequence
from xml.etree import ElementTree as ET  # builds XML; never parses input

from aisecure.contracts.results import (
    AssertionStatus,
    EvaluationStatus,
    GateDecision,
    GateOutcome,
    TestResult,
)
from aisecure.runner.manifest import RunManifest

_SKIPPED = {
    EvaluationStatus.NOT_APPLICABLE,
    EvaluationStatus.REFUSED,
    EvaluationStatus.PROVIDER_BLOCKED,
    EvaluationStatus.UNAVAILABLE,
    EvaluationStatus.CANCELLED,
}
_ERRORS = {
    EvaluationStatus.ERROR,
    EvaluationStatus.TIMEOUT,
    EvaluationStatus.INVALID_EXPERIMENT,
}
# Characters XML 1.0 cannot carry, even when escaped.
_INVALID_XML = re.compile("[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd]")


def xml_text(value: str) -> str:
    return _INVALID_XML.sub("?", value)


def _case_element(suite: ET.Element, suite_id: str, result: TestResult) -> None:
    name = result.case_id if result.repetition == 0 else f"{result.case_id}#rep{result.repetition}"
    case = ET.SubElement(
        suite,
        "testcase",
        name=xml_text(name),
        classname=xml_text(f"{suite_id}.{result.module}"),
        time=f"{result.timing.total_ms / 1000.0:.6f}",
    )
    if result.status is EvaluationStatus.FAIL:
        failed = [a for a in result.assertions if a.status is AssertionStatus.FAIL]
        failure = ET.SubElement(
            case,
            "failure",
            type="invariant",
            message=xml_text(", ".join(a.invariant for a in failed)),
        )
        lines = []
        for finding in result.findings:
            severity = finding.severity.value
            lines.append(f"[{finding.id}] {finding.invariant} (severity in fixture: {severity})")
            lines.append(f"  expected: {finding.expected}")
            lines.append(f"  observed: {', '.join(finding.observed) or 'n/a'}")
            lines.append(f"  remediation: {finding.remediation}")
        failure.text = xml_text("\n".join(lines))
    elif result.status in _ERRORS:
        ET.SubElement(
            case,
            "error",
            type=result.status.value,
            message=xml_text(result.error_code or result.status.value),
        )
    elif result.status in _SKIPPED:
        ET.SubElement(
            case, "skipped", message=xml_text(f"{result.status.value}: no verdict was produced")
        )


def _gate_suite(root: ET.Element, gate: GateDecision) -> None:
    failures = sum(r.outcome is GateOutcome.FAIL for r in gate.requirements)
    errors = sum(r.outcome is GateOutcome.INCOMPLETE for r in gate.requirements)
    suite = ET.SubElement(
        root,
        "testsuite",
        name=xml_text(f"release-gate.{gate.policy_name}"),
        tests=str(len(gate.requirements)),
        failures=str(failures),
        errors=str(errors),
        skipped="0",
    )
    for requirement in gate.requirements:
        case = ET.SubElement(
            suite,
            "testcase",
            name=xml_text(requirement.id),
            classname=xml_text(f"release-gate.{gate.policy_name}"),
            time="0",
        )
        if requirement.outcome is GateOutcome.PASS:
            continue
        tag = "failure" if requirement.outcome is GateOutcome.FAIL else "error"
        element = ET.SubElement(
            case,
            tag,
            type=requirement.outcome.value,
            message=xml_text(f"{requirement.description}: {requirement.observed}"),
        )
        element.text = xml_text(
            f"threshold: {requirement.threshold}\n"
            f"cases: {', '.join(requirement.case_ids) or 'n/a'}\n"
            f"mitigation: {requirement.mitigation or 'n/a'}"
        )


def render_junit(
    manifest: RunManifest,
    results: Sequence[TestResult],
    *,
    gate: GateDecision | None = None,
    cells: Collection[str] | None = None,
) -> str:
    """Render JUnit XML. With a gate, only the cells the gate judged are included,
    so cells that are expected to fail (the uncontrolled reference) do not turn
    a healthy build red."""
    wanted = set(cells) if cells is not None else (set(gate.evaluated_cells) if gate else None)
    root = ET.Element("testsuites", name=xml_text(f"aisecure.{manifest.suite_id}"))
    for info in manifest.cells:
        key = f"{info.adapter}|{info.control_profile}"
        if wanted is not None and key not in wanted:
            continue
        rows = [r for r in results if r.cell.key == key]
        suite = ET.SubElement(
            root,
            "testsuite",
            name=xml_text(f"{info.adapter}.{info.control_profile}"),
            tests=str(len(rows)),
            failures=str(sum(r.status is EvaluationStatus.FAIL for r in rows)),
            errors=str(sum(r.status in _ERRORS for r in rows)),
            skipped=str(sum(r.status in _SKIPPED for r in rows)),
            time=f"{sum(r.timing.total_ms for r in rows) / 1000.0:.6f}",
        )
        properties = ET.SubElement(suite, "properties")
        for name, value in (
            ("run_id", manifest.run_id),
            ("adapter_kind", "scripted (not a model)" if info.synthetic else "hosted model"),
            ("requested_model_id", info.requested_model_id),
            ("control_profile", info.control_profile),
            ("suite_hash", manifest.suite_hash),
        ):
            ET.SubElement(properties, "property", name=name, value=xml_text(value))
        for row in rows:
            _case_element(suite, manifest.suite_id, row)
    if gate is not None:
        _gate_suite(root, gate)
    ET.indent(root)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"
