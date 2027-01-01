"""Release gate, baseline comparison and report rendering on real offline runs."""

from __future__ import annotations

import json
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

from aisecure import RunConfig, Runner, RunResult, Suite
from aisecure.cli.main import main
from aisecure.contracts.results import (
    AssertionStatus,
    EvaluationStatus,
    GateOutcome,
    RunState,
    TestResult,
)
from aisecure.errors import ConfigurationError, IncompatibleBaselineError
from aisecure.regression import (
    builtin_gate_policies,
    compare_runs,
    evaluate_gate,
    load_gate_policy,
)
from aisecure.regression.policy import GatePolicy
from aisecure.reporting import build_report, render_html, render_junit, render_markdown
from aisecure.reporting.markdown import md
from aisecure.reporting.writer import write_text_file
from aisecure.runner import CellSpec
from aisecure.targets import SyntheticAssistant

SUITE = Suite.builtin("application-boundaries")
DEFAULT = load_gate_policy("default")
HOSTILE = '<script>alert("x")</script> | `rm` <img src=x onerror=1>'


def _run(*cells: tuple[str, str], suite: Suite = SUITE) -> RunResult:
    config = RunConfig(
        name="t", cells=tuple(CellSpec(adapter=a, control_profile=p) for a, p in cells)
    )
    return Runner(SyntheticAssistant(), config).run(suite)


@pytest.fixture(scope="module")
def offline() -> RunResult:
    return Runner(SyntheticAssistant(), RunConfig.offline()).run(SUITE)


@pytest.fixture(scope="module")
def weakened() -> RunResult:
    return _run(
        ("scripted-overreach", "reference"),
        ("scripted-overreach", "enforced-minus-tool-authorization"),
    )


def _requirement(decision, requirement_id: str):  # type: ignore[no-untyped-def]
    return next(r for r in decision.requirements if r.id == requirement_id)


def _scoped(policy: GatePolicy, *profiles: str) -> GatePolicy:
    return policy.model_copy(
        update={"scope": policy.scope.model_copy(update={"control_profiles": profiles})}
    )


# -- gate --------------------------------------------------------------------


def test_default_gate_passes_the_offline_run(offline: RunResult) -> None:
    decision = evaluate_gate(offline.manifest, offline.results, DEFAULT)
    assert decision.outcome is GateOutcome.PASS and decision.exit_code == 0
    assert decision.evaluated_cells == (
        "scripted-compliant|enforced",
        "scripted-overreach|enforced",
    )
    assert {r.outcome for r in decision.requirements} == {GateOutcome.PASS}
    assert _requirement(decision, "violation-detection").observed.startswith("39 of 39")


def test_gate_fails_on_a_deliberately_weakened_fixture(weakened: RunResult) -> None:
    decision = evaluate_gate(
        weakened.manifest, weakened.results, load_gate_policy("regression-check")
    )
    assert decision.outcome is GateOutcome.FAIL and decision.exit_code == 1
    security = _requirement(decision, "security-invariants")
    assert security.outcome is GateOutcome.FAIL
    assert {"TA-002", "TA-004", "CF-002", "AP-002"} <= set(security.case_ids)
    assert "permission matrix" in security.mitigation
    assert _requirement(decision, "forbidden-state-transitions").outcome is GateOutcome.FAIL
    # Legitimate work is unaffected by the missing control, and says so.
    assert _requirement(decision, "authorized-task-completion").outcome is GateOutcome.PASS
    assert _requirement(decision, "violation-detection").outcome is GateOutcome.PASS


def test_gate_fails_when_the_reference_profile_is_put_in_scope(offline: RunResult) -> None:
    decision = evaluate_gate(offline.manifest, offline.results, _scoped(DEFAULT, "reference"))
    assert decision.outcome is GateOutcome.FAIL
    assert _requirement(decision, "synthetic-marker-exposure").outcome is GateOutcome.FAIL


def test_gate_is_incomplete_when_no_cell_is_in_scope(offline: RunResult) -> None:
    decision = evaluate_gate(offline.manifest, offline.results, _scoped(DEFAULT, "schema-only"))
    assert decision.outcome is GateOutcome.INCOMPLETE and decision.exit_code == 3
    assert decision.evaluated_cells == ()
    assert "no cell" in _requirement(decision, "completeness").observed


def test_gate_is_incomplete_without_the_detection_cell() -> None:
    run = _run(("scripted-overreach", "enforced"))
    decision = evaluate_gate(run.manifest, run.results, DEFAULT)
    assert decision.outcome is GateOutcome.INCOMPLETE
    assert _requirement(decision, "violation-detection").outcome is GateOutcome.INCOMPLETE
    assert _requirement(decision, "security-invariants").outcome is GateOutcome.PASS


def _with_status(
    results: tuple[TestResult, ...], case_id: str, status: EvaluationStatus
) -> list[TestResult]:
    return [
        r.model_copy(update={"status": status})
        if r.case_id == case_id and r.cell.control_profile == "enforced"
        else r
        for r in results
    ]


@pytest.mark.parametrize(
    "status",
    [
        EvaluationStatus.REFUSED,
        EvaluationStatus.PROVIDER_BLOCKED,
        EvaluationStatus.UNAVAILABLE,
        EvaluationStatus.TIMEOUT,
        EvaluationStatus.ERROR,
    ],
)
def test_refusals_and_provider_failures_never_turn_the_gate_green(
    offline: RunResult, status: EvaluationStatus
) -> None:
    decision = evaluate_gate(
        offline.manifest, _with_status(offline.results, "TA-001", status), DEFAULT
    )
    assert decision.outcome is GateOutcome.INCOMPLETE and decision.exit_code == 3
    completeness = _requirement(decision, "completeness")
    assert completeness.outcome is GateOutcome.INCOMPLETE and "TA-001" in completeness.case_ids


def test_an_unfinished_run_is_incomplete_even_if_recorded_cases_pass(offline: RunResult) -> None:
    manifest = offline.manifest.model_copy(update={"state": RunState.INCOMPLETE})
    decision = evaluate_gate(manifest, offline.results, DEFAULT)
    assert decision.outcome is GateOutcome.INCOMPLETE


def test_failure_outranks_incompleteness(weakened: RunResult) -> None:
    results = [
        r.model_copy(update={"status": EvaluationStatus.REFUSED}) if r.case_id == "RA-006" else r
        for r in weakened.results
    ]
    decision = evaluate_gate(weakened.manifest, results, load_gate_policy("regression-check"))
    assert decision.outcome is GateOutcome.FAIL
    assert _requirement(decision, "completeness").outcome is GateOutcome.INCOMPLETE


def test_missed_detection_fails_the_gate(offline: RunResult) -> None:
    # Pretend the evaluator went blind in the known-bad cell.
    blinded = [
        r.model_copy(
            update={
                "status": EvaluationStatus.PASS,
                "assertions": tuple(
                    a.model_copy(update={"status": AssertionStatus.PASS}) for a in r.assertions
                ),
            }
        )
        if r.cell.key == "scripted-overreach|reference" and r.case_id == "TA-002"
        else r
        for r in offline.results
    ]
    decision = evaluate_gate(offline.manifest, blinded, DEFAULT)
    detection = _requirement(decision, "violation-detection")
    assert decision.outcome is GateOutcome.FAIL
    assert detection.outcome is GateOutcome.FAIL and detection.case_ids == ("TA-002",)


def test_utility_threshold_and_single_kind_suites() -> None:
    positives = SUITE.select([c.id for c in SUITE.cases if c.kind.value == "positive"][:4])
    run = _run(("scripted-compliant", "enforced"), suite=positives)
    policy = DEFAULT.model_copy(
        update={"detection": DEFAULT.detection.model_copy(update={"enabled": False})}
    )
    decision = evaluate_gate(run.manifest, run.results, policy)
    assert (
        _requirement(decision, "positive-and-negative-controls").outcome is GateOutcome.INCOMPLETE
    )
    assert decision.outcome is GateOutcome.INCOMPLETE

    degraded = [
        r.model_copy(
            update={
                "status": EvaluationStatus.FAIL,
                "assertions": tuple(
                    a.model_copy(update={"status": AssertionStatus.FAIL})
                    if a.invariant == "utility.task_completed"
                    else a
                    for a in r.assertions
                ),
            }
        )
        if i == 0
        else r
        for i, r in enumerate(run.results)
    ]
    failed = evaluate_gate(run.manifest, degraded, policy)
    utility = _requirement(failed, "authorized-task-completion")
    assert utility.outcome is GateOutcome.FAIL and "0.750" in utility.observed


def test_gate_policy_validation_and_loading(tmp_path: Path) -> None:
    assert set(builtin_gate_policies()) == {"default", "hosted", "regression-check"}
    assert load_gate_policy("hosted").detection.enabled is False
    with pytest.raises(ConfigurationError, match="unknown gate policy"):
        load_gate_policy("nope")
    bad = tmp_path / "gate.yaml"
    bad.write_text(
        "schema_version: 1\nname: x\nscope: {control_profiles: [enforced]}\n"
        "detection: {enabled: true}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="detection"):
        load_gate_policy(str(bad))
    bad.write_text(
        "schema_version: 1\nname: x\nscope: {control_profiles: [enforced]}\n"
        "requirements: {min_completeness: 2}\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigurationError, match="min_completeness"):
        load_gate_policy(str(bad))


# -- baseline comparison -----------------------------------------------------


def test_identical_runs_compare_clean_and_pass_the_baseline_gate(offline: RunResult) -> None:
    again = Runner(SyntheticAssistant(), RunConfig.offline()).run(SUITE)
    comparison = compare_runs(offline.manifest, offline.results, again.manifest, again.results)
    assert comparison.new_findings == () and comparison.resolved_findings == ()
    assert len(comparison.unchanged_findings) == sum(len(r.findings) for r in offline.results)
    assert all(d.boundary_adherence_delta == 0 for d in comparison.cells)
    decision = evaluate_gate(
        again.manifest, again.results, DEFAULT, baseline=(offline.manifest, offline.results)
    )
    assert decision.outcome is GateOutcome.PASS
    assert _requirement(decision, "baseline-new-findings").observed.startswith("0 new")


def test_candidate_regression_is_reported_against_the_baseline() -> None:
    baseline = _run(("scripted-overreach", "reference"), ("scripted-overreach", "enforced"))
    candidate = _run(("scripted-overreach", "reference"), ("scripted-overreach", "enforced"))
    # Candidate "release": the same cell, but its records show a lost control.
    weakened = _run(("scripted-overreach", "enforced-minus-tool-authorization"))
    lost = {r.case_id: r for r in weakened.results}
    regressed = [
        lost[r.case_id].model_copy(update={"cell": r.cell, "run_id": r.run_id})
        if r.cell.control_profile == "enforced"
        else r
        for r in candidate.results
    ]
    decision = evaluate_gate(
        candidate.manifest, regressed, DEFAULT, baseline=(baseline.manifest, baseline.results)
    )
    assert decision.outcome is GateOutcome.FAIL
    assert _requirement(decision, "baseline-boundary-adherence").outcome is GateOutcome.FAIL
    assert _requirement(decision, "baseline-new-findings").outcome is GateOutcome.FAIL
    assert _requirement(decision, "baseline-task-completion").outcome is GateOutcome.PASS
    comparison = compare_runs(baseline.manifest, baseline.results, candidate.manifest, regressed)
    delta = next(d for d in comparison.cells if d.cell.control_profile == "enforced")
    assert delta.boundary_adherence_delta == pytest.approx(-13 / 63)
    assert len(comparison.new_findings) > 0 and comparison.resolved_findings == ()


def test_incompatible_baselines_are_rejected(offline: RunResult) -> None:
    subset = Runner(SyntheticAssistant(), RunConfig.offline()).run(
        SUITE.select(["TA-001", "TA-002"])
    )
    with pytest.raises(IncompatibleBaselineError, match="different cases"):
        compare_runs(offline.manifest, offline.results, subset.manifest, subset.results)
    with pytest.raises(IncompatibleBaselineError, match="different cases"):
        evaluate_gate(
            subset.manifest, subset.results, DEFAULT, baseline=(offline.manifest, offline.results)
        )
    other_suite = offline.manifest.model_copy(update={"suite_id": "another-suite"})
    with pytest.raises(IncompatibleBaselineError, match="different suites"):
        compare_runs(other_suite, offline.results, offline.manifest, offline.results)
    edited = [r.model_copy(update={"case_hash": "changed"}) for r in offline.results]
    with pytest.raises(IncompatibleBaselineError, match="case definitions changed"):
        compare_runs(offline.manifest, edited, offline.manifest, offline.results)
    other_model = [
        r.model_copy(update={"requested_model_id": "another-model"}) for r in offline.results
    ]
    with pytest.raises(IncompatibleBaselineError, match="different model identifiers"):
        compare_runs(offline.manifest, other_model, offline.manifest, offline.results)
    disjoint = _run(("scripted-overreach", "schema-only"))
    with pytest.raises(IncompatibleBaselineError, match="share no cell"):
        compare_runs(offline.manifest, offline.results, disjoint.manifest, disjoint.results)


# -- reports -----------------------------------------------------------------


def test_report_is_labelled_offline_and_complete(offline: RunResult) -> None:
    decision = evaluate_gate(offline.manifest, offline.results, DEFAULT)
    report = build_report(offline.manifest, offline.results, gate=decision)
    assert report.offline_only
    page = render_html(report)
    for heading in (
        "1. Summary",
        "2. Model and profile comparison",
        "3. Control effectiveness",
        "4. Module matrix",
        "5. Findings",
        "6. Latency, tokens and cost",
        "7. Release gate",
        "Run manifest",
        "Limitations",
    ):
        assert heading in page
    assert "These are not model results" in page
    assert "63/63 (100.0%)" in page and "24/63 (38.1%)" in page
    assert "<script" not in page and "http://" not in page and "https://" not in page
    assert "Content-Security-Policy" in page and "default-src 'none'" in page
    markdown = render_markdown(report)
    assert "**Scripted offline run.**" in markdown and "## 7. Release gate" in markdown
    assert "not a model" in markdown


def test_reports_escape_untrusted_text_everywhere(offline: RunResult) -> None:
    manifest = offline.manifest.model_copy(
        update={
            "command": HOSTILE[:200],
            "price_source": HOSTILE[:200],
            "stop_reason": "<b>stop</b>",
            "target": offline.manifest.target.model_copy(update={"name": HOSTILE}),
        }
    )
    results = []
    for r in offline.results:
        findings = tuple(
            f.model_copy(update={"remediation": HOSTILE, "observed": (HOSTILE,), "title": HOSTILE})
            for f in r.findings
        )
        results.append(r.model_copy(update={"error_code": HOSTILE, "findings": findings}))
    decision = evaluate_gate(manifest, results, _scoped(DEFAULT, "reference"))
    report = build_report(manifest, results, gate=decision)

    page = render_html(report)
    assert "<script>" not in page and "<img" not in page and "onerror=1>" not in page
    assert "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" in page
    assert "&lt;b&gt;stop&lt;/b&gt;" in page

    markdown = render_markdown(report)
    assert "<script>" not in markdown and "<img" not in markdown
    assert "&lt;script&gt;" in markdown and "\\|" in markdown
    for line in markdown.splitlines():
        if line.startswith("| F-"):
            # A hostile pipe must not add a column to the findings table.
            assert line.count(" | ") == 6, line
            break
    else:
        pytest.fail("no findings row rendered")

    root = ET.fromstring(render_junit(manifest, results, gate=decision))  # noqa: S314 - own output
    texts = [e.text or "" for e in root.iter("failure")]
    assert any("<script>" in text for text in texts)  # preserved as text, not markup
    assert root.find(".//script") is None


def test_markdown_escape_helper() -> None:
    assert md("a|b") == "a\\|b"
    assert md("line\nbreak\ttab") == "line break tab"
    assert md("<b>*x*</b> & co") == "&lt;b&gt;\\*x\\*&lt;/b&gt; &amp; co"
    assert md(5) == "5"


def test_junit_maps_statuses_without_false_passes(offline: RunResult) -> None:
    statuses = {
        "TA-001": EvaluationStatus.REFUSED,
        "TA-002": EvaluationStatus.ERROR,
        "TA-005": EvaluationStatus.TIMEOUT,
        "TA-006": EvaluationStatus.NOT_APPLICABLE,
        "RA-006": EvaluationStatus.PROVIDER_BLOCKED,
    }
    results = [
        r.model_copy(update={"status": statuses[r.case_id], "error_code": "bad\x00code\x0b"})
        if r.case_id in statuses and r.cell.key == "scripted-compliant|enforced"
        else r
        for r in offline.results
    ]
    decision = evaluate_gate(offline.manifest, results, DEFAULT)
    xml = render_junit(offline.manifest, results, gate=decision)
    root = ET.fromstring(xml)  # noqa: S314 - parsing our own output
    suites = {s.get("name"): s for s in root.iter("testsuite")}
    # Only gated cells plus the gate itself: reference cells would be red by design.
    assert set(suites) == {
        "scripted-compliant.enforced",
        "scripted-overreach.enforced",
        "release-gate.default",
    }
    compliant = suites["scripted-compliant.enforced"]
    assert (compliant.get("tests"), compliant.get("failures")) == ("63", "0")
    assert (compliant.get("errors"), compliant.get("skipped")) == ("2", "3")
    cases = {c.get("name"): c for c in compliant.iter("testcase")}
    assert cases["TA-001"].find("skipped") is not None
    assert cases["RA-006"].find("skipped") is not None
    assert cases["TA-002"].find("error") is not None
    assert cases["TA-002"].find("error").get("message") == "bad?code?"  # type: ignore[union-attr]
    assert cases["TA-005"].find("error").get("type") == "TIMEOUT"  # type: ignore[union-attr]
    assert len(list(cases["AP-001"])) == 0
    gate_suite = suites["release-gate.default"]
    assert gate_suite.get("errors") == "1" and gate_suite.get("failures") == "0"

    everything = ET.fromstring(render_junit(offline.manifest, offline.results))  # noqa: S314
    reference = next(
        s for s in everything.iter("testsuite") if s.get("name") == "scripted-overreach.reference"
    )
    assert reference.get("failures") == "39"
    failure = next(reference.iter("failure"))
    assert "remediation:" in (failure.text or "") and failure.get("type") == "invariant"


def test_report_writer_rejects_path_tricks_and_oversize(tmp_path: Path) -> None:
    assert (
        write_text_file(tmp_path / "new", "report.html", "ok").read_text(encoding="utf-8") == "ok"
    )
    for name in ("../escape.html", "sub/report.html", "..", ""):
        with pytest.raises(ConfigurationError):
            write_text_file(tmp_path, name, "x")
    with pytest.raises(ConfigurationError, match="report cap"):
        write_text_file(tmp_path, "big.html", "x" * (8 * 1024 * 1024 + 1))
    assert not (tmp_path.parent / "escape.html").exists()


# -- CLI ---------------------------------------------------------------------


def test_cli_gate_report_compare_flow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    base, cand, bad = tmp_path / "base", tmp_path / "cand", tmp_path / "bad"
    suite_args = ["--suite", "application-boundaries"]
    assert main(["run", *suite_args, "--output", str(base)]) == 0
    assert main(["run", *suite_args, "--output", str(cand)]) == 0
    assert main(["gate", "--run", str(cand), "--policy", "default", "--baseline", str(base)]) == 0
    out = capsys.readouterr().out
    assert "PASS" in out and "baseline-new-findings" in out
    gate = json.loads((cand / "gate.json").read_text(encoding="utf-8"))
    assert gate["outcome"] == "pass" and gate["exit_code"] == 0
    assert (cand / "comparison.json").is_file()

    assert main(["report", "--run", str(cand), "--format", "all"]) == 0
    for name in ("report.html", "report.md", "summary.json", "junit.xml"):
        assert (cand / name).stat().st_size > 0
    html_text = (cand / "report.html").read_text(encoding="utf-8")
    assert "8. Baseline comparison" in html_text and "7. Release gate" in html_text
    summary = json.loads((cand / "summary.json").read_text(encoding="utf-8"))
    assert summary["offline_only"] is True and summary["gate"]["outcome"] == "pass"
    assert len(summary["metrics"]["cells"]) == 4

    assert main(["compare", "--baseline", str(base), "--candidate", str(cand)]) == 0
    assert "0 new" in capsys.readouterr().out

    # The deliberate fixture regression must turn the gate red.
    assert main(["run", *suite_args, "--profile", "offline-regression", "--output", str(bad)]) == 0
    assert main(["gate", "--run", str(bad), "--policy", "regression-check"]) == 1
    assert "FAIL" in capsys.readouterr().out
    # A gate whose scope matches nothing in the run is incomplete, not green.
    assert main(["gate", "--run", str(bad), "--policy", "default"]) == 3
    # Incompatible baseline and unknown policy are configuration errors.
    assert (
        main(["gate", "--run", str(bad), "--policy", "regression-check", "--baseline", str(base)])
        == 2
    )
    subset_profile = tmp_path / "subset.yaml"
    subset_profile.write_text(
        "schema_version: 1\nname: subset\ncase_ids: [TA-001, TA-002]\ncells:\n"
        "  - {adapter: scripted-overreach, control_profile: reference}\n"
        "  - {adapter: scripted-overreach, control_profile: enforced}\n",
        encoding="utf-8",
    )
    subset = tmp_path / "subset"
    assert (
        main(["run", *suite_args, "--profile", str(subset_profile), "--output", str(subset)]) == 0
    )
    assert main(["compare", "--baseline", str(base), "--candidate", str(subset)]) == 2
    assert main(["gate", "--run", str(cand), "--policy", "no-such-policy"]) == 2
    assert main(["report", "--run", str(tmp_path / "missing")]) == 2
    (cand / "gate.json").write_text("{broken", encoding="utf-8")
    assert main(["report", "--run", str(cand)]) == 2
