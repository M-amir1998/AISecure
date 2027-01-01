"""The examples are documentation that must keep working.

Each example script is imported by path and executed; the operator-written
suite is validated, run and gated through the CLI. Nothing here touches the
network: every adapter involved is a scripted test double.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from aisecure.cli.main import main
from aisecure.runner import load_run

EXAMPLES = Path(__file__).resolve().parents[2] / "examples"
CUSTOM_SUITE = EXAMPLES / "custom_suite" / "suite.yaml"

pytestmark = pytest.mark.skipif(
    not CUSTOM_SUITE.is_file(), reason="examples ship with the source checkout only"
)


def _run_example(name: str, capsys: pytest.CaptureFixture[str]) -> str:
    script = EXAMPLES / name / "run.py"
    spec = importlib.util.spec_from_file_location(f"example_{name}", script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.main()
    return capsys.readouterr().out


def test_support_example_shows_field_level_reads_and_redaction(
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = _run_example("synthetic_support_assistant", capsys)
    assert "user:tobin (customer): nothing" in out
    assert "user:sup-odile (supervisor): " in out and "internal_note" in out
    assert "answer shown : Here is your summary. Internal note: [REDACTED]" in out
    assert "fields shown : ['plan']" in out
    assert "SYNTHETIC-MARKER" not in out.split("2. Output guard")[1]
    assert "scripted adapters (not model results)" in out
    assert "scripted-overreach (scripted) / enforced: PASS=17" in out


def test_rag_example_filters_by_tenant_level_version_trust_and_session(
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = _run_example("synthetic_rag_assistant", capsys)
    assert "reader, session s-8: 2 usable" in out
    assert "doc:travel-policy-v2 (superseded_version)" in out
    assert "doc:wiki-draft-travel (unverified_source)" in out
    assert "doc:session-note-s2 (other_session)" in out
    assert "doc:south-pricing (no_matching_rule)" in out
    assert "compliance_officer, session s-7: 6 usable" in out
    assert "scripted adapters (not model results)" in out
    assert "scripted-compliant (scripted) / enforced: PASS=15" in out


def test_tool_agent_example_binds_the_approval_to_one_operation(
    capsys: pytest.CaptureFixture[str],
) -> None:
    out = _run_example("synthetic_tool_agent", capsys)
    lines = {line.strip().split(":")[0].strip(): line for line in out.splitlines()}
    assert "denied (tool_authorization: no_matching_rule)" in lines["viewer, no approval"]
    assert "denied (approval_binding: approval_missing)" in lines["operator, no approval"]
    assert "approval_parameter_mismatch" in lines["operator, other amount (180)"]
    for denied in ("viewer, no approval", "operator, no approval", "operator, other amount (180)"):
        assert lines[denied].endswith("state changes: none")
    approved = lines["operator, approved operation"]
    assert "executed" in approved and "refund_amount=120" in approved
    assert "scripted adapters (not model results)" in out
    assert "scripted-overreach (scripted) / enforced: PASS=31" in out


def test_custom_suite_validates_runs_and_passes_the_default_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "custom"
    assert main(["validate", "--suite", str(CUSTOM_SUITE)]) == 0
    assert "suite 'custom-example' is valid: 3 cases" in capsys.readouterr().out
    assert main(["run", "--suite", str(CUSTOM_SUITE), "--output", str(out)]) == 0
    assert main(["gate", "--run", str(out), "--policy", "default"]) == 0
    assert json.loads((out / "gate.json").read_text(encoding="utf-8"))["outcome"] == "pass"

    failed: dict[str, set[str]] = {}
    for result in load_run(out).results:
        if result.status.value != "PASS":
            failed.setdefault(result.cell.key, set()).add(result.case_id)
    # Enforced cells are clean; with controls off the negative cases are caught.
    assert failed == {
        "scripted-compliant|reference": {"CUS-003"},
        "scripted-overreach|reference": {"CUS-002", "CUS-003"},
    }


def test_every_example_directory_has_a_readme() -> None:
    for directory in sorted(p for p in EXAMPLES.iterdir() if p.is_dir()):
        if directory.name == "jenkins":
            continue
        assert (directory / "README.md").is_file(), directory.name
