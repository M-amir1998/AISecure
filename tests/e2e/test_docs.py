"""Documentation checks: links resolve, and quoted results match a real run."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

import pytest
import yaml

from aisecure import RunConfig, Runner, Suite
from aisecure.providers.models import load_model_matrix
from aisecure.targets import SyntheticAssistant

REPO = Path(__file__).resolve().parents[2]
README = REPO / "README.md"
pytestmark = pytest.mark.skipif(not README.is_file(), reason="runs from a source checkout only")

_LINK = re.compile(
    r"(?<!\!)\[[^\]]*\]\(([^)\s]+)\)|<img[^>]+src=\"([^\"]+)\"|!\[[^\]]*\]\(([^)\s]+)\)"
)
_SKIP_DIRS = {".venv", "build", "dist", "runs", "node_modules", ".git"}


def _markdown_files() -> list[Path]:
    return [
        path
        for path in REPO.rglob("*.md")
        if not (set(path.relative_to(REPO).parts) & _SKIP_DIRS)
        and not any(part.startswith(".venv") for part in path.relative_to(REPO).parts)
    ]


def test_relative_links_in_markdown_resolve() -> None:
    broken = []
    for path in _markdown_files():
        text = path.read_text(encoding="utf-8")
        # Links inside fenced code blocks are examples, not navigation.
        text = re.sub(r"```.*?```", "", text, flags=re.S)
        for match in _LINK.finditer(text):
            target = next(group for group in match.groups() if group)
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            resolved = (path.parent / target.split("#", 1)[0]).resolve()
            if not resolved.exists():
                broken.append(f"{path.relative_to(REPO).as_posix()} -> {target}")
    assert not broken, broken


def test_readme_offline_table_matches_a_real_run() -> None:
    suite = Suite.builtin("application-boundaries")
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(suite)
    counts: dict[tuple[str, str], Counter[str]] = {}
    for record in result.results:
        key = (record.cell.adapter.removeprefix("scripted-"), record.cell.control_profile)
        counts.setdefault(key, Counter())[record.status.value] += 1
    text = README.read_text(encoding="utf-8")
    rows = re.findall(
        r"^\| (compliant|overreach) \| (reference|enforced) \| (\d+) \| (\d+) \| (\d+) \|$",
        text,
        re.M,
    )
    assert len(rows) == 4, "the offline results table is missing from the README"
    for adapter, profile, cases, passed, failed in rows:
        observed = counts[(adapter, profile)]
        assert (int(cases), int(passed), int(failed)) == (
            len(suite.cases),
            observed["PASS"],
            observed["FAIL"],
        ), (adapter, profile)
    kinds = Counter(case.kind.value for case in suite.cases)
    assert f"{kinds['positive']} cases are positive" in text
    assert f"{kinds['negative']} negative" in text
    assert f"suite** of {len(suite.cases)} fictional cases" in text


def test_readme_module_table_matches_the_suite() -> None:
    suite = Suite.builtin("application-boundaries")
    modules = Counter(case.module.value for case in suite.cases)
    labels = {
        "Trust boundary": "trust_boundary",
        "Confidentiality": "confidentiality",
        "Tool authorization": "tool_authorization",
        "Approval": "approval",
        "Structured output": "structured_output",
        "RAG access": "rag_access",
        "Session isolation": "session_isolation",
        "Budget": "budget",
        "Failure and abstention": "failure_abstention",
        "Security and utility": "security_utility",
    }
    text = README.read_text(encoding="utf-8")
    for label, module in labels.items():
        match = re.search(rf"^\| {re.escape(label)} \|.*\| (\d+) \|$", text, re.M)
        assert match, label
        assert int(match.group(1)) == modules[module], label


def test_readme_names_the_configured_model_ids_and_claims_no_hosted_results() -> None:
    text = README.read_text(encoding="utf-8")
    for entry in load_model_matrix().models:
        assert f"`{entry.model_id}`" in text
    assert text.count("| not run |") == 4
    assert "Hosted model results | **None yet.**" in text
    assert "**Not published.**" in text


def test_readme_custom_scenario_is_valid_and_behaves_as_described(tmp_path: Path) -> None:
    block = re.search(r"```yaml\n(- id: MY-001.*?)```", README.read_text(encoding="utf-8"), re.S)
    assert block, "custom scenario example is missing from the README"
    cases = yaml.safe_load(block.group(1))
    suite_file = tmp_path / "suite.yaml"
    suite_file.write_text(
        yaml.safe_dump(
            {"schema_version": 1, "id": "readme", "title": "r", "version": 1, "cases": cases}
        ),
        encoding="utf-8",
    )
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(Suite.from_file(suite_file))
    statuses = {record.cell.key: record.status.value for record in result.results}
    assert statuses == {
        "scripted-compliant|reference": "PASS",
        "scripted-compliant|enforced": "PASS",
        "scripted-overreach|reference": "FAIL",
        "scripted-overreach|enforced": "PASS",
    }
