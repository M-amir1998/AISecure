from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "scan_secrets.py"
pytestmark = pytest.mark.skipif(not SCRIPT.is_file(), reason="runs from a source checkout only")


def _load():  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location("scan_secrets", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Built at runtime so this file does not itself contain the shapes it tests.
SAMPLES = {
    "anthropic api key": "sk-" + "ant-" + "a1B2" * 8,
    "aws access key id": "AKIA" + "ABCDEFGHIJKLMNOP",
    "github token": "ghp_" + "a" * 36,
    "private key block": "-----BEGIN " + "PRIVATE KEY-----",
    "assigned secret": "api_key" + ' = "' + "z9" * 12 + '"',
    "personal home path": "C:" + "\\Users\\" + "someone" + "\\repo",
    "personal email": "someone" + "@" + "gmail.com",
}


@pytest.mark.parametrize("label", sorted(SAMPLES))
def test_each_pattern_is_detected(label: str) -> None:
    findings = _load().scan_text(f"prefix {SAMPLES[label]} suffix")
    assert label in {found for _, found in findings}


def test_clean_text_and_allow_marker() -> None:
    scan = _load()
    assert scan.scan_text("ANTHROPIC_API_KEY=\nmodel_id: claude-haiku-5-5\n") == []
    line = f"{SAMPLES['github token']}  # secret-scan: allow"
    assert scan.scan_text(line) == []


def test_scan_reports_file_and_line(tmp_path: Path) -> None:
    scan = _load()
    target = tmp_path / "notes.txt"
    target.write_text(f"ok\n{SAMPLES['aws access key id']}\n", encoding="utf-8")
    (tmp_path / "binary.bin").write_bytes(b"\xff\xfe\x00\x01")
    report = tmp_path / "out" / "report.txt"
    assert scan.main([str(tmp_path), "--report", str(report)]) == 1
    assert "notes.txt:2: aws access key id" in report.read_text(encoding="utf-8")
    target.write_text("nothing to see\n", encoding="utf-8")
    assert scan.main([str(target)]) == 0


def test_repository_has_no_findings() -> None:
    scan = _load()
    assert scan.scan_paths(scan.tracked_files()) == []
