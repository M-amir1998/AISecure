from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from aisecure import RunConfig, Runner, Suite
from aisecure.cli.main import main
from aisecure.errors import ConfigurationError
from aisecure.runner import CellSpec
from aisecure.runner.retention import prune_runs
from aisecure.targets import SyntheticAssistant

SUITE = Suite.builtin("application-boundaries").select(["TA-001"])
CONFIG = RunConfig(
    name="r", cells=(CellSpec(adapter="scripted-compliant", control_profile="enforced"),)
)


def _make_runs(root: Path, count: int) -> list[Path]:
    start = datetime(2027, 1, 1, tzinfo=UTC)
    paths = []
    for index in range(count):
        path = root / f"run-{index}"
        Runner(SyntheticAssistant(), CONFIG, now=lambda i=index: start + timedelta(hours=i)).run(
            SUITE, path
        )
        paths.append(path)
    return paths


def test_prune_keeps_the_newest_runs(tmp_path: Path) -> None:
    runs = _make_runs(tmp_path, 4)
    preview = prune_runs(tmp_path, keep=2, dry_run=True)
    assert preview.removed == ("run-0", "run-1") and all(path.exists() for path in runs)
    result = prune_runs(tmp_path, keep=2)
    assert result.kept == ("run-2", "run-3") and result.removed == ("run-0", "run-1")
    assert [path.exists() for path in runs] == [False, False, True, True]
    assert prune_runs(tmp_path, keep=5).removed == ()


def test_prune_never_touches_what_is_not_a_run(tmp_path: Path) -> None:
    runs = _make_runs(tmp_path, 2)
    notes = tmp_path / "my-notes"
    notes.mkdir()
    (notes / "important.txt").write_text("keep me", encoding="utf-8")
    (tmp_path / "loose-file.txt").write_text("keep me too", encoding="utf-8")
    fake = tmp_path / "looks-like-a-run"
    fake.mkdir()
    (fake / "manifest.json").write_text("{not a manifest", encoding="utf-8")
    (runs[0] / "operator-notes.md").write_text("mine", encoding="utf-8")

    result = prune_runs(tmp_path, keep=0)
    assert set(result.removed) == {"run-1"} and result.left_in_place == ("run-0",)
    assert (runs[0] / "operator-notes.md").read_text(encoding="utf-8") == "mine"
    assert not (runs[0] / "records.jsonl").exists()
    assert (notes / "important.txt").exists() and (tmp_path / "loose-file.txt").exists()
    assert (fake / "manifest.json").exists()


def test_prune_rejects_bad_arguments(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        prune_runs(tmp_path, keep=-1)
    with pytest.raises(ConfigurationError):
        prune_runs(tmp_path / "missing", keep=1)


def test_clean_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _make_runs(tmp_path, 3)
    assert main(["clean", "--runs-dir", str(tmp_path), "--keep", "1", "--dry-run"]) == 0
    assert "would remove 2" in capsys.readouterr().out
    assert main(["clean", "--runs-dir", str(tmp_path), "--keep", "1"]) == 0
    assert sorted(p.name for p in tmp_path.iterdir()) == ["run-2"]
    assert main(["clean", "--runs-dir", str(tmp_path), "--keep", "-1"]) == 2
