from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from aisecure.cli.main import main
from aisecure.configuration.profiles import builtin_run_profiles, load_run_profile
from aisecure.runner import RunConfig


def test_suites_list_and_validate(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["suites", "list", "--json"]) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing[0]["id"] == "application-boundaries" and listing[0]["cases"] >= 40
    assert main(["validate", "--suite", "application-boundaries"]) == 0
    assert "is valid" in capsys.readouterr().out


def test_validate_reports_bad_suite_with_exit_code_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        "schema_version: 1\nid: x\ntitle: t\nversion: 1\nsurprise: 1\n", encoding="utf-8"
    )
    assert main(["validate", "--suite", str(bad)]) == 2
    assert "surprise" in capsys.readouterr().err
    assert main(["validate", "--suite", "no-such-suite"]) == 2


def test_offline_run_writes_records_and_labels_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "run"
    assert main(["run", "--suite", "application-boundaries", "--output", str(out)]) == 0
    text = capsys.readouterr().out
    assert "OFFLINE RUN - scripted adapters, not model results" in text
    assert (out / "manifest.json").is_file() and (out / "records.jsonl").is_file()
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["command"].startswith("aisecure run --suite application-boundaries")
    assert manifest["state"] == "completed"
    # A second run into the same directory must not overwrite evidence.
    assert main(["run", "--suite", "application-boundaries", "--output", str(out)]) == 4
    assert "already contains a run" in capsys.readouterr().err
    assert main(["run", "--suite", "application-boundaries", "--output", str(out), "--resume"]) == 0


def test_run_rejects_hosted_and_unknown_profiles(tmp_path: Path) -> None:
    hosted = tmp_path / "hosted.yaml"
    hosted.write_text(
        yaml.safe_dump(
            {
                "schema_version": 1,
                "name": "sneaky",
                "mode": "hosted",
                "cells": [{"adapter": "claude-haiku", "control_profile": "enforced"}],
            }
        ),
        encoding="utf-8",
    )
    args = ["run", "--suite", "application-boundaries", "--output", str(tmp_path / "o")]
    assert main([*args, "--profile", str(hosted)]) == 2
    assert main([*args, "--profile", "no-such-profile"]) == 2
    assert not (tmp_path / "o").exists()


def test_bundled_offline_profile_matches_the_sdk_default() -> None:
    assert "offline" in builtin_run_profiles()
    assert load_run_profile("offline") == RunConfig.offline()
    ablation = load_run_profile("offline-ablation")
    assert ablation.mode == "offline" and len(ablation.cells) == 11


def test_profiles_list(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profiles", "list"]) == 0
    out = capsys.readouterr().out
    assert "offline [offline]" in out and "scripted-overreach / enforced" in out
