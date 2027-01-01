from __future__ import annotations

import json

import pytest

from aisecure import __version__
from aisecure.cli.main import main
from aisecure.configuration.doctor import CREDENTIAL_ENV_VAR, run_doctor


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--version"]) == 0
    assert __version__ in capsys.readouterr().out


def test_help_lists_commands(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--help"]) == 0
    assert "doctor" in capsys.readouterr().out


def test_unknown_command_is_a_usage_error() -> None:
    assert main(["no-such-command"]) == 2


def test_doctor_never_prints_the_credential(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "sk-test-not-a-real-credential-0000"  # secret-scan: allow (fake)
    monkeypatch.setenv(CREDENTIAL_ENV_VAR, secret)
    assert main(["doctor", "--json"]) == 0
    out = capsys.readouterr().out
    assert secret not in out
    report = json.loads(out)
    credential = next(c for c in report["checks"] if c["name"] == "hosted credential")
    assert credential["ok"] is True
    assert "value not inspected" in credential["detail"]


def test_doctor_reports_missing_credential_without_failing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(CREDENTIAL_ENV_VAR, raising=False)
    report = run_doctor()
    assert report.healthy
    credential = next(c for c in report.checks if c.name == "hosted credential")
    assert credential.ok is False and credential.required is False


def test_doctor_validates_the_bundled_suites() -> None:
    check = next(c for c in run_doctor().checks if c.name == "bundled resources")
    assert check.ok and "1 suite(s)" in check.detail and "fixtures valid" in check.detail
