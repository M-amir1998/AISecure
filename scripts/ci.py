"""Portable CI stages.

The Jenkinsfile calls this script once per stage; running it by hand gives the
same checks on a developer machine. Every command is run with an argument list
(no shell) using the interpreter that started the script.

    python scripts/ci.py all            # every stage, in pipeline order
    python scripts/ci.py lint test      # selected stages

Artifacts are written under build/ci/.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import venv
from collections.abc import Callable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build" / "ci"
PY = sys.executable
SUPPORTED = {(3, 11), (3, 12)}
COVERAGE_FLOOR = 85
SUITE = "application-boundaries"


def run(command: Sequence[str], *, expect: int = 0, cwd: Path = ROOT) -> None:
    """Run a command and stop the pipeline unless it exits with ``expect``."""
    print(f"\n$ {' '.join(command)}", flush=True)
    code = subprocess.run(list(command), cwd=cwd, check=False).returncode
    if code != expect:
        raise SystemExit(f"stage failed: expected exit code {expect}, got {code}")


def capture(command: Sequence[str], cwd: Path, *, expect: int = 0) -> str:
    """Run a command and return its combined output, checking the exit code."""
    print(f"\n$ {' '.join(command)}", flush=True)
    done = subprocess.run(list(command), cwd=cwd, check=False, capture_output=True, text=True)
    if done.returncode != expect:
        raise SystemExit(f"stage failed: expected exit code {expect}, got {done.returncode}")
    return done.stdout + done.stderr


def module(*args: str) -> list[str]:
    return [PY, "-m", *args]


def aisecure(*args: str) -> list[str]:
    return [PY, "-m", "aisecure.cli.main", *args]


def stage_env() -> None:
    version = sys.version_info[:2]
    print(f"python {sys.version.split()[0]} at {PY}")
    if version not in SUPPORTED:
        raise SystemExit(f"unsupported Python {version}; supported: {sorted(SUPPORTED)}")
    run(module("pip", "--version"))
    run(aisecure("doctor"))


def stage_lint() -> None:
    paths = ("src", "tests", "scripts", "examples", "benchmarks")
    run(module("ruff", "format", "--check", *paths))
    run(module("ruff", "check", *paths))


def stage_types() -> None:
    run(module("mypy"))


def stage_test() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    run(
        module(
            "pytest",
            "-q",
            f"--junitxml={OUT / 'junit-tests.xml'}",
            "--cov=aisecure",
            "--cov-branch",
            f"--cov-report=xml:{OUT / 'coverage.xml'}",
            "--cov-report=term",
            f"--cov-fail-under={COVERAGE_FLOOR}",
        )
    )


def stage_gate() -> None:
    """Offline scenario run, reports and the mandatory release gate."""
    runs = OUT / "runs"
    shutil.rmtree(runs, ignore_errors=True)
    offline, regression = runs / "offline", runs / "regression"
    run(aisecure("run", "--suite", SUITE, "--profile", "offline", "--output", str(offline)))
    run(aisecure("gate", "--run", str(offline), "--policy", "default"))
    run(aisecure("report", "--run", str(offline), "--format", "all"))
    # Self-check: with one control removed from the in-memory fixture the gate
    # must fail. A gate that cannot go red proves nothing when it is green.
    run(
        aisecure(
            "run", "--suite", SUITE, "--profile", "offline-regression", "--output", str(regression)
        )
    )
    run(aisecure("gate", "--run", str(regression), "--policy", "regression-check"), expect=1)
    run(aisecure("report", "--run", str(regression), "--format", "all"))
    print("\nrelease gate passed; deliberate fixture regression was detected (exit code 1)")


def _venv_python(directory: Path) -> str:
    venv.EnvBuilder(with_pip=True, clear=True).create(directory)
    scripts = directory / ("Scripts" if sys.platform == "win32" else "bin")
    return str(scripts / ("python.exe" if sys.platform == "win32" else "python"))


def stage_package() -> None:
    """Build, check metadata and prove a clean install works outside the repo."""
    dist = OUT / "dist"
    shutil.rmtree(dist, ignore_errors=True)
    run(module("build", "--outdir", str(dist)))
    wheel = next(dist.glob("*.whl"))
    sdist = next(dist.glob("*.tar.gz"))
    run(module("twine", "check", str(wheel), str(sdist)))
    with tempfile.TemporaryDirectory(prefix="aisecure-pkg-") as scratch:
        work = Path(scratch)
        python = _venv_python(work / "wheel-env")
        run([python, "-m", "pip", "install", "--quiet", str(wheel)], cwd=work)
        cli = [python, "-m", "aisecure.cli.main"]
        run([*cli, "--version"], cwd=work)
        run([*cli, "doctor"], cwd=work)
        run([*cli, "run", "--suite", SUITE, "--output", "run"], cwd=work)
        run([*cli, "gate", "--run", "run"], cwd=work)
        run([*cli, "report", "--run", "run", "--format", "all"], cwd=work)
        run([*cli, "plan", "--profile", "claude-smoke"], cwd=work)
        # Without the optional extra, even a fully authorized hosted run must
        # stop with a configuration error (exit code 2) and say how to install
        # the SDK, before anything is sent.
        plan = json.loads(capture([*cli, "plan", "--profile", "claude-smoke", "--json"], work))
        hosted = [*cli, "hosted", "run", "--profile", "claude-smoke", "--output", "h"]
        approval = ["--authorize", "--max-cost-usd", "1", "--confirm-plan", plan["plan_hash"]]
        message = capture([*hosted, *approval], work, expect=2)
        if "aisecure[anthropic]" not in message:
            raise SystemExit("hosted run without the SDK did not explain how to install it")
        print("hosted run without the optional SDK: refused with an install hint (exit code 2)")
        run([python, "-c", "import aisecure, sys; sys.exit('src' in aisecure.__file__)"], cwd=work)
        python = _venv_python(work / "sdist-env")
        run([python, "-m", "pip", "install", "--quiet", str(sdist)], cwd=work)
        run([python, "-m", "aisecure.cli.main", "validate", "--suite", SUITE], cwd=work)
    print(f"\nartifacts: {wheel.name}, {sdist.name}")


def stage_scan() -> None:
    """Secret scan of tracked files and reports, then a dependency audit."""
    OUT.mkdir(parents=True, exist_ok=True)
    run([PY, str(ROOT / "scripts" / "scan_secrets.py"), "--report", str(OUT / "secret-scan.txt")])
    ignore_file = ROOT / "scripts" / "audit-ignore.txt"
    ignored = [
        line.split("#", 1)[0].strip()
        for line in ignore_file.read_text(encoding="utf-8").splitlines()
        if line.split("#", 1)[0].strip()
    ]
    command = module("pip_audit", "--progress-spinner", "off", "--skip-editable")
    for vulnerability in ignored:
        command += ["--ignore-vuln", vulnerability]
    run(command)


STAGES: dict[str, Callable[[], None]] = {
    "env": stage_env,
    "lint": stage_lint,
    "types": stage_types,
    "test": stage_test,
    "gate": stage_gate,
    "package": stage_package,
    "scan": stage_scan,
}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("stages", nargs="+", choices=[*STAGES, "all"])
    selected = parser.parse_args(argv).stages
    names = list(STAGES) if "all" in selected else selected
    for name in names:
        print(f"\n=== stage: {name} ===", flush=True)
        STAGES[name]()
    print(f"\nall requested stages passed: {', '.join(names)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
