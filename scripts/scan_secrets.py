"""Scan tracked files and generated reports for things that look like secrets.

A small, dependency-free check with precise patterns. It is a backstop, not a
replacement for care: it only recognises the shapes listed below.

    python scripts/scan_secrets.py [--report FILE] [PATH ...]

Without paths it scans every file tracked by git plus build/ci/runs.
Exit code 1 means at least one finding.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 2 * 1024 * 1024

PATTERNS: dict[str, re.Pattern[str]] = {
    "anthropic api key": re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}"),
    "generic sk- key": re.compile(r"\bsk-[A-Za-z0-9]{32,}\b"),
    "aws access key id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    "private key block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "bearer token": re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{30,}=*"),
    "assigned secret": re.compile(
        r"(?i)\b(?:api[_-]?key|secret|password|passwd|token)\b\s*[:=]\s*[\"'][^\"'\s]{16,}[\"']"
    ),
    "personal home path": re.compile(r"(?i)\b[A-Z]:[\\/]+Users[\\/]+(?!runner|public|default)\w+"),
    "personal email": re.compile(
        r"\b[\w.+-]+@(?:gmail|outlook|hotmail|yahoo|proton(?:mail)?)\.\w+"
    ),
}
# Lines that mention a pattern on purpose (documentation, tests, this file).
ALLOW_MARK = "secret-scan: allow"


def tracked_files() -> list[Path]:
    output = subprocess.run(
        ["git", "ls-files", "-z"],  # noqa: S607 - git from PATH, as any developer would run it
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8")
    return [ROOT / name for name in output.split("\0") if name]


def scan_text(text: str) -> list[tuple[int, str]]:
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        if ALLOW_MARK in line:
            continue
        for label, pattern in PATTERNS.items():
            if pattern.search(line):
                findings.append((number, label))
    return findings


def scan_paths(paths: Iterable[Path]) -> list[str]:
    results = []
    for path in paths:
        if not path.is_file() or path.stat().st_size > MAX_BYTES:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue  # binary or unreadable: nothing textual to match
        for number, label in scan_text(text):
            try:
                shown = path.relative_to(ROOT)
            except ValueError:
                shown = path
            results.append(f"{shown.as_posix()}:{number}: {label}")
    return results


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("paths", nargs="*", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)
    if args.paths:
        targets = [
            p for root in args.paths for p in ([root] if root.is_file() else root.rglob("*"))
        ]
    else:
        generated = ROOT / "build" / "ci" / "runs"
        targets = tracked_files() + (list(generated.rglob("*")) if generated.is_dir() else [])
    findings = scan_paths(targets)
    summary = f"scanned {len(targets)} paths; {len(findings)} finding(s)"
    lines = [summary, *findings]
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
