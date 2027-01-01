"""Writing report files into a directory under fixed, known names."""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from aisecure.configuration.loading import dump_json, safe_child
from aisecure.contracts.results import GateDecision
from aisecure.errors import ConfigurationError
from aisecure.regression.compare import RunComparison
from aisecure.reporting.data import ReportData
from aisecure.reporting.html import render_html
from aisecure.reporting.junit import render_junit
from aisecure.reporting.markdown import render_markdown
from aisecure.runner.store import StoredRun, write_atomic

FORMATS = ("html", "md", "json", "junit")
FILE_NAMES = {
    "html": "report.html",
    "md": "report.md",
    "json": "summary.json",
    "junit": "junit.xml",
}
GATE_FILE = "gate.json"
COMPARISON_FILE = "comparison.json"
MAX_REPORT_BYTES = 8 * 1024 * 1024


def write_text_file(directory: Path, name: str, text: str) -> Path:
    """Write one report file. ``name`` must be a plain file name."""
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        raise ConfigurationError(f"{name} would exceed the {MAX_REPORT_BYTES} byte report cap")
    directory.mkdir(parents=True, exist_ok=True)
    path = safe_child(directory, name)
    write_atomic(path, text)
    return path


def load_gate_decision(directory: Path) -> GateDecision | None:
    text = _read_optional(directory / GATE_FILE)
    if text is None:
        return None
    try:
        return GateDecision.model_validate_json(text)
    except (ValidationError, ValueError) as exc:
        raise ConfigurationError(f"{GATE_FILE} is not a valid gate decision") from exc


def load_comparison(directory: Path) -> RunComparison | None:
    text = _read_optional(directory / COMPARISON_FILE)
    if text is None:
        return None
    try:
        return RunComparison.model_validate_json(text)
    except (ValidationError, ValueError) as exc:
        raise ConfigurationError(f"{COMPARISON_FILE} is not a valid comparison") from exc


def _read_optional(path: Path) -> str | None:
    if not path.is_file():
        return None
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"cannot read {path.name}") from exc


def write_reports(
    run: StoredRun, report: ReportData, formats: tuple[str, ...], directory: Path
) -> list[Path]:
    written = []
    for fmt in formats:
        if fmt == "html":
            text = render_html(report)
        elif fmt == "md":
            text = render_markdown(report)
        elif fmt == "json":
            text = dump_json(report.model_dump(mode="json"))
        elif fmt == "junit":
            text = render_junit(run.manifest, run.results, gate=report.gate)
        else:
            raise ConfigurationError(f"unknown report format '{fmt}'; choose from {FORMATS}")
        written.append(write_text_file(directory, FILE_NAMES[fmt], text))
    return written
