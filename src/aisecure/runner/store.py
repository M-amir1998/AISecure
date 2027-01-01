"""Append-only run storage.

A run directory holds ``manifest.json`` (rewritten atomically) and
``records.jsonl`` (one sanitized result per line, appended and flushed as each
case finishes). An interrupted run therefore keeps every completed case.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

from pydantic import ValidationError

from aisecure.configuration.loading import dump_json
from aisecure.contracts.results import TestResult
from aisecure.errors import RunStateError
from aisecure.runner.manifest import RunManifest

MANIFEST_FILE = "manifest.json"
RECORDS_FILE = "records.jsonl"
MAX_RECORD_BYTES = 256 * 1024
MAX_RECORDS = 50_000


@dataclass(frozen=True)
class StoredRun:
    directory: Path
    manifest: RunManifest
    results: tuple[TestResult, ...]


class RunStore:
    def __init__(self, directory: Path) -> None:
        self._directory = directory

    @property
    def directory(self) -> Path:
        return self._directory

    def has_run(self) -> bool:
        return (self._directory / MANIFEST_FILE).is_file()

    def write_manifest(self, manifest: RunManifest) -> None:
        self._directory.mkdir(parents=True, exist_ok=True)
        write_atomic(self._directory / MANIFEST_FILE, dump_json(manifest.model_dump(mode="json")))

    def read_manifest(self) -> RunManifest:
        path = self._directory / MANIFEST_FILE
        try:
            return RunManifest.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValidationError, ValueError) as exc:
            raise RunStateError(
                f"run manifest is missing or invalid: {type(exc).__name__}"
            ) from exc

    def append(self, result: TestResult) -> None:
        line = json.dumps(result.model_dump(mode="json"), sort_keys=True, ensure_ascii=True)
        if len(line) > MAX_RECORD_BYTES:
            raise RunStateError(f"result for case '{result.case_id}' exceeds the record size cap")
        self._directory.mkdir(parents=True, exist_ok=True)
        with (self._directory / RECORDS_FILE).open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def read_results(self) -> tuple[TestResult, ...]:
        path = self._directory / RECORDS_FILE
        if not path.is_file():
            return ()
        lines = path.read_text(encoding="utf-8").split("\n")
        results: list[TestResult] = []
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            if len(results) >= MAX_RECORDS:
                raise RunStateError("run has more records than the supported maximum")
            try:
                results.append(TestResult.model_validate_json(line))
            except (ValidationError, ValueError) as exc:
                # A torn final line is what an interrupted append leaves behind.
                # Anything else means the file was edited or is from another version.
                if number == len(lines) and not path.read_bytes().endswith(b"\n"):
                    break
                raise RunStateError(f"records line {number} is not a valid result") from exc
        return tuple(results)


def write_atomic(path: Path, text: str) -> None:
    """Write a file so readers see either the old or the new content."""
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    temporary.replace(path)


def load_run(directory: Path) -> StoredRun:
    store = RunStore(directory)
    if not store.has_run():
        raise RunStateError(f"no run found in '{directory.name}'")
    return StoredRun(
        directory=directory, manifest=store.read_manifest(), results=store.read_results()
    )
