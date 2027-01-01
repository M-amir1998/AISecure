"""Local retention: remove old run directories, and nothing else.

Cleanup is deliberately narrow. Only direct children of the given directory
that hold a valid run manifest are considered, symbolic links are never
followed, and only files AISecure itself writes are deleted. A run directory
that contains anything else is emptied of AISecure's files and then left in
place, so an operator's own notes are never removed.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from aisecure.errors import ConfigurationError, RunStateError
from aisecure.runner.store import MANIFEST_FILE, RECORDS_FILE, RunStore

KNOWN_FILES = (
    MANIFEST_FILE,
    RECORDS_FILE,
    "report.html",
    "report.md",
    "summary.json",
    "junit.xml",
    "gate.json",
    "comparison.json",
)


@dataclass(frozen=True)
class PruneResult:
    kept: tuple[str, ...]
    removed: tuple[str, ...]
    left_in_place: tuple[str, ...]


def _runs(directory: Path) -> list[tuple[str, Path]]:
    runs = []
    for child in directory.iterdir():
        if child.is_symlink() or not child.is_dir():
            continue
        try:
            manifest = RunStore(child).read_manifest()
        except RunStateError:
            continue  # not a run directory: never touched
        runs.append((manifest.created_at, child))
    return sorted(runs, key=lambda item: (item[0], item[1].name))


def prune_runs(directory: Path, *, keep: int, dry_run: bool = False) -> PruneResult:
    """Keep the newest ``keep`` runs under ``directory``; remove older ones."""
    if keep < 0:
        raise ConfigurationError("--keep must be zero or greater")
    if not directory.is_dir():
        raise ConfigurationError(f"'{directory.name}' is not a directory")
    runs = _runs(directory)
    cut = len(runs) - keep
    old, recent = (runs[:cut], runs[cut:]) if cut > 0 else ([], runs)
    removed: list[str] = []
    left: list[str] = []
    for _, path in old:
        if dry_run:
            removed.append(path.name)
            continue
        for name in KNOWN_FILES:
            for candidate in (path / name, path / f"{name}.tmp"):
                if candidate.is_file() and not candidate.is_symlink():
                    candidate.unlink()
        try:
            path.rmdir()
        except OSError:
            left.append(path.name)  # something that is not ours is still inside
        else:
            removed.append(path.name)
    return PruneResult(
        kept=tuple(path.name for _, path in recent),
        removed=tuple(removed),
        left_in_place=tuple(left),
    )
