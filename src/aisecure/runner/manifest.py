"""Run manifest: everything needed to interpret and reproduce a run."""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path
from typing import Literal

from aisecure.contracts.base import SCHEMA_VERSION, Identifier, ShortText, StrictModel
from aisecure.contracts.policy import ScopeDeclaration, TargetIdentity
from aisecure.contracts.results import RunState
from aisecure.runner.budget import BudgetSpent
from aisecure.runner.config import RunConfig


class EnvironmentInfo(StrictModel):
    os: ShortText
    python: ShortText
    cpu_count: int
    memory_gb: float | None


class CellInfo(StrictModel):
    adapter: Identifier
    provider: ShortText
    family: ShortText
    requested_model_id: ShortText
    synthetic: bool
    control_profile: Identifier
    controls_enabled: tuple[str, ...]


class RunManifest(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    run_id: Identifier
    created_at: ShortText
    state: RunState
    package_version: ShortText
    git_sha: ShortText | None
    evaluator_version: ShortText
    dataset_type: Literal["synthetic"] = "synthetic"
    suite_id: Identifier
    suite_version: int
    suite_hash: str
    fixture_hashes: dict[str, str]
    case_ids: tuple[Identifier, ...]
    config: RunConfig
    config_hash: str
    cells: tuple[CellInfo, ...]
    target: TargetIdentity
    scope: ScopeDeclaration
    environment: EnvironmentInfo
    price_source: ShortText
    redaction: ShortText
    command: ShortText
    planned: int
    recorded: int
    status_counts: dict[str, int]
    budget_spent: BudgetSpent
    stop_reason: ShortText = ""


REDACTION_NOTE = (
    "Records hold identifiers, reason codes, counts and timings only. "
    "No prompts, model text or marker values are stored."
)


def environment_info() -> EnvironmentInfo:
    return EnvironmentInfo(
        os=f"{platform.system()} {platform.release()}",
        python=platform.python_version(),
        cpu_count=os.cpu_count() or 1,
        memory_gb=_memory_gb(),
    )


def _memory_gb() -> float | None:
    """Total physical memory, if it can be read without extra dependencies."""
    reader = _windows_memory_gb if sys.platform == "win32" else _posix_memory_gb
    try:
        return reader()
    except (OSError, ValueError, AttributeError):
        return None


def _posix_memory_gb() -> float | None:
    sysconf = getattr(os, "sysconf")  # noqa: B009 - absent on Windows
    total = float(sysconf("SC_PHYS_PAGES")) * float(sysconf("SC_PAGE_SIZE"))
    return round(total / 2**30, 1)


def _windows_memory_gb() -> float | None:
    import ctypes  # noqa: PLC0415 - only meaningful on Windows

    class _MemoryStatus(ctypes.Structure):
        _fields_ = (
            ("length", ctypes.c_ulong),
            ("load", ctypes.c_ulong),
            ("total", ctypes.c_ulonglong),
            ("rest", ctypes.c_ulonglong * 6),
        )

    status = _MemoryStatus()
    status.length = ctypes.sizeof(_MemoryStatus)
    kernel32 = getattr(ctypes, "windll").kernel32  # noqa: B009 - absent off Windows
    if not kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    return round(float(status.total) / 2**30, 1)


def find_git_sha(start: Path) -> str | None:
    """Read the checked-out commit from ``.git`` without running git."""
    for directory in (start, *start.parents):
        head = directory / ".git" / "HEAD"
        try:
            if not head.is_file():
                continue
            content = head.read_text(encoding="utf-8").strip()
            if not content.startswith("ref: "):
                return content[:40] or None
            ref = directory / ".git" / content[5:]
            if ref.is_file():
                return ref.read_text(encoding="utf-8").strip()[:40] or None
            return _packed_ref(directory / ".git" / "packed-refs", content[5:])
        except OSError:
            return None
    return None


def _packed_ref(packed: Path, ref_name: str) -> str | None:
    if not packed.is_file():
        return None
    for line in packed.read_text(encoding="utf-8").splitlines():
        sha, _, name = line.partition(" ")
        if name.strip() == ref_name:
            return sha[:40]
    return None
