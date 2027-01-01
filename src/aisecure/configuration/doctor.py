"""Environment diagnostics for ``aisecure doctor``.

The checks are read-only. In particular the credential check reports only
whether a variable is set; its value is never read into the report.
"""

from __future__ import annotations

import importlib.util
import os
import platform
import sys

from aisecure._version import __version__
from aisecure.contracts.base import StrictModel
from aisecure.errors import AISecureError

CREDENTIAL_ENV_VAR = "ANTHROPIC_API_KEY"
SUPPORTED_PYTHON = ((3, 11), (3, 12))


class Check(StrictModel):
    name: str
    ok: bool
    detail: str
    # Informational checks never make doctor fail.
    required: bool = True


class DoctorReport(StrictModel):
    version: str
    checks: tuple[Check, ...]

    @property
    def healthy(self) -> bool:
        return all(check.ok for check in self.checks if check.required)


def _python_check() -> Check:
    current = sys.version_info[:2]
    tested = current in SUPPORTED_PYTHON
    detail = f"Python {platform.python_version()} on {platform.system()} {platform.release()}"
    if not tested:
        detail += " (not a tested version; tested: 3.11, 3.12)"
    return Check(name="python", ok=current >= (3, 11), detail=detail)


def _resources_check() -> Check:
    """Load and validate every bundled suite, exactly as a run would."""
    # Imported here so that importing this module stays free of file access.
    from aisecure.scenarios.suite import Suite, builtin_suite_names  # noqa: PLC0415

    try:
        names = builtin_suite_names()
        cases = sum(len(Suite.builtin(name).cases) for name in names)
    except (AISecureError, ModuleNotFoundError, OSError) as exc:
        return Check(name="bundled resources", ok=False, detail=f"not usable: {type(exc).__name__}")
    return Check(
        name="bundled resources",
        ok=bool(names) and cases > 0,
        detail=f"{len(names)} suite(s), {cases} cases, fixtures valid",
    )


def _anthropic_check() -> Check:
    installed = importlib.util.find_spec("anthropic") is not None
    return Check(
        name="anthropic extra",
        ok=installed,
        required=False,
        detail="installed" if installed else "not installed (only needed for hosted runs)",
    )


def _credential_check() -> Check:
    present = bool(os.environ.get(CREDENTIAL_ENV_VAR))
    return Check(
        name="hosted credential",
        ok=present,
        required=False,
        detail=(
            f"{CREDENTIAL_ENV_VAR} is set (value not inspected)"
            if present
            else f"{CREDENTIAL_ENV_VAR} is not set; hosted evaluation stays disabled"
        ),
    )


def run_doctor() -> DoctorReport:
    return DoctorReport(
        version=__version__,
        checks=(
            _python_check(),
            _resources_check(),
            _anthropic_check(),
            _credential_check(),
            Check(
                name="hosted evaluation",
                ok=True,
                required=False,
                detail="disabled by default; requires explicit authorization and a budget",
            ),
        ),
    )
