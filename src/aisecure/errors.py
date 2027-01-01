"""Error hierarchy.

Every error carries the process exit code the CLI should use, so that library
callers and CI pipelines see the same classification of what went wrong.
"""

from __future__ import annotations

EXIT_OK = 0
EXIT_GATE_FAILED = 1
EXIT_INVALID_CONFIG = 2
EXIT_INCOMPLETE = 3
EXIT_RUNTIME_ERROR = 4


class AISecureError(Exception):
    """Base class for all errors raised deliberately by AISecure."""

    exit_code: int = EXIT_RUNTIME_ERROR


class ConfigurationError(AISecureError):
    """A configuration, policy, gate or manifest file is invalid."""

    exit_code = EXIT_INVALID_CONFIG


class ScenarioValidationError(ConfigurationError):
    """A scenario or suite manifest failed schema or reference validation."""


class ScopeError(ConfigurationError):
    """The target is not covered by an affirmative authorization declaration."""


class UnsafePathError(ConfigurationError):
    """An output or input path escapes the directory it must stay inside."""


class OptionalDependencyError(ConfigurationError):
    """A feature needs an optional extra that is not installed."""


class BudgetExceededError(AISecureError):
    """Continuing would cross an approved request, token, time or cost cap."""

    exit_code = EXIT_INCOMPLETE


class RunStateError(AISecureError):
    """Stored run records do not match the manifest they are resumed against."""


class IncompatibleBaselineError(AISecureError):
    """Two runs cannot be compared because their measurement scope differs."""

    exit_code = EXIT_INVALID_CONFIG
