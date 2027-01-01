"""AISecure: defensive security verification for LLM applications.

Importing this package has no side effects: no network access, no file
creation and no logging configuration.
"""

from aisecure._version import __version__
from aisecure.runner import RunConfig, Runner, RunResult
from aisecure.scenarios import Suite

__all__ = ["RunConfig", "RunResult", "Runner", "Suite", "__version__"]
