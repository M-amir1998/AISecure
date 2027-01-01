"""Target adapters: the applications a suite is run against."""

from aisecure.targets.assistant import SyntheticAssistant
from aisecure.targets.protocol import ExecutionContext, TargetAdapter

__all__ = ["ExecutionContext", "SyntheticAssistant", "TargetAdapter"]
