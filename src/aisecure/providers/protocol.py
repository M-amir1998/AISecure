"""Model adapter contract."""

from __future__ import annotations

from typing import Protocol

from aisecure.contracts.model import ModelIdentity, ModelRequest, ModelResponse


class ModelAdapter(Protocol):
    """Turns one request into one response. Must never raise for provider errors:
    failures are reported through ``ModelResponse.status``."""

    @property
    def identity(self) -> ModelIdentity: ...

    def complete(self, request: ModelRequest) -> ModelResponse: ...
