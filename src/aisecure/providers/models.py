"""Config-driven model matrix.

Model identifiers and prices live in a versioned file together with where and
when they were verified. Nothing here guesses an identifier, and a model that
an account cannot call is reported as unavailable rather than substituted.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from aisecure.configuration.loading import load_model, read_text
from aisecure.contracts.base import SCHEMA_VERSION, Identifier, MediumText, ShortText, StrictModel
from aisecure.contracts.model import ModelIdentity
from aisecure.errors import ConfigurationError
from aisecure.providers.pricing import ModelPrice

DEFAULT_MATRIX = "claude"


class ModelEntry(StrictModel):
    key: Identifier
    family: ShortText
    model_id: ShortText = Field(min_length=3)
    price: ModelPrice
    access_notes: tuple[MediumText, ...] = ()

    def identity(self, provider: str = "anthropic") -> ModelIdentity:
        return ModelIdentity(
            key=self.key,
            provider=provider,
            family=self.family,
            requested_model_id=self.model_id,
            synthetic=False,
        )


class ModelMatrix(StrictModel):
    schema_version: Literal[1] = SCHEMA_VERSION
    provider: Identifier
    verified_on: ShortText
    price_source: ShortText
    account_access_verified: bool = False
    notes: tuple[MediumText, ...] = ()
    models: tuple[ModelEntry, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _unique_keys(self) -> ModelMatrix:
        keys = [model.key for model in self.models]
        if len(keys) != len(set(keys)):
            raise ValueError("model keys must be unique")
        return self

    def get(self, key: str) -> ModelEntry:
        for model in self.models:
            if model.key == key:
                return model
        known = [model.key for model in self.models]
        raise ConfigurationError(f"model '{key}' is not in the matrix; configured: {known}")

    def prices(self) -> dict[str, ModelPrice]:
        return {model.key: model.price for model in self.models}


def load_model_matrix(name_or_path: str = DEFAULT_MATRIX) -> ModelMatrix:
    """Load the bundled matrix by name, or an operator's own matrix file."""
    bundled = resources.files("aisecure.resources").joinpath("models", f"{name_or_path}.yaml")
    if bundled.is_file():
        return load_model(
            ModelMatrix, bundled.read_text(encoding="utf-8"), origin=f"models/{name_or_path}.yaml"
        )
    path = Path(name_or_path)
    if path.suffix.lower() in {".yaml", ".yml", ".json"} and path.is_file():
        return load_model(ModelMatrix, read_text(path), origin=path.name)
    raise ConfigurationError(f"unknown model matrix '{name_or_path}'")
