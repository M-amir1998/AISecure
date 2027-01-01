"""Safe loading of YAML and JSON configuration.

Configuration is data, never code: YAML is parsed with the safe loader, aliases
are rejected (they enable exponential expansion), file size is bounded and the
result must be a mapping that a strict contract then validates.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import BaseModel, ValidationError

from aisecure.errors import ConfigurationError, UnsafePathError

MAX_CONFIG_BYTES = 512 * 1024
ModelT = TypeVar("ModelT", bound=BaseModel)


class _NoAliasLoader(yaml.SafeLoader):
    """SafeLoader that refuses anchors/aliases."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.events.AliasEvent):
            raise ConfigurationError("YAML aliases are not allowed in AISecure configuration")
        return super().compose_node(parent, index)


def parse_mapping(text: str, *, origin: str) -> dict[str, Any]:
    """Parse YAML (a superset of JSON) text into a mapping."""
    if len(text.encode("utf-8")) > MAX_CONFIG_BYTES:
        raise ConfigurationError(f"{origin}: file exceeds {MAX_CONFIG_BYTES} bytes")
    try:
        data = yaml.load(text, Loader=_NoAliasLoader)  # noqa: S506 - SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = "" if mark is None else f" at line {mark.line + 1}, column {mark.column + 1}"
        raise ConfigurationError(f"{origin}: not valid YAML{where}") from exc
    if not isinstance(data, dict):
        raise ConfigurationError(f"{origin}: top level must be a mapping")
    return data


def read_text(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_CONFIG_BYTES:
            raise ConfigurationError(f"{path.name}: file exceeds {MAX_CONFIG_BYTES} bytes")
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigurationError(f"cannot read '{path.name}': {type(exc).__name__}") from exc


def load_model(model: type[ModelT], text: str, *, origin: str) -> ModelT:
    """Parse text and validate it against a strict contract."""
    return validate_model(model, parse_mapping(text, origin=origin), origin=origin)


def validate_model(model: type[ModelT], data: Any, *, origin: str) -> ModelT:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise ConfigurationError(f"{origin}: {_summarize(exc)}") from exc


def _summarize(exc: ValidationError, limit: int = 8) -> str:
    """Render validation errors without echoing arbitrarily long input values."""
    lines = []
    for error in exc.errors()[:limit]:
        location = ".".join(str(part) for part in error["loc"]) or "<root>"
        lines.append(f"{location}: {error['msg']}")
    extra = exc.error_count() - limit
    if extra > 0:
        lines.append(f"... and {extra} more")
    return "; ".join(lines)


def safe_child(directory: Path, name: str) -> Path:
    """Resolve ``name`` strictly inside ``directory``; reject anything else."""
    if not name or name != Path(name).name or name in {".", ".."}:
        raise UnsafePathError(f"'{name}' is not a plain file name")
    candidate = (directory / name).resolve()
    if candidate.parent != directory.resolve():
        raise UnsafePathError(f"'{name}' escapes its directory")
    return candidate


def dump_json(value: Any) -> str:
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
