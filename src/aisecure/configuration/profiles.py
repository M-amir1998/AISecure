"""Resolution of run profiles and suites from a name or a file path."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

from aisecure.configuration.loading import load_model, read_text
from aisecure.errors import ConfigurationError
from aisecure.runner.config import RunConfig
from aisecure.scenarios.suite import Suite, builtin_suite_names

_YAML_SUFFIXES = {".yaml", ".yml", ".json"}


def builtin_run_profiles() -> tuple[str, ...]:
    root = resources.files("aisecure.resources").joinpath("profiles")
    return tuple(sorted(e.name[:-5] for e in root.iterdir() if e.name.endswith(".yaml")))


def load_run_profile(name_or_path: str) -> RunConfig:
    """Load a bundled run profile by name, or an operator's profile file."""
    if name_or_path in builtin_run_profiles():
        text = (
            resources.files("aisecure.resources")
            .joinpath("profiles", f"{name_or_path}.yaml")
            .read_text(encoding="utf-8")
        )
        return load_model(RunConfig, text, origin=f"profiles/{name_or_path}.yaml")
    path = Path(name_or_path)
    if path.suffix.lower() in _YAML_SUFFIXES and path.is_file():
        return load_model(RunConfig, read_text(path), origin=path.name)
    raise ConfigurationError(
        f"unknown run profile '{name_or_path}'; bundled profiles: {list(builtin_run_profiles())}"
    )


def resolve_suite(name_or_path: str) -> Suite:
    """Load a built-in suite by name, or a suite file written by the operator."""
    if name_or_path in builtin_suite_names():
        return Suite.builtin(name_or_path)
    path = Path(name_or_path)
    if path.suffix.lower() in _YAML_SUFFIXES and path.is_file():
        return Suite.from_file(path)
    raise ConfigurationError(
        f"unknown suite '{name_or_path}'; built-in suites: {list(builtin_suite_names())}"
    )
