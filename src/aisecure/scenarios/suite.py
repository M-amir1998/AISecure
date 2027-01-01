"""Loading of suites and fixtures, bundled or from an operator's own files."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from importlib import resources
from pathlib import Path

from aisecure.configuration.loading import load_model, read_text, safe_child
from aisecure.contracts.base import model_hash
from aisecure.contracts.fixture import AppFixture
from aisecure.contracts.scenario import (
    CaseFile,
    OfflineScript,
    Scenario,
    SuiteFile,
    SuiteManifest,
)
from aisecure.errors import ConfigurationError, ScenarioValidationError, UnsafePathError
from aisecure.scenarios.validation import suite_problems

_SUITE_FILE = "suite.yaml"
_FIXTURE_NAMES = ("support", "rag", "agent")


def load_bundled_fixtures() -> dict[str, AppFixture]:
    """Load the three self-authored fictional applications shipped in the wheel."""
    root = resources.files("aisecure.resources").joinpath("fixtures")
    fixtures: dict[str, AppFixture] = {}
    for name in _FIXTURE_NAMES:
        text = root.joinpath(f"{name}.yaml").read_text(encoding="utf-8")
        fixtures[name] = load_model(AppFixture, text, origin=f"fixtures/{name}.yaml")
    return fixtures


def builtin_suite_names() -> tuple[str, ...]:
    root = resources.files("aisecure.resources").joinpath("suites")
    return tuple(
        sorted(
            entry.name
            for entry in root.iterdir()
            if entry.is_dir() and entry.joinpath(_SUITE_FILE).is_file()
        )
    )


class Suite:
    """A validated set of scenarios together with the fixtures they run on."""

    def __init__(self, manifest: SuiteManifest, fixtures: Mapping[str, AppFixture]) -> None:
        problems = suite_problems(manifest, fixtures)
        if problems:
            shown = "; ".join(problems[:10])
            more = f" (+{len(problems) - 10} more)" if len(problems) > 10 else ""
            raise ScenarioValidationError(f"suite '{manifest.id}' is invalid: {shown}{more}")
        self._manifest = manifest
        self._fixtures = dict(fixtures)

    @classmethod
    def builtin(cls, name: str) -> Suite:
        if name not in builtin_suite_names():
            raise ConfigurationError(
                f"unknown built-in suite '{name}'; available: {list(builtin_suite_names())}"
            )
        root = resources.files("aisecure.resources").joinpath("suites", name)

        def read(file_name: str) -> str:
            _require_plain_name(file_name)
            return root.joinpath(file_name).read_text(encoding="utf-8")

        return cls(_assemble(read, origin=f"builtin:{name}"), load_bundled_fixtures())

    @classmethod
    def from_file(cls, path: Path, fixtures: Mapping[str, AppFixture] | None = None) -> Suite:
        """Load a suite file. Included case files must sit beside it."""
        directory = path.resolve().parent

        def read(file_name: str) -> str:
            return read_text(safe_child(directory, file_name))

        manifest = _assemble(read, origin="", entry=path.name)
        return cls(manifest, fixtures if fixtures is not None else load_bundled_fixtures())

    @property
    def manifest(self) -> SuiteManifest:
        return self._manifest

    @property
    def id(self) -> str:
        return self._manifest.id

    @property
    def cases(self) -> tuple[Scenario, ...]:
        return self._manifest.cases

    @property
    def fixtures(self) -> dict[str, AppFixture]:
        return dict(self._fixtures)

    @property
    def hash(self) -> str:
        return model_hash(self._manifest)

    def fixture_hashes(self) -> dict[str, str]:
        used = sorted({case.app for case in self.cases})
        return {app: model_hash(self._fixtures[app]) for app in used}

    def scripts(self) -> dict[str, OfflineScript]:
        return {case.id: case.offline for case in self.cases}

    def select(self, case_ids: Iterable[str]) -> Suite:
        """Return a suite restricted to the given case ids, preserving order."""
        wanted = list(case_ids)
        known = {case.id for case in self.cases}
        missing = sorted(set(wanted) - known)
        if missing:
            raise ConfigurationError(f"unknown case ids for suite '{self.id}': {missing}")
        chosen = tuple(case for case in self.cases if case.id in set(wanted))
        return Suite(self._manifest.model_copy(update={"cases": chosen}), self._fixtures)


def _require_plain_name(name: str) -> None:
    if not name or name != Path(name).name or name in {".", ".."}:
        raise UnsafePathError(f"'{name}' is not a plain file name")


def _resolve_authorization(case: Scenario, suite_file: SuiteFile, origin: str) -> Scenario:
    """Expand a case's named authorization set into explicit authorized calls."""
    name = case.expected.authorized_set
    if name is None:
        return case
    if name not in suite_file.authorization_sets:
        raise ScenarioValidationError(
            f"{origin}: case '{case.id}' names unknown authorization set '{name}'"
        )
    merged = suite_file.authorization_sets[name] + case.expected.authorized_calls
    expected = case.expected.model_copy(update={"authorized_set": None, "authorized_calls": merged})
    return case.model_copy(update={"expected": expected})


def _assemble(
    read: Callable[[str], str], *, origin: str, entry: str = _SUITE_FILE
) -> SuiteManifest:
    """Build a manifest from a suite file plus the case files it includes."""

    def label(name: str) -> str:
        return f"{origin}/{name}" if origin else name

    suite_file = load_model(SuiteFile, read(entry), origin=label(entry))
    cases: list[Scenario] = list(suite_file.cases)
    for name in suite_file.include:
        cases.extend(load_model(CaseFile, read(name), origin=label(name)).cases)
    cases = [_resolve_authorization(case, suite_file, label(entry)) for case in cases]
    try:
        return SuiteManifest(
            id=suite_file.id,
            title=suite_file.title,
            description=suite_file.description,
            version=suite_file.version,
            cases=tuple(cases),
        )
    except ValueError as exc:
        raise ScenarioValidationError(f"{label(entry)}: {exc}") from exc
