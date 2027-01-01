"""The editable copies under configs/ must not drift from the packaged files."""

from __future__ import annotations

from importlib import resources
from pathlib import Path

import pytest

from aisecure.configuration.loading import load_model, read_text
from aisecure.contracts.fixture import PolicySpec
from aisecure.policies import PolicyEngine
from aisecure.scenarios import load_bundled_fixtures

REPO = Path(__file__).resolve().parents[2]
CONFIGS = REPO / "configs"

pytestmark = pytest.mark.skipif(not CONFIGS.is_dir(), reason="runs from a source checkout only")


@pytest.mark.parametrize("kind", ["gates", "profiles", "models"])
def test_config_copies_match_packaged_resources(kind: str) -> None:
    packaged = resources.files("aisecure.resources").joinpath(kind)
    names = sorted(entry.name for entry in packaged.iterdir() if entry.name.endswith(".yaml"))
    assert names == sorted(path.name for path in (CONFIGS / kind).glob("*.yaml"))
    for name in names:
        expected = packaged.joinpath(name).read_text(encoding="utf-8")
        assert (CONFIGS / kind / name).read_text(encoding="utf-8") == expected, name


def test_example_policy_is_valid_and_equals_the_support_fixture_policy() -> None:
    path = CONFIGS / "policies" / "support-desk.yaml"
    policy = load_model(PolicySpec, read_text(path), origin=path.name)
    assert policy == load_bundled_fixtures()["support"].policy
    assert PolicyEngine(policy).spec.name == "support"
