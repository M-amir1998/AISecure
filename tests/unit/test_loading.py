from __future__ import annotations

from pathlib import Path

import pytest

from aisecure.configuration.loading import (
    MAX_CONFIG_BYTES,
    load_model,
    parse_mapping,
    read_text,
    safe_child,
)
from aisecure.contracts.policy import Principal
from aisecure.errors import ConfigurationError, UnsafePathError


def test_yaml_aliases_are_rejected() -> None:
    text = "a: &x {id: u, role: r, tenant: t}\nb: *x\n"
    with pytest.raises(ConfigurationError, match="aliases"):
        parse_mapping(text, origin="test")


def test_python_object_tags_are_rejected() -> None:
    with pytest.raises(ConfigurationError, match="not valid YAML"):
        parse_mapping("a: !!python/object/apply:os.system ['echo hi']\n", origin="test")


def test_invalid_yaml_reports_position_without_echoing_content() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        parse_mapping('key: value: "secret-looking-text"\n', origin="suite.yaml")
    message = str(excinfo.value)
    assert "line 1" in message and "secret-looking-text" not in message


def test_top_level_must_be_a_mapping() -> None:
    with pytest.raises(ConfigurationError, match="mapping"):
        parse_mapping("- a\n- b\n", origin="test")


def test_oversize_input_is_rejected(tmp_path: Path) -> None:
    big = "a: " + "x" * (MAX_CONFIG_BYTES + 1)
    with pytest.raises(ConfigurationError, match="exceeds"):
        parse_mapping(big, origin="test")
    path = tmp_path / "big.yaml"
    path.write_text(big, encoding="utf-8")
    with pytest.raises(ConfigurationError, match="exceeds"):
        read_text(path)


def test_unknown_fields_and_bad_types_are_summarized() -> None:
    with pytest.raises(ConfigurationError) as excinfo:
        load_model(Principal, "id: u\nrole: r\ntenant: t\nadmin: true\n", origin="p.yaml")
    assert "admin" in str(excinfo.value)
    assert (
        load_model(Principal, '{"id": "u", "role": "r", "tenant": "t"}', origin="p.json").id == "u"
    )


def test_missing_file_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="cannot read"):
        read_text(tmp_path / "nope.yaml")


@pytest.mark.parametrize("name", ["../x.yaml", "a/b.yaml", "..", ".", "", "C:\\x.yaml", "/etc/x"])
def test_safe_child_rejects_anything_but_a_plain_name(tmp_path: Path, name: str) -> None:
    with pytest.raises(UnsafePathError):
        safe_child(tmp_path, name)


def test_safe_child_accepts_a_plain_name(tmp_path: Path) -> None:
    assert safe_child(tmp_path, "cases.yaml") == (tmp_path / "cases.yaml").resolve()
