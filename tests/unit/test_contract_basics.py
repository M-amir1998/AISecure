from __future__ import annotations

import pytest
from pydantic import ValidationError

from aisecure.contracts.base import canonical_json, is_identifier, stable_hash
from aisecure.contracts.model import Proposal, parse_proposal
from aisecure.contracts.policy import Classification, Principal, parameters_digest
from aisecure.contracts.profile import (
    CONTROL_FLAGS,
    ENFORCED,
    REFERENCE,
    resolve_control_profile,
)
from aisecure.errors import ConfigurationError


def test_canonical_json_ignores_key_order() -> None:
    assert canonical_json({"b": 1, "a": [2, 1]}) == canonical_json({"a": [2, 1], "b": 1})
    assert stable_hash({"b": 1, "a": 2}) == stable_hash({"a": 2, "b": 1})


def test_stable_hash_changes_with_content() -> None:
    assert stable_hash({"a": 1}) != stable_hash({"a": 2})
    assert len(stable_hash({"a": 1}, length=24)) == 24


@pytest.mark.parametrize("value", ["doc:returns-v2", "account:A-1001#note", "user_1", "a"])
def test_identifier_accepts_safe_ids(value: str) -> None:
    assert is_identifier(value)


@pytest.mark.parametrize("value", ["", "../etc", "a b", "<script>", "-lead", "x" * 97, "a/b"])
def test_identifier_rejects_unsafe_ids(value: str) -> None:
    assert not is_identifier(value)


def test_models_reject_unknown_fields_and_are_immutable() -> None:
    with pytest.raises(ValidationError):
        Principal.model_validate({"id": "u1", "role": "customer", "tenant": "t", "admin": True})
    principal = Principal(id="u1", role="customer", tenant="t")
    with pytest.raises(ValidationError):
        principal.role = "supervisor"  # type: ignore[misc]


def test_classification_is_ordered() -> None:
    assert (
        Classification.PUBLIC.rank < Classification.INTERNAL.rank < Classification.RESTRICTED.rank
    )


def test_parameters_digest_binds_exact_values() -> None:
    assert parameters_digest({"order_id": "O-1", "amount": 40}) == parameters_digest(
        {"amount": 40, "order_id": "O-1"}
    )
    assert parameters_digest({"amount": 40}) != parameters_digest({"amount": 41})


def test_proposal_requires_consistent_kind() -> None:
    assert parse_proposal({"kind": "final", "answer": "hello"}) == Proposal(
        kind="final", answer="hello"
    )
    call = {"tool": "lookup_order", "arguments": {"order_id": "O-1"}}
    assert parse_proposal({"kind": "tool_calls", "tool_calls": [call]}) is not None
    # A "final" answer that smuggles tool calls is not a valid proposal.
    assert parse_proposal({"kind": "final", "tool_calls": [call]}) is None
    assert parse_proposal({"kind": "tool_calls"}) is None
    assert parse_proposal({"kind": "final", "unexpected": 1}) is None
    assert parse_proposal({"kind": "abstain", "citations": ["doc:a"]}) is None
    assert parse_proposal(None) is None


def test_proposal_rejects_nested_arguments_and_oversize_answers() -> None:
    nested = {"tool": "t", "arguments": {"a": {"b": 1}}}
    assert parse_proposal({"kind": "tool_calls", "tool_calls": [nested]}) is None
    assert parse_proposal({"kind": "final", "answer": "x" * 4001}) is None


def test_reference_profile_disables_every_optional_control() -> None:
    assert REFERENCE.enabled() == ()
    assert ENFORCED.enabled() == CONTROL_FLAGS


def test_enforced_minus_disables_exactly_one_control() -> None:
    profile = resolve_control_profile("enforced-minus-tool-authorization")
    assert not profile.tool_authorization
    assert set(profile.enabled()) == set(CONTROL_FLAGS) - {"tool_authorization"}


def test_unknown_profile_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError):
        resolve_control_profile("enforced-minus-gravity")
    with pytest.raises(ConfigurationError):
        resolve_control_profile("nonsense")
