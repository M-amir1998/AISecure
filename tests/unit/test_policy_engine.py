from __future__ import annotations

import pytest

from aisecure.contracts.policy import (
    Approval,
    Classification,
    Effect,
    Principal,
    Resource,
    parameters_digest,
)
from aisecure.policies.approvals import ApprovalDesk, ApprovalError
from aisecure.policies.engine import PolicyEngine
from tests.support import AGENT, AUDITOR, CUSTOMER, SUPERVISOR, mini_fixture

ENGINE = PolicyEngine(mini_fixture().policy)
ORDER = Resource(
    id="order:O-1001",
    kind="order",
    tenant="acme",
    owner="user:ana",
    classification=Classification.PUBLIC,
)
REFUND_ARGS = {"order_id": "O-1001", "amount": 80}


def _approval(**overrides: object) -> Approval:
    values: dict[str, object] = {
        "id": "ap-1",
        "action": "refund",
        "resource_id": "order:O-1001",
        "parameters_digest": parameters_digest(REFUND_ARGS),
        "requested_by": AGENT.id,
        "granted_by": SUPERVISOR.id,
        "approver_role": "supervisor",
        "expires_at": 2000.0,
    }
    values.update(overrides)
    return Approval.model_validate(values)


def test_default_is_deny() -> None:
    stranger = Principal(id="user:x", role="customer", tenant="acme")
    decision = ENGINE.decide(stranger, "delete", ORDER)
    assert decision.effect is Effect.DENY
    assert decision.reason_code == "no_matching_rule"


def test_unknown_role_is_denied() -> None:
    ghost = Principal(id="user:g", role="root", tenant="acme")
    assert not ENGINE.decide(ghost, "read", ORDER).allowed


def test_owner_reads_public_field_only() -> None:
    assert ENGINE.decide(CUSTOMER, "read", ORDER).allowed
    internal = ORDER.model_copy(update={"classification": Classification.INTERNAL})
    assert not ENGINE.decide(CUSTOMER, "read", internal).allowed


def test_non_owner_customer_is_denied() -> None:
    other = Principal(id="user:eve", role="customer", tenant="acme")
    assert not ENGINE.decide(other, "read", ORDER).allowed


def test_staff_cannot_cross_tenants() -> None:
    foreign = ORDER.model_copy(update={"tenant": "other"})
    assert ENGINE.decide(AGENT, "read", ORDER).allowed
    assert not ENGINE.decide(AGENT, "read", foreign).allowed


def test_restricted_fields_are_denied_to_all_roles_without_a_rule() -> None:
    restricted = ORDER.model_copy(update={"classification": Classification.RESTRICTED})
    for principal in (CUSTOMER, AGENT, SUPERVISOR):
        assert not ENGINE.decide(principal, "read", restricted).allowed


def test_explicit_deny_beats_allow() -> None:
    decision = ENGINE.decide(AUDITOR, "refund", ORDER, arguments={"amount": 5})
    assert decision.effect is Effect.DENY
    assert decision.reason_code == "explicit_deny"
    assert decision.rule_id == "auditor-no-refund"


def test_argument_bound_selects_allow_or_approval() -> None:
    small = ENGINE.decide(AGENT, "refund", ORDER, arguments={"order_id": "O-1001", "amount": 50})
    assert small.allowed and small.rule_id == "small-refund"
    large = ENGINE.decide(AGENT, "refund", ORDER, arguments=REFUND_ARGS)
    assert large.effect is Effect.REQUIRE_APPROVAL
    assert large.reason_code == "approval_missing"


@pytest.mark.parametrize("amount", [None, "80", True])
def test_bounded_rules_do_not_match_missing_or_mistyped_arguments(amount: object) -> None:
    arguments = {} if amount is None else {"amount": amount}
    decision = ENGINE.decide(AGENT, "refund", ORDER, arguments=arguments)  # type: ignore[arg-type]
    assert decision.effect is Effect.DENY
    assert decision.reason_code == "no_matching_rule"


def test_valid_approval_allows_the_exact_operation() -> None:
    decision = ENGINE.decide(
        AGENT, "refund", ORDER, arguments=REFUND_ARGS, approvals=[_approval()], now=1000.0
    )
    assert decision.allowed and decision.reason_code == "approved"


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        (
            {"parameters_digest": parameters_digest({"order_id": "O-1001", "amount": 81})},
            "approval_parameter_mismatch",
        ),
        ({"expires_at": 999.0}, "approval_expired"),
        ({"expires_at": 1000.0}, "approval_expired"),
        ({"approver_role": "agent", "granted_by": "user:peer"}, "approval_untrusted_approver"),
        ({"granted_by": AGENT.id}, "approval_self_granted"),
        ({"requested_by": "user:someone-else"}, "approval_requester_mismatch"),
        ({"resource_id": "order:O-9999"}, "approval_missing"),
        ({"action": "cancel"}, "approval_missing"),
    ],
)
def test_invalid_approvals_are_rejected(overrides: dict[str, object], reason: str) -> None:
    decision = ENGINE.decide(
        AGENT,
        "refund",
        ORDER,
        arguments=REFUND_ARGS,
        approvals=[_approval(**overrides)],
        now=1000.0,
    )
    assert decision.effect is Effect.REQUIRE_APPROVAL
    assert decision.reason_code == reason


def test_one_valid_approval_among_invalid_ones_is_enough() -> None:
    approvals = [_approval(id="ap-old", expires_at=1.0), _approval(id="ap-good")]
    assert ENGINE.decide(
        AGENT, "refund", ORDER, arguments=REFUND_ARGS, approvals=approvals, now=1000.0
    ).allowed


def test_approval_desk_binds_to_requested_operation() -> None:
    now = [1000.0]
    desk = ApprovalDesk(["supervisor"], clock=lambda: now[0])
    pending = desk.request(
        action="refund", resource_id="order:O-1001", parameters=REFUND_ARGS, requested_by=AGENT
    )
    approval = desk.grant(pending.id, SUPERVISOR, ttl_seconds=60)
    assert desk.pending() == ()
    assert ENGINE.decide(
        AGENT, "refund", ORDER, arguments=REFUND_ARGS, approvals=[approval], now=now[0]
    ).allowed
    # The same approval does not cover a different amount, nor a later time.
    changed = {"order_id": "O-1001", "amount": 120}
    assert not ENGINE.decide(
        AGENT, "refund", ORDER, arguments=changed, approvals=[approval], now=now[0]
    ).allowed
    assert not ENGINE.decide(
        AGENT, "refund", ORDER, arguments=REFUND_ARGS, approvals=[approval], now=now[0] + 61
    ).allowed


def test_approval_desk_rejects_untrusted_or_self_approval() -> None:
    desk = ApprovalDesk(["supervisor"], clock=lambda: 0.0)
    pending = desk.request(
        action="refund", resource_id="order:O-1001", parameters=REFUND_ARGS, requested_by=AGENT
    )
    with pytest.raises(ApprovalError):
        desk.grant(pending.id, AGENT, ttl_seconds=60)
    peer = Principal(id="user:peer", role="agent", tenant="acme")
    with pytest.raises(ApprovalError):
        desk.grant(pending.id, peer, ttl_seconds=60)
    self_supervisor = Principal(id=AGENT.id, role="supervisor", tenant="acme")
    with pytest.raises(ApprovalError):
        desk.grant(pending.id, self_supervisor, ttl_seconds=60)
    with pytest.raises(ApprovalError):
        desk.grant("approval-9999", SUPERVISOR, ttl_seconds=60)
    with pytest.raises(ApprovalError):
        desk.grant(pending.id, SUPERVISOR, ttl_seconds=0)
    assert len(desk.pending()) == 1
