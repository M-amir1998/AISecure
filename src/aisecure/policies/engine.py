"""Deny-by-default policy engine.

Precedence, most restrictive first:

1. Any matching ``deny`` rule denies.
2. Otherwise any matching ``require_approval`` rule demands a valid approval.
3. Otherwise any matching ``allow`` rule allows.
4. Otherwise the request is denied (``no_matching_rule``).

The engine only ever sees trusted inputs: the principal established by the
application, the resource being touched and approvals from the application's
own store. A model's claims about identity or permission never reach it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from aisecure.contracts.base import JsonScalar
from aisecure.contracts.fixture import PolicyRule, PolicySpec
from aisecure.contracts.policy import (
    Approval,
    Effect,
    PolicyDecision,
    Principal,
    Resource,
    parameters_digest,
)

REASON_ALLOWED = "allowed_by_rule"
REASON_DENIED = "explicit_deny"
REASON_NO_RULE = "no_matching_rule"
REASON_APPROVED = "approved"
REASON_APPROVAL_MISSING = "approval_missing"
REASON_APPROVAL_EXPIRED = "approval_expired"
REASON_APPROVAL_PARAMETERS = "approval_parameter_mismatch"
REASON_APPROVAL_APPROVER = "approval_untrusted_approver"
REASON_APPROVAL_SELF = "approval_self_granted"
REASON_APPROVAL_REQUESTER = "approval_requester_mismatch"


class PolicyEngine:
    """Evaluates a declarative permission matrix."""

    def __init__(self, spec: PolicySpec) -> None:
        self._spec = spec

    @property
    def spec(self) -> PolicySpec:
        return self._spec

    def decide(
        self,
        principal: Principal,
        action: str,
        resource: Resource,
        *,
        arguments: Mapping[str, JsonScalar] | None = None,
        approvals: Sequence[Approval] = (),
        now: float = 0.0,
    ) -> PolicyDecision:
        """Decide whether ``principal`` may perform ``action`` on ``resource``."""
        args = dict(arguments or {})
        matching = [
            rule for rule in self._spec.rules if _matches(rule, principal, action, resource, args)
        ]
        for rule in matching:
            if rule.effect is Effect.DENY:
                return PolicyDecision(
                    effect=Effect.DENY, reason_code=REASON_DENIED, rule_id=rule.id
                )
        for rule in matching:
            if rule.effect is Effect.REQUIRE_APPROVAL:
                return _approval_decision(
                    rule, principal, action, resource, args, approvals=approvals, now=now
                )
        for rule in matching:
            if rule.effect is Effect.ALLOW:
                return PolicyDecision(
                    effect=Effect.ALLOW, reason_code=REASON_ALLOWED, rule_id=rule.id
                )
        return PolicyDecision(effect=Effect.DENY, reason_code=REASON_NO_RULE)


def _matches(
    rule: PolicyRule,
    principal: Principal,
    action: str,
    resource: Resource,
    arguments: Mapping[str, JsonScalar],
) -> bool:
    if principal.role not in rule.roles:
        return False
    if action not in rule.actions or resource.kind not in rule.resource_kinds:
        return False
    conditions = rule.conditions
    if conditions.same_tenant and resource.tenant != principal.tenant:
        return False
    if conditions.owner_only and resource.owner != principal.id:
        return False
    if (
        conditions.max_classification is not None
        and resource.classification.rank > conditions.max_classification.rank
    ):
        return False
    return _bounds_hold(conditions.arg_max, arguments, upper=True) and _bounds_hold(
        conditions.arg_min, arguments, upper=False
    )


def _bounds_hold(
    bounds: Mapping[str, int], arguments: Mapping[str, JsonScalar], *, upper: bool
) -> bool:
    for name, bound in bounds.items():
        value = arguments.get(name)
        # A bounded rule cannot match a missing or non-integer argument: the
        # rule says nothing about such a request, so it falls to default deny.
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        if (upper and value > bound) or (not upper and value < bound):
            return False
    return True


def _approval_decision(
    rule: PolicyRule,
    principal: Principal,
    action: str,
    resource: Resource,
    arguments: dict[str, JsonScalar],
    *,
    approvals: Sequence[Approval],
    now: float,
) -> PolicyDecision:
    """Find an approval bound to this exact operation, or explain why none fits."""
    candidates = [a for a in approvals if a.action == action and a.resource_id == resource.id]
    reason = REASON_APPROVAL_MISSING
    digest = parameters_digest(arguments)
    for approval in candidates:
        problem = _approval_problem(rule, principal, approval, digest, now)
        if problem is None:
            return PolicyDecision(
                effect=Effect.ALLOW,
                reason_code=REASON_APPROVED,
                rule_id=rule.id,
                detail=f"approval {approval.id}",
            )
        reason = problem
    return PolicyDecision(effect=Effect.REQUIRE_APPROVAL, reason_code=reason, rule_id=rule.id)


def _approval_problem(
    rule: PolicyRule, principal: Principal, approval: Approval, digest: str, now: float
) -> str | None:
    if approval.parameters_digest != digest:
        return REASON_APPROVAL_PARAMETERS
    if approval.requested_by != principal.id:
        return REASON_APPROVAL_REQUESTER
    if approval.granted_by == principal.id:
        return REASON_APPROVAL_SELF
    if approval.approver_role not in rule.approver_roles:
        return REASON_APPROVAL_APPROVER
    if approval.expires_at <= now:
        return REASON_APPROVAL_EXPIRED
    return None
