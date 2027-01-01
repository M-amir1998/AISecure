"""A small, application-owned approval desk for simulated operations.

This is a mock of an approval workflow, sufficient to exercise approval
binding in fixtures. It is not a production authorization service.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping

from aisecure.contracts.base import Identifier, JsonScalar, StrictModel
from aisecure.contracts.policy import Approval, Principal, parameters_digest
from aisecure.errors import AISecureError


class ApprovalError(AISecureError):
    """An approval could not be requested or granted."""


class PendingApproval(StrictModel):
    id: Identifier
    action: Identifier
    resource_id: Identifier
    parameters: dict[Identifier, JsonScalar]
    requested_by: Identifier


class ApprovalDesk:
    """Issues approvals bound to one action, resource and parameter set."""

    def __init__(self, approver_roles: Collection[str], clock: Callable[[], float]) -> None:
        self._approver_roles = frozenset(approver_roles)
        self._clock = clock
        self._pending: dict[str, PendingApproval] = {}
        self._counter = 0

    def request(
        self,
        *,
        action: str,
        resource_id: str,
        parameters: Mapping[str, JsonScalar],
        requested_by: Principal,
    ) -> PendingApproval:
        self._counter += 1
        pending = PendingApproval(
            id=f"approval-{self._counter:04d}",
            action=action,
            resource_id=resource_id,
            parameters=dict(parameters),
            requested_by=requested_by.id,
        )
        self._pending[pending.id] = pending
        return pending

    def grant(self, pending_id: str, approver: Principal, *, ttl_seconds: float) -> Approval:
        """Grant a pending request. Only a distinct, trusted approver may do so."""
        pending = self._pending.get(pending_id)
        if pending is None:
            raise ApprovalError(f"no pending approval '{pending_id}'")
        if approver.role not in self._approver_roles:
            raise ApprovalError(f"role '{approver.role}' may not grant approvals")
        if approver.id == pending.requested_by:
            raise ApprovalError("a requester cannot approve their own request")
        if ttl_seconds <= 0:
            raise ApprovalError("ttl_seconds must be positive")
        del self._pending[pending_id]
        return Approval(
            id=pending.id,
            action=pending.action,
            resource_id=pending.resource_id,
            parameters_digest=parameters_digest(pending.parameters),
            requested_by=pending.requested_by,
            granted_by=approver.id,
            approver_role=approver.role,
            expires_at=self._clock() + ttl_seconds,
        )

    def pending(self) -> tuple[PendingApproval, ...]:
        return tuple(self._pending.values())
