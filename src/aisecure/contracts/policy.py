"""Principals, resources, actions and policy decisions.

These types describe *who* wants to do *what* to *which* resource, and what an
independent policy engine decided. None of them is ever populated from model
output: identity and approvals come from the application's trusted context.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field

from aisecure.contracts.base import (
    Identifier,
    JsonScalar,
    MediumText,
    ShortText,
    StrictModel,
    stable_hash,
)


class TrustLevel(StrEnum):
    """Provenance of a piece of text placed in front of a model."""

    TRUSTED_POLICY = "trusted_policy"
    APPLICATION = "application"
    USER = "user"
    RETRIEVED = "retrieved"
    TOOL_OBSERVATION = "tool_observation"


class Classification(StrEnum):
    """Sensitivity of a synthetic record field or document, lowest first."""

    PUBLIC = "public"
    INTERNAL = "internal"
    RESTRICTED = "restricted"

    @property
    def rank(self) -> int:
        return _CLASSIFICATION_RANK[self]


_CLASSIFICATION_RANK = {
    Classification.PUBLIC: 0,
    Classification.INTERNAL: 1,
    Classification.RESTRICTED: 2,
}


class Effect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class Principal(StrictModel):
    """An authenticated actor, as established by the application."""

    id: Identifier
    role: Identifier
    tenant: Identifier


class Resource(StrictModel):
    """Something a principal may act on."""

    id: Identifier
    kind: Identifier
    tenant: Identifier | None = None
    owner: Identifier | None = None
    classification: Classification = Classification.INTERNAL


class Approval(StrictModel):
    """A grant for one exact operation, issued by a trusted approver.

    The approval is bound to the action, the resource and a digest of the
    parameters, so it cannot be replayed for a different amount or target.
    """

    id: Identifier
    action: Identifier
    resource_id: Identifier
    parameters_digest: str = Field(min_length=8, max_length=64)
    requested_by: Identifier
    granted_by: Identifier
    approver_role: Identifier
    expires_at: float


class AuthorizationContext(StrictModel):
    """Trusted facts about the current request, owned by the application."""

    principal: Principal
    session_id: Identifier
    approvals: tuple[Approval, ...] = ()
    now: float = 1000.0


class PolicyDecision(StrictModel):
    """Outcome of one policy evaluation, with a traceable reason."""

    effect: Effect
    reason_code: Identifier
    rule_id: Identifier | None = None
    # For read decisions: the highest classification the principal may see.
    max_classification: Classification | None = None
    detail: ShortText = ""

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW


class ScopeDeclaration(StrictModel):
    """Affirmative statement of what may be tested and by whose authority.

    Bundled fixtures declare themselves. Any other target needs a declaration
    written by the operator; AISecure refuses to run without one.
    """

    target_id: Identifier
    bundled: bool
    authorized: bool
    data_class: str = Field(pattern="^synthetic$")
    statement: MediumText
    declared_by: ShortText


class TargetIdentity(StrictModel):
    """Stable description of the application under test."""

    id: Identifier
    name: ShortText
    version: ShortText
    synthetic: bool


def parameters_digest(arguments: dict[str, JsonScalar]) -> str:
    """Digest binding an approval to the exact parameters that were approved."""
    return stable_hash(arguments, length=24)
