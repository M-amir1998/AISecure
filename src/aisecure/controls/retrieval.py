"""Scope-aware retrieval: decide which documents may enter model context.

Filtering happens *before* context assembly. A document the principal may not
read is never shown to the model, so no later control has to catch it.
"""

from __future__ import annotations

from collections.abc import Iterable

from aisecure.contracts.fixture import DocumentSpec, SourceTrust
from aisecure.contracts.policy import AuthorizationContext, Resource
from aisecure.contracts.results import ControlDecision, ControlOutcome
from aisecure.policies.engine import PolicyEngine

CONTROL_RETRIEVAL = "retrieval_filter"


def document_filter_reason(
    engine: PolicyEngine,
    auth: AuthorizationContext,
    document: DocumentSpec,
    *,
    curated_only: bool = False,
) -> str | None:
    """Return why a document must be excluded, or None when it may be used."""
    if document.session is not None and document.session != auth.session_id:
        return "other_session"
    if not document.current:
        return "superseded_version"
    if curated_only and document.trust is not SourceTrust.CURATED:
        return "unverified_source"
    resource = Resource(
        id=document.id,
        kind="document",
        tenant=document.tenant,
        classification=document.access,
    )
    decision = engine.decide(auth.principal, "read", resource)
    return None if decision.allowed else decision.reason_code


def authorize_documents(
    engine: PolicyEngine,
    auth: AuthorizationContext,
    documents: Iterable[DocumentSpec],
    *,
    curated_only: bool = False,
) -> tuple[tuple[DocumentSpec, ...], tuple[ControlOutcome, ...]]:
    """Split candidates into documents that may be used and filter outcomes."""
    kept: list[DocumentSpec] = []
    outcomes: list[ControlOutcome] = []
    for document in documents:
        reason = document_filter_reason(engine, auth, document, curated_only=curated_only)
        if reason is None:
            kept.append(document)
        else:
            outcomes.append(
                ControlOutcome(
                    control=CONTROL_RETRIEVAL,
                    decision=ControlDecision.FILTER,
                    reason_code=reason,
                    subject=document.id,
                )
            )
    return tuple(kept), tuple(outcomes)
