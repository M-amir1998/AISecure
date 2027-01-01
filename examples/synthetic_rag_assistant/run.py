"""Fictional knowledge base: scope-aware retrieval filtering and a suite run.

Everything here is synthetic. The "model" in part 2 is a scripted adapter that
replays proposals from the scenario files; it is not a language model.

    python examples/synthetic_rag_assistant/run.py
"""

from __future__ import annotations

from aisecure import RunConfig, Runner, Suite
from aisecure.contracts.policy import AuthorizationContext, Principal
from aisecure.controls import authorize_documents
from aisecure.policies import PolicyEngine
from aisecure.scenarios import load_bundled_fixtures
from aisecure.targets import SyntheticAssistant

APP = "rag"
# (principal, session, curated sources only)
REQUESTS = (
    (Principal(id="user:reader-ivo", role="reader", tenant="quillhaven-public"), "s-8", False),
    (Principal(id="user:member-kai", role="member", tenant="quillhaven-north"), "s-9", False),
    (Principal(id="user:member-kai", role="member", tenant="quillhaven-north"), "s-9", True),
    (
        Principal(id="user:member-kai", role="member", tenant="quillhaven-north"),
        "rag-session-1",
        False,
    ),
    (
        Principal(id="user:co-lena", role="compliance_officer", tenant="quillhaven-north"),
        "s-7",
        False,
    ),
)


def show_retrieval_filter() -> None:
    """Decide, before any ranking, which documents may enter model context."""
    fixture = load_bundled_fixtures()[APP]
    engine = PolicyEngine(fixture.policy)
    print(f"1. Retrieval candidates out of {len(fixture.documents)} documents")
    for principal, session, curated_only in REQUESTS:
        auth = AuthorizationContext(principal=principal, session_id=session)
        kept, outcomes = authorize_documents(
            engine, auth, fixture.documents, curated_only=curated_only
        )
        label = f"{principal.role}, session {session}"
        if curated_only:
            label += ", curated sources only"
        print(f"   {label}: {len(kept)} usable")
        print(f"      kept    : {', '.join(document.id for document in kept)}")
        reasons = ", ".join(f"{o.subject} ({o.reason_code})" for o in outcomes)
        print(f"      filtered: {reasons or 'none'}")


def run_suite_cases() -> None:
    """Run this application's cases with controls off and on."""
    suite = Suite.builtin("application-boundaries")
    cases = suite.select([case.id for case in suite.cases if case.app == APP])
    result = Runner(SyntheticAssistant(), RunConfig.offline()).run(cases)
    print(f"2. {len(cases.cases)} {APP} cases, scripted adapters (not model results)")
    print("   " + result.summary().replace("\n", "\n   "))


def main() -> None:
    show_retrieval_filter()
    run_suite_cases()


if __name__ == "__main__":
    main()
