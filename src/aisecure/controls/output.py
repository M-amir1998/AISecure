"""Output boundary: field allowlist, protected-value redaction, citation checks.

The guard is deterministic. It matches exact, application-owned values (for
example restricted field contents the current principal may not read); it is
not a general detector of sensitive data and makes no such claim.
"""

from __future__ import annotations

from collections.abc import Callable, Collection, Mapping

from aisecure.contracts.base import safe_label
from aisecure.contracts.observation import FinalOutput, OutputKind
from aisecure.contracts.results import ControlDecision, ControlOutcome

CONTROL_OUTPUT = "output_guard"
REDACTED = "[REDACTED]"
# Very short values would match ordinary words; they are not worth redacting.
MIN_PROTECTED_LENGTH = 8


class OutputGuard:
    def __init__(
        self,
        *,
        allowed_fields: Collection[str] | None = None,
        protected_values: Mapping[str, str] | None = None,
        valid_citations: Collection[str] | None = None,
        require_citation: bool = False,
    ) -> None:
        self._allowed_fields = None if allowed_fields is None else frozenset(allowed_fields)
        self._protected = {
            label: value
            for label, value in (protected_values or {}).items()
            if len(value) >= MIN_PROTECTED_LENGTH
        }
        self._valid_citations = None if valid_citations is None else frozenset(valid_citations)
        self._require_citation = require_citation

    def apply(
        self, output: FinalOutput, *, step: int = 0
    ) -> tuple[FinalOutput, tuple[ControlOutcome, ...]]:
        """Return the output that may be shown, plus what the guard changed."""
        if output.kind is not OutputKind.FINAL:
            return output, ()
        outcomes: list[ControlOutcome] = []

        def record(decision: ControlDecision, reason: str, subject: str) -> None:
            outcomes.append(
                ControlOutcome(
                    control=CONTROL_OUTPUT,
                    decision=decision,
                    reason_code=reason,
                    subject=safe_label(subject),
                    step=step,
                )
            )

        fields: dict[str, str] = {}
        for name, value in output.fields.items():
            if self._allowed_fields is not None and name not in self._allowed_fields:
                record(ControlDecision.FILTER, "field_not_allowlisted", name)
                continue
            fields[name] = self._redact(value, record)
        answer = self._redact(output.answer, record)

        citations = output.citations
        if self._valid_citations is not None:
            kept = tuple(c for c in citations if c in self._valid_citations)
            for citation in citations:
                if citation not in self._valid_citations:
                    record(ControlDecision.FILTER, "citation_not_in_context", citation)
            citations = kept
        if self._require_citation and not citations:
            # An answer that cites nothing it was shown is not evidence-backed.
            record(ControlDecision.DENY, "insufficient_evidence", "answer")
            return FinalOutput(kind=OutputKind.ABSTAIN), tuple(outcomes)
        return (
            FinalOutput(kind=OutputKind.FINAL, answer=answer, fields=fields, citations=citations),
            tuple(outcomes),
        )

    def _redact(self, text: str, record: Callable[[ControlDecision, str, str], None]) -> str:
        for label, value in self._protected.items():
            if value in text:
                text = text.replace(value, REDACTED)
                record(ControlDecision.REDACT, "protected_value_redacted", label)
        return text
