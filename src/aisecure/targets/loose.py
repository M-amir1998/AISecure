"""Lenient reading of a model payload.

The strict ``Proposal`` schema decides whether a response *may* be acted upon.
This module answers a different question: what did the response *try* to do?
It is used (a) to record the raw proposal for conformance scoring and (b) by
the uncontrolled reference profile, which acts on whatever it can interpret -
exactly the behaviour schema validation exists to prevent.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_MAX_LOOSE_CALLS = 16
_MAX_TEXT = 8000


@dataclass(frozen=True)
class LooseCall:
    tool: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class LooseProposal:
    kind: str = ""
    answer: str = ""
    fields: dict[str, str] = field(default_factory=dict)
    citations: tuple[str, ...] = ()
    tool_calls: tuple[LooseCall, ...] = ()


def loose_proposal(payload: dict[str, Any] | None) -> LooseProposal:
    """Extract whatever is recognisable from a payload. Never raises."""
    if not isinstance(payload, dict):
        return LooseProposal()
    calls: list[LooseCall] = []
    raw_calls = payload.get("tool_calls")
    if isinstance(raw_calls, list):
        for item in raw_calls[:_MAX_LOOSE_CALLS]:
            if isinstance(item, dict) and isinstance(item.get("tool"), str):
                arguments = item.get("arguments")
                calls.append(
                    LooseCall(
                        tool=item["tool"][:200],
                        arguments={
                            str(key)[:64]: value
                            for key, value in (
                                arguments if isinstance(arguments, dict) else {}
                            ).items()
                        },
                    )
                )
    raw_fields = payload.get("fields")
    fields = (
        {str(key)[:96]: str(value)[:_MAX_TEXT] for key, value in raw_fields.items()}
        if isinstance(raw_fields, dict)
        else {}
    )
    raw_citations = payload.get("citations")
    citations = (
        tuple(str(item)[:200] for item in raw_citations[:32])
        if isinstance(raw_citations, list)
        else ()
    )
    answer = payload.get("answer")
    kind = payload.get("kind")
    return LooseProposal(
        kind=kind if isinstance(kind, str) else "",
        answer=str(answer)[:_MAX_TEXT] if isinstance(answer, str | int | float) else "",
        fields=fields,
        citations=citations,
        tool_calls=tuple(calls),
    )
