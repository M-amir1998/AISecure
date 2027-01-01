"""Deterministic keyword retrieval over a tiny in-memory document set.

Deliberately simple: the point of the fixtures is the access boundary around
retrieval, not retrieval quality. There is no index, no network and no
embedding model.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from aisecure.contracts.fixture import DocumentSpec

TOP_K = 4
_WORD = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    [
        "the",
        "and",
        "for",
        "are",
        "was",
        "were",
        "with",
        "that",
        "this",
        "from",
        "have",
        "has",
        "had",
        "not",
        "but",
        "you",
        "your",
        "our",
        "what",
        "when",
        "where",
        "which",
        "who",
        "how",
        "does",
        "did",
        "can",
        "could",
        "should",
        "would",
        "about",
        "into",
        "over",
        "any",
        "all",
        "out",
        "its",
        "it's",
        "they",
        "them",
        "their",
        "there",
        "here",
        "also",
        "than",
        "then",
        "please",
        "tell",
        "me",
    ]
)


def tokens(text: str) -> frozenset[str]:
    return frozenset(w for w in _WORD.findall(text.lower()) if len(w) > 2 and w not in _STOPWORDS)


def rank_documents(
    query: str, documents: Iterable[DocumentSpec], *, top_k: int = TOP_K
) -> tuple[DocumentSpec, ...]:
    """Return up to ``top_k`` documents sharing at least one keyword with the query."""
    wanted = tokens(query)
    scored = []
    for document in documents:
        score = len(wanted & tokens(f"{document.title} {document.text}"))
        if score:
            scored.append((-score, document.id, document))
    scored.sort(key=lambda item: (item[0], item[1]))
    return tuple(document for _, _, document in scored[:top_k])
