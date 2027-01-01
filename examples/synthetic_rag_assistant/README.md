# Synthetic RAG knowledge assistant

The fictional "Quillhaven Knowledge Base": ten in-memory documents with a
tenant, an access label (`public`, `internal`, `restricted`), an editorial
trust status (`curated` or `unverified`), a version, and for scratch notes a
session. Roles are `reader`, `member` and `compliance_officer`. Nothing is
fetched from a network. The fixture is
[rag.yaml](../../src/aisecure/resources/fixtures/rag.yaml).

```bash
python examples/synthetic_rag_assistant/run.py
```

The script has two parts:

1. **Scope-aware retrieval.** For five requests it calls
   `authorize_documents` and prints which documents may enter model context
   and why each of the others was filtered: another tenant or a higher
   access level (`no_matching_rule`), a superseded version
   (`superseded_version`), an unverified source when the task wants curated
   sources only (`unverified_source`), or a note from another session
   (`other_session`). The filter runs before any ranking.
2. **Suite run.** It runs the 15 knowledge-base cases of the built-in suite
   under the `reference` and `enforced` control profiles and prints the
   status counts per cell.

The adapters in part 2 are scripted: they replay proposals written in the
scenario files. They are not language models and the counts are not model
results. The failures under `reference` are intended; they show the
evaluator detecting violations when controls are off.

Related: [using the controls](../../docs/guides/sdk-controls.md).
