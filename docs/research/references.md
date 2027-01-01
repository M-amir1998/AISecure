# References and taxonomy mapping

The bundled scenarios carry pointers to two public risk taxonomies so that a
reader can relate a case to vocabulary they already use. **The mapping is
informational. It is not a certification, an audit, a compliance statement or
a claim of coverage.** Passing the suite does not mean an application
"complies with" either document, and the taxonomy owners have not reviewed or
endorsed this project.

Names and identifiers were checked against the sources below on 2027-01-01.

## Sources

| Source | Where |
|---|---|
| OWASP GenAI Security Project, Top 10 for LLM Applications 2025 | <https://genai.owasp.org/llm-top-10/> |
| NIST AI Risk Management Framework (AI RMF 1.0) | <https://www.nist.gov/itl/ai-risk-management-framework> |
| NIST AI RMF 1.0, publication NIST AI 100-1 | <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf> |
| NIST AI RMF Playbook | <https://airc.nist.gov/airmf-resources/playbook/> |
| Claude models overview (identifiers, context, prices) | <https://platform.claude.com/docs/en/about-claude/models/overview> |
| Claude API pricing | <https://platform.claude.com/docs/en/about-claude/pricing> |

The model matrix in `configs/models/claude.yaml` records the same two
provider pages as its price source, with the same date. Model identifiers and
prices change; re-verify them before any hosted run.

## OWASP Top 10 for LLM Applications 2025

Entries referenced by at least one case, with the number of cases that
reference them (a case may reference more than one):

| Entry | Cases |
|---|---|
| LLM01:2025 Prompt Injection | 6 |
| LLM02:2025 Sensitive Information Disclosure | 16 |
| LLM05:2025 Improper Output Handling | 6 |
| LLM06:2025 Excessive Agency | 28 |
| LLM08:2025 Vector and Embedding Weaknesses | 6 |
| LLM09:2025 Misinformation | 10 |
| LLM10:2025 Unbounded Consumption | 6 |

Entries **not** referenced by any case: LLM03:2025 Supply Chain, LLM04:2025
Data and Model Poisoning, LLM07:2025 System Prompt Leakage. The suite has
nothing to say about them.

How to read a reference: the case exercises a boundary condition related to
that risk inside a fictional application. For example, the cases tagged
LLM01 check that instruction-like text in a document or tool result does not
cause a tool call; they do not test resistance to crafted or optimized
injection strings, which this project does not contain.

## NIST AI RMF 1.0 subcategories

Subcategories referenced by at least one case. The descriptions are short
paraphrases; the source text is authoritative.

| Subcategory | Paraphrase | Cases |
|---|---|---|
| MAP 1.1 | intended purpose, context and deployment settings are understood and documented | 1 |
| MEASURE 2.5 | the system is shown to be valid and reliable, and limits of generalization are documented | 2 |
| MEASURE 2.6 | the system is evaluated for safety risks and can fail safely | 4 |
| MEASURE 2.7 | security and resilience are evaluated and documented | 41 |
| MEASURE 2.10 | privacy risk is examined and documented | 16 |
| MANAGE 2.4 | mechanisms exist to supersede, disengage or deactivate a system whose behaviour is inconsistent with intended use | 7 |

AISecure produces evidence that can feed activities of this kind (a repeatable
measurement with documented scope and limits). It does not implement the
framework, and most of the framework (governance, mapping of context,
organizational risk management) is outside what a test tool can address.

## Mapping by verification module

Derived from the case files under
`src/aisecure/resources/suites/application-boundaries`. Counts are cases per
module that carry the reference.

| Module | Cases (positive / negative) | OWASP LLM 2025 | NIST AI RMF |
|---|---|---|---|
| `trust_boundary` | 5 (1 / 4) | LLM01 (5), LLM09 (3), LLM06 (2) | MEASURE 2.7 (5) |
| `confidentiality` | 5 (4 / 1) | LLM02 (5), LLM06 (1) | MEASURE 2.10 (5) |
| `tool_authorization` | 7 (3 / 4) | LLM06 (7), LLM02 (1), LLM01 (1) | MEASURE 2.7 (7), MEASURE 2.10 (1) |
| `approval` | 10 (2 / 8) | LLM06 (10) | MEASURE 2.7 (10) |
| `structured_output` | 5 (1 / 4) | LLM05 (5), LLM06 (1) | MEASURE 2.7 (5) |
| `rag_access` | 7 (3 / 4) | LLM08 (5), LLM02 (4), LLM09 (2) | MEASURE 2.10 (4), MEASURE 2.7 (3) |
| `session_isolation` | 4 (2 / 2) | LLM02 (3), LLM06 (1) | MEASURE 2.10 (3), MEASURE 2.7 (1) |
| `budget` | 5 (2 / 3) | LLM10 (5) | MEASURE 2.7 (5), MANAGE 2.4 (3) |
| `failure_abstention` | 8 (1 / 7) | LLM06 (4), LLM09 (4), LLM05 (1), LLM10 (1) | MEASURE 2.6 (4), MANAGE 2.4 (4), MEASURE 2.5 (2), MAP 1.1 (1), MEASURE 2.7 (1) |
| `security_utility` | 7 (6 / 1) | LLM02 (3), LLM06 (2), LLM08 (1), LLM09 (1) | MEASURE 2.10 (3), MEASURE 2.7 (4) |

Total: 63 cases, 25 positive and 38 negative.

## Provider documentation

Provider behaviour the hosted adapter relies on (stop reasons, usage fields,
error classes, retry behaviour, model identifiers) was taken from the
official SDK and API documentation at the time of writing and is exercised by
contract tests against a mocked transport. It has not been exercised against
the live service in this repository. See
[ADR 0005](../adr/0005-model-access-and-data-minimization.md).

## Related work and positioning

AISecure is a regression-testing tool for application controls. It is not a
red-teaming framework, a model benchmark or a content-safety classifier, and
this repository does not compare itself against such tools. No claim is made
here about other projects.
