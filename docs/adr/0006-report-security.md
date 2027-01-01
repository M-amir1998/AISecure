# ADR 0006: Report security

## Status

Accepted.

## Context

Reports are opened in browsers and parsed by CI servers. They are built from
run directories, and a run directory is a set of files that may have been
edited, copied from another machine or produced by a hosted run whose model
output was not under anyone's control. A report generator that trusts its
input is a stored cross-site scripting vector.

## Decision

- **Reports are derived from stored measurements only.** `build_report`
  takes the manifest, the results and, when present, a gate decision and a
  baseline comparison. No model is asked to summarize anything, and no case
  is re-executed.
- **Stored records are already sanitized.** A `TestResult` has no prompt, no
  model text and no marker value; model-chosen strings survive only when
  identifier-shaped (`safe_label`).
- **The HTML report is static.** It contains no script, loads no external
  resource and declares a content security policy
  (`default-src 'none'; style-src 'unsafe-inline'; img-src data:;
  base-uri 'none'; form-action 'none'`). Charts are inline SVG and CSS.
- **Every value is escaped at the point of output.** `esc` applies
  `html.escape` with quote escaping to anything that did not originate in the
  renderer, for text and attribute contexts alike.
- **Markdown is escaped too.** `md` turns `&`, `<` and `>` into entities,
  backslash-escapes table and emphasis characters, and collapses whitespace,
  so a value cannot add a table column or embed HTML.
- **JUnit XML is built with `xml.etree.ElementTree`**, not by concatenation,
  and characters that XML 1.0 cannot carry are replaced.
- **Fixed file names inside a chosen directory.** Report files are written
  through `safe_child`; a report over 8 MiB is refused.
- **Status is never colour alone.** Pass, fail and incomplete carry an icon
  and a word. The palette was checked for colour-vision-deficiency
  separation.
- **Truthful presentation.** Rates are shown with numerator and denominator.
  An empty denominator renders as "n/a", never as 0% or 100%. A run that used
  only scripted adapters carries a banner saying so. Tail percentiles are
  withheld for thin samples.

## Consequences

- The report can be archived as a CI artifact and opened from disk safely.
- There is no interactivity beyond native tooltips, and no sorting or
  filtering in the page.
- Tests render reports from records containing hostile strings and assert
  the strings appear only as text in HTML, Markdown and JUnit.
- When a gate decision is attached, the JUnit file contains only the cells
  the gate judged plus the gate's own requirements. The uncontrolled cells,
  which fail by design, would otherwise turn a healthy build red.

## Alternatives considered

- **A JavaScript dashboard.** Rejected: it needs either inline script, which
  the content security policy forbids, or external files, which break the
  single-file property.
- **A templating engine with auto-escaping.** Rejected: one more dependency
  for a page of this size; explicit escaping at each output point is easy to
  audit and is tested.
- **Embedding raw records in the page.** Rejected: larger files and a wider
  surface for little benefit; `summary.json` carries the data.
