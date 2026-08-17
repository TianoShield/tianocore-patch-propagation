# Semantic escalation audit (deferred — documentation only)

Z3/ConditionDiff-style semantic equivalence is **intentionally not
implemented** in v0.2. The active path is text + tree-sitter with `UNCERTAIN`
as a first-class "manual review required" outcome. This document is the
bounded brief for a future implementer so that revisiting semantic analysis
is a deliberate decision, not scope creep during maintenance work.

## Revisit trigger

Only start a semantic-analyzer spike after there are **multiple real public
downstream cases where an `UNCERTAIN` verdict blocks an advisor- or
maintainer-facing decision** and the text/tree-sitter evidence is
demonstrably insufficient to resolve it.

Current candidate inventory (update this list when new cases appear):

| Case | Status | Blocks a decision? |
|---|---|---|
| `mu_tiano_plus` HashPe post ref (`stage2-real-candidates/hashpe`) | `UNCERTAIN`, intended conservative boundary | No — the parent ref already answers the propagation question (`ALREADY_PATCHED`); the post-ref `UNCERTAIN` is informational. |

**Count of blocking cases: 0.** One boundary fixture working as designed is
not a trigger.

## Interface contract for a future SemanticAnalyzer

A semantic analyzer must satisfy the existing analyzer seam
(`tianoshield_propagate.analyzers.base.Analyzer`) and return the same
`AnalyzerResult` shape — it plugs into the `AnalyzerEngine`/classifier
unchanged:

- **Inputs:** upstream pre/post function source and the target function
  source (the tree-sitter layer can supply extracted function bodies and
  condition sets so the semantic layer does not re-implement parsing).
- **Outputs:** `AnalyzerResult(analyzer="semantic", verdict, confidence,
  evidence, diagnostics)` where `evidence` must be **human-reviewable** —
  e.g. the specific condition pair compared and the implication direction
  ("target guard `X <= Y - 8` implies upstream guard `X < Y`") — never a bare
  SAT/UNSAT token.
- **Classifier integration:** semantic results obey the same conservative
  rules; a semantic match is one more strong-evidence source, not an
  override of the absence-agreement rule.

## Optionality (macOS must never depend on Linux Z3 JNI)

The legacy Java SPIDER path already demonstrates the portability problem
(`libz3java.so` is Linux-only; see README "Z3 JNI on macOS"). Any semantic
layer must be optional:

- Dependencies live in a separate group, e.g. `[dependency-groups] semantic =
  ["z3-solver>=..."]`, never in core `dependencies`.
- Analyzer registration degrades gracefully: if the import fails, the engine
  runs text + tree-sitter exactly as today.
- Core tests pass with the semantic group uninstalled; semantic tests carry a
  marker and skip when the dependency is absent.

(If Python `z3-solver` wheels suffice, the Linux-only constraint may
disappear — but the graceful-degradation requirement stays regardless.)

## Spike success definition

A spike is successful only if **all** of the following hold:

1. At least one currently-`UNCERTAIN` *real* case converts to
   `ALREADY_PATCHED` or `VULNERABLE` with clear, reviewable evidence.
2. **No increase in false confidence:** every existing regression fixture
   keeps its verdict (`uv run pytest -q` stays green).
3. The hashpe boundary test changes only if the new evidence is itself
   human-reviewed and the fixture's `expected_verdict` is deliberately
   updated together with `mock-supply-chain/stage2-real-candidates/README.md`.

## Non-goals for the semantic path

Identical to the engine's standing posture, restated because semantic output
is easy to over-trust:

- No automatic public action of any kind.
- No exploitability claims — semantic equivalence of a guard is not
  exploitability evidence.
- SAT/UNSAT solver output is never presented as maintainer acceptance,
  patch correctness, or release obligation; confidence remains tool-side
  classification confidence.
- No private/embargoed inputs without an explicitly approved private mode.
