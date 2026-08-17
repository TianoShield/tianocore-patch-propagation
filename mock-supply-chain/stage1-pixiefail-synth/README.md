# Stage 1 — PixieFail synthesized vendors

Stage 1 vendors for CVE-2023-45234 / `PxeBcHandleDhcp6Offer`.

| Vendor               | Semantic case        | Expected verdict |
|----------------------|----------------------|------------------|
| `renamed-vulnerable` | renamed locals       | VULNERABLE       |
| `extra-statement`    | extra-noop-statement | **UNCERTAIN**    |

The `extra-statement` vendor is **deliberately designed to defeat both analyzers**
in the current `propagate.py` build (TextAnalyzer and TreeSitterAnalyzer). It is
the honest demonstration of where the current analyzer stack runs out and a
condition-equivalence analyzer (Z3 / SPIDER's `ConditionDiff`) would take over.

Stage 1.5 upstream pair is at `../stage1.5-pixiefail/upstream/`.
