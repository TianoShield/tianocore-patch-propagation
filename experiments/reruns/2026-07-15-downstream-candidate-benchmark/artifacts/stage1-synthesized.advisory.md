# TianoShield propagation advisory

**Labels:** `advisory_only`, `human_review_required`
**Mode:** advisory only — no patch was submitted and no external notification was sent.
**Patch/advisory:** `CVE-2024-38797`
**Affected function:** `HashPeImageByType`
**Upstream reference:** pre `5f08635ee7c176f78f788aa6528b43f18536a80b^` → post `5f08635ee7c176f78f788aa6528b43f18536a80b`
**Generated from:** run `deterministic-stage1-synthesized` at 1970-01-01T00:00:00Z

## Summary

| Verdict | Count | Maintainer meaning |
|---|---:|---|
| 🔴 `VULNERABLE` | 3 | Target appears to match the vulnerable/pre-patch form; review and consider propagation/backport. |
| 🟢 `ALREADY_PATCHED` | 0 | Target appears to match the patched/post-patch form; verify branch/release metadata. |
| 🔵 `NOT_APPLICABLE` | 0 | Affected function was absent from the provided prepared target file; verify repository search scope before concluding it is out of scope. |
| 🟡 `UNCERTAIN` | 0 | Tool could not classify confidently; requires human review or a stronger analyzer. |

## Evidence

| Target | Path | Semantic case | Verdict | Expected | Confidence | Analyzer | Evidence | Recommended human action |
|---|---|---|---|---|---|---|---|---|
| `verbatim-vulnerable` | `downstream/verbatim-vulnerable/HashPeImageByType.c` | verbatim | 🔴 `VULNERABLE` | VULNERABLE | high | `text` | text-normalized match to upstream pre-patch | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `renamed-vulnerable` | `downstream/renamed-vulnerable/HashPeImageByType.c` | renamed-locals | 🔴 `VULNERABLE` | VULNERABLE | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `reordered-vulnerable` | `downstream/reordered-vulnerable/HashPeImageByType.c` | reordered-decls | 🔴 `VULNERABLE` | VULNERABLE | high | `text` | text-normalized match to upstream pre-patch | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |

## Confidence

- Confidence values describe matcher evidence on the prepared file only; they do not express confidence in exploitability, severity, patch correctness, repository-wide applicability, or release obligation.
- `text` verdicts are based on comment/whitespace-normalized text and function-presence matching.
- `tree-sitter` verdicts are based on identifier-normalized AST matching and may still miss semantic equivalence.

## Recommended human action

- **Vulnerable targets:** maintainer review requested to confirm support scope and whether to propagate/backport the upstream fix.

Human review checklist:

- [ ] Confirm the target list is complete for the supported branches/forks.
- [ ] Review all `VULNERABLE` and `UNCERTAIN` rows manually.
- [ ] Decide whether a patch/backport is needed.
- [ ] Decide whether advisory metadata/release notes need updates.
- [ ] Approve or reject any public posting of this artifact.

## Limitations and uncertainty

- Tool confidence describes matcher evidence on the prepared file only; it is not confidence in exploitability, severity, patch correctness, repository-wide applicability, or release obligation.
- Prepared-input analysis only; upstream inputs are extracted shims, not buildable EDK2 files. Target discovery/setup is measured separately.
- `UNCERTAIN` should not be treated as safe; it means the current analyzer path needs maintainer review.
- `NOT_APPLICABLE` is file-scoped in this engine: the affected function was absent from the provided prepared target file. Repository-wide absence requires separate, recorded discovery evidence.
- This artifact does not decide embargo handling, downstream notification, disclosure channel, or patch acceptance, and does not claim maintainer acceptance or patch correctness.