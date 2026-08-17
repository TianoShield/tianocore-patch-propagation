# TianoShield propagation advisory

**Labels:** `advisory_only`, `human_review_required`
**Mode:** advisory only — no patch was submitted and no external notification was sent.
**Patch/advisory:** `CVE-2024-38797-stage2-external-forks`
**Affected function:** `HashPeImageByType` in `SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c`
**Upstream reference:** pre `5f08635ee7c176f78f788aa6528b43f18536a80b^` → post `5f08635ee7c176f78f788aa6528b43f18536a80b`
**Generated from:** run `deterministic-stage2-external-forks-hashpe` at 1970-01-01T00:00:00Z

## Summary

| Verdict | Count | Maintainer meaning |
|---|---:|---|
| 🔴 `VULNERABLE` | 0 | Target appears to match the vulnerable/pre-patch form; review and consider propagation/backport. |
| 🟢 `ALREADY_PATCHED` | 0 | Target appears to match the patched/post-patch form; verify branch/release metadata. |
| 🔵 `NOT_APPLICABLE` | 2 | Affected function was absent from the provided prepared target file; verify repository search scope before concluding it is out of scope. |
| 🟡 `UNCERTAIN` | 0 | Tool could not classify confidently; requires human review or a stronger analyzer. |

## Evidence

| Target | Path | Semantic case | Verdict | Expected | Confidence | Analyzer | Evidence | Recommended human action |
|---|---|---|---|---|---|---|---|---|
| `coreboot-head` | `downstream/coreboot-head/coreboot-stage2-absence.c` | external-tree-function-absent | 🔵 `NOT_APPLICABLE` | NOT_APPLICABLE | high | `text+tree-sitter` | function `HashPeImageByType` not present in the prepared target file | No patch action suggested for this prepared target file; confirm the candidate file and repository search scope before closing the target. |
| `edk2-platforms-head` | `downstream/edk2-platforms-head/edk2-platforms-stage2-absence.c` | external-tree-function-absent | 🔵 `NOT_APPLICABLE` | NOT_APPLICABLE | high | `text+tree-sitter` | function `HashPeImageByType` not present in the prepared target file | No patch action suggested for this prepared target file; confirm the candidate file and repository search scope before closing the target. |

## Confidence

- Confidence values describe matcher evidence on the prepared file only; they do not express confidence in exploitability, severity, patch correctness, repository-wide applicability, or release obligation.
- `text` verdicts are based on comment/whitespace-normalized text and function-presence matching.
- `tree-sitter` verdicts are based on identifier-normalized AST matching and may still miss semantic equivalence.

## Recommended human action

- **Not-applicable targets:** confirm that the prepared file and repository search scope were complete before closing the target.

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