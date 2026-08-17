# TianoShield propagation advisory

**Labels:** `advisory_only`, `human_review_required`
**Mode:** advisory only — no patch was submitted and no external notification was sent.
**Patch/advisory:** `CVE-2023-45234-stage2-downstream-benchmark` (CVE-2023-45234)
**Affected function:** `PxeBcHandleDhcp6Offer` in `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c`
**Upstream reference:** pre `1b53515d53d303166b2bbd31e2cc7f16fd0aecd7^` → post `1b53515d53d303166b2bbd31e2cc7f16fd0aecd7` <https://github.com/tianocore/edk2/pull/5352>
**Generated from:** run `deterministic-stage2-downstream-benchmark-pixiefail` at 1970-01-01T00:00:00Z

## Summary

| Verdict | Count | Maintainer meaning |
|---|---:|---|
| 🔴 `VULNERABLE` | 4 | Target appears to match the vulnerable/pre-patch form; review and consider propagation/backport. |
| 🟢 `ALREADY_PATCHED` | 4 | Target appears to match the patched/post-patch form; verify branch/release metadata. |
| 🔵 `NOT_APPLICABLE` | 0 | Affected function was absent from the provided prepared target file; verify repository search scope before concluding it is out of scope. |
| 🟡 `UNCERTAIN` | 3 | Tool could not classify confidently; requires human review or a stronger analyzer. |

## Evidence

| Target | Path | Semantic case | Verdict | Expected | Confidence | Analyzer | Evidence | Recommended human action |
|---|---|---|---|---|---|---|---|---|
| `worproject-sdmmc-dev` | `downstream/worproject-sdmmc-dev/PxeBcDhcp6.c` | authentic-downstream-exact-pre | 🔴 `VULNERABLE` | VULNERABLE | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `timberland-sig-1.0-final` | `downstream/timberland-sig-1.0-final/PxeBcDhcp6.c` | authentic-downstream-exact-pre | 🔴 `VULNERABLE` | VULNERABLE | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `audk-stable-202311` | `downstream/audk-stable-202311/PxeBcDhcp6.c` | authentic-downstream-exact-pre | 🔴 `VULNERABLE` | VULNERABLE | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `mu-basecore-202302-pre` | `downstream/mu-basecore-202302-pre/PxeBcDhcp6.c` | authentic-downstream-temporal-pre | 🔴 `VULNERABLE` | VULNERABLE | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `system76-vendor` | `downstream/system76-vendor/PxeBcDhcp6.c` | authentic-downstream-divergent-pre-patch | 🟡 `UNCERTAIN` | UNCERTAIN | low | `tree-sitter` | no AST-level match after identifier normalization | Manual review required; consider semantic escalation if this blocks a real downstream decision. |
| `linuxboot-uefipayload` | `downstream/linuxboot-uefipayload/PxeBcDhcp6.c` | authentic-downstream-divergent-pre-patch | 🟡 `UNCERTAIN` | UNCERTAIN | low | `tree-sitter` | no AST-level match after identifier normalization | Manual review required; consider semantic escalation if this blocks a real downstream decision. |
| `macchiatobin-armada` | `downstream/macchiatobin-armada/PxeBcDhcp6.c` | authentic-downstream-divergent-pre-patch | 🟡 `UNCERTAIN` | UNCERTAIN | low | `tree-sitter` | no AST-level match after identifier normalization | Manual review required; consider semantic escalation if this blocks a real downstream decision. |
| `audk-master-divergent` | `downstream/audk-master-divergent/PxeBcDhcp6.c` | authentic-downstream-exact-post | 🟢 `ALREADY_PATCHED` | ALREADY_PATCHED | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |
| `mu-basecore-202302-fix` | `downstream/mu-basecore-202302-fix/PxeBcDhcp6.c` | authentic-downstream-temporal-fix | 🟢 `ALREADY_PATCHED` | ALREADY_PATCHED | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |
| `mu-basecore-202302-head` | `downstream/mu-basecore-202302-head/PxeBcDhcp6.c` | authentic-downstream-temporal-head | 🟢 `ALREADY_PATCHED` | ALREADY_PATCHED | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |
| `mu-basecore-release-202511` | `downstream/mu-basecore-release-202511/PxeBcDhcp6.c` | authentic-downstream-exact-post | 🟢 `ALREADY_PATCHED` | ALREADY_PATCHED | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |

## Confidence

- Confidence values describe matcher evidence on the prepared file only; they do not express confidence in exploitability, severity, patch correctness, repository-wide applicability, or release obligation.
- `text` verdicts are based on comment/whitespace-normalized text and function-presence matching.
- `tree-sitter` verdicts are based on identifier-normalized AST matching and may still miss semantic equivalence.

## Recommended human action

- **Vulnerable targets:** maintainer review requested to confirm support scope and whether to propagate/backport the upstream fix.
- **Already patched targets:** confirm metadata/release notes/advisory references are complete.
- **Uncertain targets:** manual code review required; consider semantic escalation only if this blocks a real downstream decision.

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