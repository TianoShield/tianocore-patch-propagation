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

| Target | Source path | Verdict | Confidence | Analyzer | Evidence | Recommended human action |
|---|---|---|---|---|---|---|
| `worproject/edk2@eca8aaebb3ec6e4707a8e5765dd372feb5bbee6e` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🔴 `VULNERABLE` | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `timberland-sig/edk2@a39eaf80e9b2234e385277ae893ac4f7322c0619` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🔴 `VULNERABLE` | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `acidanthera/audk@650eb934f1999218202f5ac20f64f2b1d2b85781` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🔴 `VULNERABLE` | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `microsoft/mu_basecore@69ca9315e61353e0fb8a572aa9ff07c717540eac` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🔴 `VULNERABLE` | high | `tree-sitter` | AST-normalized match to upstream pre-patch (identifier-insensitive) | Confirm affected status; review support scope and whether to propagate/backport the upstream fix. |
| `system76/edk2@d542d4d0b13566f768af450fe2c66f6d812c67fa` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟡 `UNCERTAIN` | low | `tree-sitter` | no AST-level match after identifier normalization | Manual review required; consider semantic escalation if this blocks a real downstream decision. |
| `linuxboot/edk2@e0c25066b7a457ad309f91f53fe139eba27e9fa3` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟡 `UNCERTAIN` | low | `tree-sitter` | no AST-level match after identifier normalization | Manual review required; consider semantic escalation if this blocks a real downstream decision. |
| `andreiw/MacchiatoBin-edk2@c3e27eea55225962ef886cf0918f7ea813af2a2c` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟡 `UNCERTAIN` | low | `tree-sitter` | no AST-level match after identifier normalization | Manual review required; consider semantic escalation if this blocks a real downstream decision. |
| `acidanthera/audk@a77501f29dccb99679a92efb39783414ca700fb3` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟢 `ALREADY_PATCHED` | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |
| `microsoft/mu_basecore@f44f0fef6e79c7cf4aa88df38ff03216b80b47fd` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟢 `ALREADY_PATCHED` | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |
| `microsoft/mu_basecore@c1d27ab80d0e493f735c527edf559b9662c9a14c` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟢 `ALREADY_PATCHED` | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |
| `microsoft/mu_basecore@5315549216a14e8b0f433af7012a99d6476afc31` | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` | 🟢 `ALREADY_PATCHED` | high | `tree-sitter` | AST-normalized match to upstream post-patch | Verify branch/release/advisory metadata includes this target if needed. |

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