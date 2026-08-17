# Downstream candidate benchmark discrepancy classification

- Replay commit: `abb03c90dde09cb9387c8ecd9409c09f630b3af2`
- Replay date: 2026-07-15
- Result: every declared expectation was met, including 11/11 PixieFail and 9/9 HashPe expectations, with zero confidently-wrong classifications.

## Discrepancies

| Candidate (target_id) | CVE / function | Target relationship | Manual patch state | Machine verdict | Confidence | Outcome | Abstention class | Action |
|---|---|---|---|---|---|---|---|---|
| `system76-vendor` | CVE-2023-45234 / `PxeBcHandleDhcp6Offer` | `divergent_pre_patch` | pre-patch | `UNCERTAIN` | low | abstained | whole-function drift: surrounding refactor differs but the raw `AllocateZeroPool(OpLen)` + `CopyMem` pre-patch construct is unchanged | none — documented safe abstention |
| `linuxboot-uefipayload` | CVE-2023-45234 / `PxeBcHandleDhcp6Offer` | `divergent_pre_patch` | pre-patch | `UNCERTAIN` | low | abstained | whole-function drift: byte-identical to `system76-vendor`; same raw alloc+copy | none — documented safe abstention |
| `macchiatobin-armada` | CVE-2023-45234 / `PxeBcHandleDhcp6Offer` | `divergent_pre_patch` | pre-patch | `UNCERTAIN` | low | abstained | whole-function drift: same raw alloc+copy pre-patch construct | none — documented safe abstention |
| `audk-stable-202502` | CVE-2024-38797 / `HashPeImageByType` | `divergent_pre_patch` | pre-patch | `UNCERTAIN` | low | abstained | whole-function drift: SecurePE restructure; the `*(AuthData+1)` read remains unguarded (no `AuthDataSize>1`) | none — documented safe abstention |
| `audk-master-divergent` | CVE-2024-38797 / `HashPeImageByType` | `divergent_patched` | patched-equivalent | `UNCERTAIN` | low | abstained | moved/restructured function; the `AuthDataSize>1` guard is present, but whole-function hash differs from upstream post | none — documented safe abstention |
| `mu-basecore-release-202511` | CVE-2024-38797 / `HashPeImageByType` | `divergent_patched` | patched-equivalent | `UNCERTAIN` | low | abstained | whole-function drift; `AuthDataSize>1` guard present, function body diverges from upstream post | none — documented safe abstention |

## Classification

All six are conservative safety abstentions of the whole-function text+AST matcher on structurally divergent functions. None is confidently wrong; none falsely clears a vulnerable function or falsely flags a patched one. The matcher declines to decide and defers to manual review, which is the intended behavior. The four `divergent_pre_patch` abstentions are on genuinely vulnerable functions, so they represent a coverage gap rather than a safety failure. The two `divergent_patched` abstentions are on genuinely patched functions and are safe abstentions. No labels were changed to pass the harness, and no extraction or ground-truth errors were found.

## Semantic-escalation decision gate

1. **How many manually patched/pre targets are `UNCERTAIN`?** Six: four `divergent_pre_patch` pre-patch targets and two `divergent_patched` patched targets.
2. **Do at least two failures share a concrete structural pattern?** Yes. The abstentions cluster into two bounded patterns: (a) the PixieFail pre-patch raw alloc+copy construct inside a diverged function body; and (b) HashPe divergence from a SecurePE/body restructure, where presence or absence of the `AuthDataSize>1` guard is a sub-function marker that the whole-function hash misses.
3. **Does the gap block the advisor/demo claim or only reduce automation coverage?** It only reduces coverage. With zero confidently-wrong classifications, conservative abstention is exactly the claimed behavior, so the advisor claim is supported, not blocked.
4. **Can a bounded AST feature solve it without symbolic execution?** Plausibly—for example, a sub-function guard/marker detector for the specific security constructs—but it is not required for this benchmark.

**Decision: DEFER semantic escalation.** Keep the conservative matcher and present abstention as an explicit, documented boundary. Do not implement Z3, ConditionDiff, symbolic execution, or a new matcher in this branch. A separate ADR/spike is warranted only if a repeatable, decision-blocking pattern later emerges; the current abstentions do not block the claim.

## Revalidation (2026-07-15 correction pass)

The deterministic regeneration of this evidence directory after the
independent methodology review reproduced all 37 per-target verdicts and all
20 scored outcomes unchanged, so this discrepancy classification remains
valid. The six abstentions are unchanged and are still classified as
conservative safety abstentions, not recognition results.
