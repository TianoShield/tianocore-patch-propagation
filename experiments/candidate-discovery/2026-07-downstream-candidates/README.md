# Downstream Candidate Discovery Provenance

## Purpose

This directory records candidate discovery and eligibility provenance for the
TianoShield Task 3.1b downstream benchmark. Its manifest follows the
[candidate provenance schema](../../../docs/CANDIDATE_PROVENANCE_SCHEMA.md) and
is separate from analyzer fixture manifests.

Later plan tasks will add the following artifacts:

- `evidence/` for frozen repository and ref evidence in Task 3.
- `preparation/` for authentic-source extraction and preparation records in
  Task 6.
- `target-lineage.json` and `TARGET_LINEAGE_REVIEW.md` for independently
  reviewed target-level ground truth in Task 7.

## Baseline record

The worktree branch `task3.1b-downstream-benchmark` was created from
`main@0ac6093f83bbe2bbf9e0b41327140cd362347799`.

The Task 1 baseline was:

- `uv run pytest -q`: 114 passed.
- `scripts/run-propagation-experiments.py`: exit 0, with 0 expectation
  failures, 0 leak hits, 0 nulling problems, and 0 CLI exit mismatches.

## Current status

The discovery snapshot is dated 2026-07-10/11, and the manifest was seeded on
2026-07-14. At initial seeding, all retained candidates had repository lineage
status `pending-verification`, target relationships `pending_review`, and
provisional inclusion tier `pending-audit`. The Loongson eligibility-negative
control was rejected and its unaudited target relationships were `unknown`;
Task 3 subsequently re-froze its repository evidence.

Tasks 3 through 7 resolved the retained candidates' repository and target
relationships and recorded manual ground truth. All 20 target/CVE pairs
carry a primary manual semantic review; an independent second review covered
11 selected nontrivial divergent and temporal-boundary cases, and the two
reviews agreed on every overlapping label (see `review-ledger.json`,
`TARGET_LINEAGE_REVIEW.md`, and `INDEPENDENT_REVIEW.md`). Task 8 finalized
the core, appendix, and rejected-control assignments below.

Automatic `exact_*`/`ast_*` relationships in `target-lineage.json` are
computed with the same parsing/normalization code the classifier uses; they
are mechanical characterization, not independent validation. Source
integrity for all 20 prepared files is established separately: each was
re-fetched and byte-verified against its pinned remote Git blob
(`blob-verification.json`).

## Interpretation care

Repository divergence is not target-level novelty evidence. Neither
`ahead_by > 0` nor a standalone repository `422` establishes that a target file
or function differs from upstream.

Discovery labels such as `PRE_PATCH` and divergent patched-equivalent are
hypotheses, not vulnerability conclusions. When later results use “high
confidence,” that confidence refers only to text or AST matching evidence. It
does not establish exploitability, reachability, build inclusion, patch
correctness, or repository-wide remediation.

## Cohort selection (Task 8)

The adjudicated cohort covers every required stratum. Candidates can satisfy
more than one stratum, but multiple snapshots of one repository do not count as
independent repositories.

| Stratum | Minimum | Satisfied by | Status |
|---|---:|---|---|
| Authentic fork-network exact/AST-pre | 2 repositories | `worproject-sdmmc-dev` and `timberland-sig-1.0-final`; `system76-vendor` and `linuxboot-uefipayload` also provide fork-network AST-pre evidence for HashPe | Met |
| Authentic standalone pre | 1 repository | `dasharo-main`; also `audk-stable-202311`, `audk-stable-202502`, and `macchiatobin-armada` | Met |
| Live consumer/product evidence | 1 case | `worproject-sdmmc-dev`, whose exact SHA is submodule-pinned by [worproject/rpi5-uefi](https://github.com/worproject/rpi5-uefi) | Met |
| Independent downstream backport temporal pair | 1 temporal pair | `mu-basecore-release-202302`: pre/fix/head triple around independent cherry-pick `f44f0fef6e79c7cf4aa88df38ff03216b80b47fd` | Met |
| Divergent patched equivalent | 1 case | `audk-master-divergent`; also `mu-basecore-release-202511` | Met |
| Divergent/indeterminate manual-review boundary | 1 if available | `system76-vendor`; additional `divergent_pre_patch` cases are `linuxboot-uefipayload`, `audk-stable-202502`, and `macchiatobin-armada` | Met |
| Eligibility-negative control | 1 | `loongson-master-rejected` (`PURE_UPSTREAM_ANCESTOR`, `ahead_by=0`) | Met |

### Core rationale

- `worproject-sdmmc-dev` is a fork-network exact-pre case for both PixieFail and
  HashPe and supplies live consumer evidence through the
  [worproject/rpi5-uefi](https://github.com/worproject/rpi5-uefi) submodule pin.
  It covers fork-network exact/AST-pre and live-consumer strata.
- `timberland-sig-1.0-final` is a second independent fork-network repository
  with exact-pre PixieFail and HashPe targets. It supplies the second repository
  required for the fork-network exact/AST-pre stratum.
- `system76-vendor` combines a `divergent_pre_patch` PixieFail target with an
  `ast_pre_equivalent` HashPe target. Its pre-patch ground truth (unanimous
  across both reviewers for the PixieFail pair; primary review plus
  adjudication for the HashPe pair) makes it the core divergent/manual-review
  boundary case.
- `dasharo-main` is an active standalone firmware tree whose HashPe target is
  `exact_pre` with pre-patch ground truth from the primary review plus
  adjudication. It supplies the authentic standalone-pre stratum.
- `mu-basecore-release-202302` records an independent downstream PixieFail
  backport via cherry-pick `f44f0fef6e79c7cf4aa88df38ff03216b80b47fd`.
  The temporal evidence captures pre (`exact_pre`, pre-patch), fix
  (`exact_post`, patched-equivalent), and head (`exact_post`,
  patched-equivalent), supplying the independent-backport temporal stratum.
- `audk-master-divergent` is the preferred core divergent-patched case: HashPe
  is `divergent_patched` with unanimous patched-equivalent ground truth, while
  PixieFail is `exact_post` and patched-equivalent.

### Appendix and rejected-control rationale

- `linuxboot-uefipayload` remains in the appendix because its fork-network
  pre-patch targets are byte-identical to the two target files already carried
  by core candidate `system76-vendor`; it adds repository breadth but no
  independent target-content evidence.
- `audk-stable-202311` remains in the appendix because its standalone PixieFail
  `exact_pre` case is redundant with the selected pre-patch
  standalone/exact-pre coverage.
- `audk-stable-202502` remains in the appendix as a second standalone HashPe
  `divergent_pre_patch` case. It adds breadth, but the core cohort already has a
  divergent pre-patch manual-review boundary.
- `macchiatobin-armada` remains in the appendix because its pre-patch
  PixieFail `divergent_pre_patch` and HashPe `ast_pre_equivalent` relationships
  are redundant with selected pre-patch coverage.
- `mu-basecore-release-202511` remains in the appendix because its HashPe
  `divergent_patched` and PixieFail `exact_post` relationships duplicate the
  divergent-patched stratum supplied by `audk-master-divergent`.
- `loongson-master-rejected` is retained only as the eligibility-negative
  control. GitHub comparison evidence classified it as
  `PURE_UPSTREAM_ANCESTOR` with `ahead_by=0`, so it was not promoted to an
  analyzer cohort.

### Byte-identical target-blob caveats

Task 6 preparation hashes established these byte-identical target files:

- `system76-vendor` and `linuxboot-uefipayload` are byte-identical for both
  `PxeBcDhcp6.c` and `DxeImageVerificationLib.c`.
- `worproject-sdmmc-dev` and `dasharo-main` are byte-identical for
  `DxeImageVerificationLib.c` (HashPe).
- `mu-basecore-202302-head` and `audk-master-divergent` are byte-identical for
  `PxeBcDhcp6.c` (PixieFail).

Distinct repositories still count as distinct repositories in repository-count
metrics. Byte-identical blobs do **not** count as independent target-content
evidence, so content novelty must not be double-counted.
