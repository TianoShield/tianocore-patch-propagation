# Candidate Provenance Schema

## Purpose

This schema represents downstream candidate discovery and eligibility
independently from analyzer fixture manifests. It freezes the repository and
requested-ref identity needed for later evidence collection without treating a
discovery hypothesis as analyzer ground truth.

The only supported schema version is `0.1`.

## Complete YAML shape

The following example shows the complete top-level shape and the fields used by
a candidate that is still awaiting evidence collection and target review.

```yaml
schema_version: "0.1"
upstream:
  repo: https://github.com/tianocore/edk2
  branch: master
patches:
  CVE-2023-45234:
    function: PxeBcHandleDhcp6Offer
    source_path: NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c
    upstream_post_commit: 1b53515d53d303166b2bbd31e2cc7f16fd0aecd7
  CVE-2024-38797:
    function: HashPeImageByType
    source_path: SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c
    upstream_post_commit: 5f08635ee7c176f78f788aa6528b43f18536a80b
candidates:
  - id: worproject-sdmmc-dev
    repo: https://github.com/worproject/edk2
    repo_slug: worproject/edk2
    requested_ref: sdmmc-dev
    resolved_sha: eca8aaebb3ec6e4707a8e5765dd372feb5bbee6e
    repository_kind: fork-network
    functions:
      - CVE-2023-45234
      - CVE-2024-38797
    repository_lineage:
      method: github_compare
      status: pending-verification
    target_lineage:
      CVE-2023-45234:
        relationship: pending_review
        patch_origin: unknown
      CVE-2024-38797:
        relationship: pending_review
        patch_origin: unknown
    operational_relevance:
      status: claimed
      evidence: exact SHA reported as submodule-pinned by worproject/rpi5-uefi
    discovery_note: >-
      PRE_PATCH hypothesis for both functions; live consumer-pinned relevance.
    inclusion:
      status: candidate
      tier: pending-audit
```

## Top-level fields

- `schema_version` is required and is currently `"0.1"`.
- `upstream` is required. Its `repo` and `branch` fields identify the upstream
  repository namespace used by later lineage checks.
- `patches` is required and must contain exactly the two supported CVE keys.
  Each patch records its exact `function`, `source_path`, and immutable
  `upstream_post_commit`.
- `candidates` is a list of candidate snapshots. Candidate discovery and
  eligibility live here; analyzer inputs remain in their existing fixture
  manifests.

## Patch scope

Only these seed patches are permitted:

- `CVE-2023-45234`: function `PxeBcHandleDhcp6Offer`, source path
  `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c`, upstream post commit
  `1b53515d53d303166b2bbd31e2cc7f16fd0aecd7`.
- `CVE-2024-38797`: function `HashPeImageByType`, source path
  `SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c`,
  upstream post commit
  `5f08635ee7c176f78f788aa6528b43f18536a80b`.

A third CVE or function is outside this workstream and must not be added.

## Candidate identity fields

Every candidate requires the following fields:

- `id`: stable manifest-local identifier.
- `repo`: repository URL.
- `repo_slug`: case-preserving owner and repository name.
- `requested_ref`: the branch, tag, or ref supplied during discovery. This may
  be mutable because `resolved_sha` freezes its observed value.
- `resolved_sha`: the immutable candidate commit. It must be exactly 40
  lowercase hexadecimal characters matching `[0-9a-f]{40}`. Short SHAs,
  branch names, and tags are invalid here.
- `repository_kind`: exactly `fork-network` or `standalone`.
- `functions`: a non-empty subset of the two supported CVE identifiers.
- `repository_lineage`: repository-history evidence and status.
- `target_lineage`: per-function target-code relationship evidence.
- `inclusion`: benchmark selection status and optional tier.

`operational_relevance` and `discovery_note` preserve claims and hypotheses
from discovery. They do not establish repository eligibility or target lineage.

## Repository lineage

`repository_lineage` is a mapping with required `method` and `status` fields.
The method is determined by `repository_kind`:

- `fork-network` requires `github_compare`.
- `standalone` requires `upstream_commit_lookup`.

The closed repository-lineage status set is:

- `pending-verification`
- `eligible`
- `rejected`
- `evidence-incomplete`

An API error is `EVIDENCE_INCOMPLETE`, represented by the stored status
`evidence-incomplete`; it is not evidence that a repository, commit, file, or
function is absent.

## Target lineage

`target_lineage` is keyed by CVE identifier and must contain an entry for every
CVE listed in `functions`. Each entry requires `relationship` and may include
`patch_origin`.

The closed target relationship enum is:

- `exact_pre`
- `exact_post`
- `ast_pre_equivalent`
- `ast_post_equivalent`
- `divergent_pre_patch`
- `divergent_patched`
- `function_absent`
- `unknown`
- `pending_review`

The closed patch-origin enum is:

- `upstream_sha`
- `independent_cherry_pick`
- `manual_equivalent`
- `no_patch`
- `unknown`

Every manual ground-truth entry must also record a reviewer, review timestamp,
evidence reference, and confidence. A discovery hypothesis is not manual ground
truth and remains `pending_review` until that review is complete.

## Inclusion

`inclusion.status` uses this closed enum:

- `candidate`
- `core`
- `appendix`
- `rejected`

An optional `inclusion.tier` may preserve a provisional selection tier such as
`pending-audit`. Every rejected candidate requires non-empty
`inclusion.reason_code` and `inclusion.evidence` fields. A candidate promoted to
`core` or `appendix` must have no `pending_review` relationship left in its
target-lineage mapping.

## Evidence interpretation rules

Repository-level lineage and target-level lineage are separate mappings and
must never be conflated. In particular:

- `ahead_by > 0` is repository-history divergence evidence only. It does not
  establish target-file or target-function novelty.
- A `422` response when looking up an exact commit in the upstream namespace is
  standalone repository-history evidence only. It does not establish
  target-code originality or absence.
- API errors are evidence-incomplete outcomes, not evidence of absence.
- Full 40-character lowercase SHAs are required for all analyzed refs and
  upstream post commits.
- Every rejection requires a reason code and an evidence reference.
- Every manual ground-truth entry requires reviewer, review timestamp,
  evidence, and confidence.
- Core and appendix entries must not retain a `pending_review` relationship.

These records support reproducibility and review. They do not by themselves
establish vulnerability, exploitability, reachability, build inclusion, patch
correctness, or repository-wide remediation.
