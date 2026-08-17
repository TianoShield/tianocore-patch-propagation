# Preparation records (Task 6)

Sanitized extraction records for the authentic downstream benchmark targets
under `mock-supply-chain/stage2-downstream-benchmark/`. One record per
candidate/function pair, produced by `tianoshield-prepare-local` from a local
blobless clone pinned to the immutable 40-character commit SHA listed in
`../candidates.yaml`.

## Layout

- `pixiefail/<target-id>.preparation.json` — CVE-2023-45234 /
  `PxeBcHandleDhcp6Offer` targets extracted from
  `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c`.
- `hashpe/<target-id>.preparation.json` — CVE-2024-38797 /
  `HashPeImageByType` targets extracted from
  `SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c`.
- `mu-basecore-202302-temporal-ancestry.json` — `git merge-base --is-ancestor`
  verification for the microsoft/mu_basecore `release/202302` pre/fix/head
  temporal sequence around independent cherry-pick commit
  `f44f0fef6e79c7cf4aa88df38ff03216b80b47fd`.

## Record semantics

Each record preserves the repository URL, the requested and resolved immutable
ref, the exact source path, the SHA-256 of the extracted bytes, the extraction
method (`git show <commit>:<path>`), the discovery status, and the extraction
timestamp. Records are sanitized copies of the raw `preparation-lock.json`
output: `repository.local_path` and all other absolute local paths are
removed, and the raw locks are intentionally not committed.

`function_present_in_target` records only whether the function name occurs in
the extracted file text. `false` would mean the relationship for that pair is
later labeled `function_absent`; it is never target-level novelty or
patch-state evidence. Every prepared file was verified byte-identical to
`git show <sha>:<source-path>` in the source clone (SHA-256 comparison) at
extraction time.

Upstream reference functions copied alongside the prepared targets come from
the existing authentic files in
`mock-supply-chain/stage2-real-candidates/{pxe,hashpe}/upstream/`.

## Source-blob re-verification (release gate)

`scripts/verify-prepared-target-blobs.py` re-fetches and byte-verifies every
prepared file against its pinned remote Git blob, separately from the
original extraction event: it re-resolves `repository URL + 40-character
resolved ref + source path` in a read-only bare cache (never checked out,
never modified; replacement objects disabled, cache origin pinned), reads
the commit, each tree on the source path, and the final blob as raw objects
re-hashed against their object ids, and compares the blob bytes byte-for-byte
and by SHA-256 with the committed prepared file, requiring three-way
agreement with the hash recorded at extraction time. The deterministic
ledger `../blob-verification.json` records the resulting Git blob OID per
target; `target-lineage.json` joins its `git_blob_sha` from that ledger.
Running this verification to completion for all 20 targets is a required
release/review gate (`tests/test_blob_verification.py`), and it is the
acquisition/source-verification portion of the reproduction workflow. This
is byte-level source re-verification; "independent review" elsewhere in this
directory refers to reviewer/model independence, not to this check.
