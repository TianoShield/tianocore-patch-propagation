# Stage 2 real-candidate fixtures

Canonical regression fixtures for the patch-propagation engine, built from
**public historical** refs of EDK2-derived repositories. All files here are
prepared/extracted for static-analysis regression — they are **not buildable
source trees**. Upstream `pre`/`post` inputs are function-focused extracted
shims; downstream files are full single-file snapshots at the stated refs.

Retrieval date for all snapshots: **2026-06-08**.

## Licensing

All fixture sources derive from TianoCore EDK2 or its public forks and are
licensed **BSD-2-Clause-Patent**, inherited from upstream. Original license
headers are retained verbatim in every fixture file.

## `pxe/` — kraxel/edk2, CVE-2023-45234 (PixieFail Bug #6)

The first clean non-absence Stage 2 replay: a real downstream/mirror ref pair,
not a synthesized fixture.

| Item | Value |
|---|---|
| Function | `PxeBcHandleDhcp6Offer` |
| File | `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` |
| Upstream fix | `tianocore/edk2@1b53515d53d303166b2bbd31e2cc7f16fd0aecd7` ([PR #5352](https://github.com/tianocore/edk2/pull/5352)) |
| Downstream repo | <https://github.com/kraxel/edk2> |
| `kraxel-pre` ref | [`7c0ad2c33810ead45b7919f8f8d0e282dae52e71`](https://github.com/kraxel/edk2/blob/7c0ad2c33810ead45b7919f8f8d0e282dae52e71/NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c) |
| `kraxel-post` ref | [`1b53515d53d303166b2bbd31e2cc7f16fd0aecd7`](https://github.com/kraxel/edk2/blob/1b53515d53d303166b2bbd31e2cc7f16fd0aecd7/NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c) |
| Expected verdicts | pre → `VULNERABLE`, post → `ALREADY_PATCHED` (both tree-sitter, high) |

## `hashpe/` — microsoft/mu_tiano_plus, CVE-2024-38797

A semantic boundary case, kept deliberately as an `UNCERTAIN` regression
fixture.

| Item | Value |
|---|---|
| Function | `HashPeImageByType` |
| File | `SecurityPkg/Library/DxeImageVerificationLib/DxeImageVerificationLib.c` |
| Upstream fix | `tianocore/edk2@5f08635ee7c176f78f788aa6528b43f18536a80b` |
| Downstream repo | <https://github.com/microsoft/mu_tiano_plus> |
| `mu-tiano-plus-parent` ref | parent of `5c75dee26130ae6f425eaa85945bdc1269d34a5b` |
| `mu-tiano-plus-post` ref | `5c75dee26130ae6f425eaa85945bdc1269d34a5b` |
| Expected verdicts | parent → `ALREADY_PATCHED`, post → `UNCERTAIN` |

The post case's `UNCERTAIN` is **intended conservative behavior**, not a
failure: the parent ref already contains the OOB-read guard, while the later
commit changes control flow enough that identifier-normalized AST matching
correctly declines to classify. This fixture protects the engine against
overclassification; do not "fix" it into a definite verdict without a reviewed
change to its `expected_verdict` and this documentation.

## Regeneration

These snapshots are static. If a fixture ever needs regeneration, fetch the
file at the exact ref above (e.g. via the `original_source_url` in the
manifest) and document the new retrieval date here.
