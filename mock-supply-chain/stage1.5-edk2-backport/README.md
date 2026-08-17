# Stage 1.5 — Real EDK2 backport-pair mock supply chain

This directory holds a mock supply chain seeded with **real EDK2 source code** for
CVE-2024-38797 (`HashPeImageByType` out-of-bounds read fix).

## Source provenance

| File                                | Source                                                                                  |
|-------------------------------------|-----------------------------------------------------------------------------------------|
| `upstream/pre/HashPeImageByType.c`  | `tianocore/edk2@5f08635^` (the vulnerable parent commit), function extracted + shimmed  |
| `upstream/post/HashPeImageByType.c` | `tianocore/edk2@5f08635`  (the fix commit), function extracted + shimmed                |
| `downstream/backport-twin/`         | `tianocore/edk2@2dcdb41` (semantically identical fix landed as a separate commit)       |
| `downstream/function-absent/`       | Synthesized: a vendor whose library does not include `HashPeImageByType` at all.        |

The shim header at the top of each `.c` file declares the minimum types and externs
SPIDER's parser needs. None of these files are intended to link into a real binary —
they are static-analysis fixtures.

## What this stage proves (the demo question)

> "If upstream EDK2 ships a security fix, can SPIDER correctly identify which
>  downstream copies are vulnerable, already patched, or don't apply?"

Expected per-vendor verdicts (see `manifest.yaml`):

- `backport-twin`     → ALREADY_PATCHED  (identical content to upstream-post)
- `function-absent`   → NOT_APPLICABLE   (function not present)

Stage 1 will add synthesized vendors (renamed locals, reordered statements, etc.) to
exercise SPIDER's *semantic* matching strength. Stage 2 will add external forks
(coreboot edk2 subtree, edk2-platforms).

## How to run (placeholder)

`propagate.py` is not yet implemented. As an immediate sanity check you can use the
existing smoke wrapper against the upstream pair:

```bash
test_files/run_smoke_test.sh \
  mock-supply-chain/stage1.5-edk2-backport/upstream/pre/HashPeImageByType.c \
  mock-supply-chain/stage1.5-edk2-backport/upstream/post/HashPeImageByType.c \
  mock-supply-chain/stage1.5-edk2-backport/results/upstream-pair.json \
  mock-supply-chain/stage1.5-edk2-backport/results/upstream-pair.log
```
