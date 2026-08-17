# Stage 2 external-fork discovery notes

Generated: 2026-06-08T13:19:47-0600

## Repositories

- coreboot: /path/to/external-forks/coreboot @ 515ca3fe62
- edk2-platforms: /path/to/external-forks/edk2-platforms @ b9567939d

## Discovery result

Exact tree searches at HEAD did not find:

- DxeImageVerificationLib.c
- PxeBcDhcp6.c
- HashPeImageByType
- PxeBcHandleDhcp6Offer
- SecurityPkg/ or NetworkPkg/ paths in edk2-platforms

Interpretation: current HEAD of these targets is not a direct downstream copy for the two chosen EDK2 functions. Both Stage 2 manifests therefore represent the external repos as `NOT_APPLICABLE` / `external-tree-function-absent` targets so `propagate.py` can still produce a tool-side verdict while preserving the discovery-negative caveat. This is a target-discovery result, not evidence that real downstream forks never carry these functions at older refs or in other repos.
