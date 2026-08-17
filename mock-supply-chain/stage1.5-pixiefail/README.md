# Stage 1.5 — PixieFail (CVE-2023-45234) mock supply chain

This directory holds a mock supply chain seeded with **real EDK2 source code** for
CVE-2023-45234 (PixieFail Bug #6 — DHCPv6 DNS Servers option buffer overflow).

The patch lands in `NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c` and is one of the
public Quarkslab/PixieFail disclosures. It is a larger and more realistic
demo than CVE-2024-38797: the fix introduces a new helper function
(`PxeBcCacheDnsServerAddresses`) and modifies the caller
(`PxeBcHandleDhcp6Offer`) instead of just adding a guard.

Function under test for verdict classification: `PxeBcHandleDhcp6Offer`.

## Source provenance

| File                                | Source                                                            |
|-------------------------------------|-------------------------------------------------------------------|
| `upstream/pre/PxeBcDhcp6.c`         | `tianocore/edk2@1b53515^` (parent of the fix commit), shimmed     |
| `upstream/post/PxeBcDhcp6.c`        | `tianocore/edk2@1b53515` (CVE-2023-45234 fix), shimmed            |
| `downstream/backport-twin/`         | byte-equivalent to upstream-post                                  |
| `downstream/function-absent/`       | synthesized: vendor lacks `PxeBcHandleDhcp6Offer` entirely        |

## Reference

- Bugzilla: https://bugzilla.tianocore.org/show_bug.cgi?id=4539
- Quarkslab disclosure: https://blog.quarkslab.com/pixiefail-nine-vulnerabilities-in-tianocores-edk-ii-ipv6-network-stack.html
