# TianoShield Task 3.1b Independent Target-Lineage Review

- reviewer_id: `codex-independent`
- reviewed_at_utc: `2026-07-15T04:00:44Z`

| target_id | cve | your_label | key_evidence_line | confidence |
|---|---|---|---|---|
| linuxboot-uefipayload | CVE-2023-45234 | pre-patch | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/linuxboot-uefipayload/PxeBcDhcp6.c:1345`: allocates the untrusted option length; line 1349 then copies one `EFI_IPv6_ADDRESS` | high |
| macchiatobin-armada | CVE-2023-45234 | pre-patch | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/macchiatobin-armada/PxeBcDhcp6.c:1374`: allocates the untrusted option length; line 1378 then copies one `EFI_IPv6_ADDRESS` | high |
| system76-vendor | CVE-2023-45234 | pre-patch | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/system76-vendor/PxeBcDhcp6.c:1345`: allocates the untrusted option length; line 1349 then copies one `EFI_IPv6_ADDRESS` | high |
| audk-master-divergent | CVE-2023-45234 | patched-equivalent | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/audk-master-divergent/PxeBcDhcp6.c:1367`: rejects zero length; line 1374 rejects non-IPv6-sized multiples; lines 1389 and 1398 allocate/copy one address | high |
| mu-basecore-202302-pre | CVE-2023-45234 | pre-patch | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-pre/PxeBcDhcp6.c:1348`: allocates the untrusted option length; line 1353 then copies one `EFI_IPv6_ADDRESS` | high |
| mu-basecore-202302-fix | CVE-2023-45234 | patched-equivalent | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-fix/PxeBcDhcp6.c:1367`: rejects zero length; line 1374 rejects non-IPv6-sized multiples; lines 1389 and 1398 allocate/copy one address | high |
| mu-basecore-202302-head | CVE-2023-45234 | patched-equivalent | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-head/PxeBcDhcp6.c:1367`: rejects zero length; line 1374 rejects non-IPv6-sized multiples; lines 1389 and 1398 allocate/copy one address | high |
| mu-basecore-release-202511 | CVE-2023-45234 | patched-equivalent | `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-release-202511/PxeBcDhcp6.c:1367`: rejects zero length; line 1374 rejects non-IPv6-sized multiples; lines 1389 and 1398 allocate/copy one address | high |
| audk-master-divergent | CVE-2024-38797 | patched-equivalent | `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/audk-master-divergent/DxeImageVerificationLib.c:327`: gates the `AuthData + 1` dereference on `AuthDataSize > 1` | high |
| audk-stable-202502 | CVE-2024-38797 | pre-patch | `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/audk-stable-202502/DxeImageVerificationLib.c:326`: dereferences `AuthData + 1` without first proving `AuthDataSize > 1` | high |
| mu-basecore-release-202511 | CVE-2024-38797 | patched-equivalent | `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/mu-basecore-release-202511/DxeImageVerificationLib.c:645`: gates the `AuthData + 1` dereference on `AuthDataSize > 1` | high |

For PixieFail `linuxboot-uefipayload`, the automatic divergence does not change the vulnerable construct: line 1345 sizes the allocation directly from attacker-controlled `OpLen`, while line 1349 unconditionally copies 16 bytes, so an option length below 16 can under-allocate the destination.

For PixieFail `macchiatobin-armada`, lines 1374 and 1378 retain the same untrusted-length allocation followed by a fixed 16-byte copy, with no zero, minimum-size, or IPv6-size-multiple validation.

For PixieFail `system76-vendor`, lines 1345 and 1349 likewise preserve the pre-patch mismatch between attacker-controlled allocation size and fixed copy size.

For PixieFail `audk-master-divergent`, lines 1367 and 1374 validate the DNS option length, and lines 1389 and 1398 make the destination allocation match the one-address copy; this is the security-relevant upstream post-patch design.

For PixieFail `mu-basecore-202302-fix`, lines 1367-1375 reject malformed lengths before lines 1389 and 1398 allocate and copy the same 16-byte address size, eliminating the under-allocation path.

For PixieFail `mu-basecore-202302-head`, lines 1367-1375 preserve the validation introduced by the fix, and lines 1389 and 1398 keep allocation and copy sizes equal.

For PixieFail `mu-basecore-release-202511`, lines 1367-1375 reject zero and non-address-multiple lengths, while lines 1389 and 1398 operate on exactly one `EFI_IPv6_ADDRESS`.

For HashPe `audk-master-divergent`, line 327 checks `AuthDataSize > 1` in the same short-circuit expression that accesses byte 1, so the out-of-bounds read removed upstream is not reachable; the different error return does not weaken that bound.

For HashPe `audk-stable-202502`, line 326 reads byte 1 before the later size check at line 334, so a zero- or one-byte `AuthData` buffer still reaches the pre-patch out-of-bounds dereference.

For HashPe `mu-basecore-release-202511`, line 645 short-circuits the byte-1 access unless the input contains at least two bytes, reproducing the security-relevant upstream bound despite other function-body divergence.

## Scope note (added 2026-07-15, after the review)

The 11 rows above are the complete population of this independent second
review: the selected nontrivial divergent and temporal-boundary cases. The
remaining 9 of the 20 benchmark target/CVE pairs were covered by the primary
manual review and adjudication only (see `TARGET_LINEAGE_REVIEW.md` and
`review-ledger.json`). Blinding was not documented for this review and is not
claimed; beyond the prepared-source citations in the rows above, the
session's visibility boundary was not contemporaneously documented, so no
claim is made about information hidden from it.

Session provenance: this review session **completed** and produced this
artifact. It is distinct in scope and outcome from the separately recorded
Codex read-only session that was attempted for the final sign-off review
dimensions, hung under its sandbox, was abandoned, and produced no artifact
(see the `review_sessions`
in `review-ledger.json`). This note records scope and provenance only; the
review rows themselves are unchanged.
