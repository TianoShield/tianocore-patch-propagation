# Target Lineage Manual Ground-Truth Review

This review applies the security markers defined by the upstream pre-to-post C-source changes. Labels address only the visible function/helper text and AST-relevant semantics; they do not claim exploitability, reachability, or build inclusion. Every record was reviewed without consulting an engine or classifier verdict.

## Summary

| target_id | cve | auto_relationship | manual_label | confidence |
|---|---|---|---|---|
| audk-master-divergent | CVE-2023-45234 | exact_post | patched-equivalent | high |
| audk-stable-202311 | CVE-2023-45234 | exact_pre | pre-patch | high |
| linuxboot-uefipayload | CVE-2023-45234 | divergent | pre-patch | high |
| macchiatobin-armada | CVE-2023-45234 | divergent | pre-patch | high |
| mu-basecore-202302-fix | CVE-2023-45234 | exact_post | patched-equivalent | high |
| mu-basecore-202302-head | CVE-2023-45234 | exact_post | patched-equivalent | high |
| mu-basecore-202302-pre | CVE-2023-45234 | exact_pre | pre-patch | high |
| mu-basecore-release-202511 | CVE-2023-45234 | exact_post | patched-equivalent | high |
| system76-vendor | CVE-2023-45234 | divergent | pre-patch | high |
| timberland-sig-1.0-final | CVE-2023-45234 | exact_pre | pre-patch | high |
| worproject-sdmmc-dev | CVE-2023-45234 | exact_pre | pre-patch | high |
| audk-master-divergent | CVE-2024-38797 | divergent | patched-equivalent | high |
| audk-stable-202502 | CVE-2024-38797 | divergent | pre-patch | high |
| dasharo-main | CVE-2024-38797 | exact_pre | pre-patch | high |
| linuxboot-uefipayload | CVE-2024-38797 | ast_pre_equivalent | pre-patch | high |
| macchiatobin-armada | CVE-2024-38797 | ast_pre_equivalent | pre-patch | high |
| mu-basecore-release-202511 | CVE-2024-38797 | divergent | patched-equivalent | high |
| system76-vendor | CVE-2024-38797 | ast_pre_equivalent | pre-patch | high |
| timberland-sig-1.0-final | CVE-2024-38797 | exact_pre | pre-patch | high |
| worproject-sdmmc-dev | CVE-2024-38797 | exact_pre | pre-patch | high |

## Per-target review

### audk-master-divergent / CVE-2023-45234

- target_id: `audk-master-divergent`
- candidate_id: `audk-master-divergent`
- cve: `CVE-2023-45234`
- resolved_ref: `a77501f29dccb99679a92efb39783414ca700fb3`
- auto_relationship: `exact_post`
- manual label: `patched-equivalent`
- evidence: Exact-post relationship confirmed in C. The handler delegates to the validating helper, whose marker rejects a non-multiple address length:

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/audk-master-divergent/PxeBcDhcp6.c:1374:  if (DnsServerLen % sizeof (EFI_IPv6_ADDRESS) != 0) {`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/audk-master-divergent/PxeBcDhcp6.c:1437:    Status = PxeBcCacheDnsServerAddresses (Private, Cache6);`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### audk-stable-202311 / CVE-2023-45234

- target_id: `audk-stable-202311`
- candidate_id: `audk-stable-202311`
- cve: `CVE-2023-45234`
- resolved_ref: `650eb934f1999218202f5ac20f64f2b1d2b85781`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the raw allocation marker, immediately followed in the source by the fixed-size `CopyMem` without an `OpLen` validation:

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/audk-stable-202311/PxeBcDhcp6.c:1348:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/audk-stable-202311/PxeBcDhcp6.c:1353:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### linuxboot-uefipayload / CVE-2023-45234

- target_id: `linuxboot-uefipayload`
- candidate_id: `linuxboot-uefipayload`
- cve: `CVE-2023-45234`
- resolved_ref: `e0c25066b7a457ad309f91f53fe139eba27e9fa3`
- auto_relationship: `divergent`
- manual label: `pre-patch`
- evidence:

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/linuxboot-uefipayload/PxeBcDhcp6.c:1345:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/linuxboot-uefipayload/PxeBcDhcp6.c:1349:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`

  The downstream function allocates exactly the untrusted `NTOHS (...->OpLen)` amount and then copies one `EFI_IPv6_ADDRESS`, with no preceding zero, minimum-size, or multiple-of-address-size validation and no validating helper call. That is the pre-patch security-relevant construct. The automatic divergence is incidental to this marker: the function contains alignment/spacing and blank-line differences in surrounding declarations and control flow, while the unchecked DNS allocation/copy semantics remain unchanged.
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### macchiatobin-armada / CVE-2023-45234

- target_id: `macchiatobin-armada`
- candidate_id: `macchiatobin-armada`
- cve: `CVE-2023-45234`
- resolved_ref: `c3e27eea55225962ef886cf0918f7ea813af2a2c`
- auto_relationship: `divergent`
- manual label: `pre-patch`
- evidence:

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/macchiatobin-armada/PxeBcDhcp6.c:1374:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/macchiatobin-armada/PxeBcDhcp6.c:1378:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`

  The downstream function retains the raw `AllocateZeroPool (NTOHS (...->OpLen))` followed by a fixed-size `CopyMem`, and the intervening null check only tests allocation success; it does not validate the option length. This maps directly to pre-patch. The divergence is incidental to the security decision: surrounding formatting/refactoring changes alter the normalized function text, but no security-relevant bounds check or caching helper was introduced.
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### mu-basecore-202302-fix / CVE-2023-45234

- target_id: `mu-basecore-202302-fix`
- candidate_id: `mu-basecore-release-202302`
- cve: `CVE-2023-45234`
- resolved_ref: `f44f0fef6e79c7cf4aa88df38ff03216b80b47fd`
- auto_relationship: `exact_post`
- manual label: `patched-equivalent`
- evidence: Exact-post relationship confirmed: the helper rejects a non-multiple DNS length before the handler uses its result.

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-fix/PxeBcDhcp6.c:1374:  if (DnsServerLen % sizeof (EFI_IPv6_ADDRESS) != 0) {`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-fix/PxeBcDhcp6.c:1437:    Status = PxeBcCacheDnsServerAddresses (Private, Cache6);`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### mu-basecore-202302-head / CVE-2023-45234

- target_id: `mu-basecore-202302-head`
- candidate_id: `mu-basecore-release-202302`
- cve: `CVE-2023-45234`
- resolved_ref: `c1d27ab80d0e493f735c527edf559b9662c9a14c`
- auto_relationship: `exact_post`
- manual label: `patched-equivalent`
- evidence: Exact-post relationship confirmed: the helper rejects a non-multiple DNS length before the handler uses its result.

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-head/PxeBcDhcp6.c:1374:  if (DnsServerLen % sizeof (EFI_IPv6_ADDRESS) != 0) {`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-head/PxeBcDhcp6.c:1437:    Status = PxeBcCacheDnsServerAddresses (Private, Cache6);`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### mu-basecore-202302-pre / CVE-2023-45234

- target_id: `mu-basecore-202302-pre`
- candidate_id: `mu-basecore-release-202302`
- cve: `CVE-2023-45234`
- resolved_ref: `69ca9315e61353e0fb8a572aa9ff07c717540eac`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the unchecked raw allocation/copy marker.

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-pre/PxeBcDhcp6.c:1348:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-202302-pre/PxeBcDhcp6.c:1353:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### mu-basecore-release-202511 / CVE-2023-45234

- target_id: `mu-basecore-release-202511`
- candidate_id: `mu-basecore-release-202511`
- cve: `CVE-2023-45234`
- resolved_ref: `5315549216a14e8b0f433af7012a99d6476afc31`
- auto_relationship: `exact_post`
- manual label: `patched-equivalent`
- evidence: Exact-post relationship confirmed: the helper rejects a non-multiple DNS length before the handler uses its result.

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-release-202511/PxeBcDhcp6.c:1374:  if (DnsServerLen % sizeof (EFI_IPv6_ADDRESS) != 0) {`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/mu-basecore-release-202511/PxeBcDhcp6.c:1437:    Status = PxeBcCacheDnsServerAddresses (Private, Cache6);`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### system76-vendor / CVE-2023-45234

- target_id: `system76-vendor`
- candidate_id: `system76-vendor`
- cve: `CVE-2023-45234`
- resolved_ref: `d542d4d0b13566f768af450fe2c66f6d812c67fa`
- auto_relationship: `divergent`
- manual label: `pre-patch`
- evidence:

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/system76-vendor/PxeBcDhcp6.c:1345:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/system76-vendor/PxeBcDhcp6.c:1349:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`

  The downstream code performs the raw untrusted-length allocation and fixed-size address copy without checking `OpLen` and without calling the validating cache helper. It therefore maps to pre-patch. Its divergence is incidental to the security marker: declaration alignment, cast spacing, assignment formatting, and blank-line edits distinguish the function text, but the vulnerable data-handling sequence is intact.
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### timberland-sig-1.0-final / CVE-2023-45234

- target_id: `timberland-sig-1.0-final`
- candidate_id: `timberland-sig-1.0-final`
- cve: `CVE-2023-45234`
- resolved_ref: `a39eaf80e9b2234e385277ae893ac4f7322c0619`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the unchecked raw allocation/copy marker.

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/timberland-sig-1.0-final/PxeBcDhcp6.c:1348:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/timberland-sig-1.0-final/PxeBcDhcp6.c:1353:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### worproject-sdmmc-dev / CVE-2023-45234

- target_id: `worproject-sdmmc-dev`
- candidate_id: `worproject-sdmmc-dev`
- cve: `CVE-2023-45234`
- resolved_ref: `eca8aaebb3ec6e4707a8e5765dd372feb5bbee6e`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the unchecked raw allocation/copy marker.

  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/worproject-sdmmc-dev/PxeBcDhcp6.c:1348:    Private->DnsServer = AllocateZeroPool (NTOHS (Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->OpLen));`
  >
  > `mock-supply-chain/stage2-downstream-benchmark/pixiefail/downstream/worproject-sdmmc-dev/PxeBcDhcp6.c:1353:    CopyMem (Private->DnsServer, Cache6->OptList[PXEBC_DHCP6_IDX_DNS_SERVER]->Data, sizeof (EFI_IPv6_ADDRESS));`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### audk-master-divergent / CVE-2024-38797

- target_id: `audk-master-divergent`
- candidate_id: `audk-master-divergent`
- cve: `CVE-2024-38797`
- resolved_ref: `a77501f29dccb99679a92efb39783414ca700fb3`
- auto_relationship: `divergent`
- manual label: `patched-equivalent`
- evidence:

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/audk-master-divergent/DxeImageVerificationLib.c:327:  if ((AuthDataSize > 1) && ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE)) {`

  The downstream condition gates `*(AuthData + 1)` behind `AuthDataSize > 1`, exactly the required length guard, so it is patched-equivalent. The security-relevant portion of the divergence is the protective guard itself relative to pre-patch; the remaining divergence from the upstream post function is incidental to this label, including the downstream function signature/context and its refactored error/control-flow behavior.
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### audk-stable-202502 / CVE-2024-38797

- target_id: `audk-stable-202502`
- candidate_id: `audk-stable-202502`
- cve: `CVE-2024-38797`
- resolved_ref: `f57172652dc48efac882d0cde416676e4fe4f05a`
- auto_relationship: `divergent`
- manual label: `pre-patch`
- evidence:

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/audk-stable-202502/DxeImageVerificationLib.c:326:  if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`

  The downstream condition reads the second byte unconditionally; no `AuthDataSize > 1` or equivalent length predicate dominates that dereference. It therefore maps to pre-patch. This divergence is security-relevant because downstream refactored the parsing check out of the algorithm loop and changed its failure path, yet retained an unguarded second-byte read; those behavioral changes do not supply the missing safety condition.
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### dasharo-main / CVE-2024-38797

- target_id: `dasharo-main`
- candidate_id: `dasharo-main`
- cve: `CVE-2024-38797`
- resolved_ref: `0655f6f1831d6ef2f26db1c5b6a40e8b06a98496`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the unguarded second-byte marker.

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/dasharo-main/DxeImageVerificationLib.c:645:    if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### linuxboot-uefipayload / CVE-2024-38797

- target_id: `linuxboot-uefipayload`
- candidate_id: `linuxboot-uefipayload`
- cve: `CVE-2024-38797`
- resolved_ref: `e0c25066b7a457ad309f91f53fe139eba27e9fa3`
- auto_relationship: `ast_pre_equivalent`
- manual label: `pre-patch`
- evidence: AST-pre-equivalent relationship confirmed by the unguarded second-byte marker.

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/linuxboot-uefipayload/DxeImageVerificationLib.c:640:    if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### macchiatobin-armada / CVE-2024-38797

- target_id: `macchiatobin-armada`
- candidate_id: `macchiatobin-armada`
- cve: `CVE-2024-38797`
- resolved_ref: `c3e27eea55225962ef886cf0918f7ea813af2a2c`
- auto_relationship: `ast_pre_equivalent`
- manual label: `pre-patch`
- evidence: AST-pre-equivalent relationship confirmed by the unguarded second-byte marker.

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/macchiatobin-armada/DxeImageVerificationLib.c:655:    if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### mu-basecore-release-202511 / CVE-2024-38797

- target_id: `mu-basecore-release-202511`
- candidate_id: `mu-basecore-release-202511`
- cve: `CVE-2024-38797`
- resolved_ref: `5315549216a14e8b0f433af7012a99d6476afc31`
- auto_relationship: `divergent`
- manual label: `patched-equivalent`
- evidence:

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/mu-basecore-release-202511/DxeImageVerificationLib.c:645:  if ((AuthDataSize > 1) && ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE)) {`

  The downstream condition checks `AuthDataSize > 1` before evaluating the right-hand `&&` operand that reads `*(AuthData + 1)`, which is the post-patch security marker and makes this patched-equivalent. The protective guard is security-relevant; the reason the whole function remains divergent is incidental to that marker, chiefly the reduced fixture/downstream function signature and surrounding implementation-context differences.
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### system76-vendor / CVE-2024-38797

- target_id: `system76-vendor`
- candidate_id: `system76-vendor`
- cve: `CVE-2024-38797`
- resolved_ref: `d542d4d0b13566f768af450fe2c66f6d812c67fa`
- auto_relationship: `ast_pre_equivalent`
- manual label: `pre-patch`
- evidence: AST-pre-equivalent relationship confirmed by the unguarded second-byte marker.

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/system76-vendor/DxeImageVerificationLib.c:640:    if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### timberland-sig-1.0-final / CVE-2024-38797

- target_id: `timberland-sig-1.0-final`
- candidate_id: `timberland-sig-1.0-final`
- cve: `CVE-2024-38797`
- resolved_ref: `a39eaf80e9b2234e385277ae893ac4f7322c0619`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the unguarded second-byte marker.

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/timberland-sig-1.0-final/DxeImageVerificationLib.c:645:    if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

### worproject-sdmmc-dev / CVE-2024-38797

- target_id: `worproject-sdmmc-dev`
- candidate_id: `worproject-sdmmc-dev`
- cve: `CVE-2024-38797`
- resolved_ref: `eca8aaebb3ec6e4707a8e5765dd372feb5bbee6e`
- auto_relationship: `exact_pre`
- manual label: `pre-patch`
- evidence: Exact-pre relationship confirmed by the unguarded second-byte marker.

  > `mock-supply-chain/stage2-downstream-benchmark/hashpe/downstream/worproject-sdmmc-dev/DxeImageVerificationLib.c:645:    if ((*(AuthData + 1) & TWO_BYTE_ENCODE) != TWO_BYTE_ENCODE) {`
- confidence: `high`
- reviewer: `codex-primary`
- review_timestamp_utc: `2026-07-15T03:55:02Z`

## Resolution (2026-07-15; provenance corrected 2026-07-15)

The review provenance, transcribed machine-readably in
[`review-ledger.json`](review-ledger.json), distinguishes four different
levels of evidence that must not be conflated:

1. **Mechanical exact/AST relationship assignment** (`target-lineage.json`)
   shares its parser, function extraction, text hashing, and AST hashing with
   the production classifier. Its exact/AST agreement rates are therefore
   self-consistency/characterization evidence, **not** independent validation
   of classifier accuracy.
2. **Primary manual semantic review** (`codex-primary`, this document)
   covered all 20 target/CVE pairs. It was **not blinded**: the automatic
   relationship labels were visible to the reviewer (they are recorded in
   each section above).
3. **Independent second review** (`codex-independent`,
   [`INDEPENDENT_REVIEW.md`](INDEPENDENT_REVIEW.md)) covered 11 selected
   nontrivial divergent and temporal-boundary cases — not all 20 pairs.
   Blinding was not documented for that review and is not claimed.
4. **Final adjudication** (Claude) concurred with all recorded labels; there
   were zero disagreements and zero indeterminate labels among the recorded
   reviews. The adjudicator is model-independent from the implementer but is
   not a third human reviewer.

On the 11 pairs covered by both reviews, the two reviewers agreed on every
label. The remaining 9 pairs (predominantly `exact_pre`/`ast_pre_equivalent`
cases) carry primary review plus adjudication only; earlier wording that
described all 20 labels as unanimously double-reviewed overstated that
coverage and has been corrected here and in `candidates.yaml`.

The six divergent targets were each confirmed against the raw security
marker: PixieFail used raw `AllocateZeroPool(OpLen)` + `CopyMem` versus
`PxeBcCacheDnsServerAddresses`/length-validation; HashPe used the presence or
absence of the `AuthDataSize > 1` guard on the `*(AuthData + 1)` read.
