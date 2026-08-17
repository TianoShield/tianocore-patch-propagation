# Patch-propagation rerun — results table

_Deterministic replay at commit `81936966b0ef`; timestamps and timing measurements live in the volatile companion `timing.json`._

Analyzer time = in-process compute on prepared inputs (read+parse+classify), median of repeated samples. CLI wall-clock = end-to-end `uv run tianoshield-propagate ...`, dominated by interpreter/import startup, **not** analysis. Target discovery/extraction time is **not** included (done once during fixture prep; see provenance notes).

| Patch / advisory | Function | Target (repo@ref or id) | Target type | Expected | Actual | OK | Analyzer | Conf | Evidence | Analyzer ms (median) | CLI wall-clock s |
|---|---|---|---|---|---|---|---|---|---|--:|--:|
| CVE-2024-38797 | HashPeImageByType | `verbatim-vulnerable` | verbatim | VULNERABLE | **VULNERABLE** | ✅ | text | high | text-normalized match to upstream pre-patch | — | — |
|  |  | `renamed-vulnerable` | renamed-locals | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `reordered-vulnerable` | reordered-decls | VULNERABLE | **VULNERABLE** | ✅ | text | high | text-normalized match to upstream pre-patch |  |  |
| CVE-2023-45234 | PxeBcHandleDhcp6Offer | `renamed-vulnerable` | renamed-locals | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) | — | — |
|  |  | `extra-statement` | extra-noop-statement | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
| CVE-2024-38797 | HashPeImageByType | `backport-twin` | verbatim-backport | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | text | high | text-normalized match to upstream post-patch | — | — |
|  |  | `function-absent` | function-absent | NOT_APPLICABLE | **NOT_APPLICABLE** | ✅ | text+tree-sitter | high | function `HashPeImageByType` not present in the prepared target file |  |  |
| CVE-2023-45234 | PxeBcHandleDhcp6Offer | `backport-twin` | verbatim-backport | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | text | high | text-normalized match to upstream post-patch | — | — |
|  |  | `function-absent` | function-absent | NOT_APPLICABLE | **NOT_APPLICABLE** | ✅ | text+tree-sitter | high | function `PxeBcHandleDhcp6Offer` not present in the prepared target file |  |  |
| CVE-2024-38797-stage2-external-forks | HashPeImageByType | `coreboot/coreboot@515ca3fe62` | external-tree-function-absent | NOT_APPLICABLE | **NOT_APPLICABLE** | ✅ | text+tree-sitter | high | function `HashPeImageByType` not present in the prepared target file | — | — |
|  |  | `tianocore/edk2-platforms@b9567939d` | external-tree-function-absent | NOT_APPLICABLE | **NOT_APPLICABLE** | ✅ | text+tree-sitter | high | function `HashPeImageByType` not present in the prepared target file |  |  |
| CVE-2023-45234-stage2-external-forks | PxeBcHandleDhcp6Offer | `coreboot/coreboot@515ca3fe62` | external-tree-function-absent | NOT_APPLICABLE | **NOT_APPLICABLE** | ✅ | text+tree-sitter | high | function `PxeBcHandleDhcp6Offer` not present in the prepared target file | — | — |
|  |  | `tianocore/edk2-platforms@b9567939d` | external-tree-function-absent | NOT_APPLICABLE | **NOT_APPLICABLE** | ✅ | text+tree-sitter | high | function `PxeBcHandleDhcp6Offer` not present in the prepared target file |  |  |
| CVE-2023-45234-stage2-kraxel-edk2 | PxeBcHandleDhcp6Offer | `kraxel/edk2@7c0ad2c33810` | real-downstream-pre-fix-ref | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) | — | — |
|  |  | `kraxel/edk2@1b53515d53d3` | real-downstream-post-fix-ref | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | tree-sitter | high | AST-normalized match to upstream post-patch |  |  |
| CVE-2024-38797-stage2-mu-tiano-plus | HashPeImageByType | `microsoft/mu_tiano_plus@5c75dee26130^` | real-downstream-parent-ref | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | tree-sitter | high | AST-normalized match to upstream post-patch | — | — |
|  |  | `microsoft/mu_tiano_plus@5c75dee26130` | real-downstream-cherry-pick | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
| CVE-2023-45234-stage2-downstream-benchmark | PxeBcHandleDhcp6Offer | `worproject/edk2@eca8aaebb3ec` | authentic-downstream-exact-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) | — | — |
|  |  | `timberland-sig/edk2@a39eaf80e9b2` | authentic-downstream-exact-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `acidanthera/audk@650eb934f199` | authentic-downstream-exact-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `microsoft/mu_basecore@69ca9315e613` | authentic-downstream-temporal-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `system76/edk2@d542d4d0b135` | authentic-downstream-divergent-pre-patch | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
|  |  | `linuxboot/edk2@e0c25066b7a4` | authentic-downstream-divergent-pre-patch | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
|  |  | `andreiw/MacchiatoBin-edk2@c3e27eea5522` | authentic-downstream-divergent-pre-patch | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
|  |  | `acidanthera/audk@a77501f29dcc` | authentic-downstream-exact-post | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | tree-sitter | high | AST-normalized match to upstream post-patch |  |  |
|  |  | `microsoft/mu_basecore@f44f0fef6e79` | authentic-downstream-temporal-fix | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | tree-sitter | high | AST-normalized match to upstream post-patch |  |  |
|  |  | `microsoft/mu_basecore@c1d27ab80d0e` | authentic-downstream-temporal-head | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | tree-sitter | high | AST-normalized match to upstream post-patch |  |  |
|  |  | `microsoft/mu_basecore@5315549216a1` | authentic-downstream-exact-post | ALREADY_PATCHED | **ALREADY_PATCHED** | ✅ | tree-sitter | high | AST-normalized match to upstream post-patch |  |  |
| CVE-2024-38797-stage2-downstream-benchmark | HashPeImageByType | `worproject/edk2@eca8aaebb3ec` | authentic-downstream-exact-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) | — | — |
|  |  | `timberland-sig/edk2@a39eaf80e9b2` | authentic-downstream-exact-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `Dasharo/edk2@0655f6f1831d` | authentic-downstream-exact-pre | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `system76/edk2@d542d4d0b135` | authentic-downstream-ast-pre-equivalent | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `linuxboot/edk2@e0c25066b7a4` | authentic-downstream-ast-pre-equivalent | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `andreiw/MacchiatoBin-edk2@c3e27eea5522` | authentic-downstream-ast-pre-equivalent | VULNERABLE | **VULNERABLE** | ✅ | tree-sitter | high | AST-normalized match to upstream pre-patch (identifier-insensitive) |  |  |
|  |  | `acidanthera/audk@a77501f29dcc` | authentic-downstream-divergent-patched | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
|  |  | `microsoft/mu_basecore@5315549216a1` | authentic-downstream-divergent-patched | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |
|  |  | `acidanthera/audk@f57172652dc4` | authentic-downstream-divergent-pre-patch | UNCERTAIN | **UNCERTAIN** | ✅ | tree-sitter | low | no AST-level match after identifier normalization |  |  |

## Stratified authentic-downstream benchmark metrics

Only the two authentic downstream benchmark manifests are scored. Eligibility-rejected and function-absent targets are excluded from classifier denominators. `UNCERTAIN` is an abstention and is not assigned to either patch-state class. Operational class uses a simple mapping: worproject (which carries operational-relevance provenance) is `live`; all other included candidates are `standard`.

Strata come from the automatic lineage audit, which shares its parsing/normalization code with the classifier. The exact/AST recognition rates below are therefore mechanical characterization (self-consistency) results, not independent validation of generalized accuracy; independent evidence is the human review ledger and the pinned source-blob verification. The cohort is purposive and stratum-filling, not a representative random sample, and several rows share identical function content or come from one repository lineage (see the dependence/cluster view below), so row-level rates must not be read as 20 independent observations (the cluster view describes dependence structure, not a statistical effective sample size).

- Exact/AST pre recognition (mechanical characterization): 10/10 (100.0%)
- Exact/AST post recognition (mechanical characterization): 4/4 (100.0%)
- Independent-backport temporal sequence correctly ordered: 1/1 (100.0%) sequence(s)
- Backport-sequence snapshot classifications correct: 3/3 (100.0%) snapshots (correlated observations of one backport event, not independent backports)
- Fix-event recognition (pre → VULNERABLE, fix → ALREADY_PATCHED): 1/1 (100.0%) event(s)
- Divergent-patched recognition: 0/2 (0.0%) (reported limitation; abstention is not a regression failure)
- Abstention: 6/20 (30.0%)
- Confidently wrong: 0

### Dependence and cluster structure (content/repository correlation)

- Raw scored target rows: 20
- Unique normalized function contents: 8 (CVE-2023-45234: 3, CVE-2024-38797: 5)
- Distinct repositories: 8
- Duplicated-content clusters: 5
  - `CVE-2023-45234/4a2a53112c8e`: `audk-master-divergent`, `mu-basecore-202302-fix`, `mu-basecore-202302-head`, `mu-basecore-release-202511`
  - `CVE-2023-45234/d07297ba0452`: `linuxboot-uefipayload`, `macchiatobin-armada`, `system76-vendor`
  - `CVE-2023-45234/e9ca4ba2b21a`: `audk-stable-202311`, `mu-basecore-202302-pre`, `timberland-sig-1.0-final`, `worproject-sdmmc-dev`
  - `CVE-2024-38797/6f0d224034f4`: `dasharo-main`, `timberland-sig-1.0-final`, `worproject-sdmmc-dev`
  - `CVE-2024-38797/7cd222345d7a`: `linuxboot-uefipayload`, `macchiatobin-armada`, `system76-vendor`
- Temporal lineage cluster `mu-basecore-release-202302/CVE-2023-45234`: `mu-basecore-202302-fix`, `mu-basecore-202302-head`, `mu-basecore-202302-pre`

- purposive, stratum-filling cohort; byte-identical and upstream-identical function contents recur across repositories, and several rows are correlated snapshots of one lineage. Row-level rates describe this cohort only and do not estimate population-level downstream accuracy.

### Per-scored-target results

| target_id | repo_slug | cve | stratum | manual_patch_state | verdict | confidence | outcome | tier |
|---|---|---|---|---|---|---|---|---|
| `worproject-sdmmc-dev` | `worproject/edk2` | CVE-2023-45234 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `timberland-sig-1.0-final` | `timberland-sig/edk2` | CVE-2023-45234 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `audk-stable-202311` | `acidanthera/audk` | CVE-2023-45234 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | appendix |
| `mu-basecore-202302-pre` | `microsoft/mu_basecore` | CVE-2023-45234 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `system76-vendor` | `system76/edk2` | CVE-2023-45234 | divergent_pre_patch | pre-patch | **UNCERTAIN** | low | abstained | core |
| `linuxboot-uefipayload` | `linuxboot/edk2` | CVE-2023-45234 | divergent_pre_patch | pre-patch | **UNCERTAIN** | low | abstained | appendix |
| `macchiatobin-armada` | `andreiw/MacchiatoBin-edk2` | CVE-2023-45234 | divergent_pre_patch | pre-patch | **UNCERTAIN** | low | abstained | appendix |
| `audk-master-divergent` | `acidanthera/audk` | CVE-2023-45234 | exact_or_ast_post | patched-equivalent | **ALREADY_PATCHED** | high | correct | core |
| `mu-basecore-202302-fix` | `microsoft/mu_basecore` | CVE-2023-45234 | exact_or_ast_post | patched-equivalent | **ALREADY_PATCHED** | high | correct | core |
| `mu-basecore-202302-head` | `microsoft/mu_basecore` | CVE-2023-45234 | exact_or_ast_post | patched-equivalent | **ALREADY_PATCHED** | high | correct | core |
| `mu-basecore-release-202511` | `microsoft/mu_basecore` | CVE-2023-45234 | exact_or_ast_post | patched-equivalent | **ALREADY_PATCHED** | high | correct | appendix |
| `worproject-sdmmc-dev` | `worproject/edk2` | CVE-2024-38797 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `timberland-sig-1.0-final` | `timberland-sig/edk2` | CVE-2024-38797 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `dasharo-main` | `Dasharo/edk2` | CVE-2024-38797 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `system76-vendor` | `system76/edk2` | CVE-2024-38797 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | core |
| `linuxboot-uefipayload` | `linuxboot/edk2` | CVE-2024-38797 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | appendix |
| `macchiatobin-armada` | `andreiw/MacchiatoBin-edk2` | CVE-2024-38797 | exact_or_ast_pre | pre-patch | **VULNERABLE** | high | correct | appendix |
| `audk-master-divergent` | `acidanthera/audk` | CVE-2024-38797 | divergent_patched | patched-equivalent | **UNCERTAIN** | low | abstained | core |
| `mu-basecore-release-202511` | `microsoft/mu_basecore` | CVE-2024-38797 | divergent_patched | patched-equivalent | **UNCERTAIN** | low | abstained | appendix |
| `audk-stable-202502` | `acidanthera/audk` | CVE-2024-38797 | divergent_pre_patch | pre-patch | **UNCERTAIN** | low | abstained | appendix |

## Per-manifest summary

- **Stage 1 — synthesized variants** — `mock-supply-chain/stage1-synthesized/manifest.yaml` — 3 VULNERABLE; expectations met 3/3 (expected exit 0).
- **Stage 1 — synthesized variants (PixieFail)** — `mock-supply-chain/stage1-pixiefail-synth/manifest.yaml` — 1 VULNERABLE, 1 UNCERTAIN; expectations met 2/2 (expected exit 0).
- **Stage 1.5 — real EDK2 backport (HashPe)** — `mock-supply-chain/stage1.5-edk2-backport/manifest.yaml` — 1 ALREADY_PATCHED, 1 NOT_APPLICABLE; expectations met 2/2 (expected exit 0).
- **Stage 1.5 — real EDK2 backport (PixieFail)** — `mock-supply-chain/stage1.5-pixiefail/manifest.yaml` — 1 ALREADY_PATCHED, 1 NOT_APPLICABLE; expectations met 2/2 (expected exit 0).
- **Stage 2 — external-fork discovery-negative (HashPe)** — `mock-supply-chain/stage2-external-forks/manifest-hashpe.yaml` — 2 NOT_APPLICABLE; expectations met 2/2 (expected exit 0).
- **Stage 2 — external-fork discovery-negative (PixieFail)** — `mock-supply-chain/stage2-external-forks-pixiefail/manifest-pixiefail.yaml` — 2 NOT_APPLICABLE; expectations met 2/2 (expected exit 0).
- **Stage 2 — real candidate (kraxel/edk2 PXE)** — `mock-supply-chain/stage2-real-candidates/pxe/manifest.yaml` — 1 VULNERABLE, 1 ALREADY_PATCHED; expectations met 2/2 (expected exit 0).
- **Stage 2 — real candidate (mu_tiano_plus HashPe)** — `mock-supply-chain/stage2-real-candidates/hashpe/manifest.yaml` — 1 ALREADY_PATCHED, 1 UNCERTAIN; expectations met 2/2 (expected exit 0).
- **Stage 2 — authentic downstream benchmark (PixieFail)** — `mock-supply-chain/stage2-downstream-benchmark/pixiefail/manifest.yaml` — 4 VULNERABLE, 4 ALREADY_PATCHED, 3 UNCERTAIN; expectations met 11/11 (expected exit 0).
- **Stage 2 — authentic downstream benchmark (HashPe)** — `mock-supply-chain/stage2-downstream-benchmark/hashpe/manifest.yaml` — 6 VULNERABLE, 3 UNCERTAIN; expectations met 9/9 (expected exit 0).

## Public-safe check

- Artifacts scanned: 80
- Leak hits (abs paths / identifiers / scratch): 0
- Public-safe nulling problems: 0
