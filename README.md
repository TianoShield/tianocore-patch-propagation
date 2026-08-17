# SPIDER4TianoCore Patch-Propagation Evidence

This repository is the public code and reproducibility artifact for the FTA 2026 paper:

> **SPIDER4TianoCore: Enhancing Patch-Propagation for the TianoCore UEFI Firmware Development Ecosystem**

The evaluated artifact is a local, advisory-only Python tool that classifies prepared downstream C targets relative to an upstream pre-patch/post-patch pair. It reports `VULNERABLE`, `ALREADY_PATCHED`, `NOT_APPLICABLE`, or `UNCERTAIN` with structured evidence for human review.

## Scope and safety boundary

This artifact:

- analyzes prepared target files pinned to public repository provenance;
- emits JSON, technical Markdown, advisory Markdown, and public-safe artifacts;
- preserves `UNCERTAIN` as a first-class manual-review outcome; and
- includes deterministic benchmark and provenance-verification scripts.

It does **not** generate or apply patches, modify repositories, contact maintainers or vendors, open pull requests, determine embargo handling, or establish exploitability, reachability, build inclusion, patch correctness, repository-wide remediation, or safety.

Later post-paper development is maintained separately and is not part of this evaluated artifact.

## Installation and tests

Requirements:

- Python 3.11 or newer;
- [`uv`](https://docs.astral.sh/uv/).

```bash
uv sync --frozen
uv run pytest -q
```

## Reproduce the benchmark

```bash
uv run python scripts/run-propagation-experiments.py \
  --deterministic \
  --out /tmp/patch-propagation-rerun
```

The scored benchmark contains 20 prepared target/CVE pairs from eight public downstream EDK II repositories:

- 11 PixieFail / CVE-2023-45234 targets;
- 9 HashPe / CVE-2024-38797 targets;
- 10 exact or AST-equivalent pre-patch matches;
- 4 exact or AST-equivalent post-patch matches;
- 6 conservative abstentions; and
- 0 confidently wrong classifications relative to the recorded manual labels.

These rates characterize a purposive, dependent benchmark. The 20 rows contain eight unique normalized function contents and include one three-snapshot temporal sequence; they are not 20 independent population samples.

## Source-provenance verification

The prepared targets can be re-fetched and checked against their pinned public Git blobs:

```bash
uv run python scripts/verify-prepared-target-blobs.py
```

The evidence and review artifacts are under:

- `experiments/candidate-discovery/2026-07-downstream-candidates/`;
- `experiments/reruns/2026-07-15-downstream-candidate-benchmark/`; and
- `mock-supply-chain/stage2-downstream-benchmark/`.

## Repository map

| Path | Purpose |
|---|---|
| `src/tianoshield_propagate/` | Evaluated Python package |
| `mock-supply-chain/` | Controlled and prepared benchmark manifests/inputs |
| `experiments/candidate-discovery/` | Candidate provenance and review ledgers |
| `experiments/reruns/` | Deterministic results and public-safe reports |
| `scripts/` | Replay, comparison, acquisition-verification, and audit scripts |
| `schema/` | Report JSON schemas |
| `tests/` | Unit, integration, packaging, provenance, and public-safe tests |
| `REPLICATION_DATA.md` | Replication-data inventory |

## Replication data

The publication package is organized as focused archives:

- `benchmark-inputs.tar.gz`;
- `candidate-provenance.tar.gz`;
- `benchmark-results.tar.gz`; and
- `report-schemas.tar.gz`.

The final Harvard Dataverse DOI will be added here after the unpublished draft is reviewed and released. The same archives will be attached to the GitHub release `replication-data-v1`.

## Artifact provenance

This repository is a de-anonymized, cache-cleaned export of the exact version 0.3.2 artifact used during double-blind FTA 2026 review. The reviewed snapshot was published as `ac0395709123/sp7118365130` at tag `review-artifact-v1`. The camera-ready paper updates the evaluation narrative from the earlier 14-target description to the already-committed 20-target July benchmark contained here.

## Citation

```bibtex
@inproceedings{Baird+2026,
  author    = {Laura Baird and Devin Haggitt and Terrance E. Boult and Aravind Machiry and Armin Moin},
  title     = {SPIDER4TianoCore: Enhancing Patch-Propagation for the TianoCore UEFI Firmware Development Ecosystem},
  booktitle = {International Workshop on Firmware Testing and Analysis (FTA)},
  year      = {2026}
}
```

Add the final ACM DOI and proceedings metadata when available. See `CITATION.cff` for machine-readable citation metadata.

## Licensing

Original software in this repository is available under the [MIT License](LICENSE). Third-party data, prepared source excerpts, and upstream-derived fixtures retain their original file-level licenses, copyright, and attribution notices. The Harvard Dataverse deposit uses custom mixed-rights terms rather than relicensing third-party material.
