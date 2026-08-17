# Mock supply-chain patch propagation fixtures

This directory holds the staged fixture sets for the Python
`tianoshield-propagate` engine, plus the original tiny Java-SPIDER demo it
grew out of (bottom of this file).

## Fixture stages

| Stage | Directory | What it proves | Expected verdicts |
|---|---|---|---|
| 1 (synthesized) | `stage1-synthesized/` | Identifier/format drift does not hide a vulnerable copy (verbatim, renamed-locals, reordered-decls). | 3× `VULNERABLE` |
| 1 (synthesized) | `stage1-pixiefail-synth/` | Renamed locals still match; an extra inserted statement correctly degrades to manual review. | `VULNERABLE`, `UNCERTAIN` |
| 1.5 (EDK2 backports) | `stage1.5-edk2-backport/`, `stage1.5-pixiefail/` | Verbatim backports classify as patched; functions absent from supplied prepared files are `NOT_APPLICABLE`. | `ALREADY_PATCHED`, `NOT_APPLICABLE` |
| 2 (real candidates) | `stage2-real-candidates/pxe/` | Clean real downstream replay: kraxel/edk2 PixieFail pre/post refs. | `VULNERABLE`, `ALREADY_PATCHED` |
| 2 (real candidates) | `stage2-real-candidates/hashpe/` | Conservative semantic boundary: mu_tiano_plus control-flow drift stays `UNCERTAIN` — intended behavior, not a failure. | `ALREADY_PATCHED`, `UNCERTAIN` |
| 2 (external forks) | `stage2-external-forks/`, `stage2-external-forks-pixiefail/` | Synthetic absence stubs representing a separately recorded discovery-negative search exercise file-scoped absence reporting, requiring both detectors to agree. They do not make the engine perform or prove a repository-wide search. | 4× `NOT_APPLICABLE` |

See `stage2-real-candidates/README.md` for provenance/licensing of the real
snapshots.

## Run a stage

```bash
uv run tianoshield-propagate run mock-supply-chain/stage2-real-candidates/pxe/manifest.yaml --no-color
uv run tianoshield-propagate run mock-supply-chain/stage1-synthesized/manifest.yaml --no-color
```

Write artifacts to the git-ignored `out/` directory:

```bash
uv run tianoshield-propagate run mock-supply-chain/stage2-real-candidates/pxe/manifest.yaml \
  --write-json out/pxe.json --write-advisory out/pxe-advisory.md --public-safe --no-color
```

All stages are exercised by the pytest suite (`uv run pytest -q`).

## Legacy Java-SPIDER demo

Purpose: create the smallest advisor-discussable Task 3.1b demo around SPIDER/SafePatch.

This is intentionally tiny. It is not EDK2-sized yet. It tests the workflow shape:

1. Upstream has a vulnerable C function.
2. Upstream applies a bounds-check patch.
3. Downstream has an equivalent vendor/OEM copy with local naming/style drift.
4. We create a candidate downstream patch and run SPIDER on both pairs.
5. The output becomes a signal for either automatic propagation or human review.

## Layout

- `upstream/vulnerable/vendor_buffer.c` — upstream vulnerable source.
- `upstream/patched/vendor_buffer.c` — upstream patched source.
- `downstream/current/oem_buffer.c` — downstream fork/vendor copy with local naming drift.
- `downstream/candidate-patched/oem_buffer.c` — candidate propagated fix.
- `run_mock_demo.sh` — runs SPIDER on upstream and downstream pairs.
- `results/` — generated JSON/log output, ignored by Git.

## Run

```bash
cd /path/to/sp7118365130
mock-supply-chain/run_mock_demo.sh
```

## Current interpretation

The first useful question is not “can this fully automate EDK2 patch propagation?” It is:

> Does SPIDER produce a stable enough signal on tiny equivalent C pairs that we can use it as one stage in a patch-propagation triage pipeline?

If yes, the next step is to replace the toy files with EDK2-like single-file examples that include EFI-style types/macros but avoid full build-system complexity.

## Expected scale-up path

1. Toy C pair — current demo.
2. EDK2-ish self-contained C pair with simple typedef/macro shims.
3. Real EDK2 vulnerable/patched function pair extracted from a historical security fix.
4. Downstream fork/vendor-copy candidate propagation.
5. CI/GitHub Action wrapper that emits advisory output first, not auto-PRs.
