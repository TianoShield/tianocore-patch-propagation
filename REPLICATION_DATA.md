# Replication data inventory

The patch-propagation replication packet is self-contained in this repository:

- `experiments/candidate-discovery/2026-07-downstream-candidates/` — candidate manifest, raw public provenance, prepared targets, source-blob verification, review ledgers, and methodology notes.
- `experiments/reruns/2026-07-15-downstream-candidate-benchmark/` — committed results, tables, public-safe reports, discrepancy notes, and review sign-off.
- `mock-supply-chain/` — controlled and public-candidate replay manifests and prepared source fixtures.
- `scripts/run-propagation-experiments.py` — deterministic replay harness.
- `scripts/verify-prepared-target-blobs.py` — networked source-acquisition verification.

Use `--deterministic` for byte-stable replay outputs. Timing data are intentionally separated because wall-clock measurements are volatile.
