#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

OUT_DIR="mock-supply-chain/results"
mkdir -p "$OUT_DIR"

test_files/run_smoke_test.sh \
  mock-supply-chain/upstream/vulnerable/vendor_buffer.c \
  mock-supply-chain/upstream/patched/vendor_buffer.c \
  "$OUT_DIR/upstream-patch.json" \
  "$OUT_DIR/upstream-patch.log"

test_files/run_smoke_test.sh \
  mock-supply-chain/downstream/current/oem_buffer.c \
  mock-supply-chain/downstream/candidate-patched/oem_buffer.c \
  "$OUT_DIR/downstream-candidate.json" \
  "$OUT_DIR/downstream-candidate.log"

python3 - <<'PY'
import json
from pathlib import Path
for path in [Path('mock-supply-chain/results/upstream-patch.json'), Path('mock-supply-chain/results/downstream-candidate.json')]:
    data = json.loads(path.read_text())
    print(f"{path}:")
    for item in data:
        print(f"  function={item.get('function')} security={item.get('security')} heuristics={item.get('heuristics', {})}")
PY
