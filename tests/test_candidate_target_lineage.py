"""Focused tests for the candidate target-lineage audit."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts/audit-candidate-target-lineage.py"


def _load_auditor():
    spec = importlib.util.spec_from_file_location("candidate_target_lineage", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AUDITOR = _load_auditor()


def _sources(function: str) -> dict[str, str]:
    return {
        "pre": f"""
int {function}(int count, char *buf) {{
  int i;
  for (i = 0; i < count; i++) {{
    buf[i] = 0;
  }}
  return count;
}}
""",
        "post": f"""
int {function}(int count, char *buf) {{
  int i;
  if (count > 64) {{
    return -1;
  }}
  for (i = 0; i < count; i++) {{
    buf[i] = 0;
  }}
  return count;
}}
""",
        "ast_pre": f"""
int {function}(int n, char *data) {{
  /* Identifier renames and formatting do not alter the normalized AST. */
  int index;
  for (index=0; index<n; index++) {{ data[index]=0; }}
  return n;
}}
""",
        "divergent": f"""
int {function}(int count, char *buf) {{
  int i;
  for (i = 0; i < count; i++) {{
    buf[i] = 1;
  }}
  return count;
}}
""",
        "absent": "int unrelated(void) { return 0; }\n",
    }


def _write_fixture(repo_root: Path, pixiefail_variant: str) -> tuple[Path, Path]:
    benchmark_root = repo_root / "mock-supply-chain/stage2-downstream-benchmark"
    preparation_root = (
        repo_root
        / "experiments/candidate-discovery/2026-07-downstream-candidates/preparation"
    )
    configurations = {
        "pixiefail": (
            "CVE-2023-45234",
            "PxeBcHandleDhcp6Offer",
            pixiefail_variant,
        ),
        "hashpe": ("CVE-2024-38797", "HashPeImageByType", "pre"),
    }

    for benchmark, (cve, function, variant) in configurations.items():
        sources = _sources(function)
        benchmark_dir = benchmark_root / benchmark
        pre_path = benchmark_dir / "upstream/pre/reference.c"
        post_path = benchmark_dir / "upstream/post/reference.c"
        target_path = benchmark_dir / f"downstream/{benchmark}-candidate/target.c"
        for path, content in (
            (pre_path, sources["pre"]),
            (post_path, sources["post"]),
            (target_path, sources[variant]),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")

        relative_target = target_path.relative_to(repo_root).as_posix()
        preparation = {
            "candidate_id": f"{benchmark}-candidate",
            "cve": cve,
            "function": function,
            "prepared_path": relative_target,
            "source_path": f"Upstream/{benchmark}/target.c",
            "source_sha256": hashlib.sha256(target_path.read_bytes()).hexdigest(),
        }
        preparation_path = (
            preparation_root / benchmark / f"{benchmark}-candidate.preparation.json"
        )
        preparation_path.parent.mkdir(parents=True, exist_ok=True)
        preparation_path.write_text(json.dumps(preparation), encoding="utf-8")

    return benchmark_root, preparation_root


def _pixiefail_record(tmp_path: Path, variant: str):
    benchmark_root, preparation_root = _write_fixture(tmp_path, variant)
    records = AUDITOR.audit_targets(
        repo_root=tmp_path,
        benchmark_root=benchmark_root,
        preparation_root=preparation_root,
        blob_ledger_path=None,
    )
    return next(record for record in records if record["cve"] == "CVE-2023-45234")


@pytest.mark.parametrize(
    ("variant", "expected"),
    [
        ("pre", "exact_pre"),
        ("post", "exact_post"),
        ("ast_pre", "ast_pre_equivalent"),
        ("divergent", "divergent"),
        ("absent", "function_absent"),
    ],
)
def test_relationships(tmp_path, variant, expected):
    record = _pixiefail_record(tmp_path, variant)

    assert record["auto_relationship"] == expected
    assert record["function_found"] is (variant != "absent")
    if variant == "ast_pre":
        assert record["normalized_text_hash"] != record["upstream_pre_text_hash"]
        assert record["normalized_ast_hash"] == record["upstream_pre_ast_hash"]
    if variant == "absent":
        assert record["normalized_text_hash"] is None
        assert record["normalized_ast_hash"] is None


def test_two_runs_are_byte_identical(tmp_path):
    benchmark_root, preparation_root = _write_fixture(tmp_path, "divergent")
    first = tmp_path / "first.json"
    second = tmp_path / "second.json"

    for output in (first, second):
        AUDITOR.write_audit(
            output,
            repo_root=tmp_path,
            benchmark_root=benchmark_root,
            preparation_root=preparation_root,
            blob_ledger_path=None,
        )

    assert first.read_bytes() == second.read_bytes()
    payload = json.loads(first.read_text(encoding="utf-8"))
    assert payload["generated_by"] == "scripts/audit-candidate-target-lineage.py"
    assert payload["records"] == sorted(
        payload["records"], key=lambda record: (record["cve"], record["target_id"])
    )
    assert all(record["target_id"] for record in payload["records"])
