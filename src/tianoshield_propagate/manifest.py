"""ManifestReader: YAML manifest -> typed model, with early validation.

Two upstream dialects are accepted (see docs/MANIFEST_SCHEMA.md):

  upstream:                 # direct file paths (Stage 1.5 / Stage 2 manifests)
    pre: upstream/pre/X.c
    post: upstream/post/X.c

  upstream_ref: ../other/upstream   # directory containing pre/ and post/ with
                                    # one prepared .c file each (Stage 1 manifests)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import yaml

from tianoshield_propagate.models import VERDICTS, PatchInfo, PropagateError


class ManifestError(PropagateError):
    """Invalid or unreadable manifest (CLI exit code 2)."""


@dataclass
class TargetSpec:
    """One downstream target as declared in the manifest."""
    id: str
    path: str  # directory relative to the manifest
    repo: Optional[str] = None
    ref: Optional[str] = None
    source_path: Optional[str] = None  # repo-relative path of the original file
    original_source_url: Optional[str] = None
    semantic_case: Optional[str] = None
    expected_verdict: Optional[str] = None
    recommended_human_action: Optional[str] = None


@dataclass
class Manifest:
    schema_version: str
    patch: PatchInfo
    upstream_pre: Path   # resolved path to the prepared pre-patch C file
    upstream_post: Path  # resolved path to the prepared post-patch C file
    targets: list[TargetSpec] = field(default_factory=list)
    path: Path = Path(".")  # the manifest file itself


def _pick_prepared_c(directory: Path, what: str, manifest_path: Path) -> Path:
    candidates = sorted(p for p in directory.glob("*.c") if not p.name.startswith("preprocessed_"))
    if not candidates:
        raise ManifestError(
            f"{manifest_path}: no prepared .c file (excluding preprocessed_*) for {what} under {directory}"
        )
    return candidates[0]


def _require(data: dict, key: str, what: str, manifest_path: Path):
    if key not in data or data[key] in (None, ""):
        raise ManifestError(f"{manifest_path}: {what} is missing required field `{key}`")
    return data[key]


def read_manifest(manifest_path: Path) -> Manifest:
    manifest_path = Path(manifest_path)
    if not manifest_path.is_file():
        raise ManifestError(f"manifest not found: {manifest_path}")
    try:
        data = yaml.safe_load(manifest_path.read_text())
    except yaml.YAMLError as e:
        raise ManifestError(f"{manifest_path}: invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ManifestError(f"{manifest_path}: manifest must be a YAML mapping")

    root = manifest_path.parent

    patch_data = data.get("patch")
    if not isinstance(patch_data, dict):
        raise ManifestError(f"{manifest_path}: missing required `patch` mapping")
    advisory_ids = patch_data.get("advisory_ids") or []
    if not isinstance(advisory_ids, list):
        raise ManifestError(f"{manifest_path}: `patch.advisory_ids` must be a list")
    patch = PatchInfo(
        id=str(_require(patch_data, "id", "`patch`", manifest_path)),
        function=str(_require(patch_data, "function", "`patch`", manifest_path)),
        title=patch_data.get("title"),
        file=patch_data.get("file"),
        advisory_ids=[str(a) for a in advisory_ids],
        upstream_pre_commit=patch_data.get("upstream_pre_commit"),
        upstream_post_commit=patch_data.get("upstream_post_commit"),
        upstream_pr=patch_data.get("upstream_pr"),
    )

    upstream_ref = data.get("upstream_ref")
    upstream = data.get("upstream")
    if upstream_ref:
        u_root = (root / upstream_ref).resolve()
        pre = _pick_prepared_c(u_root / "pre", "upstream pre", manifest_path)
        post = _pick_prepared_c(u_root / "post", "upstream post", manifest_path)
    elif isinstance(upstream, dict):
        pre = (root / _require(upstream, "pre", "`upstream`", manifest_path)).resolve()
        post = (root / _require(upstream, "post", "`upstream`", manifest_path)).resolve()
        for label, p in (("upstream.pre", pre), ("upstream.post", post)):
            if not p.is_file():
                raise ManifestError(f"{manifest_path}: `{label}` file not found: {p}")
    else:
        raise ManifestError(
            f"{manifest_path}: manifest needs either `upstream: {{pre, post}}` or `upstream_ref`"
        )

    vendors = data.get("vendors")
    if not isinstance(vendors, list) or not vendors:
        raise ManifestError(f"{manifest_path}: `vendors` must be a non-empty list")
    targets: list[TargetSpec] = []
    for i, v in enumerate(vendors):
        if not isinstance(v, dict):
            raise ManifestError(f"{manifest_path}: vendors[{i}] must be a mapping")
        what = f"vendors[{i}]"
        expected = v.get("expected_verdict")
        if expected is not None and expected not in VERDICTS:
            raise ManifestError(
                f"{manifest_path}: {what} has invalid expected_verdict `{expected}` "
                f"(must be one of {', '.join(VERDICTS)})"
            )
        targets.append(TargetSpec(
            id=str(_require(v, "id", what, manifest_path)),
            path=str(_require(v, "path", what, manifest_path)),
            repo=v.get("repo"),
            ref=v.get("ref"),
            source_path=v.get("source_path") or patch.file,
            original_source_url=v.get("original_source_url"),
            semantic_case=v.get("semantic_case"),
            expected_verdict=expected,
            recommended_human_action=v.get("recommended_human_action"),
        ))

    return Manifest(
        schema_version=str(data.get("schema_version", "0.1")),
        patch=patch,
        upstream_pre=pre,
        upstream_post=post,
        targets=targets,
        path=manifest_path,
    )
