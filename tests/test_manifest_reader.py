"""ManifestReader: both dialects, metadata pass-through, validation errors."""

from __future__ import annotations

import pytest

from conftest import MANIFESTS

from tianoshield_propagate.manifest import ManifestError, read_manifest


def test_reads_stage2_manifest_with_full_metadata():
    m = read_manifest(MANIFESTS["stage2-kraxel"])
    assert m.patch.id == "CVE-2023-45234-stage2-kraxel-edk2"
    assert m.patch.function == "PxeBcHandleDhcp6Offer"
    assert m.patch.advisory_ids == ["CVE-2023-45234"]
    assert m.patch.upstream_pr.endswith("/pull/5352")
    assert m.upstream_pre.is_file() and m.upstream_post.is_file()
    by_id = {t.id: t for t in m.targets}
    pre = by_id["kraxel-pre"]
    assert pre.repo == "https://github.com/kraxel/edk2"
    assert pre.ref == "7c0ad2c33810ead45b7919f8f8d0e282dae52e71"
    assert pre.source_path == "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c"
    assert pre.expected_verdict == "VULNERABLE"
    assert by_id["kraxel-post"].expected_verdict == "ALREADY_PATCHED"


def test_reads_upstream_ref_dialect():
    m = read_manifest(MANIFESTS["stage1-synth"])
    assert m.upstream_pre.is_file() and m.upstream_post.is_file()
    assert "stage1.5-edk2-backport" in str(m.upstream_pre)
    assert len(m.targets) == 3


def test_source_path_falls_back_to_patch_file():
    m = read_manifest(MANIFESTS["stage15-pixiefail"])
    assert all(t.source_path == "NetworkPkg/UefiPxeBcDxe/PxeBcDhcp6.c" for t in m.targets)


def test_missing_manifest():
    with pytest.raises(ManifestError, match="not found"):
        read_manifest(MANIFESTS["stage2-kraxel"].parent / "nope.yaml")


def _write(tmp_path, text):
    p = tmp_path / "manifest.yaml"
    p.write_text(text)
    return p


def test_invalid_yaml(tmp_path):
    with pytest.raises(ManifestError, match="invalid YAML"):
        read_manifest(_write(tmp_path, "patch: [unclosed"))


def test_missing_patch_block(tmp_path):
    with pytest.raises(ManifestError, match="`patch`"):
        read_manifest(_write(tmp_path, "vendors: [{id: a, path: b}]"))


def test_missing_upstream(tmp_path):
    with pytest.raises(ManifestError, match="upstream"):
        read_manifest(_write(
            tmp_path,
            "patch: {id: x, function: f}\nvendors: [{id: a, path: b}]",
        ))


def test_missing_vendors(tmp_path):
    (tmp_path / "u").mkdir()
    (tmp_path / "u/pre.c").write_text("int f(void) { return 1; }")
    with pytest.raises(ManifestError, match="vendors"):
        read_manifest(_write(
            tmp_path,
            "patch: {id: x, function: f}\nupstream: {pre: u/pre.c, post: u/pre.c}\n",
        ))


def test_invalid_expected_verdict(tmp_path):
    (tmp_path / "u").mkdir()
    (tmp_path / "u/pre.c").write_text("int f(void) { return 1; }")
    with pytest.raises(ManifestError, match="invalid expected_verdict"):
        read_manifest(_write(
            tmp_path,
            "patch: {id: x, function: f}\n"
            "upstream: {pre: u/pre.c, post: u/pre.c}\n"
            "vendors: [{id: a, path: b, expected_verdict: PATCHED}]\n",
        ))


def test_missing_upstream_file(tmp_path):
    with pytest.raises(ManifestError, match="file not found"):
        read_manifest(_write(
            tmp_path,
            "patch: {id: x, function: f}\n"
            "upstream: {pre: u/pre.c, post: u/post.c}\n"
            "vendors: [{id: a, path: b}]\n",
        ))
