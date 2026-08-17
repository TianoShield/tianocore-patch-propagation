"""Shared fixtures and helpers for the patch-propagation test suite."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MSC = REPO_ROOT / "mock-supply-chain"

MANIFESTS = {
    "stage1-synth": MSC / "stage1-synthesized/manifest.yaml",
    "stage1-pixiefail": MSC / "stage1-pixiefail-synth/manifest.yaml",
    "stage15-hashpe": MSC / "stage1.5-edk2-backport/manifest.yaml",
    "stage15-pixiefail": MSC / "stage1.5-pixiefail/manifest.yaml",
    "stage2-kraxel": MSC / "stage2-real-candidates/pxe/manifest.yaml",
    "stage2-hashpe": MSC / "stage2-real-candidates/hashpe/manifest.yaml",
    "stage2-forks-hashpe": MSC / "stage2-external-forks/manifest-hashpe.yaml",
    "stage2-forks-pixiefail": MSC / "stage2-external-forks-pixiefail/manifest-pixiefail.yaml",
}


def assert_no_private_paths(text: str) -> None:
    """Public-safe outputs must never leak local absolute paths."""
    assert "/Users/" not in text
    assert str(REPO_ROOT) not in text
