"""Target resolution: manifest target specs -> prepared local files.

v0.1/v0.2 are prepared-file based: the resolver never clones or fetches.
A future fetch layer (tianoshield-prepare-target) stays separate from the
analyzer runtime.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from tianoshield_propagate.manifest import Manifest, ManifestError, TargetSpec


@dataclass
class ResolvedTarget:
    spec: TargetSpec
    file: Path  # the prepared C source file to analyze


def resolve_prepared_targets(manifest: Manifest) -> list[ResolvedTarget]:
    root = manifest.path.parent
    resolved: list[ResolvedTarget] = []
    for spec in manifest.targets:
        vdir = (root / spec.path).resolve()
        c_files = sorted(p for p in vdir.glob("*.c") if not p.name.startswith("preprocessed_"))
        if not c_files:
            raise ManifestError(
                f"{manifest.path}: no prepared .c file (excluding preprocessed_*) "
                f"under target `{spec.id}` at {vdir}"
            )
        resolved.append(ResolvedTarget(spec=spec, file=c_files[0]))
    return resolved
