"""TianoShield patch-propagation engine.

Advisory-only analyzer that classifies prepared downstream C targets relative
to an upstream pre/post patch pair. Canonical library entry point:

    from tianoshield_propagate.engine import run_manifest
"""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("tianoshield-propagate")
except PackageNotFoundError:  # running from a source tree without install
    __version__ = "0+unknown"
