#!/usr/bin/env -S uv run --quiet
"""Back-compat CLI shim for the packaged engine.

Canonical library API: tianoshield_propagate.engine (do not import from here).
Old invocation shapes keep working:

    uv run propagate.py mock-supply-chain/.../manifest.yaml --no-color
"""

import sys

from tianoshield_propagate.cli import main

if __name__ == "__main__":
    sys.exit(main())
