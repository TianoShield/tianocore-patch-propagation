"""Both CLI invocation shapes must work and behave identically.

Prior notes and evidence packets use the bare-manifest shape
(`propagate.py manifest.yaml ...`); the canonical shape uses the `run`
subcommand. cli.main() accepts both.
"""

from __future__ import annotations

from conftest import MANIFESTS

from tianoshield_propagate.cli import main

KRAXEL = str(MANIFESTS["stage2-kraxel"])


def test_bare_manifest_shape(capsys):
    assert main([KRAXEL, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "kraxel-pre" in out


def test_run_subcommand_shape(capsys):
    assert main(["run", KRAXEL, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "kraxel-pre" in out


def test_both_shapes_identical_output(capsys):
    main([KRAXEL, "--no-color", "--json"])
    bare = capsys.readouterr().out
    main(["run", KRAXEL, "--no-color", "--json"])
    sub = capsys.readouterr().out
    # run_id/generated_at differ per run; compare everything else line-by-line.
    skip = ("run_id", "generated_at")
    bare_lines = [l for l in bare.splitlines() if not any(k in l for k in skip)]
    sub_lines = [l for l in sub.splitlines() if not any(k in l for k in skip)]
    assert bare_lines == sub_lines
