"""Upstream prepared-input validation: a manifest whose upstream pre/post
file does not contain patch.function is an input error (PropagateError /
CLI exit 2), never a target verdict."""

from __future__ import annotations

import pytest

from tianoshield_propagate.cli import main
from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.models import PropagateError

GOOD = "int target_fn(int a) { if (a > 0) { return a; } return 0; }\n"
PATCHED = "int target_fn(int a) { if (a > 0 && a < 10) { return a; } return 0; }\n"
WRONG = "int other_fn(int a) { return a; }\n"


def _case(tmp_path, pre_src, post_src):
    (tmp_path / "upstream").mkdir()
    (tmp_path / "upstream/pre.c").write_text(pre_src)
    (tmp_path / "upstream/post.c").write_text(post_src)
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor/target.c").write_text(GOOD)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(
        "patch: {id: input-validation-case, function: target_fn}\n"
        "upstream: {pre: upstream/pre.c, post: upstream/post.c}\n"
        "vendors: [{id: v1, path: vendor}]\n"
    )
    return manifest


def test_valid_upstream_inputs_run_fine(tmp_path):
    report = run_manifest(_case(tmp_path, GOOD, PATCHED))
    assert report.targets[0].verdict == "VULNERABLE"


def test_pre_missing_function_raises(tmp_path):
    manifest = _case(tmp_path, WRONG, PATCHED)
    with pytest.raises(PropagateError, match=r"upstream pre .*target_fn") as exc:
        run_manifest(manifest)
    assert "post" not in str(exc.value).split("upstream", 2)[1].split("input")[0]


def test_post_missing_function_raises(tmp_path):
    manifest = _case(tmp_path, GOOD, WRONG)
    with pytest.raises(PropagateError, match=r"upstream post .*target_fn"):
        run_manifest(manifest)


def test_both_missing_reports_both(tmp_path):
    manifest = _case(tmp_path, WRONG, WRONG)
    with pytest.raises(PropagateError) as exc:
        run_manifest(manifest)
    msg = str(exc.value)
    assert "upstream pre" in msg and "upstream post" in msg
    assert "target_fn" in msg


def test_cli_exits_two_for_malformed_upstream(tmp_path, capsys):
    manifest = _case(tmp_path, WRONG, PATCHED)
    assert main(["run", str(manifest), "--no-color"]) == 2
    err = capsys.readouterr().err
    assert "error:" in err and "target_fn" in err and "upstream pre" in err
