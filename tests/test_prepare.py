from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from tianoshield_propagate.engine import run_manifest
from tianoshield_propagate.prepare import PreparationError, prepare_local_repository


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.fixture
def local_repo(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()
    git(repo, "init")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "Test")
    source = "int check(int n) { return n < 4; }\n"
    (repo / "Pkg").mkdir()
    (repo / "Pkg" / "Target.c").write_text(source)
    git(repo, "add", ".")
    git(repo, "commit", "-m", "fixture")
    return repo, git(repo, "rev-parse", "HEAD"), source


def prepare(tmp_path, local_repo, **overrides):
    repo, ref, source = local_repo
    tmp_path.mkdir(parents=True, exist_ok=True)
    pre = tmp_path / "pre.c"
    post = tmp_path / "post.c"
    pre.write_text(source)
    post.write_text("int check(int n) { return n <= 3; }\n")
    args = dict(repo=repo, ref=ref, function="check", upstream_pre=pre,
                upstream_post=post, output=tmp_path / "prepared",
                target_id="local-target", patch_id="TEST-1")
    args.update(overrides)
    return prepare_local_repository(**args), args["output"]


def test_exact_path_prepares_authentic_locked_manifest(tmp_path, local_repo):
    repo, ref, source = local_repo
    before = git(repo, "status", "--porcelain")
    lock, out = prepare(tmp_path, local_repo, source_path="Pkg/Target.c",
                        repo_url="https://example.invalid/fork.git")
    assert lock["discovery_status"] == "TARGET_FOUND_EXACT_PATH"
    assert lock["requested_ref"] == lock["resolved_ref"] == ref
    assert lock["input_kind"] == "authentic"
    assert lock["source_sha256"] == hashlib.sha256(source.encode()).hexdigest()
    assert git(repo, "status", "--porcelain") == before
    data = yaml.safe_load((out / "manifest.yaml").read_text())
    assert data["vendors"][0]["source_path"] == "Pkg/Target.c"
    report = run_manifest(out / "manifest.yaml")
    assert report.targets[0].verdict == "VULNERABLE"


def test_filename_and_function_fallbacks(tmp_path, local_repo):
    lock, _ = prepare(tmp_path / "a", local_repo, filename="Target.c")
    assert lock["discovery_status"] == "TARGET_FOUND_FILENAME"
    lock, _ = prepare(tmp_path / "b", local_repo)
    assert lock["discovery_status"] == "TARGET_FOUND_FUNCTION"


def test_requires_immutable_full_sha(tmp_path, local_repo):
    with pytest.raises(PreparationError, match="40-character"):
        prepare(tmp_path, local_repo, ref="HEAD")


def test_ambiguous_function_requires_source_path(tmp_path, local_repo):
    repo, _, source = local_repo
    (repo / "Other.c").write_text(source)
    git(repo, "add", ".")
    git(repo, "commit", "-m", "ambiguous")
    local_repo = repo, git(repo, "rev-parse", "HEAD"), source
    with pytest.raises(PreparationError, match="AMBIGUOUS_TARGET"):
        prepare(tmp_path, local_repo)


def test_absence_reports_precise_status(tmp_path, local_repo):
    with pytest.raises(PreparationError, match="FUNCTION_ABSENT_REPOSITORY_SEARCH"):
        prepare(tmp_path, local_repo, function="missing")
    failure = (tmp_path / "prepared" / "preparation-failure.json").read_text()
    assert '"discovery_status": "FUNCTION_ABSENT_REPOSITORY_SEARCH"' in failure
    assert '"strategy": "limited_history_function"' in failure


@pytest.mark.parametrize("target_id", ["../escape", "a/b", ".", "..", "bad id"])
def test_rejects_unsafe_target_id_before_writes(tmp_path, local_repo, target_id):
    with pytest.raises(PreparationError, match="TARGET_ID_INVALID"):
        prepare(tmp_path, local_repo, target_id=target_id)
    assert not (tmp_path / "prepared").exists()


def test_rejects_output_inside_source_repository(tmp_path, local_repo):
    repo, _, _ = local_repo
    with pytest.raises(PreparationError, match="OUTPUT_INVALID"):
        prepare(tmp_path, local_repo, output=repo / "generated")
    assert not (repo / "generated").exists()


def test_rejects_nonempty_output_collision(tmp_path, local_repo):
    output = tmp_path / "prepared"
    output.mkdir()
    marker = output / "keep.txt"
    marker.write_text("owned by caller")
    with pytest.raises(PreparationError, match="OUTPUT_COLLISION"):
        prepare(tmp_path, local_repo)
    assert marker.read_text() == "owned by caller"


def test_validates_upstream_inputs_before_writes(tmp_path, local_repo):
    missing = tmp_path / "missing.c"
    with pytest.raises(PreparationError, match="INPUT_INVALID"):
        prepare(tmp_path, local_repo, upstream_pre=missing)
    assert not (tmp_path / "prepared").exists()


def test_rejects_non_c_exact_target(tmp_path, local_repo):
    repo, _, source = local_repo
    (repo / "notes.txt").write_text(source)
    git(repo, "add", ".")
    git(repo, "commit", "-m", "non-c")
    local_repo = repo, git(repo, "rev-parse", "HEAD"), source
    with pytest.raises(PreparationError, match="TARGET_INVALID"):
        prepare(tmp_path, local_repo, source_path="notes.txt")


def test_rejects_symlink_c_target(tmp_path, local_repo):
    repo, _, source = local_repo
    (repo / "Link.c").symlink_to("Pkg/Target.c")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "symlink")
    local_repo = repo, git(repo, "rev-parse", "HEAD"), source
    with pytest.raises(PreparationError, match="regular Git blob"):
        prepare(tmp_path, local_repo, source_path="Link.c")


def test_explicit_source_path_miss_fails_without_fallback(tmp_path, local_repo):
    # An explicit --source-path is a precise operator claim; a miss must be a
    # hard failure, never a silent fallback to filename/function search.
    with pytest.raises(PreparationError, match="SOURCE_PATH_NOT_FOUND"):
        prepare(tmp_path, local_repo, source_path="Wrong/Path.c")
    failure = json.loads(
        (tmp_path / "prepared" / "preparation-failure.json").read_text())
    assert failure["discovery_status"] == "SOURCE_PATH_NOT_FOUND"
    assert [a["strategy"] for a in failure["search_attempts"]] == ["exact_path"]


def test_dash_prefixed_function_is_literal_not_git_option(tmp_path, local_repo):
    # "-v" as a positional git-grep argument would invert the match and select
    # arbitrary files; passed behind -e it is a literal pattern with no hits.
    with pytest.raises(PreparationError,
                       match="FUNCTION_ABSENT_REPOSITORY_SEARCH"):
        prepare(tmp_path, local_repo, function="-v")


def test_dash_prefixed_function_matches_literally(tmp_path, local_repo):
    repo, _, source = local_repo
    (repo / "Dash.c").write_text("int dash(void) { /* -marker- */ return 0; }\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "dash literal")
    local_repo = repo, git(repo, "rev-parse", "HEAD"), source
    lock, _ = prepare(tmp_path, local_repo, function="-marker-")
    assert lock["discovery_status"] == "TARGET_FOUND_FUNCTION"
    assert lock["source_path"] == "Dash.c"


def test_git_grep_error_is_not_reported_as_absence(tmp_path, local_repo,
                                                   monkeypatch):
    # git grep exit >= 2 is a search *error*; it must surface as SEARCH_ERROR,
    # not be swallowed into a FUNCTION_ABSENT_REPOSITORY_SEARCH record.
    import tianoshield_propagate.prepare as prep
    real_run = subprocess.run

    def fake_run(cmd, **kwargs):
        if "grep" in cmd:
            return subprocess.CompletedProcess(
                cmd, 128, stdout="", stderr="fatal: simulated object failure")
        return real_run(cmd, **kwargs)

    monkeypatch.setattr(prep.subprocess, "run", fake_run)
    with pytest.raises(PreparationError, match="SEARCH_ERROR"):
        prepare(tmp_path, local_repo, function="missing")
    assert not (tmp_path / "prepared" / "preparation-failure.json").exists()


def test_handles_paths_git_would_quote(tmp_path, local_repo):
    # Non-ASCII paths are C-quoted by default in line-based git output; the
    # NUL-terminated listing/search must still match and extract them.
    repo, _, source = local_repo
    (repo / "Sp\u00e4th.c").write_text("int quoted(void) { return 1; }\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", "quoted path")
    local_repo = repo, git(repo, "rev-parse", "HEAD"), source
    lock, out = prepare(tmp_path / "a", local_repo,
                        source_path="Sp\u00e4th.c", function="quoted")
    assert lock["discovery_status"] == "TARGET_FOUND_EXACT_PATH"
    extracted = out / "downstream" / "local-target" / "Sp\u00e4th.c"
    assert extracted.read_text() == "int quoted(void) { return 1; }\n"
    lock2, _ = prepare(tmp_path / "b", local_repo, function="quoted")
    assert lock2["discovery_status"] == "TARGET_FOUND_FUNCTION"
    assert lock2["source_path"] == "Sp\u00e4th.c"
