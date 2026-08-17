"""Package-content and archive-privacy gates for the built wheel and sdist.

The published artifacts must contain only the installable package plus
package metadata. Everything else in this repository (experiments, generated
rerun evidence, mock supply-chain fixtures, tests, legacy Java/Joern trees,
internal notes) is research material and must never be packaged. Every
archive member is also scanned for private local paths and secret patterns.
"""

from __future__ import annotations

import re
import subprocess
import tarfile
import zipfile
from pathlib import Path

import pytest

from conftest import REPO_ROOT


# Trees that exist in the repository but must never appear in an archive.
FORBIDDEN_TREES = (
    "experiments/",
    "mock-supply-chain/",
    "tests/",
    "docs/",
    "joern/",
    "examples/",
    "test_files/",
    "test_outputs/",
    "reports/",
    "stats/",
    "schema/",
    "scripts/",
    ".venv/",
    "__pycache__/",
    ".pytest_cache/",
    "build/",
    "dist/",
)

# Private-path and secret patterns that must not appear in any packaged text.
PRIVACY_PATTERNS = {
    "macos-user-home": re.compile(r"/Users/"),
    "linux-user-home": re.compile(r"/home/[A-Za-z]"),
    "private-tmp": re.compile(r"/private/tmp"),
    "scratch-tmp": re.compile(r"/tmp/claude"),
    "macos-var-folders": re.compile(r"/var/folders"),
    "notes-vault": re.compile(r"Obsidian"),
    "local-clone-tree": re.compile(r"Repos/[A-Za-z]"),
    "local-discovery-clone": re.compile(r"external-forks/"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}"),
    "github-fine-grained-token": re.compile(r"github_pat_[A-Za-z0-9_]{16,}"),
    "aws-access-key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "slack-token": re.compile(r"\bxox[baprs]-"),
    "private-key-block": re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    "authorization-header": re.compile(r"Authorization: (Bearer|token) \S"),
}

REQUIRED_PACKAGE_MODULES = (
    "__init__.py",
    "analyzers/text.py",
    "analyzers/treesitter.py",
    "classifier.py",
    "cli.py",
    "engine.py",
    "manifest.py",
    "models.py",
    "prepare.py",
    "render/advisory.py",
    "render/markdown.py",
    "render/table.py",
    "report.py",
    "resolver.py",
)


@pytest.fixture(scope="module")
def built_dist(tmp_path_factory) -> Path:
    out_dir = tmp_path_factory.mktemp("dist")
    subprocess.run(
        ["uv", "build", "--out-dir", str(out_dir)],
        cwd=REPO_ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return out_dir


@pytest.fixture(scope="module")
def wheel_path(built_dist: Path) -> Path:
    (path,) = built_dist.glob("*.whl")
    return path


@pytest.fixture(scope="module")
def sdist_path(built_dist: Path) -> Path:
    (path,) = built_dist.glob("*.tar.gz")
    return path


def _wheel_members(wheel: Path) -> dict[str, bytes]:
    with zipfile.ZipFile(wheel) as archive:
        return {
            info.filename: archive.read(info.filename)
            for info in archive.infolist()
            if not info.is_dir()
        }


def _sdist_members(sdist: Path) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    with tarfile.open(sdist) as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            handle = archive.extractfile(member)
            assert handle is not None
            # Strip the versioned "<name>-<version>/" root directory.
            relative = member.name.split("/", 1)[1]
            members[relative] = handle.read()
    return members


def test_wheel_contains_only_package_and_metadata(wheel_path: Path):
    members = _wheel_members(wheel_path)
    unexpected = [
        name
        for name in members
        if not name.startswith("tianoshield_propagate/")
        and ".dist-info/" not in name
    ]
    assert unexpected == []
    for module in REQUIRED_PACKAGE_MODULES:
        assert f"tianoshield_propagate/{module}" in members


def test_wheel_declares_both_console_scripts(wheel_path: Path):
    members = _wheel_members(wheel_path)
    (entry_points,) = [
        body.decode("utf-8")
        for name, body in members.items()
        if name.endswith(".dist-info/entry_points.txt")
    ]
    assert "tianoshield-propagate = tianoshield_propagate.cli:main" in entry_points
    assert "tianoshield-prepare-local = tianoshield_propagate.prepare:main" in entry_points


def test_sdist_contains_only_package_and_metadata(sdist_path: Path):
    members = _sdist_members(sdist_path)
    # Hatchling ships .gitignore so wheel builds from the sdist respect the
    # same exclusions and includes the project LICENSE as distribution metadata;
    # both are covered by the privacy scan like every member.
    allowed_top_level = {"pyproject.toml", "PKG-INFO", ".gitignore", "LICENSE"}
    unexpected = [
        name
        for name in members
        if name not in allowed_top_level
        and not name.startswith("src/tianoshield_propagate/")
    ]
    assert unexpected == []
    for module in REQUIRED_PACKAGE_MODULES:
        assert f"src/tianoshield_propagate/{module}" in members
    assert "pyproject.toml" in members
    assert "PKG-INFO" in members


@pytest.mark.parametrize("archive", ["wheel", "sdist"])
def test_archives_exclude_research_trees_and_caches(
    archive: str, wheel_path: Path, sdist_path: Path
):
    if archive == "wheel":
        members = _wheel_members(wheel_path)
    else:
        members = _sdist_members(sdist_path)
    hits = [
        (name, tree)
        for name in members
        for tree in FORBIDDEN_TREES
        if f"/{tree}" in f"/{name}" or name.endswith(".pyc")
    ]
    assert hits == []


@pytest.mark.parametrize("archive", ["wheel", "sdist"])
def test_archive_members_contain_no_private_paths_or_secrets(
    archive: str, wheel_path: Path, sdist_path: Path
):
    if archive == "wheel":
        members = _wheel_members(wheel_path)
    else:
        members = _sdist_members(sdist_path)
    hits = []
    for name, body in sorted(members.items()):
        try:
            text = body.decode("utf-8")
        except UnicodeDecodeError:
            text = body.decode("latin-1")
        for pattern_name, pattern in PRIVACY_PATTERNS.items():
            match = pattern.search(text)
            if match:
                hits.append((name, pattern_name, match.group(0)))
    assert hits == []


def _wheel_metadata_version(wheel_path: Path) -> str:
    members = _wheel_members(wheel_path)
    (metadata,) = [
        body.decode("utf-8")
        for name, body in members.items()
        if name.endswith(".dist-info/METADATA")
    ]
    (version_line,) = [
        line for line in metadata.splitlines() if line.startswith("Version: ")
    ]
    return version_line.removeprefix("Version: ").strip()


def test_wheel_installs_and_canonical_cli_runs(wheel_path: Path, tmp_path: Path):
    """Install the built wheel into a fresh environment, run the CLI, and
    verify the installed CLI reports exactly the wheel metadata version."""
    venv_dir = tmp_path / "wheel-venv"
    subprocess.run(
        ["uv", "venv", str(venv_dir)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(
        ["uv", "pip", "install", "--python", str(venv_dir / "bin" / "python"),
         str(wheel_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    result = subprocess.run(
        [str(venv_dir / "bin" / "tianoshield-propagate"), "--help"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "tianoshield-propagate" in result.stdout

    reported = subprocess.run(
        [str(venv_dir / "bin" / "tianoshield-propagate"), "--version"],
        check=True,
        capture_output=True,
        text=True,
    )
    metadata_version = _wheel_metadata_version(wheel_path)
    assert reported.stdout.strip() == f"tianoshield-propagate {metadata_version}"
