"""``src/build_tools/bump_version.py``: one command for the next version.

Every test works on a small git repository in ``tmp_path``; the real
``version.py`` and ``CHANGELOG.md`` are never touched.
"""
from __future__ import annotations

import shutil
import subprocess
from datetime import date
from pathlib import Path

import pytest

from build_tools import bump_version
from build_tools.bump_version import BumpError, bump, changelog_section, release_changelog

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")

CHANGELOG = """# Changelog

All notable changes to this project are documented here.

## [Unreleased]

### Added
- Something new for the user.

## [1.2.0] - 2026-11-28

### Added
- Everything of 1.2.0.

## [1.1.0] - 2026-03-31

### Added
- Everything of 1.1.0.
"""


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=repo, check=True, capture_output=True, text=True,
    ).stdout


def make_repo(tmp_path: Path, changelog: str = CHANGELOG, current: str = "1.2.0") -> Path:
    repo = tmp_path / "repo"
    version_file = repo / bump_version.VERSION_PATH
    version_file.parent.mkdir(parents=True)
    version_file.write_text(f'"""The version."""\n\nAPP_NAME = "Oranovix Guardian"\nAPP_VERSION = "{current}"\n',
                            encoding="utf-8")
    (repo / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "start")
    return repo


def run(repo: Path, *args: str) -> int:
    return bump_version.main([*args, "--root", str(repo), "--date", "2026-12-01"])


def files(repo: Path) -> tuple:
    return ((repo / bump_version.VERSION_PATH).read_text(encoding="utf-8"),
            (repo / "CHANGELOG.md").read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("part, expected", [
    ("patch", "1.2.1"), ("minor", "1.3.0"), ("major", "2.0.0"),
])
def test_bump(part: str, expected: str) -> None:
    assert bump("1.2.0", part) == expected


def test_bump_resets_lower_parts() -> None:
    assert bump("3.4.5", "minor") == "3.5.0"
    assert bump("3.4.5", "major") == "4.0.0"


@pytest.mark.parametrize("bad", ["1.2", "v1.2.0", "1.2.0-rc1", ""])
def test_bump_refuses_a_version_that_is_not_x_y_z(bad: str) -> None:
    with pytest.raises(BumpError):
        bump(bad, "patch")


def test_release_moves_unreleased_under_the_new_version() -> None:
    text = release_changelog(CHANGELOG, "1.3.0", date(2026, 12, 1))
    unreleased = text.index("## [Unreleased]")
    released = text.index("## [1.3.0] - 2026-12-01")
    previous = text.index("## [1.2.0] - 2026-11-28")
    assert unreleased < released < previous
    assert changelog_section(text, "Unreleased").strip() == ""
    assert changelog_section(text, "1.3.0").strip() == "### Added\n- Something new for the user."
    assert changelog_section(text, "1.2.0").strip() == "### Added\n- Everything of 1.2.0."


def test_release_refuses_an_empty_unreleased_section() -> None:
    empty = CHANGELOG.replace("### Added\n- Something new for the user.\n\n", "")
    with pytest.raises(BumpError, match="Unreleased"):
        release_changelog(empty, "1.3.0", date(2026, 12, 1))


def test_release_refuses_headings_without_lines() -> None:
    only_headings = CHANGELOG.replace("- Something new for the user.\n", "")
    with pytest.raises(BumpError, match="Unreleased"):
        release_changelog(only_headings, "1.3.0", date(2026, 12, 1))


def test_release_refuses_a_version_that_already_exists() -> None:
    with pytest.raises(BumpError, match="1.2.0"):
        release_changelog(CHANGELOG, "1.2.0", date(2026, 12, 1))


def test_section_of_a_missing_version_is_an_error() -> None:
    with pytest.raises(BumpError):
        changelog_section(CHANGELOG, "9.9.9")


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("part, expected", [
    ("patch", "1.2.1"), ("minor", "1.3.0"), ("major", "2.0.0"),
])
def test_the_command_bumps_both_files(tmp_path: Path, part: str, expected: str,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    repo = make_repo(tmp_path)
    assert run(repo, part) == 0
    version_text, changelog = files(repo)
    assert f'APP_VERSION = "{expected}"' in version_text
    assert 'APP_NAME = "Oranovix Guardian"' in version_text
    assert f"## [{expected}] - 2026-12-01" in changelog
    assert changelog_section(changelog, "Unreleased").strip() == ""
    out = capsys.readouterr().out
    assert "git commit" in out and "git push" in out
    assert f"git tag v{expected}" in out and f"git push origin v{expected}" in out


def test_the_default_date_is_today(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    assert bump_version.main(["patch", "--root", str(repo)]) == 0
    assert f"## [1.2.1] - {date.today().isoformat()}" in files(repo)[1]


def test_dry_run_changes_nothing(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = make_repo(tmp_path)
    before = files(repo)
    assert run(repo, "minor", "--dry-run") == 0
    assert files(repo) == before
    assert git(repo, "status", "--porcelain") == ""
    out = capsys.readouterr().out
    assert "1.2.0 -> 1.3.0" in out and "dry run" in out.lower()


def test_an_empty_unreleased_section_is_refused(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo = make_repo(tmp_path, CHANGELOG.replace("### Added\n- Something new for the user.\n\n", ""))
    before = files(repo)
    assert run(repo, "patch") == 1
    assert files(repo) == before
    assert "Unreleased" in capsys.readouterr().err


@pytest.mark.parametrize("change", ["modified", "untracked", "staged"])
def test_a_dirty_tree_is_refused(tmp_path: Path, change: str, capsys: pytest.CaptureFixture[str]) -> None:
    repo = make_repo(tmp_path)
    if change == "modified":
        (repo / "CHANGELOG.md").write_text(CHANGELOG + "\n- more\n", encoding="utf-8")
    elif change == "untracked":
        (repo / "notes.txt").write_text("x", encoding="utf-8")
    else:
        (repo / "notes.txt").write_text("x", encoding="utf-8")
        git(repo, "add", "notes.txt")
    before = files(repo)
    assert run(repo, "patch") == 1
    assert files(repo) == before
    assert "uncommitted" in capsys.readouterr().err


def test_the_dirty_check_also_applies_to_a_dry_run(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "notes.txt").write_text("x", encoding="utf-8")
    assert run(repo, "patch", "--dry-run") == 1


def test_a_bad_part_is_a_usage_error(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    with pytest.raises(SystemExit) as exit_info:
        run(repo, "huge")
    assert exit_info.value.code == 2


def test_the_real_repository_is_ready_for_the_script() -> None:
    """The real files have the shapes the script expects (read only)."""
    root = Path(__file__).resolve().parents[2]
    version_text = (root / bump_version.VERSION_PATH).read_text(encoding="utf-8")
    assert bump_version.read_version(version_text)
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    changelog_section(changelog, "Unreleased")
