"""Bump the version: ``core/version.py`` and ``CHANGELOG.md`` in one step.

    python src/build_tools/bump_version.py patch            # 1.2.0 -> 1.2.1
    python src/build_tools/bump_version.py minor            # 1.2.0 -> 1.3.0
    python src/build_tools/bump_version.py major --dry-run  # shows 1.2.0 -> 2.0.0, changes nothing

It moves the ``## [Unreleased]`` section of CHANGELOG.md under a new
``## [x.y.z] - YYYY-MM-DD`` heading and leaves an empty Unreleased
section on top. It refuses to run when the Unreleased section is empty or
when the working tree has uncommitted changes, so the bump is a commit of
its own. See CONTRIBUTING.md, "Versioning and releases".
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from datetime import date
from pathlib import Path
from typing import List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[2]
VERSION_PATH = Path("src") / "oranovix_guardian" / "core" / "version.py"
CHANGELOG_PATH = Path("CHANGELOG.md")
PARTS = ("major", "minor", "patch")
UNRELEASED = "Unreleased"

_VERSION_LINE = re.compile(r'^APP_VERSION = "(?P<version>[^"]*)"$', re.M)
_SEMVER = re.compile(r"(\d+)\.(\d+)\.(\d+)")
_HEADING = re.compile(r"^## \[(?P<name>[^\]]+)\][^\n]*$", re.M)


class BumpError(Exception):
    """Why the bump cannot be done; nothing was changed."""


# ---------------------------------------------------------------------------
# Pure functions
# ---------------------------------------------------------------------------

def bump(version: str, part: str) -> str:
    match = _SEMVER.fullmatch(version)
    if match is None:
        raise BumpError(f"APP_VERSION must be x.y.z, not {version!r}")
    major, minor, patch = (int(n) for n in match.groups())
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    if part == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise BumpError(f"unknown part {part!r}, use one of {', '.join(PARTS)}")


def read_version(version_text: str) -> str:
    match = _VERSION_LINE.search(version_text)
    if match is None:
        raise BumpError(f'{VERSION_PATH.as_posix()} has no line APP_VERSION = "x.y.z"')
    return match.group("version")


def write_version(version_text: str, version: str) -> str:
    read_version(version_text)
    return _VERSION_LINE.sub(f'APP_VERSION = "{version}"', version_text, count=1)


def _section_span(text: str, name: str) -> Tuple[int, int, int]:
    """(heading start, body start, body end) of the section *name*."""
    headings = list(_HEADING.finditer(text))
    for index, heading in enumerate(headings):
        if heading.group("name") == name:
            end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
            return heading.start(), heading.end(), end
    raise BumpError(f"CHANGELOG.md has no section ## [{name}]")


def changelog_section(text: str, name: str) -> str:
    """The body of ``## [name]``, without its heading."""
    text = text.replace("\r\n", "\n")
    _, start, end = _section_span(text, name)
    return text[start:end].strip("\n") + "\n" if text[start:end].strip() else ""


def release_changelog(text: str, version: str, day: date) -> str:
    """*text* with the Unreleased entries moved under ``## [version] - day``."""
    text = text.replace("\r\n", "\n")
    if any(heading.group("name") == version for heading in _HEADING.finditer(text)):
        raise BumpError(f"CHANGELOG.md already has a section for {version}")
    head, start, end = _section_span(text, UNRELEASED)
    body = text[start:end].strip("\n")
    if not re.search(r"^\s*[-*] \S", body, re.M):
        raise BumpError("The Unreleased section of CHANGELOG.md is empty: add a line for what this release changes")
    released = f"## [{UNRELEASED}]\n\n## [{version}] - {day.isoformat()}\n\n{body}\n\n"
    return text[:head] + released + text[end:].lstrip("\n")


# ---------------------------------------------------------------------------
# Files and git
# ---------------------------------------------------------------------------

def _read(path: Path) -> Tuple[str, str]:
    raw = path.read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in raw else "\n"
    return raw.replace("\r\n", "\n"), newline


def _write(path: Path, text: str, newline: str) -> None:
    path.write_bytes(text.replace("\n", newline).encode("utf-8"))


def uncommitted_changes(root: Path) -> List[str]:
    try:
        result = subprocess.run(["git", "status", "--porcelain"], cwd=root, capture_output=True, text=True)
    except OSError as error:
        raise BumpError(f"git is needed to check the working tree: {error}") from error
    if result.returncode != 0:
        raise BumpError(f"git status failed: {result.stderr.strip()}")
    return [line for line in result.stdout.splitlines() if line.strip()]


def next_steps(version: str) -> str:
    return "\n".join([
        "Next steps:",
        f"  git add {VERSION_PATH.as_posix()} {CHANGELOG_PATH.as_posix()}",
        f'  git commit -m "Version {version}"',
        "  git push",
        "After the pull request is merged:",
        f"  git checkout main && git pull && git tag v{version} && git push origin v{version}",
        "The release workflow then builds the installer and creates the GitHub Release.",
    ])


# ---------------------------------------------------------------------------
# Command
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Bump the version in core/version.py and CHANGELOG.md.")
    parser.add_argument("part", choices=PARTS)
    parser.add_argument("--dry-run", action="store_true", help="show what would change, change nothing")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    parser.add_argument("--date", type=date.fromisoformat, default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    root: Path = args.root
    day: date = args.date or date.today()

    try:
        dirty = uncommitted_changes(root)
        if dirty:
            raise BumpError("The working tree has uncommitted changes; commit or stash them first:\n  "
                            + "\n  ".join(dirty))
        version_text, version_newline = _read(root / VERSION_PATH)
        changelog_text, changelog_newline = _read(root / CHANGELOG_PATH)
        current = read_version(version_text)
        new = bump(current, args.part)
        new_version_text = write_version(version_text, new)
        new_changelog = release_changelog(changelog_text, new, day)
    except (BumpError, OSError) as error:
        print(f"bump_version: {error}", file=sys.stderr)
        return 1

    if args.dry_run:
        print(f"Dry run: {current} -> {new} ({args.part}), CHANGELOG.md section {new} - {day.isoformat()}.")
        print("Nothing was changed.")
        print(next_steps(new))
        return 0

    _write(root / VERSION_PATH, new_version_text, version_newline)
    _write(root / CHANGELOG_PATH, new_changelog, changelog_newline)
    print(f"Version {current} -> {new}. CHANGELOG.md: ## [{new}] - {day.isoformat()}.")
    print(next_steps(new))
    return 0


if __name__ == "__main__":
    sys.exit(main())
