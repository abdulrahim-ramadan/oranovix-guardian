"""Release check: the pushed tag must be ``v`` + ``APP_VERSION``.

Called by ``.github/workflows/release.yml`` before anything is built.
With ``--notes`` it also writes the CHANGELOG.md section of that version,
the body of the GitHub Release; a version without a section fails too.

    python src/build_tools/check_release_tag.py vX.Y.Z --notes release_notes.md
    python src/build_tools/check_release_tag.py            # tag from GITHUB_REF_NAME
"""
from __future__ import annotations

import argparse
import os
import runpy
import sys
from pathlib import Path
from typing import List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
from bump_version import CHANGELOG_PATH, ROOT, VERSION_PATH, BumpError, changelog_section  # noqa: E402


def app_version(root: Path) -> str:
    return str(runpy.run_path(str(root / VERSION_PATH))["APP_VERSION"])


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Check a release tag against APP_VERSION.")
    parser.add_argument("tag", nargs="?", default=None, help="the tag, e.g. vX.Y.Z (default: GITHUB_REF_NAME)")
    parser.add_argument("--notes", type=Path, default=None, help="write the CHANGELOG section here")
    parser.add_argument("--root", type=Path, default=ROOT, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    tag = args.tag if args.tag is not None else os.environ.get("GITHUB_REF_NAME", "")
    version = app_version(args.root)
    if tag != f"v{version}":
        print(f"check_release_tag: tag {tag!r} does not match APP_VERSION {version} "
              f"(expected v{version}). Bump with bump_version.py, or tag the right commit.", file=sys.stderr)
        return 1

    try:
        notes = changelog_section((args.root / CHANGELOG_PATH).read_text(encoding="utf-8"), version)
    except (BumpError, OSError) as error:
        print(f"check_release_tag: CHANGELOG.md: {error}", file=sys.stderr)
        return 1
    if not notes.strip():
        print(f"check_release_tag: CHANGELOG.md section {version} is empty", file=sys.stderr)
        return 1
    if args.notes is not None:
        args.notes.write_text(notes, encoding="utf-8")
    print(f"Tag {tag} matches APP_VERSION {version}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
