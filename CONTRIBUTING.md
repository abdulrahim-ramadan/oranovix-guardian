# Contributing to Oranovix Guardian

## Development setup

```powershell
python -m venv venv
venv\Scripts\python -m pip install -r src/requirements.txt -r src/requirements-dev.txt
venv\Scripts\python -m pytest                   # the full suite
venv\Scripts\python -m pytest -m "not slow"     # without the throughput tests
```

Every test has a 300 second limit (`pytest-timeout`), so a hanging test fails instead of blocking CI.

## Versioning and releases

The version is written in exactly one place: `APP_VERSION` in
`src/oranovix_guardian/core/version.py`. The screens, the PDF report, the
notification texts, the exe's file version and the installer all read it.
**Never write the version anywhere else**; a test fails if you do.

### Semantic versioning

- **Patch** (`1.2.0` → `1.2.1`): bug fixes only.
- **Minor** (`1.2.0` → `1.3.0`): new features, nothing breaks.
- **Major** (`1.2.0` → `2.0.0`): breaking changes, such as a new data or
  settings format that older versions cannot read, or a removed feature.

### On every branch

1. Every branch that changes what a user sees or gets adds a line to
   `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md), under `### Added`,
   `### Changed`, `### Fixed` or `### Removed`. Write it for users, not as a
   commit list.
2. Every branch that is meant to be released runs the bump script as its
   last commit:

   ```powershell
   venv\Scripts\python src/build_tools/bump_version.py minor --dry-run   # look first
   venv\Scripts\python src/build_tools/bump_version.py minor             # patch | minor | major
   ```

   It updates `core/version.py`, moves the Unreleased lines under
   `## [x.y.z] - YYYY-MM-DD` and prints the next steps. It refuses to run
   when the Unreleased section is empty or the working tree has
   uncommitted changes.

### After merging

```powershell
git checkout main && git pull && git tag vX.Y.Z && git push origin vX.Y.Z
```

The tag is `v` plus the version, with no dot after the `v`. The release
workflow (`.github/workflows/release.yml`) does the rest: it checks that the
tag matches `APP_VERSION`, runs the tests, builds the installer with
`src/build_tools/build.ps1`, and creates the GitHub Release
"Oranovix Guardian vX.Y.Z" with the CHANGELOG section, the installer and
its SHA256 checksum.
