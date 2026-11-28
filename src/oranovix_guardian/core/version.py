"""The application name and version: the only place the version is written.

Everything else reads it: the splash screen, the sidebar, About, the
status bar, the startup console, the PDF report, the notification texts,
the exe's file version and the installer (``src/build_tools/build.ps1``).
Change it only with ``src/build_tools/bump_version.py``.

This file imports nothing, so the build scripts can run it on its own.
"""

APP_NAME = "Oranovix Guardian"
APP_VERSION = "1.2.0"
COPYRIGHT = "Copyright (c) 2026 Oranovix"


def version_label() -> str:
    """The version as the screens show it, e.g. ``v1.2.0``."""
    return "v" + APP_VERSION


def product_string() -> str:
    """Name and version for file metadata, e.g. ``Oranovix Guardian 1.2.0``."""
    return f"{APP_NAME} {APP_VERSION}"
