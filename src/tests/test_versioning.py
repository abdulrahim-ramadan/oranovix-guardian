"""One version everywhere: ``core/version.py`` is the only place it is written.

Every screen, the PDF report, the notification texts, the build and the
installer read ``APP_VERSION``. A guard test fails as soon as a version
number is typed by hand again.
"""
from __future__ import annotations

import re
import runpy
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator, List, Tuple

import pytest

from oranovix_guardian.core import version
from oranovix_guardian.core.version import APP_NAME, APP_VERSION, version_label

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src" / "oranovix_guardian"
BUILD_TOOLS = ROOT / "src" / "build_tools"
VERSION_FILE = PACKAGE / "core" / "version.py"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Single source
# ---------------------------------------------------------------------------

def test_version_is_semantic() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+", APP_VERSION)


def test_version_label_and_name() -> None:
    assert APP_NAME == "Oranovix Guardian"
    assert version_label() == "v" + APP_VERSION
    assert version.product_string() == f"Oranovix Guardian {APP_VERSION}"


def test_version_file_is_self_contained() -> None:
    """build.ps1 and the release helpers run it on its own, without the package on sys.path."""
    values = runpy.run_path(str(VERSION_FILE))
    assert values["APP_VERSION"] == APP_VERSION
    assert "import oranovix_guardian" not in read(VERSION_FILE)
    assert "from oranovix_guardian" not in read(VERSION_FILE)


def test_the_version_is_assigned_exactly_once() -> None:
    assert len(re.findall(r"^APP_VERSION\s*=", read(VERSION_FILE), re.M)) == 1


def test_app_name_has_one_home() -> None:
    from oranovix_guardian.core import app_paths

    assert app_paths.APP_NAME is APP_NAME
    assert 'APP_NAME = "' not in read(PACKAGE / "core" / "app_paths.py")


# ---------------------------------------------------------------------------
# 2. Guard: no hand-typed version anywhere else
# ---------------------------------------------------------------------------

#: Shapes in which a version used to be typed by hand.
HARDCODED = [
    re.compile(r"(?<![\w.])v\d+\.\d+\.\d+"),          # "v1.2.0"
    re.compile(r"Version:\s*\d"),                      # docstring lines
    re.compile(r"AppVersion\s*=\s*\d"),                # Inno Setup
    re.compile(r"_v\d+\.\d+\.\d+"),                    # setup file names
    re.compile(r"badge/version-\d"),                   # README badge
]
TEXT_SUFFIXES = {".py", ".json", ".iss", ".ps1", ".md", ".txt", ".yml", ".yaml", ".cfg", ".ini"}


def guarded_files() -> Iterator[Path]:
    yield ROOT / "main.py"
    yield ROOT / "README.md"
    for base in (PACKAGE, BUILD_TOOLS):
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix in TEXT_SUFFIXES and "__pycache__" not in path.parts:
                yield path


def hardcoded_versions() -> List[Tuple[str, int, str]]:
    found = []
    for path in guarded_files():
        if path == VERSION_FILE:
            continue
        for number, line in enumerate(read(path).splitlines(), 1):
            if any(pattern.search(line) for pattern in HARDCODED):
                found.append((str(path.relative_to(ROOT)), number, line.strip()[:120]))
    return found


def test_no_hardcoded_app_version() -> None:
    assert hardcoded_versions() == []


def test_the_guard_finds_what_it_is_meant_to_find(tmp_path: Path) -> None:
    samples = ['text=f"v1.0.0  •  Edition"', "Version: 1.1.0", "AppVersion=1.1.0",
               "OutputBaseFilename=Oranovix_Guardian_Setup_v1.1.0",
               '<img src="https://img.shields.io/badge/version-1.2.0-red"/>']
    for sample in samples:
        assert any(p.search(sample) for p in HARDCODED), sample
    allowed = ["Django==2.2.0", '"version": "1.0.0"', "AppVersion={#AppVer}", "_v{#AppVer}",
               "OutputBaseFilename=Oranovix_Guardian_Setup_v{#AppVer}", "python>=3.12", "Version 2 of the rules"]
    for sample in allowed:
        assert not any(p.search(sample) for p in HARDCODED), sample


def test_module_docstrings_carry_no_version_line() -> None:
    offenders = [
        str(path.relative_to(ROOT))
        for path in [ROOT / "main.py", *PACKAGE.rglob("*.py")]
        if "__pycache__" not in path.parts and re.search(r"^Version:\s", read(path), re.M)
    ]
    assert offenders == []


def test_no_edition_claims() -> None:
    """There is one edition; the product does not claim another."""
    texts = [read(p) for p in PACKAGE.rglob("*") if p.suffix in (".py", ".json") and "__pycache__" not in p.parts]
    assert not any("Professional Edition" in text or "Freie Edition" in text for text in texts)


# ---------------------------------------------------------------------------
# 3. Every screen reads it
# ---------------------------------------------------------------------------

def test_splash_shows_the_version() -> None:
    from oranovix_guardian.gui.splash_screen import SplashScreen

    assert SplashScreen.version_text() == version_label()
    source = read(PACKAGE / "gui" / "splash_screen.py")
    assert "text=self.version_text()" in source


def test_about_shows_the_version() -> None:
    from oranovix_guardian.gui.pages.settings_page import SettingsPage

    lines = [line[0] for line in SettingsPage.about_lines()]
    assert lines[0] == APP_NAME
    assert any(version_label() in line for line in lines)
    assert "for line in self.about_lines()" in read(PACKAGE / "gui" / "pages" / "settings_page.py")


def test_status_bar_shows_the_version() -> None:
    from oranovix_guardian.gui.status_bar import StatusBar

    assert StatusBar.version_text() == f"{APP_NAME} {version_label()}"
    assert "text=self.version_text()" in read(PACKAGE / "gui" / "status_bar.py")


def test_sidebar_shows_the_version() -> None:
    from oranovix_guardian.gui.sidebar import Sidebar

    assert Sidebar.version_text() == version_label()
    source = read(PACKAGE / "gui" / "sidebar.py")
    assert "text=self.version_text()" in source
    assert 'lm.t("version_label")' not in source
    for lang in ("en", "de", "ar"):
        assert '"version_label"' not in read(PACKAGE / "translations" / f"{lang}.json")


def test_startup_console_shows_the_version() -> None:
    from oranovix_guardian.gui.startup_report import StartupState, startup_lines

    state = StartupState(version=APP_VERSION, rules=1, osv_updated=None, osv_advisories=0, ai="off",
                         live_defense=False, threat_feed=False, log_sentinel=False, language="English")
    assert APP_VERSION in startup_lines(state)[0][0]


# ---------------------------------------------------------------------------
# 4. PDF report: footer text and metadata
# ---------------------------------------------------------------------------

def test_pdf_footer_and_metadata_carry_the_version(tmp_path: Path) -> None:
    pypdf = pytest.importorskip("pypdf")
    from oranovix_guardian.reports.pdf_generator import PDFReportConfig, PDFReportGenerator
    from oranovix_guardian.scanner_engine.base import Issue, ScanResult, Severity

    result = ScanResult(".", "demo", issues=[Issue("Example", "Example", "", Severity.LOW, "a.py", 1)])
    path = PDFReportGenerator(PDFReportConfig(show_secret_values=False)).generate(result, str(tmp_path / "r.pdf"))

    reader = pypdf.PdfReader(path)
    text = "\n".join(page.extract_text() or "" for page in reader.pages)
    assert f"{APP_NAME} {version_label()}" in text
    metadata = reader.metadata
    assert metadata is not None
    assert metadata.get("/Creator") == version.product_string()
    assert version.product_string() in str(metadata.get("/Producer"))


@pytest.mark.parametrize("lang", ["en", "de", "ar"])
def test_pdf_footer_has_a_version_placeholder(lang: str) -> None:
    import json

    texts = json.loads(read(PACKAGE / "translations" / f"{lang}.json"))
    assert "{version}" in texts["pdf_footer"] and "{page}" in texts["pdf_footer"]


# ---------------------------------------------------------------------------
# 5. Email and Telegram texts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("lang", ["en", "de", "ar"])
def test_report_footer_names_the_version(lang: str) -> None:
    import json

    assert "{version}" in json.loads(read(PACKAGE / "translations" / f"{lang}.json"))["nt_report_footer"]


def test_daily_report_shows_the_version() -> None:
    from oranovix_guardian.core.language_manager import LanguageManager
    from oranovix_guardian.notify.render import ReportRenderer
    from oranovix_guardian.notify.report import DailyReport

    now = datetime(2026, 11, 28, 8, 0, tzinfo=timezone.utc)
    report = DailyReport(now=now, since=now, feed_checked=False, feed_new=0, feed_exposed=0, feed_hits=(),
                         sites=(), sentinel_by_severity={}, sentinel_top_rules=(), sentinel_networks=(),
                         integrity_by_severity={}, integrity_paths=())
    renderer = ReportRenderer(LanguageManager().t)
    assert f"{APP_NAME} {APP_VERSION}" in renderer.text(report)
    assert f"{APP_NAME} {APP_VERSION}" in renderer.telegram_html(report)
    assert f"{APP_NAME} {APP_VERSION}" in renderer.email_html(report)


# ---------------------------------------------------------------------------
# 6. Build and installer
# ---------------------------------------------------------------------------

def iss() -> str:
    return read(BUILD_TOOLS / "installer.iss")


def test_installer_requires_appver_from_the_build() -> None:
    text = iss()
    assert re.search(r"^#ifndef AppVer\s*\n\s*#error ", text, re.M)
    assert re.search(r"^AppVersion=\{#AppVer\}$", text, re.M)
    assert re.search(r"^VersionInfoVersion=\{#AppVer\}$", text, re.M)
    assert re.search(r"^OutputBaseFilename=Oranovix_Guardian_Setup_v\{#AppVer\}$", text, re.M)
    assert not re.search(r"^AppVersion=\d", text, re.M)


def build_ps1() -> str:
    return read(BUILD_TOOLS / "build.ps1")


def test_build_reads_the_version_and_passes_it_on() -> None:
    text = build_ps1()
    assert "core\\version.py" in text or "core/version.py" in text
    assert "run_path" in text and "APP_VERSION" in text
    assert '"/DAppVer=$Version"' in text
    assert "--version-file" in text
    assert "version_info.py" in text


def test_version_info_file_for_the_exe(tmp_path: Path) -> None:
    """The exe shows file version, product version, product name and copyright in Properties."""
    from build_tools import version_info

    out = tmp_path / "version_info.txt"
    version_info.main([str(out)])
    text = read(out)
    major, minor, patch = (int(part) for part in APP_VERSION.split("."))
    assert f"filevers=({major}, {minor}, {patch}, 0)" in text
    assert f"prodvers=({major}, {minor}, {patch}, 0)" in text
    for key, value in (("FileVersion", APP_VERSION), ("ProductVersion", APP_VERSION),
                       ("ProductName", APP_NAME), ("LegalCopyright", version.COPYRIGHT),
                       ("OriginalFilename", "Oranovix Guardian.exe")):
        assert f"StringStruct('{key}', '{value}')" in text

    versioninfo = pytest.importorskip("PyInstaller.utils.win32.versioninfo")
    info = versioninfo.load_version_info_from_text_file(str(out))
    assert info.ffi.fileVersionMS == (major << 16) | minor
    assert info.ffi.fileVersionLS == patch << 16


# ---------------------------------------------------------------------------
# 7. Changelog and release rules
# ---------------------------------------------------------------------------

def changelog() -> str:
    return read(ROOT / "CHANGELOG.md")


def test_changelog_has_every_release() -> None:
    text = changelog()
    assert text.startswith("# Changelog")
    assert re.search(r"^## \[Unreleased\]$", text, re.M)
    for released in ("1.0.0", "1.1.0", APP_VERSION):
        assert re.search(rf"^## \[{re.escape(released)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", text, re.M), released


def test_changelog_1_2_0_covers_the_merged_work() -> None:
    from build_tools.bump_version import changelog_section

    section = changelog_section(changelog(), "1.2.0").lower()
    for topic in ("live defense", "threat feed", "my projects", "log sentinel", "data folder", "false positive",
                  "pdf", "redos", "icon", "startup", "email", "telegram", "critical", "installer"):
        assert topic in section, topic


def test_contributing_states_the_release_rules() -> None:
    text = read(ROOT / "CONTRIBUTING.md")
    assert "## Versioning and releases" in text
    for needle in ("bump_version.py", "## [Unreleased]", "git tag v", "git push origin v", "CHANGELOG.md"):
        assert needle in text, needle

