"""The release workflow and its helper ``src/build_tools/check_release_tag.py``."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

import pytest

from build_tools import check_release_tag
from oranovix_guardian.core.version import APP_VERSION

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"


def workflow(name: str) -> Dict[Any, Any]:
    data = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def trigger(data: Dict[Any, Any]) -> Any:
    return data.get("on", data.get(True))       # YAML 1.1 reads a bare "on" as True


def steps(data: Dict[Any, Any]) -> List[Dict[str, Any]]:
    (job,) = data["jobs"].values()
    return job["steps"]


def run_text(data: Dict[Any, Any]) -> str:
    return "\n".join(str(step.get("run", "")) for step in steps(data))


# ---------------------------------------------------------------------------
# release.yml
# ---------------------------------------------------------------------------

def test_release_workflow_parses_and_triggers_on_tags() -> None:
    data = workflow("release.yml")
    assert trigger(data) == {"push": {"tags": ["v*"]}}
    assert data["permissions"] == {"contents": "write"}
    (job,) = data["jobs"].values()
    assert job["runs-on"] == "windows-2022"


def test_release_workflow_steps_in_order() -> None:
    text = run_text(workflow("release.yml"))
    order = ["check_release_tag.py", "pytest", "build.ps1", "Get-FileHash", "gh release create"]
    positions = [text.index(needle) for needle in order]
    assert positions == sorted(positions)
    assert '-m "not slow"' in text or "-m 'not slow'" in text
    assert "SHA256SUMS.txt" in text
    assert "--notes-file" in text
    assert "Oranovix Guardian $" in text or "Oranovix Guardian v" in text


def test_release_uses_the_job_token_and_no_third_party_release_action() -> None:
    data = workflow("release.yml")
    uses = [step["uses"] for step in steps(data) if "uses" in step]
    assert all(u.startswith(("actions/checkout@", "actions/setup-python@")) for u in uses)
    gh_steps = [step for step in steps(data) if "gh release create" in str(step.get("run", ""))]
    assert gh_steps and gh_steps[0]["env"]["GH_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"


def test_release_installs_like_the_desktop_workflow() -> None:
    def install(name: str) -> str:
        return next(str(s["run"]) for s in steps(workflow(name)) if "pip install" in str(s.get("run", "")))

    assert install("release.yml") == install("windows-desktop.yml")
    python = [s["with"]["python-version"] for s in steps(workflow("release.yml")) if "setup-python" in s.get("uses", "")]
    desktop = [s["with"]["python-version"] for s in steps(workflow("windows-desktop.yml"))
               if "setup-python" in s.get("uses", "")]
    assert python == desktop


@pytest.mark.parametrize("name", ["release.yml", "windows-desktop.yml"])
def test_actions_are_pinned_to_full_commit_shas(name: str) -> None:
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)(.*)$", text, re.M)
    assert uses
    for ref, comment in uses:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), ref
        assert re.search(r"#\s*v\d+", comment), f"{ref} needs the version in a comment"


def test_only_the_release_workflow_may_write() -> None:
    assert workflow("windows-desktop.yml")["permissions"] == {"contents": "read"}


# ---------------------------------------------------------------------------
# check_release_tag.py
# ---------------------------------------------------------------------------

def test_the_matching_tag_passes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    notes = tmp_path / "notes.md"
    assert check_release_tag.main([f"v{APP_VERSION}", "--notes", str(notes)]) == 0
    text = notes.read_text(encoding="utf-8")
    assert text.strip()
    assert not text.lstrip().startswith("## [")       # the body only, the heading is the release name
    assert "Unreleased" not in text


@pytest.mark.parametrize("tag", ["v0.0.1", "v99.0.0", APP_VERSION, f"v{APP_VERSION}-rc1", "release", ""])
def test_a_mismatching_tag_fails(tag: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert check_release_tag.main([tag]) == 1
    assert APP_VERSION in capsys.readouterr().err


def test_the_tag_can_come_from_the_ref(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GITHUB_REF_NAME", f"v{APP_VERSION}")
    assert check_release_tag.main([]) == 0
    monkeypatch.setenv("GITHUB_REF_NAME", "v0.0.1")
    assert check_release_tag.main([]) == 1


def test_a_version_without_changelog_section_fails(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    root = tmp_path / "repo"
    version_file = root / "src" / "oranovix_guardian" / "core" / "version.py"
    version_file.parent.mkdir(parents=True)
    version_file.write_text('APP_VERSION = "3.0.0"\n', encoding="utf-8")
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n\n## [2.0.0] - 2026-01-01\n- x\n",
                                       encoding="utf-8")
    assert check_release_tag.main(["v3.0.0", "--root", str(root), "--notes", str(tmp_path / "n.md")]) == 1
    assert "CHANGELOG" in capsys.readouterr().err
