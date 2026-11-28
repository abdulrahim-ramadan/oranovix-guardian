"""A hanging test must fail fast instead of blocking CI until the job timeout."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TESTS = ROOT / "src" / "tests"


def test_pytest_has_a_default_timeout() -> None:
    ini = (ROOT / "pytest.ini").read_text(encoding="utf-8")
    assert re.search(r"^timeout\s*=\s*300$", ini, re.M)


def test_pytest_timeout_is_a_dev_requirement() -> None:
    lines = (ROOT / "src" / "requirements-dev.txt").read_text(encoding="utf-8").splitlines()
    assert any(re.match(r"pytest-timeout\b", line) for line in lines)


def test_no_test_waits_in_an_unbounded_tk_mainloop() -> None:
    """``root.after(..., root.quit)`` does not always fire on Windows; ``mainloop()`` then never returns."""
    offenders = [
        path.name for path in TESTS.glob("test_*.py")
        if path.name != Path(__file__).name and re.search(r"\.mainloop\(\)", path.read_text(encoding="utf-8"))
    ]
    assert offenders == []
