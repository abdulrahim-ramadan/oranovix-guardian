"""HTML sinks (JS005-JS007) are rated by what is written to them.

Static HTML is LOW (Info), HTML built from variables MEDIUM, data from a
known untrusted source HIGH with the source line, sanitized values are not
reported. Every level keeps the CWE-79 / OWASP A03:2021 tags.
"""
from __future__ import annotations

import shutil
import textwrap
from pathlib import Path
from typing import List

import pytest

from oranovix_guardian.scanner_engine.base import Issue, ScanResult, Severity
from oranovix_guardian.scanner_engine.categories import IssueCategory
from oranovix_guardian.scanner_engine.js_scanner import JSScanner

FIXTURES = Path(__file__).parent / "fixtures" / "innerhtml"
SINK_RULES = {"JS005", "JS006", "JS007"}


def sinks_in(path: Path) -> List[Issue]:
    return [i for i in JSScanner()._scan_file(str(path)) if i.rule_id in SINK_RULES]


def scan_js(tmp_path: Path, code: str) -> List[Issue]:
    target = tmp_path / "app.js"
    target.write_text(textwrap.dedent(code), encoding="utf-8")
    return sinks_in(target)


def assert_tagged(issue: Issue) -> None:
    assert issue.cwe == "CWE-79"
    assert issue.owasp_category.startswith("A03:2021")


# ---------------------------------------------------------------------------
# One fixture per case
# ---------------------------------------------------------------------------

def test_static_fixture_is_low_info(tmp_path: Path) -> None:
    [issue] = sinks_in(FIXTURES / "static.js")
    assert issue.severity is Severity.LOW
    assert issue.category is IssueCategory.INFO_STATIC_HTML
    assert issue.category.label == "Info: static HTML"
    assert issue.title.startswith("Info: static HTML")
    assert "createElement" in issue.recommendation and "textContent" in issue.recommendation
    assert issue.line_number == 4
    assert_tagged(issue)


def test_interpolated_fixture_is_medium() -> None:
    [issue] = sinks_in(FIXTURES / "interpolated.js")
    assert issue.severity is Severity.MEDIUM
    assert issue.category is IssueCategory.XSS
    assert_tagged(issue)


def test_user_source_fixture_is_high_with_source_line() -> None:
    [issue] = sinks_in(FIXTURES / "user_source.js")
    assert issue.severity is Severity.HIGH
    assert issue.category is IssueCategory.XSS
    assert issue.line_number == 7
    # term <- params.get() <- new URLSearchParams(location.search) on line 2
    assert "line 2" in issue.description
    assert "new URLSearchParams(location.search)" in issue.description
    assert_tagged(issue)


def test_sanitized_fixture_has_no_finding() -> None:
    assert sinks_in(FIXTURES / "sanitized.js") == []


# ---------------------------------------------------------------------------
# More shapes of the same cases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code, expected", [
    # static
    ("el.innerHTML = '<b>Hallo</b>';", Severity.LOW),
    ('el.innerHTML="<b>Hallo</b>";', Severity.LOW),
    ("el.outerHTML = `<hr>`;", Severity.LOW),
    ("el.innerHTML += '<li>more</li>';", Severity.LOW),
    ("el.insertAdjacentHTML('beforeend', '<li>x</li>');", Severity.LOW),
    ("document.write('<p>static</p>');", Severity.LOW),
    # built from variables
    ("el.innerHTML = '<b>' + name + '</b>';", Severity.MEDIUM),
    ("el.innerHTML = html;", Severity.MEDIUM),
    ("el.innerHTML = template(item);", Severity.MEDIUM),
    ("el.innerHTML = `<b>${user.name}</b>`;", Severity.MEDIUM),
    ("el.innerHTML =\n  '<b>' +\n  name;", Severity.MEDIUM),
    ("el.insertAdjacentHTML('beforeend', `<li>${x}</li>`);", Severity.MEDIUM),
    ("document.write('<p>', text, '</p>');", Severity.MEDIUM),
    # untrusted sources, directly
    ("el.innerHTML = location.hash.slice(1);", Severity.HIGH),
    ("el.innerHTML = `<p>${window.location.search}</p>`;", Severity.HIGH),
    ("el.innerHTML = document.cookie;", Severity.HIGH),
    ("el.innerHTML = localStorage.getItem('bio');", Severity.HIGH),
    ("el.innerHTML = sessionStorage['bio'];", Severity.HIGH),
    ("el.innerHTML = input.value;", Severity.HIGH),
    ("document.write(location.href);", Severity.HIGH),
    ("el.insertAdjacentHTML('afterbegin', location.hash);", Severity.HIGH),
], ids=lambda v: v if isinstance(v, str) else v.name)
def test_severity_by_value(tmp_path: Path, code: str, expected: Severity) -> None:
    [issue] = scan_js(tmp_path, code)
    assert issue.severity is expected
    assert_tagged(issue)


@pytest.mark.parametrize("code, source_line", [
    ("const q = new URLSearchParams(location.search).get('q');\nel.innerHTML = q;", 1),
    ("const c = document.cookie;\nconst parts = c.split(';');\nel.innerHTML = parts[0];", 1),
    ("const name = form.elements.name.value;\nel.innerHTML = `Hi ${name}`;", 1),
    ("const fd = new FormData(form);\nconst bio = fd.get('bio');\nel.innerHTML = bio;", 1),
    ("let html = '<ul>';\nhtml += location.hash;\nel.innerHTML = html;", 2),
    ("let html = location.hash;\nhtml = html + '!';\nel.innerHTML = html;", 1),
    ("const { body } = await (await fetch('/api')).json();\nel.innerHTML = body;", 1),
    ("const res = await fetch('/note');\nconst text = await res.text();\nel.innerHTML = text;", 2),
    ("fetch('/note')\n  .then((r) => r.text())\n  .then((html) => {\n    el.innerHTML = html;\n  });", 3),
    ("window.addEventListener('message', (event) => {\n  el.innerHTML = event.data;\n});", 1),
    ("window.onmessage = function (e) {\n  el.innerHTML = e.data.html;\n};", 1),
])
def test_source_reached_through_variables_is_high(tmp_path: Path, code: str, source_line: int) -> None:
    [issue] = scan_js(tmp_path, code)
    assert issue.severity is Severity.HIGH
    assert f"line {source_line}:" in issue.description


@pytest.mark.parametrize("code", [
    "el.innerHTML = DOMPurify.sanitize(location.hash);",
    "el.innerHTML = DOMPurify.sanitize(`<b>${name}</b>`);",
    "const clean = DOMPurify.sanitize(document.cookie);\nel.innerHTML = clean;",
    "el.innerHTML = `<p>${DOMPurify.sanitize(note)}</p>`;",
    "el.insertAdjacentHTML('beforeend', DOMPurify.sanitize(input.value));",
    "el.innerHTML = '';",
    "el.innerHTML = \"\";",
    "if (el.innerHTML == '') {}",
    "if (el.innerHTML === html) {}",
    "const old = el.innerHTML;",
    "// el.innerHTML = location.hash;",
])
def test_no_finding(tmp_path: Path, code: str) -> None:
    assert scan_js(tmp_path, code) == []


@pytest.mark.parametrize("code, expected", [
    # a variable of the same name in another function does not count
    ("function read(elem) {\n  var value = elem.value;\n  return value;\n}\n"
     "function write(elem, value) {\n  elem.innerHTML = value;\n}", Severity.MEDIUM),
    # a parameter hides the module variable
    ("const q = location.hash;\nfunction show(q) {\n  el.innerHTML = q;\n}", Severity.MEDIUM),
    ("const q = location.hash;\nconst show = (q) => {\n  el.innerHTML = q;\n};", Severity.MEDIUM),
    # module variables are seen inside functions
    ("const q = location.hash;\nfunction show() {\n  el.innerHTML = q;\n}", Severity.HIGH),
    # if / for blocks are not functions
    ("let h;\nif (ready) {\n  h = location.hash;\n}\nel.innerHTML = h;", Severity.HIGH),
    ("let h = '';\nfor (const p of parts) {\n  h += p;\n}\nel.innerHTML = h;", Severity.MEDIUM),
    # minified: the assigned value ends at the comma operator
    ('a.innerHTML="<b>x</b>",b=c.value,d=location.hash;', Severity.LOW),
    # y is a variable (MEDIUM), but location.hash belongs to x, not to y
    ("var x=location.hash,y='<i>ok</i>';el.innerHTML=y;", Severity.MEDIUM),
    # a variable holding a function is not the data used in its body
    ("var lib = (function (w) {\n  var u = w.location.href;\n  return {};\n})(window);\n"
     "function html(v) {\n  v = lib.filter(v);\n  el.innerHTML = v;\n}", Severity.MEDIUM),
    ("const handler = () => {\n  return document.cookie;\n};\nel.innerHTML = handler;", Severity.MEDIUM),
], ids=["other-function", "param-hides", "arrow-param-hides", "module-seen", "if-block",
        "for-block", "minified-comma", "comma-declarations", "iife-body", "arrow-body"])
def test_scopes_and_commas(tmp_path: Path, code: str, expected: Severity) -> None:
    [issue] = scan_js(tmp_path, code)
    assert issue.severity is expected


def test_sanitized_and_raw_parts_together_stay_medium(tmp_path: Path) -> None:
    [issue] = scan_js(tmp_path, "el.innerHTML = DOMPurify.sanitize(a) + b;")
    assert issue.severity is Severity.MEDIUM


def test_reassigned_clean_value_is_not_high(tmp_path: Path) -> None:
    code = "let html = location.hash;\nhtml = '<b>fixed</b>';\nel.innerHTML = html;"
    [issue] = scan_js(tmp_path, code)
    assert issue.severity is Severity.MEDIUM


def test_static_template_with_dollar_sign_text_stays_static(tmp_path: Path) -> None:
    [issue] = scan_js(tmp_path, "el.innerHTML = `<p>Preis: 5 $ und {x}</p>`;")
    assert issue.severity is Severity.LOW


def test_crlf_files_are_read_like_lf(tmp_path: Path) -> None:
    target = tmp_path / "app.js"
    target.write_bytes(b"const q = location.hash;\r\nel.innerHTML =\r\n  q;\r\n")
    [issue] = sinks_in(target)
    assert issue.severity is Severity.HIGH and issue.line_number == 2


def test_whole_scan_reports_fixtures_with_expected_levels(tmp_path: Path) -> None:
    project = tmp_path / "site"
    shutil.copytree(FIXTURES, project)
    from oranovix_guardian.scanner_engine.orchestrator import ScanOrchestrator
    result = ScanOrchestrator().scan(str(project))
    levels = {Path(i.file_path).name: i.severity for i in result.issues if i.rule_id in SINK_RULES}
    assert levels == {"static.js": Severity.LOW, "interpolated.js": Severity.MEDIUM,
                      "user_source.js": Severity.HIGH}


# ---------------------------------------------------------------------------
# Risk score
# ---------------------------------------------------------------------------

def _issue(severity: Severity, category: IssueCategory = IssueCategory.XSS) -> Issue:
    return Issue(rule_id="JS006", title="t", description="d", severity=severity,
                 file_path="a.js", line_number=1, category=category)


def _result(*issues: Issue) -> ScanResult:
    result = ScanResult(target_path="x", scan_id="x")
    result.issues = list(issues)
    return result


def test_info_findings_barely_move_the_risk_score() -> None:
    info = _issue(Severity.LOW, IssueCategory.INFO_STATIC_HTML)
    assert _result(info).risk_score == 0
    assert _result(*[info] * 2).risk_score == 0
    assert _result(*[info] * 5).risk_score <= 1
    assert _result(*[info] * 20).risk_score <= 4
    assert _result(*[info] * 20).risk_score < _result(_issue(Severity.LOW)).risk_score * 3
    # an ordinary LOW still counts as before
    assert _result(_issue(Severity.LOW)).risk_score == 2
    assert _result(_issue(Severity.HIGH), info).risk_score == _result(_issue(Severity.HIGH)).risk_score
    assert _result(info).info_count == 1 and _result(info).low_count == 1
