"""
Regex-based security scanner for JavaScript and TypeScript source files.

This module provides ``JSScanner``, a ``BaseScanner`` subclass that analyses
JavaScript and TypeScript source files (``*.js``, ``*.ts``, ``*.jsx``,
``*.tsx``, ``*.mjs``) for common security vulnerabilities using regular
expression matching.

The scanner is rule-driven: ``_build_rules`` returns an ordered list of
``(pattern, title, severity, vuln_key, rule_id)`` tuples covering 15 distinct
vulnerability classes from CRITICAL (``eval()``, hardcoded secrets,
``document.write()``), through HIGH (``innerHTML`` assignment, SQL
concatenation, ``child_process.exec``), down to LOW (``debugger`` statements,
security-related TODO comments).

The HTML sinks (``document.write()``, ``innerHTML``/``outerHTML``,
``insertAdjacentHTML()``, rules JS005-JS007) are rated by what is written to
them, see ``html_sink``: static HTML is LOW (Info), HTML built from
variables MEDIUM, data from a known untrusted source HIGH, and values passed
through ``DOMPurify.sanitize()`` are not reported.

After a match is found, ``VulnerabilityDatabase.enrich_issue`` attaches
educational content (what it is, why it is dangerous, how it is exploited, and
how to fix it) to each ``Issue`` object so that the reporting layer can
present rich, developer-friendly findings.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional, Tuple

from .categories import IssueCategory, category_for_rule
from .base import BaseScanner, Issue, Language, ScanResult, Severity
from .html_sink import SINK_PATTERNS, HtmlSinkAnalyzer, SinkVerdict
from .vulnerability_db import VulnerabilityDatabase
from .output_encoding import all_wrapped


# Type alias for a compiled rule tuple:
# (pattern, title, severity, vuln_key, rule_id)
_Rule = Tuple[str, str, Severity, str, str]


class JSScanner(BaseScanner):
    """Scanner for JavaScript and TypeScript files using regex-based rules.

    ``JSScanner`` is the concrete ``BaseScanner`` implementation for JavaScript
    and TypeScript.  It operates purely at the source-line level: each line is
    matched against an ordered list of compiled regex patterns, and the first
    matching pattern produces an ``Issue`` object.  The "first match wins"
    approach (``break`` after a match) prevents a single line from generating
    multiple issues for overlapping patterns.

    Rules are divided into four severity tiers:

    - **CRITICAL** (JS001–JS004): ``eval()``, ``new Function()``, string-argument
      ``setTimeout``/``setInterval``, hardcoded secrets.
    - **HIGH** (JS008–JS010): SQL concatenation, ``child_process`` execution
      with concatenated args, open redirect.
    - HTML sinks (JS005–JS007): ``document.write()``, ``innerHTML``/``outerHTML``,
      ``insertAdjacentHTML()``; LOW to HIGH depending on the value, see ``html_sink``.
    - **MEDIUM** (JS011–JS013): sensitive data logged to ``console.log``,
      ``localStorage`` storing secrets, ``Math.random()`` for security.
    - **LOW** (JS014–JS015): ``debugger`` statements, security TODO comments.

    After each ``Issue`` is constructed, ``VulnerabilityDatabase.enrich_issue``
    is called to populate the educational content fields.
    """

    SUPPORTED_EXTENSIONS: List[str] = [".js", ".ts", ".jsx", ".tsx", ".mjs"]

    def __init__(self) -> None:
        """Initialise the scanner and pre-build the list of detection rules."""
        super().__init__(name="JS/TS Scanner", supported_language=Language.JAVASCRIPT)
        # Build the rule list once at startup to avoid recompiling on every scan
        self._rules: List[_Rule] = self._build_rules()

    # ------------------------------------------------------------------
    # BaseScanner contract
    # ------------------------------------------------------------------

    def supports(self, file_path: str) -> bool:
        """Return ``True`` if *file_path* has a JS/TS-compatible extension.

        Args:
            file_path: Path to the file being evaluated.

        Returns:
            ``True`` for ``.js``, ``.ts``, ``.jsx``, ``.tsx``, and ``.mjs``
            files; ``False`` for all other extensions.
        """
        return Path(file_path).suffix.lower() in self.SUPPORTED_EXTENSIONS

    def _do_scan(self, target: str, result: ScanResult) -> ScanResult:
        """Scan all JS/TS files under *target* and populate *result*.

        Args:
            target: Absolute path to a JS/TS file or a directory.
            result: Pre-initialised ``ScanResult`` to populate.

        Returns:
            The same ``result`` object, populated with all discovered issues
            and an updated ``files_scanned`` count.
        """
        files = self.collect_files(target, self.SUPPORTED_EXTENSIONS)
        result.files_scanned = len(files)
        self.scan_each(files, result, self._scan_file)
        return result

    # ------------------------------------------------------------------
    # Per-file scanning
    # ------------------------------------------------------------------

    def _scan_file(self, fpath: str) -> List[Issue]:
        """Apply all detection rules to a single JS/TS source file.

        Reads the file line by line, skips comment lines, and tests each line
        against the ordered rule list.  At most one issue is generated per line
        (the first matching rule wins).

        Args:
            fpath: Absolute path to the JS/TS file to analyse.

        Returns:
            A list of ``Issue`` objects for every matched line; may be empty.
        """
        issues: List[Issue] = []
        text = Path(fpath).read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
        lines = text.split("\n")
        sinks: Optional[HtmlSinkAnalyzer] = None

        for lineno, line in enumerate(lines, 1):
            stripped = line.strip()

            # Skip single-line comments to avoid false positives in documentation
            if stripped.startswith("//") or stripped.startswith("#"):
                continue

            for pattern, title, severity, vuln_key, rule_id in self._rules:
                if rule_id in SINK_PATTERNS:
                    match = re.search(pattern, line)
                    if not match:
                        continue
                    sinks = sinks or HtmlSinkAnalyzer(text)
                    verdict = sinks.assess(rule_id, lineno, match.end())
                    if verdict is None:
                        continue            # sanitized or empty: not this rule
                    issues.append(self._sink_issue(verdict, rule_id, vuln_key, fpath, lineno, stripped))
                    break
                if re.search(pattern, line, re.IGNORECASE):
                    adjusted = self._output_severity(rule_id, line, severity)
                    if adjusted is None:
                        continue            # encoded output: not this rule
                    severity = adjusted
                    issue = Issue(
                        rule_id=rule_id,
                        category=category_for_rule(rule_id),
                        title=title,
                        # Truncate the snippet in the description to 120 chars
                        description=f"Detected: {stripped[:120]}",
                        severity=severity,
                        file_path=fpath,
                        line_number=lineno,
                        code_snippet=stripped[:200],  # cap snippet at 200 chars
                        confidence="HIGH",
                    )
                    # Attach educational content from the vulnerability database
                    VulnerabilityDatabase.enrich_issue(issue, vuln_key)
                    issues.append(issue)
                    break  # one issue per line max – first matching rule wins

        return issues

    _SINK_NAMES = {"JS005": "document.write()", "JS006": "innerHTML/outerHTML", "JS007": "insertAdjacentHTML()"}

    @classmethod
    def _sink_issue(cls, verdict: SinkVerdict, rule_id: str, vuln_key: str,
                    fpath: str, lineno: int, stripped: str) -> Issue:
        """The finding for an HTML sink, worded after what is written to it."""
        sink = cls._SINK_NAMES[rule_id]
        category = category_for_rule(rule_id)
        fix = ""
        if verdict.kind == "source":
            src = verdict.source
            assert src is not None
            title = f"{sink} Set from Untrusted Data – DOM XSS"
            description = (f"Detected: {stripped[:120]}\n"
                           f"Source: {src.label}, line {src.line}: {src.code}")
            recommendation = (f"Data from {src.label} (line {src.line}) reaches {sink}. "
                              "Write it with textContent, or sanitize it with DOMPurify.sanitize().")
            confidence = "HIGH"
        elif verdict.kind == "dynamic":
            title = f"{sink} Built from Variables – Potential XSS"
            description = f"Detected: {stripped[:120]}"
            recommendation = ("The HTML is built from variables. If any of them can hold user data, "
                              "write it with textContent or sanitize it with DOMPurify.sanitize().")
            confidence = "MEDIUM"
        else:
            category = IssueCategory.INFO_STATIC_HTML
            title = f"Info: static HTML in {sink}"
            description = f"Detected: {stripped[:120]}\nThe HTML is a fixed string; no data is inserted."
            recommendation = ("Not a vulnerability. As a style improvement, build the elements with "
                              "document.createElement() and fill them with textContent, so later "
                              "edits cannot add data to the HTML string by accident.")
            fix = ("Static HTML cannot inject anything. To keep it that way when the code changes, "
                   "prefer DOM methods:\n\n"
                   "    const day = document.createElement('span');\n"
                   "    day.className = 'holiday-day';\n"
                   "    day.textContent = value;\n"
                   "    chip.append(day);")
            confidence = "HIGH"
        issue = Issue(
            rule_id=rule_id,
            category=category,
            title=title,
            description=description,
            severity=verdict.severity,
            file_path=fpath,
            line_number=lineno,
            code_snippet=stripped[:200],
            recommendation=recommendation,
            confidence=confidence,
            fix_suggestion=fix,
        )
        VulnerabilityDatabase.enrich_issue(issue, vuln_key)
        issue.cwe = "CWE-79"                        # same tags on every level
        issue.owasp_category = "A03:2021 – Injection"
        return issue

    # Request data in the response is safe when an encoder wraps every use.
    _REQUEST_VALUE = re.compile(r"\breq(?:uest)?\s*\.\s*(?:query|body|params|cookies|headers)\b", re.IGNORECASE)
    _ENCODERS = frozenset({
        "escapeHtml", "escape", "encodeURIComponent", "he.encode", "validator.escape",
        "DOMPurify.sanitize", "xss", "sanitizeHtml",
    })

    @classmethod
    def _output_severity(cls, rule_id: str, line: str, severity: Severity) -> Optional[Severity]:
        """``None`` when JS017's request data is encoded on its way out."""
        if rule_id == "JS017" and all_wrapped(line, cls._REQUEST_VALUE, cls._ENCODERS):
            return None
        return severity

    # ------------------------------------------------------------------
    # Rule definitions
    # ------------------------------------------------------------------

    @staticmethod
    def _build_rules() -> List[_Rule]:
        """Build and return the ordered list of regex detection rules.

        Each entry is a 5-tuple of:
            ``(pattern, title, severity, vuln_key, rule_id)``

        where *pattern* is a regex string, *vuln_key* is the key used to look
        up educational content in ``VulnerabilityDatabase``, and *rule_id* is
        a unique identifier for the rule (e.g. ``"JS001"``).

        Rules are ordered from most severe to least severe so that the
        ``break`` after the first match always surfaces the highest-priority
        finding when patterns overlap.

        Returns:
            A list of ``_Rule`` tuples ready for use in ``_scan_file``.
        """
        # Request data in Express / Node.js handlers.
        req = r"\breq(?:uest)?\s*\.\s*(?:query|body|params|cookies|headers)\b"
        return [
            # --- CRITICAL -----------------------------------------------

            # exec()/execSync() of child_process (often destructured) with
            # request data, concatenation or a template string
            (
                r"(?:(?<![\w.$])|\bchild_process\s*\.\s*)(?:exec|execSync)\s*\("
                r"(?:[^)]*\+|\s*`[^`]*\$\{|[^)]*" + req + r")",
                "OS Command Built from Variable Input",
                Severity.CRITICAL,
                "command_injection",
                "JS016",
            ),
            # MongoDB $where runs JavaScript on the server
            (
                r"\$where['\"]?\s*[:(]\s*[^,}]*?(?:\+|\$\{|" + req + r")",
                "MongoDB $where Built from Variable Input (NoSQL Injection)",
                Severity.CRITICAL,
                "sql_injection",
                "JS018",
            ),
            # JWT verification that accepts unsigned tokens
            (
                r"\balgorithms\s*:\s*\[[^\]]*['\"]none['\"]",
                "JWT Verification Accepts the 'none' Algorithm",
                Severity.CRITICAL,
                "",
                "JS019",
            ),

            # eval() with a non-literal argument
            (
                r"\beval\s*\(\s*(?!['\"`])",
                "Dangerous eval() Usage",
                Severity.CRITICAL,
                "js_eval",
                "JS001",
            ),
            # new Function() – equivalent to eval, executes arbitrary code
            (
                r"\bnew\s+Function\s*\(",
                "new Function() – Dynamic Code Execution",
                Severity.CRITICAL,
                "js_eval",
                "JS002",
            ),
            # setTimeout / setInterval with a string argument (executes code)
            (
                r"\b(setTimeout|setInterval)\s*\(\s*['\"`]",
                "setTimeout/setInterval with String Argument",
                Severity.CRITICAL,
                "js_eval",
                "JS003",
            ),
            # Hardcoded password / secret / API key in a variable declaration
            (
                r"(?:const|let|var)\s+(?:password|passwd|secret|api[_-]?key|token|"
                r"auth[_-]?token|access[_-]?token|private[_-]?key)\s*=\s*['\"`][^'\"`]{4,}['\"`]",
                "Hardcoded Secret or API Key",
                Severity.CRITICAL,
                "secret_exposed",
                "JS004",
            ),
            # document.write(): severity from the value, see html_sink
            (
                SINK_PATTERNS["JS005"],
                "document.write() – Potential XSS",
                Severity.HIGH,
                "js_dom_xss",
                "JS005",
            ),

            # --- HIGH ---------------------------------------------------

            # Request data written into the response unescaped (reflected XSS)
            (
                r"\bres\s*\.\s*(?:send|write|end)\s*\([^;]*" + req,
                "Request Data Sent in the Response – Reflected XSS",
                Severity.HIGH,
                "xss",
                "JS017",
            ),

            # innerHTML / outerHTML assignment: severity from the value
            (
                SINK_PATTERNS["JS006"],
                "innerHTML/outerHTML Assignment – Potential XSS",
                Severity.HIGH,
                "js_innerhtml",
                "JS006",
            ),
            # insertAdjacentHTML(): severity from the value
            (
                SINK_PATTERNS["JS007"],
                "insertAdjacentHTML() – Potential XSS",
                Severity.HIGH,
                "js_innerhtml",
                "JS007",
            ),
            # SQL-like query string built with concatenation
            (
                r"['\"`](SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)[^'\"` ]*['\"`]\s*\+",
                "SQL Query Built by String Concatenation",
                Severity.HIGH,
                "sql_injection",
                "JS008",
            ),
            # child_process.exec / execSync with a variable (Node.js)
            (
                r"\.(exec|execSync|spawn|spawnSync)\s*\([^)]*\+",
                "child_process Execution with Concatenated Argument",
                Severity.HIGH,
                "command_injection",
                "JS009",
            ),
            # Location redirect to a variable – open redirect
            (
                r"\b(?:window\.)?location(?:\.href)?\s*=\s*(?!['\"`])",
                "Open Redirect – location Assigned from Variable",
                Severity.HIGH,
                "open_redirect",
                "JS010",
            ),

            # --- MEDIUM -------------------------------------------------

            # console.log with password / token in argument
            (
                r"\bconsole\s*\.\s*log\s*\([^)]*"
                r"(password|passwd|secret|token|api[_-]?key|credential)",
                "console.log() of Potentially Sensitive Value",
                Severity.MEDIUM,
                "secret_exposed",
                "JS011",
            ),
            # localStorage / sessionStorage storing sensitive keys
            (
                r"\b(localStorage|sessionStorage)\s*\.\s*setItem\s*\(\s*['\"`]"
                r"(?:password|token|secret|api_?key)",
                "Sensitive Data Stored in localStorage/sessionStorage",
                Severity.MEDIUM,
                "js_localstorage",
                "JS012",
            ),
            # Math.random() used in a security context
            (
                r"\bMath\s*\.\s*random\s*\(\s*\)",
                "Math.random() – Not Cryptographically Secure",
                Severity.MEDIUM,
                "weak_random",
                "JS013",
            ),

            # --- LOW ----------------------------------------------------

            # debugger statement left in code
            (
                r"^\s*debugger\s*;?\s*$",
                "debugger Statement in Production Code",
                Severity.LOW,
                "debug_mode",
                "JS014",
            ),
            # TODO / FIXME security-related comment
            (
                r"//.*\b(TODO|FIXME|HACK|XXX)\b.*\b(security|auth|password|sql|inject)",
                "Security-Related TODO/FIXME Comment",
                Severity.LOW,
                "",
                "JS015",
            ),
        ]
