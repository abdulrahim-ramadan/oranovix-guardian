"""
How dangerous is a write to an HTML sink in JavaScript?

``innerHTML``, ``outerHTML``, ``insertAdjacentHTML()`` and
``document.write()`` parse their value as HTML. Whether that is a problem
depends on the value, so the JS rules JS005-JS007 ask this module:

- only string literals, no ``${...}`` and no variables: LOW, static HTML
  (a style point, not a vulnerability);
- built from variables (``${...}`` or ``+``): MEDIUM;
- the value, or a variable it uses, comes from a known source of untrusted
  data in the same file (URL, cookie, web storage, ``postMessage``,
  ``fetch`` responses, input values, form data): HIGH, with the source line;
- every variable part passed through ``DOMPurify.sanitize()``: no finding.

The analysis is textual like the rest of the JS scanner: it reads the
assigned expression across lines (template literals included) and follows
variables through their assignments in the same function and the
functions around it (parameters hide outer names), nearest assignment
before the use first.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from .base import Severity

# Sinks the JS rules report; the regex matches up to where the value starts.
SINK_PATTERNS: Dict[str, str] = {
    "JS005": r"\bdocument\s*\.\s*write(?:ln)?\s*\(",
    "JS006": r"\.\s*(?:innerHTML|outerHTML)\s*\+?=(?![=>])",
    "JS007": r"\.\s*insertAdjacentHTML\s*\(",
}

_SANITIZE = re.compile(r"\b(?:DOMPurify|dompurify|purify)\s*\.\s*sanitize\s*\(")
_EMPTY = re.compile(r"\s*(?:''|\"\"|``)?\s*")
_IDENT = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)")
_NOT_DATA = frozenset({
    "true", "false", "null", "undefined", "NaN", "Infinity", "this", "new", "typeof",
    "void", "await", "async", "function", "return", "in", "of", "instanceof",
})

# Known sources of untrusted data, matched on code with string contents blanked.
_SOURCES: List[Tuple[str, re.Pattern]] = [
    ("the URL", re.compile(r"\blocation\s*\.\s*(?:search|hash|href)\b")),
    ("URL parameters", re.compile(r"\bURLSearchParams\b|\.\s*searchParams\b")),
    ("a cookie", re.compile(r"\bdocument\s*\.\s*cookie\b")),
    ("web storage", re.compile(r"\b(?:localStorage|sessionStorage)\b")),
    ("a fetch response", re.compile(r"\.\s*(?:json|text)\s*\(\s*\)|\bfetch\s*\(")),
    ("an input value", re.compile(r"\.\s*value\b")),
    ("form data", re.compile(r"\bFormData\b")),
]
# Callback parameters that carry untrusted data.
_MESSAGE_PARAM = re.compile(
    r"(?:addEventListener\s*\(\s*['\"]message['\"]\s*,|\bonmessage\s*=)\s*"
    r"(?:async\s+)?(?:function\s*[\w$]*\s*)?\(?\s*([A-Za-z_$][\w$]*)"
)
_THEN_PARAM = re.compile(r"\.\s*then\s*\(\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?\(?\s*([A-Za-z_$][\w$]*)")
_RESPONSE_SOURCE = re.compile(r"\.\s*(?:json|text)\s*\(\s*\)|\bfetch\s*\(")

_ASSIGN = re.compile(r"(?<![\w$.])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(\+?=)(?![=>])")
_DESTRUCTURE = re.compile(r"\b(?:const|let|var)\s*([{\[])([^}\]]*)[}\]]\s*=(?![=>])")


@dataclass(frozen=True)
class SourceRef:
    """Where untrusted data enters: what it is and the line it is read on."""

    label: str
    line: int
    code: str


@dataclass(frozen=True)
class SinkVerdict:
    """What the value written to the sink is made of."""

    kind: str                     # "static" | "dynamic" | "source"
    severity: Severity
    source: Optional[SourceRef] = None


# ---------------------------------------------------------------------------
# Reading JavaScript text
# ---------------------------------------------------------------------------

def _skip_string(text: str, i: int) -> int:
    """Index after the string literal that starts at *i* (template fields included)."""
    quote = text[i]
    i += 1
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if quote == "`" and text.startswith("${", i):
            i = _skip_code(text, i + 2, "}")
            continue
        if ch == quote:
            return i + 1
        if ch == "\n" and quote != "`":
            return i                 # unterminated: stop at the line end
        i += 1
    return i


def _skip_code(text: str, i: int, closer: str) -> int:
    """Index after the *closer* that ends the code starting at *i*."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [closer]
    while i < len(text) and stack:
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i)
            continue
        if text.startswith("//", i):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = len(text) if end < 0 else end + 2
            continue
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch == stack[-1]:
            stack.pop()
        i += 1
    return i


_CONTINUES = re.compile(r"^\s*(?:[-+*/%?:.,|&]|\?\?|instanceof\b|in\b)")


def _expression(text: str, start: int, stop_at_comma: bool = False) -> Tuple[str, int]:
    """The expression that starts at *start*, and the index where it ends.

    It ends at a ``;``, at a bracket closing an outer one, at a top-level
    comma when *stop_at_comma*, or at a line break after a complete
    expression (automatic semicolon insertion).
    """
    i = start
    depth: List[str] = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    last = ""
    while i < len(text):
        ch = text[i]
        if ch in "'\"`":
            i = _skip_string(text, i)
            last = "x"
            continue
        if text.startswith("//", i) or text.startswith("/*", i):
            end = text.find("\n" if text[i + 1] == "/" else "*/", i)
            i = len(text) if end < 0 else end + (0 if text[i + 1] == "/" else 2)
            continue
        if not depth:
            if ch == ";" or ch in ")]}" or (stop_at_comma and ch == ","):
                break
            if ch == "\n" and last and last not in "+-*/%?:,|&=(!<>" and not _CONTINUES.match(text, i + 1):
                break
        if ch in pairs:
            depth.append(pairs[ch])
        elif depth and ch == depth[-1]:
            depth.pop()
        if not ch.isspace():
            last = ch
        i += 1
    return text[start:i].strip(), i


def _blank_strings(expr: str) -> Tuple[str, bool]:
    """*expr* with string contents removed but template fields kept as code.

    Returns the code and whether any string literal was present.
    """
    out: List[str] = []
    found = False
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch in "'\"`":
            found = True
            end = _skip_string(expr, i)
            if ch == "`":
                j = i + 1
                while j < end:
                    if expr[j] == "\\":
                        j += 2
                        continue
                    if expr.startswith("${", j):
                        close = _skip_code(expr, j + 2, "}")
                        out.append(" (" + _blank_strings(expr[j + 2:close - 1])[0] + ") ")
                        j = close
                        continue
                    j += 1
            out.append(' "" ')
            i = end
            continue
        out.append(ch)
        i += 1
    return "".join(out), found


def _drop_function_bodies(code: str) -> str:
    """*code* with the bodies of function expressions emptied.

    ``var Sizzle = (function (window) { ... location.href ... })(window)``
    does not make ``Sizzle`` URL data: a function's body is code, not its value.
    Expects string contents already blanked.
    """
    out: List[str] = []
    tail = ""                         # last two non-space characters
    i = 0
    while i < len(code):
        ch = code[i]
        if ch == "{" and (tail.endswith(")") or tail == "=>"):
            i = _skip_code(code, i + 1, "}")
            out.append("{}")
            tail = "}"
            continue
        out.append(ch)
        if not ch.isspace():
            tail = (tail + ch)[-2:]
        i += 1
    return "".join(out)


def _strip_sanitized(code: str) -> Tuple[str, bool]:
    """*code* with every ``DOMPurify.sanitize(...)`` call replaced by a literal."""
    found = False
    while True:
        m = _SANITIZE.search(code)
        if not m:
            return code, found
        found = True
        end = _skip_code(code, m.end(), ")")
        code = code[:m.start()] + ' "" ' + code[end:]


def _roots(code: str) -> List[str]:
    """Variable names the code reads (first part of member chains, no keywords)."""
    names = []
    for m in _IDENT.finditer(code):
        name = m.group(1)
        if name in _NOT_DATA:
            continue
        names.append(name)
    return names


class _Lines:
    """Line numbers and line texts of one file."""

    def __init__(self, text: str) -> None:
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        self.texts = text.split("\n")

    def number(self, index: int) -> int:
        return bisect_right(self.starts, index)

    def text(self, line: int) -> str:
        return self.texts[line - 1].strip()[:160]


def _direct_source(code: str) -> Optional[str]:
    for label, pattern in _SOURCES:
        if pattern.search(code):
            return label
    return None


# ---------------------------------------------------------------------------
# Function scopes
# ---------------------------------------------------------------------------

_NOT_FUNCTION = frozenset({"if", "for", "while", "switch", "catch", "with"})


class _Scopes:
    """Function bodies of one file, with their parameter names.

    A ``{`` opens a function body when it follows ``=>`` or a ``)`` that
    does not belong to ``if``/``for``/``while``/``switch``/``catch``.
    """

    def __init__(self, text: str) -> None:
        self.bodies: List[Tuple[int, int, List[str]]] = []      # (start, end, params)
        opens: List[Tuple[int, Optional[List[str]]]] = []
        parens: List[int] = []
        last_paren: Tuple[int, int] = (-1, -1)                  # (open, close) of the last ")"
        i = 0
        while i < len(text):
            ch = text[i]
            if ch in "'\"`":
                i = _skip_string(text, i)
                continue
            if text.startswith("//", i) or text.startswith("/*", i):
                end = text.find("\n" if text[i + 1] == "/" else "*/", i)
                i = len(text) if end < 0 else end + (0 if text[i + 1] == "/" else 2)
                continue
            if ch == "(":
                parens.append(i)
            elif ch == ")" and parens:
                last_paren = (parens.pop(), i)
            elif ch == "{":
                opens.append((i, self._params_before(text, i, last_paren)))
            elif ch == "}" and opens:
                start, params = opens.pop()
                if params is not None:
                    self.bodies.append((start, i, params))
            i += 1
        self.bodies.sort()

    @staticmethod
    def _params_before(text: str, brace: int, last_paren: Tuple[int, int]) -> Optional[List[str]]:
        """Parameter names when the ``{`` at *brace* opens a function body, else ``None``.

        Only a few characters before the brace are read, so this stays linear.
        """
        j = brace - 1
        while j >= 0 and text[j].isspace():
            j -= 1
        if j >= 1 and text[j] == ">" and text[j - 1] == "=":           # "=> {"
            j -= 2
            while j >= 0 and text[j].isspace():
                j -= 1
            if j >= 0 and text[j] == ")" and last_paren[1] == j:
                return _param_names(text[last_paren[0] + 1:j])
            m = re.search(r"([A-Za-z_$][\w$]*)$", text[max(0, j - 80):j + 1])
            return [m.group(1)] if m else []
        if j >= 0 and text[j] == ")" and last_paren[1] == j:
            word = re.search(r"([A-Za-z_$][\w$]*)\s*$", text[max(0, last_paren[0] - 40):last_paren[0]])
            if word and word.group(1) in _NOT_FUNCTION:
                return None
            return _param_names(text[last_paren[0] + 1:j])
        return None

    def function_at(self, index: int) -> Optional[Tuple[int, int, List[str]]]:
        """The innermost function body around *index*, or ``None`` at module level."""
        found = None
        for body in self.bodies:
            if body[0] > index:
                break
            if body[0] < index < body[1]:
                found = body
        return found

    def body_after(self, index: int) -> Optional[Tuple[int, int, List[str]]]:
        """The first function body that starts after *index* (a callback's body)."""
        for body in self.bodies:
            if body[0] >= index:
                return body
        return None


def _param_names(params: str) -> List[str]:
    """Names bound by a parameter list (defaults dropped, destructuring opened)."""
    names = []
    depth = 0
    part = ""
    for ch in params + ",":
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            target = part
            if "=" in target and not target.strip().startswith(("{", "[")):
                target = target.split("=")[0]
            names += [n for n in _roots(_blank_strings(target)[0]) if n not in ("const", "let", "var")]
            part = ""
            continue
        part += ch
    return names


# ---------------------------------------------------------------------------
# Variables in the file
# ---------------------------------------------------------------------------

@dataclass
class _Assignment:
    name: str
    pos: int                      # where the value is bound
    scope: int                    # start of the function body it belongs to, -1 at module level
    line: int
    append: bool                  # "+=" adds to the old value
    code: str                     # right-hand side, strings blanked, sanitizer calls removed
    sanitized_only: bool          # the value is a DOMPurify.sanitize() call and nothing else
    source: Optional[SourceRef] = None


class _FileFlow:
    """Assignments of every variable in one file and which carry untrusted data.

    A variable is looked up in the function it is used in and the functions
    around it; parameters hide variables of the same name outside. Within
    that, the last assignment before the use counts (with the ``+=`` after it).
    """

    def __init__(self, text: str, lines: _Lines) -> None:
        self.text = text
        self.lines = lines
        self.scopes = _Scopes(text)
        self.literals = _Literals(text)
        self._ends = {start: end for start, end, _ in self.scopes.bodies}
        self.assignments: Dict[str, List[_Assignment]] = {}
        self._collect()
        for items in self.assignments.values():
            items.sort(key=lambda a: a.pos)
        self._propagate()

    def _scope_of(self, pos: int) -> int:
        body = self.scopes.function_at(pos)
        return body[0] if body else -1

    def _add(self, name: str, pos: int, append: bool, rhs: str,
             source: Optional[SourceRef] = None, scope: Optional[int] = None) -> None:
        code, _ = _blank_strings(rhs)
        stripped, had_sanitizer = _strip_sanitized(_drop_function_bodies(code))
        only = had_sanitizer and not _roots(stripped)
        self.assignments.setdefault(name, []).append(_Assignment(
            name, pos, self._scope_of(pos) if scope is None else scope,
            self.lines.number(pos), append, stripped, only, source))

    def _collect(self) -> None:
        text = self.text
        for start, _, params in self.scopes.bodies:
            for name in params:                  # parameters: unknown, not a source
                self._add(name, start, False, "", scope=start)
        for m in _ASSIGN.finditer(text):
            if self.literals.contains(m.start()):
                continue
            rhs, _ = _expression(text, m.end(), stop_at_comma=True)
            self._add(m.group(1), m.start(), m.group(2) == "+=", rhs)
        for m in _DESTRUCTURE.finditer(text):
            if self.literals.contains(m.start()):
                continue
            rhs, _ = _expression(text, m.end(), stop_at_comma=True)
            for part in m.group(2).split(","):
                name = part.split("=")[0].split(":")[-1].strip().lstrip(".")
                if re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                    self._add(name, m.start(), False, rhs)
        for pattern, label, guard in ((_MESSAGE_PARAM, "postMessage data", None),
                                      (_THEN_PARAM, "a fetch response", _RESPONSE_SOURCE)):
            for m in pattern.finditer(text):
                if self.literals.contains(m.start()):
                    continue
                if guard is not None:
                    statement_start = max(text.rfind(";", 0, m.start()), text.rfind("\n\n", 0, m.start()))
                    if not guard.search(_blank_strings(text[statement_start + 1:m.start()])[0]):
                        continue
                line = self.lines.number(m.start())
                ref = SourceRef(label, line, self.lines.text(line))
                body = self.scopes.body_after(m.end())
                if body is not None and m.group(1) in body[2]:
                    self._add(m.group(1), body[0] + 1, False, "", ref, scope=body[0])
                else:                            # "e => el.innerHTML = e.data": no braces
                    self._add(m.group(1), m.start(), False, "", ref)

    def _propagate(self) -> None:
        for items in self.assignments.values():
            for a in items:
                if a.source is None:
                    label = _direct_source(a.code)
                    if label:
                        a.source = SourceRef(label, a.line, self.lines.text(a.line))
        changed = True
        while changed:
            changed = False
            for items in self.assignments.values():
                for a in items:
                    if a.source is not None or a.sanitized_only:
                        continue
                    for root in _roots(a.code):
                        # "html = html + x" reads the value html had before
                        at = a.pos - 1 if root == a.name and not a.append else a.pos
                        ref = self.source_of(root, at)
                        if ref is not None:
                            a.source = ref
                            changed = True
                            break

    def _visible(self, a: _Assignment, pos: int) -> bool:
        return a.scope == -1 or a.scope < pos < self._ends.get(a.scope, -1)

    def _current(self, name: str, pos: int) -> List[_Assignment]:
        """Assignments that make up *name*'s value at *pos*."""
        visible = [a for a in self.assignments.get(name, ()) if self._visible(a, pos)]
        if not visible:
            return []
        # the innermost scope that binds the name wins (parameters hide outer names)
        inner = max(a.scope for a in visible)
        visible = [a for a in visible if a.scope == inner]
        before = [a for a in visible if a.pos <= pos]
        if not before:
            return visible            # assigned later (hoisting, callbacks): any of them
        result: List[_Assignment] = []
        for a in reversed(before):
            result.append(a)
            if not a.append:
                break
        return result

    def source_of(self, name: str, pos: int) -> Optional[SourceRef]:
        for a in self._current(name, pos):
            if a.source is not None:
                return a.source
        return None

    def sanitized(self, name: str, pos: int) -> bool:
        current = self._current(name, pos)
        return bool(current) and all(a.sanitized_only for a in current)


class _Literals:
    """Where the string literals and comments of a file are (one pass, then binary search)."""

    def __init__(self, text: str) -> None:
        starts: List[int] = []
        ends: List[int] = []
        i = 0
        while i < len(text):
            ch = text[i]
            if ch in "'\"`":
                end = _skip_string(text, i)
                starts.append(i)
                ends.append(end)
                i = end
                continue
            if text.startswith("//", i) or text.startswith("/*", i):
                stop = text.find("\n" if text[i + 1] == "/" else "*/", i + 2)
                end = len(text) if stop < 0 else stop + (0 if text[i + 1] == "/" else 2)
                starts.append(i)
                ends.append(end)
                i = end
                continue
            i += 1
        self.starts = starts
        self.ends = ends

    def contains(self, index: int) -> bool:
        k = bisect_right(self.starts, index) - 1
        return k >= 0 and index < self.ends[k]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

class HtmlSinkAnalyzer:
    """Rates the HTML sinks of one file. Build once per file, ask per sink."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._flow: Optional[_FileFlow] = None
        self._lines = _Lines(text)

    @property
    def flow(self) -> _FileFlow:
        if self._flow is None:
            self._flow = _FileFlow(self.text, self._lines)
        return self._flow

    def value_at(self, rule_id: str, start: int) -> str:
        """The expression written to the sink whose match ends at *start*."""
        if rule_id == "JS007":        # insertAdjacentHTML(position, html)
            _, comma = _expression(self.text, start, stop_at_comma=True)
            if comma < len(self.text) and self.text[comma] == ",":
                start = comma + 1
            else:
                return ""
        if rule_id in ("JS005", "JS007"):
            parts = []
            while True:               # document.write(a, b) writes a + b
                part, end = _expression(self.text, start, stop_at_comma=True)
                parts.append(part)
                if end >= len(self.text) or self.text[end] != ",":
                    break
                start = end + 1
            return " + ".join(p for p in parts if p)
        return _expression(self.text, start, stop_at_comma=True)[0]

    def assess(self, rule_id: str, line: int, match_end: int) -> Optional[SinkVerdict]:
        """Verdict for the sink matched on *line*; ``None`` when it needs no finding."""
        pos = self._lines.starts[line - 1] + match_end
        value = self.value_at(rule_id, pos)
        code, _ = _blank_strings(value)
        code, had_sanitizer = _strip_sanitized(_drop_function_bodies(code))
        all_roots = _roots(code)
        roots = [r for r in all_roots if not self.flow.sanitized(r, pos)]
        sanitized_any = had_sanitizer or len(roots) < len(all_roots)

        label = _direct_source(code)
        if label:
            return SinkVerdict("source", Severity.HIGH, SourceRef(label, line, self._lines.text(line)))
        for root in roots:
            ref = self.flow.source_of(root, pos)
            if ref is not None:
                return SinkVerdict("source", Severity.HIGH, ref)
        if roots:
            return SinkVerdict("dynamic", Severity.MEDIUM)
        if sanitized_any or _EMPTY.fullmatch(value):
            return None               # sanitized, or clearing the element: no HTML parsed
        return SinkVerdict("static", Severity.LOW)
