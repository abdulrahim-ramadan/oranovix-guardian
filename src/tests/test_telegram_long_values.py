"""Long values in Telegram messages, and tokens in error texts.

Telegram refuses a part whose HTML does not parse ("can't parse
entities"), and the outbox would retry it for 48 hours. So no value may
grow a line beyond the limit, and a line that still has to be cut is cut
outside tags and entities, with the open tags closed and reopened.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import List, Tuple

import pytest

from oranovix_guardian.core.language_manager import LanguageManager
from oranovix_guardian.notify.redaction import REDACTED, safe_error_text
from oranovix_guardian.notify.render import MAX_VALUE, ReportRenderer, cap
from oranovix_guardian.notify.report import DailyReport
from oranovix_guardian.notify.telegram import MAX_MESSAGE, split_message

ALLOWED = {"b", "i", "code", "a"}
BAD_ENTITY = re.compile(r"&(?!(?:amp|lt|gt|quot|#\d+|#x[0-9a-fA-F]+);)")


class TagChecker(HTMLParser):
    """What Telegram checks: only known tags, properly nested and closed."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: List[str] = []
        self.errors: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, "str | None"]]) -> None:
        if tag not in ALLOWED:
            self.errors.append(f"unknown <{tag}>")
        self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unexpected </{tag}>")
        else:
            self.stack.pop()


def check_part(part: str) -> None:
    assert len(part) <= MAX_MESSAGE
    assert not BAD_ENTITY.search(part), "a cut entity"
    assert "<" not in re.sub(r"</?(?:b|i|code)>|<a href=\"[^\"<>]*\">|</a>", "", part), "a cut tag"
    checker = TagChecker()
    checker.feed(part)
    checker.close()
    assert checker.errors == [] and checker.stack == []


def report_with_path(path: str) -> DailyReport:
    now = datetime(2026, 11, 28, 8, 0, tzinfo=timezone.utc)
    return DailyReport(now=now, since=now, feed_checked=False, feed_new=0, feed_exposed=0, feed_hits=(), sites=(),
                       sentinel_by_severity={}, sentinel_top_rules=(), sentinel_networks=(),
                       integrity_by_severity={"CRITICAL": 1}, integrity_paths=(("CRITICAL", path),))


# ---------------------------------------------------------------------------
# Values are capped before they are escaped
# ---------------------------------------------------------------------------

def test_cap() -> None:
    assert MAX_VALUE == 300
    assert cap("short") == "short"
    assert cap("x" * 300) == "x" * 300
    capped = cap("x" * 301)
    assert len(capped) == 300 and capped.endswith("…")


def test_cap_counts_characters_before_escaping() -> None:
    """300 ampersands stay 300 characters; the escaping happens later."""
    assert cap("&" * 300) == "&" * 300


def test_a_ten_thousand_character_path_is_capped_in_every_form() -> None:
    path = "C:\\srv\\" + "a&b<c>" * 1700
    renderer = ReportRenderer(LanguageManager().t)
    report = report_with_path(path)

    text = renderer.text(report)
    assert path not in text and cap(path) in text

    telegram = renderer.telegram_html(report)
    assert html.escape(cap(path), quote=False) in telegram
    for part in split_message(telegram):
        check_part(part)

    email = renderer.email_html(report)
    assert html.escape(cap(path), quote=False) in email


def test_a_long_feed_title_project_and_network_are_capped() -> None:
    from oranovix_guardian.notify.report import ScanSummary

    long = "p" * 5000
    now = datetime(2026, 11, 28, 8, 0, tzinfo=timezone.utc)
    report = DailyReport(now=now, since=now, feed_checked=False, feed_new=0, feed_exposed=0, feed_hits=(), sites=(),
                         sentinel_by_severity={"HIGH": 1}, sentinel_top_rules=((long, 3),),
                         sentinel_networks=((long, 2),), integrity_by_severity={}, integrity_paths=(),
                         last_scan=ScanSummary(date=now, project=long, counts={"HIGH": 1}))
    text = ReportRenderer(LanguageManager().t).text(report)
    assert long not in text
    assert all(len(line) < 700 for line in text.splitlines())


# ---------------------------------------------------------------------------
# A line that still has to be cut
# ---------------------------------------------------------------------------

def test_a_long_code_line_is_cut_outside_tags_and_entities() -> None:
    path = "/srv/" + "a&b" * 3400                       # 10 205 characters, many entities
    line = "• CRITICAL <code>" + html.escape(path, quote=False) + "</code>"
    parts = split_message("<b>Title</b>\n" + line + "\n<i>footer</i>")
    assert len(parts) > 1
    for part in parts:
        check_part(part)
    joined = re.sub(r"</code>\n?<code>", "", "\n".join(parts))
    assert html.escape(path, quote=False) in joined


def test_a_long_link_line_reopens_the_link_with_its_href() -> None:
    line = '<b><a href="https://example.org/x?a=1&amp;b=2">' + "T&amp;" * 2000 + "</a></b>"
    parts = split_message(line)
    assert len(parts) > 1
    for part in parts:
        check_part(part)
        assert part.startswith('<b><a href="https://example.org/x?a=1&amp;b=2">')
        assert part.endswith("</a></b>")


@pytest.mark.parametrize("limit", [40, 41, 57, 100])
def test_small_limits_never_cut_an_entity(limit: int) -> None:
    line = "<code>" + "&amp;&lt;x&gt;" * 50 + "</code>"
    parts = split_message(line, limit=limit)
    for part in parts:
        assert len(part) <= limit
        assert not BAD_ENTITY.search(part)
        assert part.startswith("<code>") and part.endswith("</code>")


def test_short_messages_are_unchanged() -> None:
    text = "<b>a</b>\n<code>b</code>\n"
    assert split_message(text) == [text]


def test_lines_are_still_kept_together_when_they_fit() -> None:
    lines = [f"<b>line {i}</b>" for i in range(1000)]
    parts = split_message("\n".join(lines))
    assert all(len(p) <= MAX_MESSAGE for p in parts)
    assert "\n".join(parts).split("\n") == lines


# ---------------------------------------------------------------------------
# URL-encoded bot token
# ---------------------------------------------------------------------------

def token_parts() -> Tuple[str, str]:
    digits = "".join(str((i * 7) % 10) for i in range(10))
    secret = "".join("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-"[i % 38] for i in range(35))
    return digits, secret


@pytest.mark.parametrize("colon", [":", "%3A", "%3a"])
def test_a_bot_token_in_a_path_is_redacted_without_knowing_it(colon: str) -> None:
    digits, secret = token_parts()
    text = safe_error_text(f"HTTP 401 for /bot{digits}{colon}{secret}/sendMessage")
    assert secret not in text and digits not in text
    assert REDACTED in text


@pytest.mark.parametrize("colon", [":", "%3A", "%3a"])
def test_a_bare_token_is_redacted_without_knowing_it(colon: str) -> None:
    digits, secret = token_parts()
    text = safe_error_text(f"rejected token {digits}{colon}{secret}")
    assert secret not in text


def test_a_known_token_is_redacted_in_the_encoded_form() -> None:
    digits, secret = token_parts()
    token = f"{digits}:{secret}"
    text = safe_error_text(f"failed: {digits}%3A{secret}", secrets=[token])
    assert secret not in text
