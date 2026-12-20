"""Navigation is generated from the same sections as the offline HTML report."""

import os
import re
from html.parser import HTMLParser

import pytest

from suveren.checks import Check, Evidence, Status
from suveren.models import Report
from suveren.report import render_html, write_html


class _Menu(HTMLParser):
    """Read the report navigation and the real fragment targets, without dependencies."""

    def __init__(self) -> None:
        super().__init__()
        self.in_nav = self.in_details = self.in_summary = False
        self.summary: list[str] = []
        self.hrefs: list[str] = []
        self.ids: list[str] = []
        self.inputs: dict[str, dict[str, str | None]] = {}
        self.labels: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if ident := values.get("id"):
            self.ids.append(ident)
        if tag == "nav":
            self.in_nav = True
        if tag == "details" and self.in_nav:
            assert "open" not in values
            self.in_details = True
        if tag == "summary" and self.in_details:
            self.in_summary = True
        if tag == "a" and self.in_details:
            self.hrefs.append(values["href"])
        if tag == "input" and values.get("id"):
            self.inputs[values["id"]] = values
        if tag == "label" and values.get("for"):
            self.labels.append(values["for"])

    def handle_data(self, data):
        if self.in_summary:
            self.summary.append(data)

    def handle_endtag(self, tag):
        if tag == "summary":
            self.in_summary = False
        if tag == "details":
            self.in_details = False
        if tag == "nav":
            self.in_nav = False


def test_native_section_menu_counts_only_rendered_destinations():
    report = Report(
        "site.invalid",
        checks=[Check("Локальная проверка", "Подтверждена", Status.WARN, id="DEMO-1")],
        notes=["Пояснение к примеру."],
    )
    for item in (report, Report("empty.invalid")):
        menu = _Menu()
        menu.feed(render_html(item))
        assert "#services" in menu.hrefs
        assert len(menu.hrefs) == len(set(menu.hrefs))
        assert f"({len(menu.hrefs)})" in "".join(menu.summary)
        assert all(href.startswith("#") and menu.ids.count(href[1:]) == 1 for href in menu.hrefs)


def test_filters_follow_actions_and_are_labelled_keyboard_controls():
    check = Check(
        "Тест", "Ручной результат", Status.WARN, recommendation="Сверьте запись.", id="DEMO-1"
    )
    html = render_html(Report("site.invalid", checks=[check]))
    menu = _Menu()
    menu.feed(html)
    assert 'href="#report-details"' in html
    assert re.search(r'<div\b[^>]*id="report-details"[^>]*tabindex="-1"', html)
    assert html.index('id="todo"') < html.index('id="report-details"') < html.index('id="risks"')
    filters = {k for k in menu.inputs if k.startswith("flt-")}
    assert filters == {"flt-all", "flt-attention", "flt-unknown", "flt-ok"}
    assert all(
        menu.inputs[k]["type"] == "radio" and menu.inputs[k]["name"] == "flt" for k in filters
    )
    assert [k for k in filters if "checked" in menu.inputs[k]] == ["flt-all"]
    # CSS cannot change a native disclosure's open state for assistive technology.
    assert "expand-all" not in menu.inputs
    assert all(menu.labels.count(k) == 1 for k in filters)
    assert 'href="#report-details"' not in render_html(Report("empty.invalid"))


def test_navigation_in_sandboxed_chromium(tmp_path):
    """Opt in with SUVEREN_TEST_CHROMIUM=/path/to/chromium; no targets or network required."""
    exe = os.environ.get("SUVEREN_TEST_CHROMIUM")
    if not exe:
        pytest.skip("Set SUVEREN_TEST_CHROMIUM to test against a real Chromium executable")
    pw = pytest.importorskip("playwright.sync_api")
    report = Report(
        "site.invalid",
        checks=[
            Check("Тест", "Подтверждена", Status.FAIL, id="DEMO-F"),
            Check(
                "Тест",
                "Не определено",
                Status.UNKNOWN,
                id="DEMO-U",
                evidence=[Evidence("html", "Источник", "Офлайн-запись")],
            ),
        ],
    )
    url = write_html(report, tmp_path / "report.html").resolve().as_uri()
    with pw.sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=exe, chromium_sandbox=True)
        for width in (320, 900):
            page = browser.new_page(viewport={"width": width, "height": 760}, offline=True)
            page.goto(url)
            page.keyboard.press("Tab")
            assert page.locator(".report-skip").evaluate("e => e === document.activeElement")
            page.keyboard.press("Enter")
            page.keyboard.press("Tab")
            for _ in range(2):
                page.keyboard.press("ArrowRight")
            assert page.locator("#flt-unknown").is_checked()
            assert not page.locator("#DEMO-F").is_visible()
            assert page.locator("#DEMO-U").is_visible()
            assert page.locator(".filters label").evaluate_all(
                "els => els.every(e => {const r=e.getBoundingClientRect(); "
                "return r.left >= 0 && r.right <= innerWidth && r.height >= 32;})"
            )
            details = page.locator("#DEMO-U details.evidence")
            toggle = details.locator("summary")
            data = details.locator("dl")
            toggle.focus()
            # Playwright's cross-browser ARIA snapshot normalises <summary> to text;
            # inspect the native Chromium disclosure node a screen reader actually sees.
            ax = page.context.new_cdp_session(page)
            doc = ax.send("DOM.getDocument")["root"]["nodeId"]
            summary_id = ax.send(
                "DOM.querySelector",
                {"nodeId": doc, "selector": "#DEMO-U details.evidence > summary"},
            )["nodeId"]
            for key, opened in (("Enter", True), ("Space", False)):
                page.keyboard.press(key)
                assert details.evaluate("e => e.open") is opened
                assert data.is_visible() is opened
                node = ax.send(
                    "Accessibility.getPartialAXTree",
                    {"nodeId": summary_id, "fetchRelatives": False},
                )["nodes"][0]
                expanded = next(
                    p["value"]["value"] for p in node["properties"] if p["name"] == "expanded"
                )
                assert expanded is opened
                assert ("Офлайн-запись" in details.aria_snapshot()) is opened
            assert not page.locator(".section-links a").first.is_visible()
            assert not page.locator(".print-panel").is_visible()
            summary = page.locator(".section-menu > summary")
            summary.focus()
            page.keyboard.press("Space")
            page.keyboard.press("Tab")
            assert page.locator(".section-links a").first.evaluate(
                "e => e === document.activeElement"
            )
            assert page.locator(".section-links a").evaluate_all(
                "els => els.every(e => e.getBoundingClientRect().right <= innerWidth)"
            )
            # A shared evidence link must still work when a different filter is active.
            page.goto(url + "#DEMO-F")
            assert page.locator("#flt-unknown").is_checked()
            assert page.locator("#DEMO-F").is_visible()
            page.close()
        browser.close()
