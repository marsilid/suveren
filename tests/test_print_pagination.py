"""Optional A4 pagination regression: a real Chromium, local documents, no site access."""

import asyncio
import os
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from suveren import render
from suveren.models import Category, Dependency, Report
from suveren.report import write_html, write_summary


def test_a4_keeps_sources_and_notes_on_substantive_pages(tmp_path, monkeypatch):
    executable = os.environ.get("SUVEREN_TEST_CHROMIUM")
    if not executable:
        pytest.skip("Set SUVEREN_TEST_CHROMIUM to a sandbox-capable Chromium executable")
    pw = pytest.importorskip("playwright.async_api")
    pdf = pytest.importorskip("pypdf")  # Optional for this test only; never needed by the app.

    @asynccontextmanager
    async def local_session(*, timeout, allow_files):
        assert allow_files
        async with pw.async_playwright() as driver:
            browser = await driver.chromium.launch(
                executable_path=executable, headless=True, chromium_sandbox=True
            )
            try:
                context = await browser.new_context(offline=True)
                yield SimpleNamespace(_context=context, _error=pw.Error)
            finally:
                await browser.close()

    monkeypatch.setattr(render, "BrowserSession", local_session)

    async def check(count, note_count):
        # Four rows once left the last line of the legal notice on a sheet of
        # its own. Also cover an inventory that must fragment and long notes.
        report = Report(
            "example.invalid",
            started_at=datetime(2026, 1, 1, tzinfo=UTC),
            notes=[f"Note-{i:02}." for i in range(note_count)],
            dependencies=[
                Dependency(Category.CDN, f"Service-{i:02}", "RU", f"Record-{i:02}")
                for i in range(count)
            ],
        )
        for fmt, writer in (("full", write_html), ("brief", write_summary)):
            stem = f"{count}-{note_count}-{fmt}"
            result = await render.print_pdf(
                writer(report, tmp_path / f"{stem}.html"), tmp_path / f"{stem}.pdf"
            )
            pages = [page.extract_text() for page in pdf.PdfReader(result).pages]
            if fmt == "brief":
                assert len(pages) == 1 and "Сводка для клиента" in pages[0]
                continue
            content = " ".join(pages)
            for i in range(count):
                assert f"Record-{i:02}" in content
            for i in range(note_count):
                assert f"Note-{i:02}." in content
            assert "Отчёт создан Suveren" in pages[-1]
            assert f"Note-{note_count - 1:02}." in pages[-1]
            if note_count <= 2:
                # Not just a notice or one orphan note on an extra empty page.
                assert f"Record-{count - 1:02}" in pages[-1]
                assert "Note-00." in pages[-1] and "Note-01." in pages[-1]

    for count, note_count in ((4, 2), (25, 2), (35, 50)):
        asyncio.run(check(count, note_count))


def test_long_client_identity_and_disclaimer_fit_a4_in_both_print_modes(tmp_path):
    """The long-name regression must not shrink a hostname to a different dotted prefix."""
    import io

    from suveren.brand import Brand
    from suveren.checks import Check, Evidence, Status

    exe = os.environ.get("SUVEREN_TEST_CHROMIUM")
    if not exe:
        pytest.skip("Set SUVEREN_TEST_CHROMIUM to a sandbox-capable Chromium executable")
    pw = pytest.importorskip("playwright.sync_api")
    pdf = pytest.importorskip("pypdf")
    # Three unusually long, valid DNS labels; long-but-bounded brief notes,
    # an accepted risk, a conditional fine and three distinct open handoffs.
    host = ".".join(ch * 60 for ch in "abc") + ".example"
    brand = Brand("Локальная демонстрационная студия " * 4)
    report = Report(
        host,
        requested_path="/" + "демо-путь/" * 16,
        requested_scheme="http",
        facts={
            "final_url": f"https://{host}/принятая-страница/?token=DEMO-PRIVATE",
            "page_problem": None,
            "extra_pages": [f"https://{host}/contact"],
            "inner_page_coverage": {
                "attempted": 4,
                "readable": 1,
                "skipped": {"unreadable": 2, "truncated": 1},
            },
        },
        checks=[
            Check(
                "Наблюдения",
                f"Marker{i} " + "описание наблюдения " * 8,
                Status.FAIL,
                id=f"EX-{i}",
                recommendation=("Сверьте с владельцем результаты проверки " * 5).strip()
                + f" End{i}.",
            )
            for i in range(3)
        ],
    )
    report.checks[0].evidence = [Evidence("html", "Подробность", "PAPER-EVIDENCE-000")]
    report.checks += [
        Check(
            "Другие требования законов",
            "Локальный пример",
            Status.FAIL,
            id="SUV-LAW-001",
            accepted={"author": "Студия", "reason": "Фикстура.", "until": "2030-01-01"},
        ),
        Check("Наблюдения", "Без результата", Status.UNKNOWN, id="EX-U"),
    ]
    with pw.sync_playwright() as driver:
        browser = driver.chromium.launch(executable_path=exe, headless=True, chromium_sandbox=True)
        for writer in (write_summary, write_html):
            page = browser.new_page(offline=True)
            page.goto(
                writer(report, tmp_path / (writer.__name__ + ".html"), brand).resolve().as_uri()
            )
            if writer is write_html:
                # The full browser print still includes closed native evidence, without
                # a fake global expansion state or an injected script.
                assert not page.locator("#EX-0 details.evidence").evaluate("e => e.open")
                raw = page.pdf(format="A4", prefer_css_page_size=True)
                full_text = " ".join(p.extract_text() for p in pdf.PdfReader(io.BytesIO(raw)).pages)
                assert "PAPER-EVIDENCE-000" in full_text
                page.locator(".print-choice > summary").click()
                page.locator("#print-client").check()
            page.emulate_media(media="print")
            headings = page.get_by_role("heading", level=1)
            assert headings.count() == 1 and headings.inner_text() == host
            assert (
                page.get_by_role("heading", level=2, name="Главные риски и что сделать").count()
                == 1
            )
            page.evaluate("document.fonts.ready")
            data = page.pdf(format="A4", prefer_css_page_size=True, print_background=True)
            pages = pdf.PdfReader(io.BytesIO(data)).pages
            assert len(pages) == 1
            text = " ".join(pages[0].extract_text().split())
            assert host in text.replace(" ", "")
            assert "Принятые риски: 1." in text and "не юридическое заключение" in text
            for i in range(3):
                assert f"Marker{i}" in text and f"End{i}." in text
            assert "В сумму они не входят." in text
            assert "После перенаправления" in text
            assert "Внутренние страницы: учтено 1 из 4 попыток" in text
            assert "DEMO-PRIVATE" not in text
            page.close()
        browser.close()
