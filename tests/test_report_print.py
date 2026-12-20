"""Both client print paths show the same brief, never in place of the full audit."""

import re
from html import unescape

from suveren.checks import Check, Status
from suveren.models import Report
from suveren.report import _brief_note, render_html, render_summary_html, write_html, write_summary


def _brief(markup: str) -> str:
    # Strip markup so the offline brief is compared by what the reader receives.
    article = (
        markup.split('<article class="client-sheet', 1)[1].split(">", 1)[1].split("</article>")[0]
    )
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", article)).split())


def test_shortening_an_owner_note_never_cuts_a_qualifier_in_half():
    useful = "Передайте настройки владельцу DNS."
    caveat = "Отсутствие входящей почты само по себе не означает, что домен не отправляет письма."
    assert _brief_note(f"{useful} {caveat}", 72) == useful
    assert _brief_note(caveat, 50) == "Подробности и порядок действий см. в полном отчёте."


def test_two_exports_share_the_client_sheet_and_keep_full_audit(tmp_path):
    report = Report(
        "shop.example",
        requested_path="/catalog/",
        facts={"extra_pages": [{}], "page_problem": None},
        checks=[
            Check("Магазин", "Лимит выборки", Status.UNKNOWN, id="EX-001"),
            Check("Магазин", "Редакционный признак", Status.OK, id="EX-002"),
        ],
    )
    full = write_html(report, tmp_path / "full.html").read_text("utf-8")
    short = write_summary(report, tmp_path / "short.html").read_text("utf-8")
    sheet = _brief(full)
    assert sheet == _brief(short)
    assert "/catalog/" in sheet and "Проверено страниц: 2" in sheet
    assert "Результат неполный" in sheet and "Без результата: 1 из 2" in sheet
    assert 'id="print-full" checked' in full and 'id="print-client"' in full
    assert 'id="print-client"' not in short and 'id="EX-002"' in full
    assert 'id="EX-002"' not in short


def test_print_summary_caps_actions_without_suppressing_full_items():
    checks = [
        Check("Контент", f"Страница {i}", Status.WARN, id=f"EX-{i}", recommendation=f"Шаг {i}.")
        for i in range(1, 8)
    ]
    report = Report("shop.example", checks=checks)
    full = render_html(report)
    assert _brief(full) == _brief(render_summary_html(report))
    for c in checks:
        assert f'id="{c.id}"' in full
    assert full.count('class="client-task-meta"') == 3


def test_full_report_keeps_its_closing_material_together_outside_the_client_sheet():
    report = Report("example.invalid", notes=["Scope note."])
    full = render_html(report)
    ending = full.split('<div class="report-ending">', 1)[1]
    end, brief = ending.split('<article class="client-sheet', 1)
    assert end.index('id="services"') < end.index("Scope note.") < end.index("</footer>")
    assert end.rstrip().endswith("</div>") and "Scope note." not in brief
    assert "report-ending" not in render_summary_html(report).split("<body>", 1)[1]
