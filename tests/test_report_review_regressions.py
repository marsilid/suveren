"""The owner's handoff, client brief and studio shortlist must not erase a result."""

from io import StringIO

from rich.console import Console

from suveren.catalog import BY_ID
from suveren.checks import Check, Status
from suveren.cli import batch_row
from suveren.models import Category, Dependency, Finding, Report, Severity
from suveren.report import render_html, render_summary_html, summary_tiles, write_batch_html
from suveren.view import print_scan, summary_panel


def check(key, status, **kwargs):
    spec = BY_ID[key]
    return Check(spec.group, spec.title, status, id=key, **kwargs)


def test_accepted_fail_is_neither_a_task_nor_a_clean_result(tmp_path):
    c = check(
        "SUV-MAIL-003",
        Status.FAIL,
        accepted={"author": "Студия", "reason": "Принято владельцем.", "until": "2030-01-01"},
    )
    r = Report("owner.invalid", checks=[c])
    for writer in (render_html, render_summary_html):
        text = writer(r)
        assert "Принятые риски: 1." in text and "Серьёзных рисков не найдено" not in text
        assert "Открытых задач по подтверждённым находкам нет." in text
        assert 'class="client-task-meta"' not in text
    assert r.to_dict()["checks"][0]["status"] == "fail"
    assert c.title in batch_row(r)["top_risks"] and "риск принят" in batch_row(r)["top_risks"]
    # Do not lose the exception just because there is a second, still-open task.
    r.checks.append(check("SUV-LAW-001", Status.WARN))
    short = render_summary_html(r)
    assert (
        "Принятые риски: 1." in short
        and "Открытых задач по подтверждённым находкам нет" not in short
    )


def test_studio_shortlist_in_html_and_csv_includes_check_without_any_dependency(tmp_path):
    c = check("SUV-MAIL-003", Status.FAIL)
    r = Report("shop.invalid", checks=[c])

    def displayed():
        html = write_batch_html([r], [], tmp_path / "index.html").read_text("utf8")
        return html.split('<td data-label="Главные риски">', 1)[1].split("</td>", 1)[0]

    assert batch_row(r)["top_risks"] == displayed() == f"проблема: {c.title}"
    # A dependency-only profile still has useful risks, and the same top three in both formats.
    r.findings.append(Finding(Category.CDN, "Внешний CDN", Severity.HIGH, "", ""))
    r.checks.append(check("SUV-WEB-004", Status.WARN))
    assert batch_row(r)["top_risks"].split("; ") == displayed().split("<br>")
    r.checks = []
    assert batch_row(r)["top_risks"] == displayed() == "Внешний CDN"


def test_laws_only_conditional_fine_has_one_reachable_table_and_terminal_line():
    for key, status, article in (
        ("SUV-LAW-001", Status.FAIL, "13.55"),
        ("SUV-LAW-002", Status.WARN, "13.56"),
    ):
        r = Report("shop.invalid", checks=[check(key, status)])
        full = render_html(r)
        assert full.count('id="fines"') == 1 and 'href="#fines"' in full
        assert "КоАП, ст. " + article in full
        tile = next(t for t in summary_tiles(r) if t["label"] == "Штрафы по КоАП")
        assert tile["href"] == "#fines" and tile["value"] == "возможны: 1"
        stream = StringIO()
        print_scan(Console(file=stream, width=160, color_system=None), r)
        assert "Штраф возможен при условиях: 1" in stream.getvalue()


def test_cutoff_terminal_and_tile_separate_difference_from_proven_breakage():
    r = Report(
        "shop.invalid", checks=[check("SUV-CUT-002", Status.WARN, details="Изменился шрифт.")]
    )
    for expected in ("есть отличия", "риск недоступности"):
        text = StringIO()
        Console(file=text, width=180, color_system=None).print(summary_panel(r))
        assert expected in text.getvalue() and "сломается" not in text.getvalue()
        assert (
            next(t for t in summary_tiles(r) if t["label"] == "Без иностранных сервисов")["value"]
            == expected
        )
        r.checks.append(check("SUV-CUT-001", Status.FAIL))


def test_country_schema_describes_the_exported_percentage_of_known_dependencies():
    import json
    from importlib.resources import files

    report = Report(
        "owner.invalid",
        dependencies=[
            Dependency(Category.CDN, f"Provider {i}", country, "")
            for i, country in enumerate(("RU", "RU", "US", None))
        ],
    )
    assert report.to_dict()["countries"] == {"RU": 67, "US": 33}
    props = json.loads(files("suveren").joinpath("data/report.schema.json").read_text("utf8"))[
        "properties"
    ]["countries"]
    assert "в процентах" in props["description"] and "с известной страной" in props["description"]
    assert props["additionalProperties"]["maximum"] == 100


def test_unknown_jurisdiction_is_not_shown_as_a_green_dependency_result(tmp_path):
    report = Report(
        "owner.invalid",
        dependencies=[
            Dependency(Category.CDN, "Известный владелец", "RU", ""),
            Dependency(Category.MAIL, "Неизвестный владелец", None, ""),
        ],
    )
    stream = StringIO()
    print_scan(Console(file=stream, width=160, color_system=None), report)
    terminal = stream.getvalue()
    assert "Страна владельца не установлена: 1 из 2" in terminal
    assert "✓ не найдены" not in terminal and "охват неполный" in terminal
    assert "Охват зависимостей неполный" in render_summary_html(report)
    assert "По полученным данным иностранные зависимости не подтверждены" in render_html(report)
    batch = write_batch_html([report], [], tmp_path / "index.html").read_text("utf8")
    assert 'data-label="Независимость"' in batch and "охват неполный" in batch
