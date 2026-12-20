"""First-screen scope and metrics, rendered via the normal report writer, offline."""

from suveren.analyze import analyze
from suveren.catalog import BY_ID
from suveren.checks import Check, Status
from suveren.collect import Facts
from suveren.models import UNSEEN_CAP, Category, Dependency, Report
from suveren.report import render_html, render_summary_html, summary_tiles, write_html
from suveren.report_overview import report_overview


def _check(i: str, status: Status) -> Check:
    spec = BY_ID[i]
    return Check(spec.group, spec.title, status, id=i)


def _first_screen(html: str) -> str:
    return html.split('<div class="audit-heading">', 1)[1].split('<div class="tiles">', 1)[0]


def test_header_shows_requested_path_actual_pages_and_separate_score(tmp_path):
    report = Report(
        "shop.example",
        requested_path="/shop/?secret=original",
        facts={
            "domain": "shop.example",
            "final_url": "https://shop.example/shop/?secret=final",
            "page_problem": None,
            "extra_pages": [f"https://shop.example/shop/{i}/" for i in range(6)],
            "scan_scope": {"pages": 25, "browser": True},
            "rendered": True,
        },
        dependencies=[
            Dependency(Category.CDN, "Example CDN", "US", ""),
            Dependency(Category.TLS, "Example CA", "US", ""),
            Dependency(Category.DNS, "Example DNS", None, ""),
        ],
        checks=[
            _check("SUV-PD-001", Status.UNKNOWN),
            _check("SUV-WEB-004", Status.WARN),
            _check("SUV-PD-008", Status.OK),
        ],
    )
    score_before_render = report.score
    page = write_html(report, tmp_path / "report.html").read_text(encoding="utf-8")
    hero = _first_screen(page)
    assert "Старт: <code>/shop/</code>" in hero and "Проверено страниц: <b>7</b>" in hero
    assert "Режим: браузер" in hero and "Без результата: 1 из 3 проверок" in hero
    assert "Общая оценка" in hero and "Независимость" in hero and "США: 2 из 2" in hero
    assert "Не вошли в подсчёт: 1" in hero and "К действиям" in hero
    assert "список ниже" not in hero and "запустите проверку в режиме браузера" not in hero
    assert "secret=" not in page
    # An objective test result and a score must not be changed by report rendering.
    assert report.checks[0].status is Status.UNKNOWN and report.score == score_before_render
    assert report.score == UNSEEN_CAP  # One dependency has an unknown jurisdiction.


def test_no_page_coverage_is_invented_for_an_old_or_failed_report():
    legacy = Report("owner.example", facts={"scan_scope": {"pages": 20, "browser": True}})
    hero = _first_screen(render_html(legacy))
    assert "Проверено страниц" not in hero and "Режим: браузер" not in hero
    # "Requested" is not "completed", even in an older snapshot without a rendered flag.
    assert "Результат неполный" in hero and "запрошенный сбор в Chromium" in hero
    legacy.facts.update(
        final_url="https://other.example/new/?token=private",
        page_problem="не загрузилась",
        page_unseen="не загрузилась",
        extra_pages=[],
    )
    overview = report_overview(legacy)
    assert overview.page_count == 0 and overview.requested_path is None
    assert overview.opened_url == "https://other.example/new/" and not overview.redirected
    hero = _first_screen(render_html(legacy))
    assert "Результат неполный" in hero and "результата: 0" not in hero
    assert "Старт:" not in hero and "Адрес ответа" in hero


def test_collected_input_path_remains_distinct_from_a_redirect_destination():
    report = analyze(
        Facts(
            "example.org",
            "example.org",
            start_path="/section/?private=x",
            final_url="https://other.example/landing/?private=y",
            page_status=200,
            html="<p>Демонстрационная страница с содержанием.</p>" * 25,
        )
    )
    page = render_html(report)
    hero = _first_screen(page)
    assert "Старт: <code>/section/" in hero and "Проверено страниц: <b>0</b>" in hero
    assert "После перенаправления: <code>https://other.example/landing/" in hero
    assert "его страница не учитывалась" in hero and "private=" not in page
    brief = render_summary_html(report)
    assert "После перенаправления: <strong>https://other.example/landing/</strong>" in brief
    assert "Стартовая страница не вошла в число проверенных" in brief
    assert "Проверено страниц: 0" in brief and "private=" not in brief


def test_scope_distinguishes_https_upgrade_and_unread_internal_pages_in_both_audiences():
    report = Report(
        "shop.example",
        requested_path="/shop/?private=redact",
        requested_scheme="http",
        facts={
            "final_url": "https://shop.example/shop/?token=redact",
            "page_problem": None,
            "extra_pages": ["https://shop.example/contact/"],
            "inner_page_coverage": {
                "attempted": 4,
                "readable": 1,
                "skipped": {"unreadable": 1, "truncated": 1, "external": 1},
            },
        },
    )
    overview = report_overview(report)
    assert overview.redirected and overview.page_count == 2 and overview.inner_pages == (1, 4)
    full, brief = render_html(report), render_summary_html(report)
    for html in (full, brief):
        assert "(HTTP)" in html and "https://shop.example/shop/" in html
        assert "Внутренние страницы: учтено 1 из 4 попыток" in html
        assert "Охват зависимостей неполный" in html
        assert "private=" not in html and "token=" not in html
    assert "непрочитанные страницы: 1" in full and "неполные ответы: 1" in full
    assert "Проверено страниц: <b>2</b>" in full and "Проверено страниц: 2" in brief
    # An automatic choice of scheme is not proof of an HTTP→HTTPS redirect.
    report.requested_scheme = None
    assert not report_overview(report).redirected


def test_tiles_link_to_distinct_evidence_not_a_generic_bucket():
    report = Report(
        "example.org",
        checks=[
            _check("SUV-MAIL-003", Status.FAIL),
            _check("SUV-WEB-004", Status.WARN),
            _check("SUV-CUT-002", Status.WARN),
        ],
    )
    tiles = {t["label"]: t for t in summary_tiles(report)}
    assert tiles["Проблемы"]["href"] == "#SUV-MAIL-003"
    assert tiles["Внимание"]["href"] == "#SUV-WEB-004"
    assert not tiles["Сценарии атак"]["href"] and not tiles["Штрафы по КоАП"]["href"]
    assert tiles["Без иностранных сервисов"]["value"] == "есть отличия"
    page = render_html(report)
    assert "Согласовать защиту почты с владельцем DNS" in _first_screen(page)
    for label in ("Проблемы", "Внимание"):
        assert f'href="{tiles[label]["href"]}"' in page
        assert f'id="{tiles[label]["href"][1:]}"' in page
    empty_tiles = (
        render_html(Report("example.org"))
        .split('<div class="tiles">', 1)[1]
        .split("</div>\n\n", 1)[0]
    )
    assert '<a class="tile' not in empty_tiles
