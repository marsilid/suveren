import asyncio

from suveren.checks import Status
from suveren.cutoff import HostInfo
from suveren.dataflow import flow, flow_check, run_dataflow


def hosts(*items):
    return {i.host: i for i in items}


def test_flow_groups_by_country_foreign_first():
    rows = flow(
        hosts(
            HostInfo("mc.yandex.ru", "Яндекс Метрика", "RU"),
            HostInfo("www.googletagmanager.com", "Google Analytics", "US"),
            HostInfo("connect.facebook.net", "Meta Pixel", "US"),
            HostInfo("cdn.example.nl", "Leaseweb", "NL", via_network=True),
            HostInfo("x.unknown.io", None, None),
        )
    )
    assert [r["country"] for r in rows] == ["US", "NL", "RU", "??"]
    assert rows[0]["services"] == ["Google Analytics", "Meta Pixel"]
    assert rows[-1]["name"] == "страна не определена" and not rows[-1]["foreign"]
    check = flow_check(rows)
    assert check.id == "SUV-PD-010" and check.status is Status.WARN
    assert "США — Google Analytics, Meta Pixel" in check.details
    assert check.law == "152-ФЗ, ст. 12"
    assert "не доказывают передачу" in check.recommendation
    assert rows[1]["observations"] == [
        {"name": "Leaseweb", "kind": "network", "requested": False},
    ]


def test_a_name_ending_in_a_dot_gets_no_second_one():
    # 1000-site run, 2026-11-21: "Россия — Miran Ltd.. Страна — юрисдикция…".
    rows = flow(hosts(HostInfo("x.miran.ru", "Miran Ltd.", "RU")))
    details = flow_check(rows).details
    assert "Miran Ltd. Сводка" in details and "Ltd.." not in details


def test_flow_inside_russia_only_or_nothing_is_ok():
    russian = flow(hosts(HostInfo("mc.yandex.ru", "Яндекс Метрика", "RU")))
    assert flow_check(russian).status is Status.OK
    assert "Россия — Яндекс Метрика" in flow_check(russian).details
    assert flow_check([]).status is Status.OK


def test_run_dataflow_uses_the_service_base_without_network():
    class NoNetwork:
        async def _host_infos(self, host):
            raise AssertionError("known services need no lookup")

    urls = ["https://example.ru/", "https://mc.yandex.ru/metrika/tag.js"]
    check, rows = asyncio.run(run_dataflow(urls, "example.ru", NoNetwork()))
    assert rows[0]["country"] == "RU" and check.status is Status.OK


def test_report_shows_the_flow_and_counts_it_with_cross_border_once():
    from test_view import sample_report

    from suveren.advice import overall_score
    from suveren.catalog import BY_ID
    from suveren.checks import Check
    from suveren.report import render_html

    report = sample_report()
    rows = flow(hosts(HostInfo("connect.facebook.net", "Meta Pixel", "US")))
    report.facts["dataflow"] = rows
    pd6 = BY_ID["SUV-PD-006"]
    report.checks.append(Check(pd6.group, pd6.title, Status.WARN, "", "Уберите пиксели."))
    before = overall_score(report)
    report.checks.append(flow_check(rows))
    assert overall_score(report) == before  # same problem as SUV-PD-006
    html = render_html(report)
    assert 'class="card flow"' in html and "Meta Pixel" in html


def test_report_says_cross_border_once():
    from test_view import sample_report

    from suveren.catalog import BY_ID
    from suveren.checks import Check
    from suveren.report import render_html

    report = sample_report()
    rows = flow(hosts(HostInfo("connect.facebook.net", "Meta Pixel", "US")))
    report.facts["dataflow"] = rows
    pd6 = BY_ID["SUV-PD-006"]
    report.checks += [
        Check(pd6.group, pd6.title, Status.WARN, "Meta Pixel (США).", "Уведомите Роскомнадзор."),
        flow_check(rows),
    ]
    html = render_html(report)
    # The row points to the table; the advice is PD-006's alone.
    assert "в таблице ниже" in html
    assert html.count("уведомите Роскомнадзор о трансграничной") == 0
    # Keep the original site-specific recommendation with its check. The shared
    # owner task asks for verification, rather than duplicating that recommendation.
    assert html.count("Уведомите Роскомнадзор.") == 1
    assert 'href="#SUV-PD-006"' in html and 'href="#SUV-PD-010"' in html
    assert "Уточнить, какие данные получают сторонние сервисы" in html


def test_unknown_host_on_a_foreign_network_is_not_called_a_transfer():
    # Cross-border transfer is defined by the recipient (152-ФЗ, ст. 3 п. 11): a host the
    # base doesn't know, on a Hetzner network, may well belong to a Russian company.
    rows = flow(
        {"x": HostInfo("api.shop-ru.example", "Hetzner Online GmbH", "DE", via_network=True)}
    )
    check = flow_check(rows)
    assert check.status is Status.WARN
    assert rows[0]["observations"][0]["kind"] == "network"
    assert "не доказывают передачу" in check.recommendation
    rows = flow({"g": HostInfo("www.googletagmanager.com", "Google Analytics", "US")})
    assert rows[0]["observations"][0]["kind"] == "catalog"
    assert "не проверялись" in flow_check(rows).details
