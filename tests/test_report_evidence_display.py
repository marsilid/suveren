"""Offline regression cases for the evidence presented to a site owner."""

from html import unescape
from pathlib import Path

from suveren.checks import GROUP_152, GROUP_BLOCK, Check, Evidence, Status
from suveren.cutoff import HostInfo, PageCutoff, page_check
from suveren.dataflow import flow, flow_check
from suveren.models import Category, Dependency, Report
from suveren.report import write_html
from suveren.report_evidence import network_evidence


def _html(tmp: Path, report: Report) -> str:
    return unescape(write_html(report, tmp / "report.html").read_text(encoding="utf-8"))


def test_rendered_observations_distinguish_networks_links_and_request_starts(tmp_path):
    report = Report("example.invalid")
    hosts = {
        "api.example.invalid": HostInfo("api.example.invalid", "Example Network", "US", True),
        "assets.example.invalid": HostInfo(
            "assets.example.invalid", "Sample catalogue entry", "DE"
        ),
    }
    rows = flow(hosts, requested_hosts={"api.example.invalid"})
    check = flow_check(rows)
    check.evidence = [Evidence("request", "Начат запрос", "api.example.invalid")]
    report.checks = [check]
    report.facts["dataflow"] = rows
    result = _html(tmp_path, report)
    assert "браузер начал запрос к <code>api.example.invalid</code>" in result
    assert "Example Network</b> · браузер начал запрос · страна сети" in result
    assert "найдено в коде; запрос не зафиксирован · страна сервиса по каталогу" in result
    assert "дошёл ли запрос до сервера и отправлялись ли cookies" in result
    assert "передаёт свой IP-адрес и cookies" not in result


def test_link_candidate_policy_group_and_registry_are_not_stated_as_conclusions(tmp_path):
    report = Report("example.invalid")
    url = "https://example.invalid/docs/"
    report.checks = [
        Check(
            GROUP_152,
            "Публикация политики",
            Status.UNKNOWN,
            "Страница найдена, но содержание не подтверждено.",
            id="SUV-PD-001",
            link=url,
            evidence=[Evidence("url", "Ссылка на политику", url)],
        ),
        Check(GROUP_152, "Содержание", Status.UNKNOWN, id="SUV-PD-002"),
        Check(GROUP_152, "Подключения", Status.WARN, id="SUV-PD-010"),
        Check(
            "Пример",
            "Указатель",
            Status.UNKNOWN,
            "Ссылка приведена на сайте.",
            id="example-pointer",
            link="https://documentation.invalid/redacted/",
        ),
        Check(
            GROUP_BLOCK,
            "IP-адреса сайта",
            Status.WARN,
            "Адрес найден в списке.",
            id="SUV-BLK-002",
            link="https://source.example.invalid/list/",
        ),
    ]
    result = _html(tmp_path, report)
    assert 'id="SUV-PD-010"' in result
    assert result.index('id="SUV-PD-010"') < result.index('<details class="policy-checks"')
    assert result.count('id="SUV-PD-001"') == result.count('id="SUV-PD-002"') == 1
    assert "Найденная ссылка-кандидат" in result and ">Ссылка на политику<" not in result
    assert "Проверить ссылку-кандидат: example.invalid" in result
    assert "Источник списка: source.example.invalid" in result
    assert "не доказывает блокировку домена" in result
    assert ">открыть</a>" not in result
    assert "documentation.invalid (точный адрес скрыт)" in result
    assert 'href="https://documentation.invalid/redacted/"' not in result


def test_technical_records_fold_without_losing_addresses_or_mixed_evidence(tmp_path):
    records = ["IP 192.0.2.1 (AS64496)", "IP 192.0.2.2 (AS64496)", "IP 2001:db8::1 (AS64497)"]
    listing = ", ".join(records)
    assert network_evidence(listing) == (records, ["AS64496", "AS64497"], 3)
    for value in (listing + ", дополнительно: запись в реестре", "IP 333.333.333.333, " + listing):
        assert network_evidence(value) is None
    report = Report(
        "example.invalid", dependencies=[Dependency(Category.CDN, "Пример", "US", listing)]
    )
    result = _html(tmp_path, report)
    assert "3 адреса · AS64496, AS64497" in result
    assert all(f"<code>{item}</code>" in result for item in records)


def test_changed_caption_is_not_a_test_of_the_button(tmp_path):
    result = PageCutoff(
        blocked=[HostInfo("api.example.invalid", "API", "DE")],
        gone_controls=["Репозиторий 12"],
        hang_stuck=False,
    )
    check = page_check(result)
    assert check.status is Status.WARN
    assert "прежние подписи" in check.details and "нажатия не проверялись" in check.details
    assert "вручную" in check.recommendation and "перенесите" not in check.recommendation.lower()
    r = Report("example.invalid", checks=[check], facts={"cutoff": result.to_dict()})
    r.media = {"cutoff_before": b"before", "cutoff_after": b"after"}
    html = _html(tmp_path, r)
    assert html.count('class="shot-zoom"') == 2 and 'aria-controls="frame-before"' in html
    assert html.count('src="data:image/jpeg;base64,') == 2 and "<script" not in html
