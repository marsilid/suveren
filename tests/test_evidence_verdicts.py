"""Offline regression checks for verdicts that used to exceed the observed evidence."""

import asyncio
import json

import httpx
import pytest
from typer.testing import CliRunner

from suveren import company as company_module
from suveren.checks import Status
from suveren.cli import app
from suveren.company import CompanyReport, build_checks
from suveren.compliance import ComplianceInput, evaluate, fetch_policy, pd_forms
from suveren.crawl import FetchedPage
from suveren.cutoff import HostInfo
from suveren.dataflow import flow, flow_check, run_dataflow
from suveren.fines import estimate
from suveren.inn import classify
from suveren.page import parse_page
from suveren.sanctions import Hit, SanctionsIndex, parse_ofac_xml, screen_company

BASE = "https://shop.invalid/"
INN = "7700000016"


def compliance_check(html, check_id, **kwargs):
    page = parse_page(html)
    data = ComplianceInput(BASE, page, [], **kwargs)
    return next(c for c in evaluate(data, html) if c.id == check_id)


@pytest.mark.parametrize("suffix", ["privacy.pdf", "privacy"])
@pytest.mark.parametrize("prefetch", [False, True])
def test_broken_policy_is_never_reported_published(suffix, prefetch):
    url = BASE + suffix
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(404, html="<p>Страница не найдена</p>")

    async def get_policy():
        cached = FetchedPage(url, 404, "<p>Страница не найдена</p>") if prefetch else None
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await fetch_policy(client, url, cached)

    policy = asyncio.run(get_policy())
    assert len(calls) == (0 if prefetch else 2)
    assert not policy.fetched and not policy.is_pdf
    check = compliance_check("", "SUV-PD-001", policy=policy)
    assert check.status is Status.WARN and "404" in check.details


def test_a_successful_pdf_has_separate_accessibility_and_contents_verdicts():
    transport = httpx.MockTransport(
        lambda _: httpx.Response(
            200, content=b"%PDF-1.7\n", headers={"Content-Type": "application/pdf"}
        )
    )

    async def get_policy():
        async with httpx.AsyncClient(transport=transport) as client:
            return await fetch_policy(client, BASE + "document")

    policy = asyncio.run(get_policy())
    assert compliance_check("", "SUV-PD-001", policy=policy).status is Status.OK
    assert compliance_check("", "SUV-PD-002", policy=policy).status is Status.UNKNOWN


def test_rendered_form_does_not_make_missing_policy_link_an_established_violation():
    html = '<form><input type="email" name="email"></form>'
    check = compliance_check(html, "SUV-PD-001", rendered=True)
    assert check.status is Status.WARN
    assert not estimate([check]).counted


def test_registration_with_password_is_distinct_from_existing_account_login():
    html = (
        '<form action="/login"><input type="email"><input type="password" '
        'autocomplete="current-password"><button>Войти</button></form>'
        '<form action="/account"><input type="email"><input type="password" '
        'autocomplete="new-password"><button>Создать аккаунт</button></form>'
    )
    assert [f.action for f in pd_forms(parse_page(html))] == ["/account"]
    assert compliance_check(html, "SUV-PD-003").status is Status.WARN


def test_different_checked_states_are_not_deduplicated_by_order():
    template = (
        '<form action="/apply"><input type="email"><input type="checkbox" '
        'name="agree" id="consent" {state}><label for="consent">'
        "Я согласен на обработку персональных данных</label></form>"
    )
    checked = template.format(state="checked")
    unchecked = template.format(state="")
    for home, extra in ((checked, unchecked), (unchecked, checked)):
        check = compliance_check(home, "SUV-PD-003", extra=[("/form", extra, parse_page(extra))])
        assert check.status is Status.WARN
        assert "отмечен заранее" in check.details
        assert len(check.evidence) == 2


def test_undesignated_checkbox_and_policy_link_are_not_a_consent_statement():
    html = (
        '<form action="/apply"><input type="email"><label>'
        '<input type="checkbox" name="news">Получать новости</label>'
        '<a href="/privacy">Политика обработки персональных данных</a></form>'
    )
    check = compliance_check(html, "SUV-PD-003")
    assert check.status is Status.WARN and "не найдено согласия" in check.details


def test_unknown_jurisdiction_and_a_static_resource_are_not_a_confirmed_transfer():
    hosts = {"assets.other.invalid": HostInfo("assets.other.invalid", None, None)}
    assert flow_check(flow(hosts)).status is Status.UNKNOWN

    class NoLookups:
        async def _host_infos(self, host):
            pytest.fail(f"known service unexpectedly looked up {host}")

    url = "https://fonts.googleapis.com/css2?family=Inter"
    static, rows = asyncio.run(run_dataflow([url], "shop.invalid", NoLookups()))
    request, observed = asyncio.run(
        run_dataflow([url], "shop.invalid", NoLookups(), observed_urls=[url])
    )
    assert rows[0]["observations"][0]["requested"] is False
    assert observed[0]["observations"][0]["requested"] is True
    assert static.evidence[0].kind == "url" and request.evidence[0].kind == "request"
    assert "Получение и состав персональных данных не проверялись" in request.details


def test_identifier_checksum_alone_is_not_identity_evidence(tmp_path):
    path = tmp_path / "list.xml"
    path.write_text(
        f"""<sdnList>
        <sdnEntry><uid>1</uid><sdnType>Entity</sdnType><lastName>Unrelated</lastName>
        <idList><id><idType>Passport</idType><idCountry>Russia</idCountry><idNumber>{INN}</idNumber></id></idList>
        <remarks>Tax ID No. {INN}</remarks></sdnEntry>
        <sdnEntry><uid>2</uid><sdnType>Entity</sdnType><lastName>Demo</lastName>
        <idList><id><idType>Tax ID No.</idType>
        <idCountry>Russia</idCountry><idNumber>{INN}</idNumber></id></idList>
        </sdnEntry></sdnList>""",
        encoding="utf-8",
    )
    other, known = list(parse_ofac_xml(path))
    assert not other.ids and known.ids == [INN]
    [hit] = screen_company(SanctionsIndex([other, known]), [INN], ["Demo"])
    assert hit == Hit(known, "id", INN)


def test_an_old_matching_list_does_not_prove_current_status():
    from suveren.sanctions import Entry

    hit = Hit(Entry("us", "1", "entity", ["Demo"], [INN], "RUS"), "id", INN)
    report = CompanyReport(INN, inn=INN, company_hits=[hit], sanctions_stale={"us": 10})
    check = next(
        c
        for c in build_checks(report, sanctions_ok=True, today=report.started_at.date())
        if c.id == "SUV-CO-003"
    )
    assert check.status is Status.WARN and "Актуальный статус не подтверждён" in check.details


def test_unicode_digit_like_strings_are_not_registry_identifiers():
    assert classify("²" * 10) is None
    assert classify("0" * 13) is None


def test_cli_company_does_not_certify_invalid_status_or_registry_stub(monkeypatch, tmp_path):
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(200, json={"t": "fixture"})
        if request.url.path.startswith("/search-result/"):
            return httpx.Response(200, json={"rows": [{"n": "Демо", "i": INN, "e": "неизвестно"}]})
        assert "operators-list" in request.url.path
        return httpx.Response(
            200, html="<table><tr><td>Сервис временно недоступен</td></tr></table>"
        )

    def mock_client(*_args, **_kwargs):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    monkeypatch.setattr(company_module, "make_client", mock_client)
    output = tmp_path / "company.json"
    result = CliRunner().invoke(
        app, ["company", INN, "--no-sanctions", "--no-report", "--json", str(output)]
    )
    assert result.exit_code == 0, result.output
    checks = {c["id"]: c for c in json.loads(output.read_text("utf-8"))["checks"]}
    assert checks["SUV-CO-001"]["status"] == "unknown"
    assert checks["SUV-CO-006"]["status"] == "unknown"
