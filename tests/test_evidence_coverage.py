"""Offline regression fixtures: what a report can actually establish from a source."""

import asyncio
from pathlib import Path

import httpx
import pytest

from suveren import leaks
from suveren.checks import Status
from suveren.compliance import (
    ComplianceInput,
    PolicyInfo,
    collected,
    evaluate,
    pd_forms,
    policy_target,
    run_compliance,
)
from suveren.consent import Request, counter_hits
from suveren.cutoff import known_service
from suveren.dataflow import run_dataflow
from suveren.logins import find_evidence
from suveren.models import Category, Dependency
from suveren.page import document_base, page_code, parse_page
from suveren.pdpolicy import policy_reality
from suveren.services import page_services, request_services
from suveren.unknown import resource_urls, unknown_domains
from suveren.websec import page_resources

BASE = "https://shop.example.test/"
OWN = "example.test"
POLICY = (Path(__file__).parent / "fixtures" / "policies" / "full.txt").read_text(encoding="utf-8")


class EmptyNetwork:
    async def _host_infos(self, host):
        return []


def test_attribution_uses_destination_and_dns_labels_not_embedded_text():
    urls = [
        BASE + "cache?to=https://mc.yandex.ru/watch/1",
        "https://static.other.test/g/collect#google-analytics.com",
        "https://mc.yandex.ru@images.other.test/counter",
        "https://mc.yandex.ru.other.test/a",
        "https://notgoogle-analytics.com/path",
        "https://assets.other.test/fonts.googleapis.com/css2",
        "https://assets.other.test/bitrix/js/a.js",
    ]
    assert not counter_hits([Request(u, "xhr", 1) for u in urls], OWN)
    assert all(known_service(u) is None for u in urls)
    assert not page_services(
        '<script src="/proxy?src=https://mc.yandex.ru/watch/1"></script>', urls, OWN
    )
    assert unknown_domains(urls, OWN) >= {"other.test"}
    assert request_services("https://mc.yandex.ru/watch/1")[0][0].name == "Яндекс Метрика"
    assert not request_services("https://mc.yandex.ru/watch/1", "www.yandex.ru")
    assert request_services("https://vk.com/rtrg?p=x")[0][0].name == "Пиксель VK"
    assert not request_services("https://vk.com/search?q=/rtrg")
    assert page_services("<script>fbq('init', 'demo');</script>", [], OWN)[0][0].name.startswith(
        "Meta"
    )


def test_dataflow_uses_observed_endpoint_not_query_or_unrequested_path_on_same_host():
    observed = "https://bridge.other.test/go?resource=fonts.googleapis.com"
    unrelated = "https://vk.com/static/example.css"
    urls = [observed, "https://vk.com/rtrg?p=x", unrelated]
    check, rows = asyncio.run(
        run_dataflow(urls, OWN, EmptyNetwork(), observed_urls=[observed, unrelated])
    )
    seen = {o["name"]: o for r in rows for o in r["observations"]}
    assert "Google Fonts" not in seen and seen["bridge.other.test"]["requested"]
    assert seen["Пиксель VK"]["requested"] is False
    assert {e.value for e in check.evidence if e.kind == "request"} == {"bridge.other.test"}


def test_inert_templates_do_not_change_live_form_resource_base_or_signin_evidence():
    html = """<template id="demo">
        <base href="https://unused.other.test/"><template>
        <form><input type="email" name="not_live"></form></template>
        <script src="https://mc.yandex.ru/watch/1"></script><a href="/unused">Unused</a>
        <button>Войти через Google</button></template>
        <base href="/assets/"><script src="app.js"></script>
        <form><label>Email<input type="email" name="profile_email"></label>
        <template><input name="not_live"><a href="/dead">hidden</a></template></form>
        <a href="live">Shown</a>"""
    page = parse_page(html)
    assert page.base == "/assets/" and [link.href for link in page.links] == ["/assets/live"]
    assert "Unused" not in page.text and "hidden" not in page.text
    assert [[i.name for i in f.inputs] for f in page.forms] == [["profile_email"]]
    assert [r.url for r in page_resources(html, BASE)[0]] == [BASE + "assets/app.js"]
    assert resource_urls(html, BASE) == [BASE + "assets/app.js"]
    assert document_base(BASE, html) == BASE + "assets/"
    assert "mc.yandex" not in page_code(html) and find_evidence(html, page, BASE, "/") == []


@pytest.mark.parametrize("name,kind", [("profile_email", "email"), ("profilePhone", "tel")])
def test_field_named_profile_is_personal_data(name, kind):
    page = parse_page(f'<form><input type="{kind}" name="{name}"></form>')
    assert len(pd_forms(page)) == 1
    assert collected(pd_forms(page)) == ["phone" if kind == "tel" else "email"]
    assert not pd_forms(parse_page('<form><input type="file" name="profile_email"></form>'))
    assert not pd_forms(parse_page('<form><input type="tel" name="giftCard"></form>'))


def test_cookie_markup_and_analytics_are_not_cookie_storage_or_visibility_observations():
    html = '<div hidden class="cookie-banner"></div>'
    data = ComplianceInput(
        BASE,
        parse_page(html),
        [Dependency(Category.ANALYTICS, "Счётчик", "RU", "код")],
        rendered=True,
    )
    notice = next(c for c in evaluate(data, html) if c.id == "SUV-PD-005")
    assert notice.status is Status.UNKNOWN and "не проверяли" in notice.details
    reality = policy_reality("Сайт не использует файлы cookie.", [], [], ["Счётчик"])
    assert reality.status is Status.UNKNOWN and "cookies не проверялась" in reality.details


def test_external_policy_must_name_audited_site_and_not_merely_its_host():
    external = "https://legal.widget.test/privacy"

    def result(text, *, redirected=False):
        info = PolicyInfo(
            BASE + "privacy" if redirected else external, text, fetched=True, document_url=external
        )
        data = ComplianceInput(BASE, parse_page(""), [], policy=info)
        return {c.id: c.status for c in evaluate(data, "")}

    for redirected in (True, False):
        refs = result(
            POLICY + " Эта политика применяется к сайту widget.test.", redirected=redirected
        )
        for key in ("SUV-PD-001", "SUV-PD-002", "SUV-PD-011"):
            assert refs[key] is Status.UNKNOWN
    own = result(POLICY + " Эта политика применяется к сайту shop.example.test.")
    assert own["SUV-PD-001"] is Status.OK
    own_link = parse_page('<a href="/privacy">Политика конфиденциальности</a>')
    ext_link = parse_page(f'<a href="{external}">Политика конфиденциальности</a>')
    assert policy_target(ext_link, [(BASE + "team", own_link)], BASE) == (BASE + "privacy", None)


@pytest.mark.parametrize(
    "html",
    [
        '<a href="https://sso.other.test/login">Войти</a>',
        '<a href="javascript:void(0)">Войти</a>',
        "<button>Войти</button>",
        '<a href="/signin">Войти</a>',
    ],
)
def test_uninspected_signin_is_not_an_absence_of_providers(html):
    def handler(request):
        assert request.url.host == "shop.example.test"
        return httpx.Response(
            200, headers={"content-type": "application/octet-stream"}, content=b"document"
        )

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await run_compliance(client, BASE, html, [])

    result = next(c for c in asyncio.run(run()) if c.id == "SUV-LAW-001")
    assert result.status is Status.UNKNOWN


def test_partial_or_unavailable_js_never_returns_a_clean_negative(monkeypatch):
    docs = [("главная", "<p>Hello</p>")]
    monkeypatch.setattr(leaks, "MAX_BYTES", 30)
    monkeypatch.setattr(leaks, "MAX_SCRIPTS", 5)

    def handler(req):
        responses = {
            "/ok.js": httpx.Response(200, text="const a = 1;"),
            "/big.js": httpx.Response(200, text="const a = 1;" * 12),
            "/missing.js": httpx.Response(404),
            "/login.js": httpx.Response(200, html="<b>Sign in</b>"),
            "/empty.js": httpx.Response(200, text=""),
        }
        return responses[req.url.path]

    async def run(paths):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            found, coverage = await leaks.scan_scripts(client, [BASE + p for p in paths], docs)
        return leaks.leak_check(found, coverage), coverage, coverage.sources

    check, coverage, sources = asyncio.run(run(["missing.js"]))
    assert check.status is Status.UNKNOWN and sources == 0
    check, coverage, sources = asyncio.run(
        run(["ok.js", "big.js", "missing.js", "login.js", "empty.js", "skip.js"])
    )
    assert check.status is Status.UNKNOWN and sources == 1
    assert (coverage.attempted, coverage.read, coverage.partial, coverage.listed) == (5, 1, 1, 6)
    assert (
        coverage.to_dict()["scripts_unavailable"] == 3
        and coverage.to_dict()["scripts_skipped"] == 1
    )
    check, coverage, sources = asyncio.run(run(["ok.js"]))
    assert check.status is Status.OK and sources == 1 and not coverage.incomplete


def test_foreign_policy_cannot_supply_operator_or_bundled_consent():
    text = (
        "<h1>Политика обработки персональных данных</h1>"
        "<p>Настоящая политика применяется к сайту widget.other.test.</p>"
        "<p>Продолжая пользоваться сайтом, вы соглашаетесь на обработку персональных данных.</p>"
        "<p>Оператор — ООО «Фикстура», ИНН 7700000016.</p>"
        "<p>Обращения рассматриваются на сайте shop.example.test.</p>"
    )
    home = '<a href="/privacy">Политика конфиденциальности</a>'

    def handler(req):
        if req.url.host == "shop.example.test" and req.url.path == "/privacy":
            return httpx.Response(302, headers={"Location": "https://widget.other.test/privacy"})
        if req.url.host == "widget.other.test" and req.url.path == "/privacy":
            return httpx.Response(200, html=text)
        raise AssertionError(f"Unverified document caused another lookup: {req.url}")

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=True
        ) as client:
            return await run_compliance(client, BASE, home, [])

    checks = {c.id: c for c in asyncio.run(run())}
    assert checks["SUV-PD-001"].status is Status.UNKNOWN
    assert (
        checks["SUV-PD-009"].status is Status.UNKNOWN
        and "ИНН компании на сайте не найден" in checks["SUV-PD-009"].details
    )
    assert "SUV-PD-004" not in checks  # the external policy's wording is not the site's consent


def test_contact_page_cannot_supply_operator_after_foreign_redirect():
    from suveren.discover import discover_inns

    def handler(req):
        if req.url.host == "shop.example.test":
            return httpx.Response(302, headers={"Location": "https://contact.other.test/info"})
        return httpx.Response(200, html="<p>ООО Фикстура, ИНН 7700000016.</p>")

    async def run():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler), follow_redirects=True
        ) as client:
            return await discover_inns(client, BASE, '<a href="/contacts">Контакты</a>')

    assert asyncio.run(run()) == ([], None)


def test_partial_policy_and_transport_limited_script_are_incomplete():
    from suveren.compliance import fetch_policy
    from suveren.net import BODY_LIMIT_REACHED

    def handler(req):
        if req.url.path == "/privacy":
            return httpx.Response(206, html=POLICY)
        return httpx.Response(200, text="const ready = 1;", extensions={BODY_LIMIT_REACHED: True})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            info = await fetch_policy(client, BASE + "privacy")
            found, coverage = await leaks.scan_scripts(client, [BASE + "app.js"], [])
        return info, found, coverage

    info, found, coverage = asyncio.run(run())
    assert info.fetched and info.unreadable and not info.text
    assert coverage.read == 0 and coverage.partial == 1
    assert leaks.leak_check(found, coverage).status is Status.UNKNOWN


def test_unverified_widget_cookie_policy_is_not_the_site_document():
    from suveren.page import Link
    from suveren.pdpolicy import cookie_doc_link

    assert cookie_doc_link([Link("/cookies", "Использование cookies")], BASE, BASE + "privacy")
    assert not cookie_doc_link(
        [Link("https://widget.example.test/cookies", "Политика использования cookie")],
        BASE,
        BASE + "privacy",
    )
