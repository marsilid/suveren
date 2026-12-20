"""Offline measurement boundaries. All HTTP and Chromium events below are in-memory fixtures."""

from __future__ import annotations

import asyncio
from collections import Counter

import httpx
import pytest

from suveren import localsoft, scan
from suveren.advice import incomplete
from suveren.analyze import analyze
from suveren.audit import audit
from suveren.checks import Status
from suveren.collect import Collector, Facts, NetInfo
from suveren.crawl import FetchedPage, fetch_pages, same_page_site
from suveren.dnsutil import DnsLookupError
from suveren.net import BODY_LIMIT_REACHED, PACKED_HEADER
from suveren.render import Rendered

HOST = "shop.test"
HOME = f"https://{HOST}/"
GA = "https://www.googletagmanager.com/gtag/js"
FONT = "https://fonts.googleapis.com/css?family=Open+Sans"
FOREIGN = f'<p>Другая страница</p><link rel="stylesheet" href="{FONT}"><script src="{GA}"></script>'
LINKS = ["ext", "cut", "blank", "error", "ok", "alias"]
HOME_HTML = "".join(f'<a href="/{path}">{path}</a>' for path in LINKS)


def fact(**values):
    return Facts(HOST, HOST, **{"final_url": HOME, "html": HOME_HTML, "page_status": 200, **values})


def assert_inner_coverage(f):
    assert f.to_dict()["extra_pages"] == [HOME + "ok"]
    assert f.to_dict()["inner_page_coverage"] == {
        "attempted": 6,
        "readable": 1,
        "skipped": {"external": 1, "truncated": 1, "unreadable": 2, "duplicate": 1},
    }
    report = analyze(f)
    assert not any(d.category.value in ("analytics", "fonts") for d in report.dependencies)
    assert report.unreadable_inner_pages == 3 and incomplete(report)
    assert "fonts.googleapis.com" not in repr(scan._page_urls(f, HOST))
    assert any(
        "прочитано: 1 из 6" in n and "переход за пределы сайта: 1" in n for n in report.notes
    )


def test_http_reads_only_complete_distinct_in_scope_pages():
    def handle(req):
        path = req.url.path[1:]
        if path == "ext":
            return httpx.Response(302, headers={"location": "https://other.test/landing"})
        if path == "landing":
            return httpx.Response(200, text=FOREIGN, headers={"content-type": "text/html"})
        if path == "alias":
            return httpx.Response(301, headers={"location": HOME + "ok"})
        status, content = (
            (503, FOREIGN)
            if path == "error"
            else (200, "" if path == "blank" else "<p>Короткая настоящая страница</p>")
        )
        return httpx.Response(
            status,
            text=content,
            headers={"content-type": "text/html"},
            extensions={BODY_LIMIT_REACHED: path == "cut"},
        )

    async def go():
        skipped = Counter()
        links = [HOME + p for p in LINKS]
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handle), follow_redirects=True
        ) as client:
            pages = await fetch_pages(client, links, skipped=skipped)
        f = fact()
        scan._record_inner(f, links, pages, skipped=skipped)
        return f

    assert_inner_coverage(asyncio.run(go()))


def test_browser_counts_the_same_coverage_as_http(monkeypatch):
    class Session:
        def __init__(self, *, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            pass

        async def open(self, url, *, initiators=False):
            assert url == HOME and initiators
            return Rendered(HOME, 200, HOME_HTML)

        async def open_many(self, urls):
            assert set(urls) == {HOME + p for p in LINKS}
            return [
                Rendered("https://other.test/", 200, FOREIGN, [FONT, GA]),
                Rendered(HOME + "cut", 206, FOREIGN),
                Rendered(HOME + "blank", 200, "<html><body></body></html>"),
                Rendered(HOME + "error", 503, FOREIGN),
                Rendered(HOME + "ok", 200, "<p>Короткая настоящая страница</p>"),
                Rendered(HOME + "ok", 200, "<p>Повтор</p>"),
            ]

    monkeypatch.setattr(scan, "BrowserSession", Session)
    f = fact()
    asyncio.run(scan._render_site(f, HOST, timeout=1, pages=len(LINKS)))
    assert_inner_coverage(f)


@pytest.mark.parametrize(
    "status,html", [(503, FOREIGN), (200, "<title>Access denied</title>" + FOREIGN)]
)
def test_error_html_and_requests_do_not_become_site_evidence(status, html):
    f = fact(page_status=status, html=html, rendered=True, loaded_urls=[FONT, GA])
    report = analyze(f)
    assert report.page_unseen
    assert not any("Google" in d.service for d in report.dependencies)
    assert not scan._page_urls(f, HOST)
    assert asyncio.run(scan._compliance(None, f, report))[0].status is Status.UNKNOWN
    assert asyncio.run(scan._dataflow(None, f, report, HOST, "auto", 1)).status is Status.UNKNOWN


def test_landing_domain_stays_visible_but_its_html_headers_and_requests_do_not(monkeypatch):
    f = fact(
        final_url="https://other.test/landing",
        html=FOREIGN,
        loaded_urls=[GA],
        headers={"server": "Qrator"},
        set_cookies=["unused"],
        web=[NetInfo("192.0.2.3")],
    )
    f.drop_external_page()
    assert f.page_unseen and not f.html and not f.headers and not f.set_cookies
    assert f.to_dict()["final_url"] == "https://other.test/landing"

    class Session:
        def __init__(self, *, timeout):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def open(self, url, *, initiators=False):
            assert url == HOME  # re-check the commissioned page, not the other site
            return Rendered(
                "https://other.test/landing", 200, FOREIGN, [GA], {GA: ""}, {"server": "Qrator"}
            )

    monkeypatch.setattr(scan, "BrowserSession", Session)
    asyncio.run(scan._render_site(f, HOST, timeout=1, pages=3))
    assert f.to_dict()["final_url"] == "https://other.test/landing"
    assert not f.browser_headers and not f.loaded_urls and not f.initiators and not f.html
    report = analyze(f)
    assert all("Google" not in d.service and "Qrator" not in d.service for d in report.dependencies)
    assert any("other.test" in note and "Проверьте" in note for note in report.notes)


@pytest.mark.parametrize(
    "landing,initial_scheme",
    [
        ("https://shop.test:8443/", "https"),
        ("https://sub.shop.test/", "https"),
        ("http://shop.test/", "https"),
        ("https://shop.test:8443/", None),
    ],
)
def test_home_redirect_cannot_change_site_or_port(landing, initial_scheme):
    f = fact(final_url=landing, html=FOREIGN, loaded_urls=[FONT, GA], start_scheme=initial_scheme)
    assert f.external_landing and f.page_unseen
    assert not analyze(f).dependencies
    f.drop_external_page()
    assert not f.html and not f.loaded_urls
    assert f.to_dict()["final_url"] == landing


def test_home_accepts_canonical_www_and_http_to_https():
    f = fact(final_url="https://www.shop.test:443/", start_scheme="http")
    assert f.external_landing is None
    f.drop_external_page()
    assert f.html == HOME_HTML


def test_unsupported_response_body_and_partial_response_are_not_readable():
    def handle(req):
        if req.url.path == "/cut":
            return httpx.Response(206, text="<p>часть</p>", headers={"content-type": "text/html"})
        return httpx.Response(
            200, text=FOREIGN, headers={"content-type": "text/html", PACKED_HEADER: "packed"}
        )

    async def go():
        f = fact()
        links, reasons = [HOME + "packed", HOME + "cut"], Counter()
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            pages = await fetch_pages(client, links, skipped=reasons)
        scan._record_inner(f, links, pages, skipped=reasons)
        return f

    assert asyncio.run(go()).inner_skipped == {"unreadable": 1, "truncated": 1}


def test_site_alias_default_ports_and_different_services():
    assert same_page_site(HOME, "https://www.shop.test:443/contact")
    assert same_page_site("http://shop.test/", HOME)
    for url in (
        "https://shop.test:8443/contact",
        "https://sub.shop.test/contact",
        "http://shop.test/contact",
    ):
        assert not same_page_site(HOME, url)


def test_a_failure_never_erases_available_ipv6(monkeypatch):
    asked = []

    class Resolver:
        async def resolve(self, name, rtype):
            asked.append((name, rtype))
            if rtype == "A":
                raise DnsLookupError("timeout")
            return ["2001:db8::3"]

    async def net(_, address):
        return NetInfo(address)

    monkeypatch.setattr("suveren.collect.APEX_PAUSE", 0)
    monkeypatch.setattr(Collector, "net_info", net)
    c = Collector(Resolver(), None, 1)
    assert [n.ip for n in asyncio.run(c.web(HOST))] == ["2001:db8::3"]
    assert asked == [(HOST, "A"), (HOST, "A"), (HOST, "AAAA")]
    assert "запрос A " in c.web_dns_gap and "AAAA" not in c.web_dns_gap


def test_unknown_jurisdiction_is_neither_domestic_nor_foreign_and_never_earns_a():
    f = Facts("example.ru", "example.ru", html="<p>Сайт</p>", web=[NetInfo("192.0.2.3")])
    r = analyze(f)
    assert (r.domestic_count, r.foreign_count, r.unknown_jurisdictions) == (1, 0, 1)
    assert r.facts["jurisdiction_coverage"] == {"known": 1, "total": 2}
    assert r.score == 89 and r.grade == "B" and incomplete(r)
    current = r.to_dict()
    assert not audit(current)
    # A legitimate 1.12 A/100 without an owner-country result wasn't scored this way.
    old = {
        **current,
        "schema_version": "1.12",
        "score": 100,
        "grade": "A",
        "overall_score": 100,
        "overall_grade": "A",
        "overall_incomplete": [],
    }
    assert not audit(old)


def test_local_children_not_attributed_but_independent_and_other_page_loads_survive():
    kis = "https://gc.kis.v2.scr.kaspersky-labs.com/main.js"
    helper, deep = "https://cdn.example.test/helper.js", "https://cdn.example.test/optional.js"
    baseline, independent = HOME + "app.js", HOME + "shared.js"
    f = fact(
        html=(
            f'<script src="{helper}"></script><script src="{deep}"></script>'
            f'<script src="{GA}"></script><img src="{FONT}">'
        ),
        initiators={kis: "", helper: kis, deep: helper, GA: kis, independent: baseline},
        resource_loaders={GA: {kis, independent}, FONT: {deep}},
        loaded_urls=[kis, helper, deep, GA, independent, FONT],
        extra_pages=[FetchedPage(HOME + "contact", 200, "<p>Контакты</p>", [helper])],
    )
    localsoft.clean(f)
    assert set(f.loaded_urls) == {GA, independent}
    assert helper not in f.html and deep not in f.html and FONT not in f.html and GA in f.html
    assert f.initiators == {GA: independent, independent: baseline}
    assert f.extra_pages[0].loaded_urls == [helper]  # no local attribution on that page
