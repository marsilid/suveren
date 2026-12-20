"""Recorded consent evidence and passive browser behavior."""

import asyncio

import pytest

from suveren import render
from suveren.checks import Status
from suveren.consent import ConsentProbe, Request, consent_check, counter_hits
from suveren.scan import consent_walls

HIT = Request("https://mc.yandex.ru/watch/1?page-url=x", "ping", 1500)
TAG = Request("https://mc.yandex.ru/metrika/tag.js", "script", 300)
ADS = Request("https://an.yandex.ru/meta/1?imp-id=2", "xhr", 2000)
PIXEL = Request("https://vk.com/rtrg?p=VK-1", "image", 900)


def test_hits_are_counters_data_not_their_scripts_nor_the_site_nor_the_banner():
    own = Request("https://mc.shop.ru/watch/1", "ping", 10)  # matches nothing: own host
    cmp_ = Request("https://cdn.cookielaw.org/consent/receipt", "xhr", 10)  # OneTrust
    hits = counter_hits([TAG, HIT, own, cmp_, PIXEL], "www.shop.ru")
    assert list(hits) == ["Яндекс Метрика", "Пиксель VK"]
    assert hits["Яндекс Метрика"] == [HIT]


def test_reject_that_works_after_data_sent_at_once_is_a_warning():
    probe = ConsentProbe("https://shop.ru/", before=[TAG, HIT], button="Отклонить", after=[TAG])
    check = consent_check(probe, "shop.ru")
    assert check.id == "SUV-PD-013" and check.status is Status.WARN
    assert "Яндекс Метрика (через 1,5 с)" in check.details and "отказ работает" in check.details
    assert check.evidence[0].what == "до действия: Яндекс Метрика"
    assert probe.to_dict()["before"] == ["https://mc.yandex.ru/", "https://mc.yandex.ru/"]
    assert check.evidence[0].value == "https://mc.yandex.ru/"
    assert probe.before[-1].url == HIT.url  # raw value stays available to the classifier


def test_reject_that_does_not_work_fails():
    probe = ConsentProbe("https://shop.ru/", before=[HIT], button="Reject all", after=[HIT, ADS])
    check = consent_check(probe, "shop.ru")
    assert check.status is Status.FAIL and "«Reject all»" in check.details
    assert "рекламные сервисы (Рекламная сеть Яндекса)" in check.details
    assert [e.what for e in check.evidence][1] == "после отказа: Яндекс Метрика"


def test_counters_that_wait_for_consent_are_fine():
    check = consent_check(ConsentProbe("u", before=[TAG], button="Отклонить", after=[]), "a.ru")
    assert check.status is Status.OK and "— тоже" in check.details
    nothing = consent_check(ConsentProbe("u", before=[TAG]), "a.ru")
    assert nothing.status is Status.OK and "данных не получали" in nothing.details
    empty = consent_check(ConsentProbe("u"), "a.ru")
    assert empty.status is Status.UNKNOWN and "ни одного запроса" in empty.details


def test_ads_after_a_refusal_may_be_plain_ads():
    probe = ConsentProbe("u", before=[TAG], button="Отклонить", after=[ADS])
    check = consent_check(probe, "a.ru")
    assert check.status is Status.WARN and "без персонализации" in check.details


def test_google_consent_mode_pings_are_named_not_failed():
    ping = Request("https://region1.google-analytics.com/g/collect?v=2&gcs=G100", "ping", 5)
    granted = Request("https://region1.google-analytics.com/g/collect?v=2&gcs=G111", "ping", 5)
    check = consent_check(ConsentProbe("u", before=[], button="Reject", after=[ping]), "a.ru")
    assert check.status is Status.OK and "gcs=G100" in check.details
    both = consent_check(
        ConsentProbe("u", before=[HIT, ping], button="Reject", after=[ping]), "a.ru"
    )
    assert both.status is Status.WARN and "gcs=G100" in both.details
    bad = consent_check(ConsentProbe("u", before=[], button="Reject", after=[granted]), "a.ru")
    assert bad.status is Status.FAIL


def test_no_reject_button_is_said_plainly():
    check = consent_check(ConsentProbe("u", before=[HIT]), "a.ru")
    assert check.status is Status.WARN and "не проверено" in check.details


def test_a_wall_or_a_failure_leaves_it_unchecked():
    failed = consent_check(ConsentProbe("u", problem="браузер не открыл u (Timeout)"), "a.ru")
    assert failed.status is Status.UNKNOWN and failed.details.startswith("Не проверено")
    wall = consent_walls(ConsentProbe("u", loads=[(403, "<html><title>Antibot</title></html>")]))
    assert wall.problem and "403" in wall.problem
    fine = consent_walls(ConsentProbe("u", loads=[(200, "<html>" + "<p>текст</p>" * 400)]))
    assert fine.problem is None


@pytest.mark.parametrize(
    "landing",
    [
        "https://example.invalid/",
        "https://www.example.invalid:443/",
        "https://sibling.example.invalid/",
        "https://example.invalid:8443/",
        "https://external.invalid/",
    ],
)
def test_cookie_observation_is_passive_and_does_not_infer_a_refusal(monkeypatch, landing):
    session = render.BrowserSession(timeout=5)
    opened = []
    closed = []

    class Page:
        # This stand-in knows its address but has no clickable or editable API.
        url = landing

    class Context:
        async def new_page(self):
            return Page()

        async def close(self):
            closed.append(True)

    async def new_context():
        return Context()

    async def load(page, url, into, settle_ms):
        opened.append(url)
        into.append(HIT)
        return 200, "<html></html>"

    monkeypatch.setattr(session, "_new_context", new_context)
    monkeypatch.setattr(session, "_consent_load", load)
    probe = asyncio.run(session.consent("https://example.invalid/"))
    assert opened == ["https://example.invalid/"] and closed == [True]
    assert probe.passive and probe.button is None and not probe.after
    assert probe.to_dict()["passive"] is True
    check = consent_check(probe, "example.invalid")
    if landing not in {"https://example.invalid/", "https://www.example.invalid:443/"}:
        assert check.status is Status.UNKNOWN and "другой адрес" in check.details
        assert probe.to_dict()["before"] == [] and not probe.loads
        return
    assert check.status is Status.WARN and "не проверялся" in check.details
    no_requests = ConsentProbe("https://example.invalid/", passive=True)
    assert consent_check(no_requests, "example.invalid").status is Status.UNKNOWN
