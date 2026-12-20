import asyncio
from datetime import date

import httpx
import pytest

from suveren.blocklist import domain_candidates, find_blocked_domains, find_blocked_ips
from suveren.errors import ModuleError
from suveren.registries import egrul_search, parse_egrul_rows, parse_rkn_operators, rkn_operator


def test_parse_egrul_rows():
    payload = {
        "rows": [
            {
                "c": "ПАО СБЕРБАНК",
                "g": "ПРЕЗИДЕНТ, ПРЕДСЕДАТЕЛЬ ПРАВЛЕНИЯ: Греф Герман Оскарович",
                "i": "7707083893",
                "k": "ul",
                "n": 'ПУБЛИЧНОЕ АКЦИОНЕРНОЕ ОБЩЕСТВО "СБЕРБАНК РОССИИ"',
                "o": "1027700132195",
                "p": "773601001",
                "r": "16.08.2002",
                "rn": "Г.Москва",
            }
        ]
    }
    [rec] = parse_egrul_rows(payload)
    assert rec.inn == "7707083893"
    assert rec.registered == date(2002, 8, 16)
    assert rec.active
    assert rec.head_name == "Греф Герман Оскарович"
    assert not rec.individual


def test_parse_egrul_terminated():
    [rec] = parse_egrul_rows({"rows": [{"n": "ООО РОМАШКА", "e": "01.02.2020", "k": "ul"}]})
    assert not rec.active
    assert rec.terminated == date(2020, 2, 1)


RKN_ROW = """
<table><tr class='clmn1'>
 <td width='42' valign='top'><nobr>11-0187199</nobr><br></td>
 <td>
    <a href="?id=11-0187199">Публичное акционерное общество "Сбербанк России"</a><br/>
    ИНН: 7707083893<br/>юридическое лицо
 </td>
 <td valign='top'>Приказ&nbsp;№&nbsp;229 от&nbsp;06.04.2011</td>
 <td valign='top'>24.03.2011</td>
 <td valign='top'>26.07.1991</td>
</tr></table>
"""


def test_parse_rkn_operators():
    [op] = parse_rkn_operators(RKN_ROW)
    assert op.reg_number == "11-0187199"
    assert op.inn == "7707083893"
    assert op.name.startswith("Публичное акционерное общество")
    assert op.basis == "Приказ № 229 от 06.04.2011"
    assert op.registered == date(2011, 3, 24)
    assert op.url.endswith("?id=11-0187199")


def test_domain_candidates():
    assert domain_candidates("a.b.example.ru") == ["a.b.example.ru", "b.example.ru", "example.ru"]


def test_find_blocked_domains_normalizes_entries():
    lines = ['"blocked.ru\n', "*.other.org\n", "fine.ru\n"]
    assert find_blocked_domains(lines, domain_candidates("www.blocked.ru")) == {"blocked.ru"}
    assert find_blocked_domains(lines, ["other.org"]) == {"other.org"}
    assert find_blocked_domains(lines, ["example.ru"]) == set()


def test_cyrillic_entries_match_a_punycode_host():
    # ~7 000 register entries are written in Cyrillic; hosts are looked up as punycode,
    # so a blocked .рф site came out "not blocked". The real lines, as the list has them.
    from suveren.utils import normalize_domain

    lines = ["0-плюс.рф\n", "01646473-2dbd-41f0-8ce5-501efe09dad9.таксопарк34.рф\n", "x..рф\n"]
    host = normalize_domain("www.0-плюс.рф")
    assert find_blocked_domains(lines, domain_candidates(host)) == {"xn--0--6lcpl1f.xn--p1ai"}
    sub = normalize_domain("01646473-2dbd-41f0-8ce5-501efe09dad9.таксопарк34.рф")
    assert find_blocked_domains(lines, [sub]) == {sub}
    assert find_blocked_domains(lines, domain_candidates(normalize_domain("плюс.рф"))) == set()


def test_find_blocked_ips():
    lines = ["1.2.3.4\n", "10.0.0.0/8\n", "# comment\n", "garbage\n"]
    assert find_blocked_ips(lines, ["1.2.3.4", "10.1.2.3", "8.8.8.8"]) == {
        "1.2.3.4": "1.2.3.4",
        "10.1.2.3": "10.0.0.0/8",
    }


def test_third_party_hosts_blocked_in_russia():
    from suveren.blocklist import blocked_hosts, third_party_check
    from suveren.checks import Status
    from suveren.unknown import third_party_hosts

    urls = [
        "https://example.ru/app.js",
        "https://cdn.example.ru/x.css",
        "https://connect.facebook.net/en_US/fbevents.js",
        "https://platform.twitter.com/widgets.js",
        "https://mc.yandex.ru/metrika/tag.js",
    ]
    hosts = third_party_hosts(urls, "www.example.ru")
    assert hosts == {"connect.facebook.net", "platform.twitter.com", "mc.yandex.ru"}
    register = ["*.facebook.net\n", "twitter.com\n", "other.ru\n"]
    hits = blocked_hosts(register, hosts)
    assert hits == {"connect.facebook.net": "facebook.net", "platform.twitter.com": "twitter.com"}
    check = third_party_check(hits, len(hosts))
    assert check.id == "SUV-BLK-003" and check.status is Status.WARN
    assert "facebook.net (connect.facebook.net)" in check.details
    assert third_party_check({}, 3).status is Status.OK


def _registry(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


@pytest.mark.parametrize("answer", [{"status": "ok"}, ["a list"], {"rows": "none"}])
def test_an_unexpected_egrul_answer_is_an_error_not_no_company(answer):
    # An answer without rows read as "no such company"; a list crashed with AttributeError.
    def handler(request):
        if request.method == "POST":
            return httpx.Response(200, json={"t": "token"})
        return httpx.Response(200, json=answer)

    async def go():
        async with _registry(handler) as client:
            return await egrul_search(client, "7707083893")

    with pytest.raises(ModuleError, match="ЕГРЮЛ"):
        asyncio.run(go())


def test_a_page_without_results_table_is_not_unregistered():
    async def go(page):
        async with _registry(lambda r: httpx.Response(200, text=page)) as client:
            return await rkn_operator(client, "7707083893")

    with pytest.raises(ModuleError, match="без таблицы"):
        asyncio.run(go("<html><body>Введите код с картинки</body></html>"))
    with pytest.raises(ModuleError, match="подтверждённый результат"):
        asyncio.run(go("<html><table><tr><th>Номер</th></tr></table></html>"))
    assert asyncio.run(go("<table><tr><td>Найдено записей: 0</td></tr></table>")) is None


@pytest.mark.parametrize(
    "record",
    [
        {"i": "7707083893"},
        {"i": "7707083893", "n": "  "},
        {"i": "7707083893", "n": {"text": "Demo"}},
        {"i": "7707083893", "n": "123456"},
        {"i": "7707083893", "n": "ООО", "r": "31.01.2015"},
        {"i": "7707083893", "n": "Общество с ограниченной ответственностью", "r": "31.01.2015"},
        {"i": "0000000000", "n": "Демо"},
    ],
)
def test_an_identifier_only_or_malformed_egrul_row_cannot_establish_activity(record):
    with pytest.raises(ModuleError):
        parse_egrul_rows({"rows": [record]})


def test_partial_egrul_info_cannot_certify_activity():
    [row] = parse_egrul_rows({"rows": [{"n": "Демо", "i": "7707083893"}]})
    assert row.active is None


@pytest.mark.parametrize(
    "reference",
    ["?id=99-1234", "?id=11-0187199&token=private", "https://example.test/?id=11-0187199"],
)
def test_rkn_does_not_use_arbitrary_card_links(reference):
    assert not parse_rkn_operators(RKN_ROW.replace('href="?id=11-0187199"', f'href="{reference}"'))


def test_a_company_can_have_a_numeric_name_after_the_legal_form():
    [row] = parse_egrul_rows({"rows": [{"n": "ООО «2020»", "i": "7707083893", "r": "31.01.2015"}]})
    assert row.active is True and row.name_full == "ООО «2020»"
