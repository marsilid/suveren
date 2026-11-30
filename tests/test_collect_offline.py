"""collect(): the first stage of every scan, run offline end to end.

DNS answers come from a fake resolver (Team Cymru's TXT records included), HTTP from
a mock transport, WHOIS and the TLS issuer from stubs; the rest is the real code.
"""

import asyncio

import httpx
import pytest

import suveren.collect as collect_module
from suveren.collect import Collector, collect
from suveren.errors import TargetNotFoundError

DNS = {
    ("example.com", "NS"): ["ns1.example-dns.net.", "ns2.example-dns.net."],
    ("example.com", "MX"): ["10 mx.yandex.net."],
    ("example.com", "A"): ["192.0.2.10"],
    ("ns1.example-dns.net", "A"): ["198.51.100.1"],
    ("ns2.example-dns.net", "A"): ["198.51.100.2"],
    ("mx.yandex.net", "A"): ["77.88.21.249"],
    ("10.2.0.192.origin.asn.cymru.com", "TXT"): ["49505 | 192.0.2.0/24 | RU | ripencc | 2010"],
    ("1.100.51.198.origin.asn.cymru.com", "TXT"): ["13335 | 198.51.100.0/24 | US | arin | 2010"],
    ("2.100.51.198.origin.asn.cymru.com", "TXT"): ["13335 | 198.51.100.0/24 | US | arin | 2010"],
    ("249.21.88.77.origin.asn.cymru.com", "TXT"): ["13238 | 77.88.0.0/18 | RU | ripencc | 2001"],
    ("AS49505.asn.cymru.com", "TXT"): ["49505 | RU | ripencc | 2009 | SELECTEL, RU"],
    ("AS13335.asn.cymru.com", "TXT"): ["13335 | US | arin | 2010 | CLOUDFLARENET, US"],
    ("AS13238.asn.cymru.com", "TXT"): ["13238 | RU | ripencc | 2002 | YANDEX, RU"],
}
PAGE = "<html><body><h1>Пример</h1></body></html>"
RDAP = {
    "entities": [
        {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "REG.RU LLC"]]]}
    ]
}


class Resolver:
    kind = "fake"

    def __init__(self, records, missing=()):
        self.records, self.missing = records, set(missing)

    async def resolve(self, name, rtype):
        return self.records.get((name, rtype), [])

    async def exists(self, domain):
        return domain not in self.missing


def handler(request: httpx.Request) -> httpx.Response:
    if request.url.host == "rdap.org":
        return httpx.Response(200, json=RDAP)
    if request.url.host == "example.com":
        return httpx.Response(
            200,
            text=PAGE,
            headers=[
                ("Content-Type", "text/html; charset=utf-8"),
                ("Strict-Transport-Security", "max-age=31536000"),
                ("Set-Cookie", "sid=1; Secure; HttpOnly"),
                ("Set-Cookie", "_ym_uid=2; Secure"),
            ],
        )
    return httpx.Response(404)


@pytest.fixture
def offline(monkeypatch):
    def make_client(timeout, *, verify=True):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)

    async def create_resolver(mode, timeout, client):
        return Resolver(DNS, missing={"nothing-here.com", "gone.example.com"}), None

    async def issuer(self, host, *, verify):
        return "Let's Encrypt"

    monkeypatch.setattr(collect_module, "make_client", make_client)
    monkeypatch.setattr(collect_module, "create_resolver", create_resolver)
    monkeypatch.setattr(Collector, "_issuer", issuer)


def test_collect_gathers_every_fact(offline):
    facts = asyncio.run(collect("example.com"))
    assert facts.domain == "example.com" and facts.final_url == "https://example.com/"
    assert facts.html == PAGE and facts.page_status == 200 and facts.page_problem is None
    assert facts.headers["strict-transport-security"] == "max-age=31536000"
    assert facts.set_cookies == ["sid=1; Secure; HttpOnly", "_ym_uid=2; Secure"]
    assert [h.host for h in facts.ns] == ["ns1.example-dns.net", "ns2.example-dns.net"]
    assert facts.ns[0].net.as_name and "CLOUDFLARE" in facts.ns[0].net.as_name
    assert facts.mx[0].host == "mx.yandex.net" and facts.mx[0].net.country == "RU"
    assert facts.web[0].asn == 49505 and "SELECTEL" in facts.web[0].as_name
    assert facts.registrar == "REG.RU LLC"
    assert (facts.tls_issuer, facts.tls_trusted) == ("Let's Encrypt", True)
    assert facts.to_dict()["web"][0]["ip"] == "192.0.2.10"


def test_collect_refuses_a_domain_that_does_not_exist(offline):
    with pytest.raises(TargetNotFoundError):
        asyncio.run(collect("nothing-here.com"))
    # solar.rt.ru: the parent exists, the address does not.
    with pytest.raises(TargetNotFoundError, match=r"gone.example.com"):
        asyncio.run(collect("gone.example.com"))


def test_a_failed_stage_becomes_a_note_not_a_crash(offline, monkeypatch):
    async def whois_down(self, domain):
        raise collect_module.ModuleError("WHOIS недоступен (TimeoutError)")

    monkeypatch.setattr(Collector, "registrar", whois_down)
    facts = asyncio.run(collect("example.com"))
    assert facts.registrar is None
    assert any("регистратора" in n and "WHOIS" in n for n in facts.notes)
    assert facts.html == PAGE  # the other stages went on


def test_unanswered_site_dns_is_remembered(offline, monkeypatch):
    # sravni.ru, 2026-10-25: A, NS and MX timed out; the report looked complete.
    async def silent(self, name, rtype):
        if name == "example.com":
            raise collect_module.DnsLookupError(f"DNS не ответил вовремя на запрос {rtype} {name}")
        return self.records.get((name, rtype), [])

    monkeypatch.setattr(Resolver, "resolve", silent)
    facts = asyncio.run(collect("example.com"))
    assert facts.dns_unanswered == ["ns", "mx", "web"]
    assert facts.to_dict()["dns_unanswered"] == ["ns", "mx", "web"]
    assert facts.ns == facts.mx == facts.web == []
    assert any("IP-адреса сайта" in n for n in facts.notes)


def test_a_whois_outage_is_not_a_dns_gap(offline, monkeypatch):
    async def whois_down(self, domain):
        raise collect_module.ModuleError("WHOIS недоступен")

    monkeypatch.setattr(Collector, "registrar", whois_down)
    assert asyncio.run(collect("example.com")).dns_unanswered == []


def test_ru_registrar_comes_from_whois(monkeypatch):
    queries = []

    async def whois_query(server, query, timeout):
        queries.append((server, query))
        if server == "whois.iana.org":
            return "refer: whois.tcinet.ru\n"
        return "domain: EXAMPLE.RU\nregistrar: RU-CENTER-RU\n"

    monkeypatch.setattr(collect_module, "whois_query", whois_query)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await Collector(Resolver(DNS), client, 5).registrar("example.ru")

    assert asyncio.run(go()) == "RU-CENTER-RU"
    # .ru has no RDAP: straight to WHOIS, IANA first for the server.
    assert queries == [("whois.iana.org", "ru"), ("whois.tcinet.ru", "example.ru")]


@pytest.mark.parametrize(
    ("body", "content_type"),
    [
        ('<meta charset="windows-1251"><p>Политика обработки персональных данных</p>', "text/html"),
        ("<p>Политика обработки персональных данных</p>", "text/html"),  # no meta either
        ("<p>Политика обработки персональных данных</p>", "text/html; charset=windows-1251"),
    ],
)
def test_a_windows_1251_page_without_charset_is_read(body, content_type):
    # httpx assumed UTF-8 and the page came out as «��»: the 152-ФЗ checks read nothing.
    resp = httpx.Response(
        200,
        content=body.encode("cp1251"),
        headers={"content-type": content_type},
        default_encoding=collect_module.guess_encoding,
    )
    assert "Политика обработки" in resp.text


def test_utf8_stays_utf8():
    async def client_guesses():
        async with collect_module.make_client(5) as client:
            return client._default_encoding

    assert asyncio.run(client_guesses()) is collect_module.guess_encoding
    assert collect_module.guess_encoding("Политика".encode()) == "utf-8"
    assert collect_module.guess_encoding("Политика".encode()[:-1]) == "utf-8"  # cut at the end
    assert collect_module.guess_encoding(b'<meta charset="nonsense">ok') == "utf-8"


def test_a_homepage_timeout_is_tried_once_more(offline, monkeypatch):
    # One slow answer under a batch's load made the site "not opened" for the night.
    calls = []

    def slow_once(request):
        if request.url.host == "example.com":
            calls.append(request.url.scheme)
            if len(calls) == 1:
                raise httpx.ReadTimeout("slow", request=request)
        return handler(request)

    def make_client(timeout, *, verify=True):
        return httpx.AsyncClient(transport=httpx.MockTransport(slow_once), follow_redirects=True)

    monkeypatch.setattr(collect_module, "make_client", make_client)
    facts = asyncio.run(collect("example.com"))
    assert calls == ["https", "https"] and facts.final_url == "https://example.com/"


def test_a_whois_timeout_is_tried_once_more(monkeypatch):
    answers = iter([TimeoutError(), "domain: EXAMPLE.RU\nregistrar: RU-CENTER-RU\n"])

    async def whois_query(server, query, timeout):
        if server == "whois.iana.org":
            return "refer: whois.tcinet.ru\n"
        answer = next(answers)
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(collect_module, "whois_query", whois_query)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await Collector(Resolver({}), client, 5).registrar("example.ru")

    assert asyncio.run(go()) == "RU-CENTER-RU"


def test_web_servers_include_ipv6_and_its_network():
    """A site in Russia by A and abroad by AAAA sends IPv6 visitors abroad (PD-007)."""
    import ipaddress

    v6 = "2a01:4f8::10"
    nibbles = ipaddress.ip_address(v6).reverse_pointer.rsplit(".", 2)[0]
    records = {
        **DNS,
        ("example.com", "AAAA"): [v6],
        (f"{nibbles}.origin6.asn.cymru.com", "TXT"): [
            "24940 | 2a01:4f8::/32 | DE | ripencc | 2005"
        ],
        ("AS24940.asn.cymru.com", "TXT"): ["24940 | DE | ripencc | 2002 | HETZNER-AS, DE"],
    }

    async def go():
        return await Collector(Resolver(records), None, 5).web("example.com")  # type: ignore[arg-type]

    nets = asyncio.run(go())
    assert [(n.ip, n.country) for n in nets] == [("192.0.2.10", "RU"), (v6, "DE")]
    assert nets[1].asn == 24940


def test_aaaa_that_does_not_answer_leaves_ipv4():
    from suveren.dnsutil import DnsLookupError

    class Silent6(Resolver):
        async def resolve(self, name, rtype):
            if rtype == "AAAA":
                raise DnsLookupError("timeout")
            return await super().resolve(name, rtype)

    nets = asyncio.run(Collector(Silent6(DNS), None, 5).web("example.com"))  # type: ignore[arg-type]
    assert [n.ip for n in nets] == ["192.0.2.10"]


class _Packed(httpx.AsyncByteStream):
    async def __aiter__(self):
        yield b"\x1b\x2a\x00\xf8packed-bytes"


def test_home_page_packed_unknown_way_is_unseen_not_misread(offline, monkeypatch):
    # Packed bytes read as text were a page with no policy, no forms and stray
    # "services" (pk.altstu.ru with brotli, before Suveren unpacked it).
    from suveren.net import bound_body

    def packed(request):
        if request.url.host == "example.com":
            return httpx.Response(
                200,
                headers={
                    "content-type": "text/html",
                    "content-encoding": "zstd",
                    "x-frame-options": "DENY",
                },
                stream=_Packed(),
            )
        return handler(request)

    def make_client(timeout, *, verify=True):
        return httpx.AsyncClient(
            transport=httpx.MockTransport(packed),
            follow_redirects=True,
            event_hooks={"response": [bound_body]},
        )

    monkeypatch.setattr(collect_module, "make_client", make_client)
    facts = asyncio.run(collect("example.com"))
    assert facts.html == "" and facts.page_status == 200
    assert "сжатую методом zstd" in facts.page_problem
    assert facts.headers["x-frame-options"] == "DENY"  # the headers are the site's own


def test_a_lost_answer_for_the_sites_own_records_is_asked_again(monkeypatch):
    """Prerelease run 2026-11-30: four sites started together lost NS, MX and A at once."""
    import asyncio

    from suveren import collect as collect_module
    from suveren.collect import Collector
    from suveren.dnsutil import DnsLookupError

    monkeypatch.setattr(collect_module, "APEX_PAUSE", 0)
    asked: list[tuple[str, str]] = []

    class Flaky:
        async def resolve(self, name, rtype):
            asked.append((name, rtype))
            if asked.count((name, rtype)) == 1:
                raise DnsLookupError("DNS не ответил вовремя")
            return ["10 mx.example.ru."] if rtype == "MX" else []

    c = Collector(Flaky(), None, 1.0)  # type: ignore[arg-type]
    assert asyncio.run(c._apex("example.ru", "MX")) == ["10 mx.example.ru."]
    assert asked == [("example.ru", "MX"), ("example.ru", "MX")]
