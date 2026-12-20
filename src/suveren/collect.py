"""Collects raw facts about a domain from public sources.

Everything here is passive or equivalent to a normal browser visit: DNS
queries, one WHOIS/RDAP lookup, one TLS handshake and one GET of the home page.
Network ownership (ASN) comes from Team Cymru's free IP-to-ASN service over DNS.
"""

from __future__ import annotations

import asyncio
import codecs
import contextlib
import ipaddress
import re
import ssl
from dataclasses import dataclass, field
from typing import Any

import certifi
import httpx

from suveren import __version__, geoip, trace
from suveren.consent import ConsentProbe
from suveren.crawl import FetchedPage, get_once_more, same_page_site
from suveren.dnsutil import DnsLookupError, DnsResolver, ResolverMode, create_resolver
from suveren.errors import TIMEOUTS, ModuleError, TargetNotFoundError, describe
from suveren.net import (
    ACCEPT_ENCODING,
    BODY_LIMIT_REACHED,
    PACKED_HEADER,
    bound_body,
    guarded_transport,
    note_unreachable,
    offline,
    open_public,
    packed_reason,
    proxy_note,
)
from suveren.page import active_markup, parse_page
from suveren.privacy import redact_reference
from suveren.utils import registrable_domain, split_url

USER_AGENT = (
    f"Mozilla/5.0 (compatible; Suveren/{__version__}; +https://github.com/marsilid/suveren)"
)
RDAP_URL = "https://rdap.org/domain/{}"
IANA_WHOIS = "whois.iana.org"
NO_RDAP_ZONES = frozenset({"ru", "su", "xn--p1ai"})
MAX_HTML_CHARS = 2_000_000
MAX_HOSTS = 6
MAX_IPS_PER_HOST = 4
# Team Cymru lookups: tries and the first pause, doubled each time (0.5, 1, 2 s).
CYMRU_TRIES, CYMRU_PAUSE = 4, 0.5


@dataclass(slots=True)
class NetInfo:
    """Who owns the network an IP address lives in."""

    ip: str
    asn: int | None = None
    as_name: str | None = None
    country: str | None = None  # of the network's owner
    # Where the server physically is, by the geolocation database (geoip.py); None when
    # the database has no answer or did not load.
    located: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "asn": f"AS{self.asn}" if self.asn else None,
            "as_name": self.as_name,
            "country": self.country,
            "located": self.located,
        }


@dataclass(slots=True)
class HostInfo:
    host: str
    net: NetInfo | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"host": self.host, **(self.net.to_dict() if self.net else {"ip": None})}


@dataclass(slots=True)
class Facts:
    host: str
    domain: str
    ns: list[HostInfo] = field(default_factory=list)
    mx: list[HostInfo] = field(default_factory=list)
    web: list[NetInfo] = field(default_factory=list)
    registrar: str | None = None
    tls_issuer: str | None = None
    tls_trusted: bool | None = None
    # A program on the checking computer re-signs HTTPS (an antivirus, a proxy): its
    # issuer name. The site's own certificate was not seen.
    tls_intercepted: str = ""
    final_url: str | None = None
    page_status: int | None = None
    html: str = ""
    # Home page response headers (lower-case names) and raw Set-Cookie lines; the
    # cookies are only read for their flags and never written to reports.
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    # Why that HTTP response is not the real site (a bot wall), if it isn't. Kept apart
    # from page_problem: --browser may get past the wall while the headers did not.
    http_problem: str | None = None
    # HTTPS timed out or broke off and the page came over plain HTTP: whether the site
    # has HTTPS is unknown (a geo block, a slow port), not "no HTTPS". The reason.
    https_unanswered: str | None = None
    # Why the home page did not open at all, in plain words (domix32: "the home page did
    # not load" alone did not say whether the tool or the site was broken).
    home_error: str = ""
    # The page the user named ("/suveren/" of marsilid.github.io/suveren/), opened
    # instead of the root: on a shared host the root is someone else's site.
    start_path: str = "/"
    start_scheme: str | None = None  # explicitly requested; None = HTTPS-first discovery
    # Extra hosts the page loaded at runtime (filled by the --browser mode).
    loaded_urls: list[str] = field(default_factory=list)
    # Who started each script request on the home page (--browser): script URL ->
    # the URL of the script that loaded it, or "" when the page's own HTML did.
    initiators: dict[str, str] = field(default_factory=dict)
    # The home page's response headers as the browser got them (--browser): used when
    # plain HTTP met a bot wall but the browser got through to the site.
    browser_headers: dict[str, str] = field(default_factory=dict)
    rendered: bool = False
    # The cookie banner experiment (--browser, consent.py); None when it did not run.
    consent: ConsentProbe | None = None
    # Internal pages fetched besides the home page (contacts, order forms, ...).
    extra_pages: list[FetchedPage] = field(default_factory=list)
    # No URLs in these coverage counters, including when a link left the measured site.
    inner_attempted: int = 0
    inner_skipped: dict[str, int] = field(default_factory=dict)
    # All observed resource initiators on the home page; never exported.
    resource_loaders: dict[str, set[str]] = field(default_factory=dict)
    # Pages opened in the browser for later checks (the privacy policy), keyed by URL.
    prefetched: dict[str, FetchedPage] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    # The site's DNS lookups that got no answer ("ns", "mx", "web"): the services behind
    # them are unseen, not absent. sravni.ru, 2026-10-25: A, NS and MX timed out, four
    # services vanished and the report still looked complete.
    dns_unanswered: list[str] = field(default_factory=list)
    # The geolocation database the servers' ``located`` came from ("DB-IP …, база от
    # 01.11.2026"), or why it was not used.
    geo_origin: str = ""
    geo_problem: str = ""

    @property
    def external_landing(self) -> str | None:
        """A different address answered instead of the requested page."""
        if not self.final_url:
            return None
        parts = split_url(self.final_url)
        # Bare targets may use HTTPS-first fallback; a named HTTPS address may not
        # silently become HTTP. Match the same scope as the inner page collector.
        scheme = self.start_scheme or (parts.scheme if parts else "https")
        source = f"{scheme}://{self.host}{self.start_path}"
        if same_page_site(source, self.final_url):
            return None
        target = (
            redact_reference(self.final_url, origin_only=True) if parts and parts.hostname else ""
        )
        return target or "некорректный конечный адрес"

    def drop_external_page(self) -> None:
        """Keep the redirect destination for the reader, but none of its content/cookies."""
        if foreign := self.external_landing:
            self.home_error = (
                f"переход за пределы проверяемого адреса ({foreign}); его страница не учитывалась"
            )
            self.http_problem = self.home_error
            self.html = ""
            self.headers.clear()
            self.set_cookies.clear()
            self.browser_headers.clear()
            self.loaded_urls.clear()
            self.initiators.clear()
            self.resource_loaders.clear()
            self.extra_pages.clear()
            self.prefetched.clear()
            self.consent = None

    @property
    def page_problem(self) -> str | None:
        """Why the home page can't be analysed, or None if it can."""
        if foreign := self.external_landing:
            return (
                f"переход за пределы проверяемого адреса ({foreign}); его страница не учитывалась"
            )
        if not self.html.strip():
            return self._no_page()
        if self.page_status is not None and self.page_status >= 400:
            return _status_problem(self.page_status)
        return page_problem(self.page_status, self.html, rendered=self.rendered)

    def _no_page(self) -> str:
        if self.home_error:
            page = "главная страница" if self.start_path == "/" else f"страница {self.start_path}"
            return f"{page} не открылась, причина: {self.home_error}"
        if self.page_status:
            return f"сайт ответил кодом {self.page_status} без страницы"
        return "главная страница не загрузилась"

    @property
    def page_unseen(self) -> str | None:
        """Why the site's own page was not seen at all: nothing came back, or a bot wall
        or an error page stood in for it. A thin page built by scripts is seen: its
        scripts are in the code. After --browser the status and HTML are the browser's."""
        if foreign := self.external_landing:
            return (
                f"переход за пределы проверяемого адреса ({foreign}); его страница не учитывалась"
            )
        if not self.html.strip():
            return self._no_page()
        wall = bot_wall(self.page_status, self.html)
        if not wall and not self.loaded_urls and _empty_document(self.html):
            return "страница не содержит текста или элементов"
        return wall

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "domain": self.domain,
            "ns": [h.to_dict() for h in self.ns],
            "mx": [h.to_dict() for h in self.mx],
            "web": [n.to_dict() for n in self.web],
            "registrar": self.registrar,
            "tls_issuer": self.tls_issuer,
            "tls_trusted": self.tls_trusted,
            "final_url": self.final_url,
            "page_status": self.page_status,
            "rendered": self.rendered,
            "page_problem": self.page_problem,
            "home_error": self.home_error or None,
            "page_unseen": self.page_unseen,
            "dns_unanswered": list(self.dns_unanswered),
            "extra_pages": [p.url for p in self.extra_pages],
            "inner_page_coverage": {
                "attempted": max(self.inner_attempted, len(self.extra_pages)),
                "readable": len(self.extra_pages),
                "skipped": dict(self.inner_skipped),
            },
        }


# Words of a wall page, looked for in what a visitor reads (text and title): in the code
# "captcha" or "challenge" is also a reCAPTCHA on an ordinary small site's form.
_CHALLENGE = re.compile(
    r"captcha|challenge|доступ ограничен|доступ запрещ|проверка безопасности|"
    r"запрос отклонен|пройдите проверку|подтвердите, что вы|checking your browser|"
    r"ddos-guard|servicepipe|qrator|antibot|are you a robot|не робот|access denied|"
    r"enable javascript|включите javascript|user_blocked",
    re.IGNORECASE,
)
# Marks of protection services in the code of their wall pages.
_WALL_CODE = re.compile(
    r"cdn-cgi/challenge|challenge-platform|_cf_chl|ddos-guard|__ddg|servicepipe|qrator|"
    r"antibot|user_blocked|checking your browser",
    re.IGNORECASE,
)
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
# Answers a protection service gives a robot; a 404 or a 500 is the site's own answer.
_WALL_STATUSES = frozenset({401, 403, 405, 406, 429, 503})


def _challenge(html: str, text: str) -> bool:
    title = _TITLE.search(html[:30000])
    seen = text + " " + (title.group(1) if title else "")
    return bool(_CHALLENGE.search(seen) or _WALL_CODE.search(html[:30000]))


def _status_problem(status: int) -> str:
    if status in _WALL_STATUSES:
        return f"сайт ответил кодом {status}, вероятно, это защита от ботов"
    return f"сайт ответил кодом {status} вместо страницы"


# Content-free DOM wrappers can be returned with 200 or manufactured by Chromium
# around an empty response. A small page with a form or a resource is not empty.
_DOCUMENT_ELEMENT = re.compile(
    r"<(?:script|img|picture|svg|video|audio|canvas|iframe|object|form|input|a)\b", re.I
)


def _empty_document(html: str) -> bool:
    html = active_markup(html)
    return not _DOCUMENT_ELEMENT.search(html) and not parse_page(html).text


def page_problem(status: int | None, html: str, *, rendered: bool = False) -> str | None:
    """Detect anti-bot pages and empty JavaScript shells that can't be analysed."""
    if not html.strip():
        return _status_problem(status) if status is not None and status >= 400 else "пустой ответ"
    html = active_markup(html)
    page = parse_page(html)
    if not page.text and not _DOCUMENT_ELEMENT.search(html):
        return "страница не содержит текста или элементов"
    # Stub pages are short; they may still carry a phone number or a few links.
    short = len(page.text) < 1500
    # A small page with no scripts at all is simply small, not built by scripts.
    scripted = "<script" in html.lower()
    thin = (
        len(page.links) < 10
        and len(page.text) < 600
        and (scripted or (rendered and not page.text and not page.forms))
    )
    challenge = short and _challenge(html, page.text)
    # A browser may pass a challenge that first answered 403/503: judge the content then.
    if status is not None and status >= 400 and (thin or challenge or not rendered):
        return _status_problem(status)
    if challenge:
        return "сайт показал страницу проверки «вы не робот»"
    if thin:
        if rendered:
            return "страница почти пустая даже после загрузки в браузере"
        return "страница собирается скриптами в браузере, в исходном HTML её содержимого нет"
    return None


def bot_wall(status: int | None, html: str) -> str | None:
    """A bot wall or an error answered instead of the site.

    Unlike page_problem, an empty JavaScript shell is not one: a single-page app's
    HTML is tiny, but its headers are the site's real headers.
    """
    if status is not None and status >= 400:
        return _status_problem(status)
    html = active_markup(html)
    text = parse_page(html).text
    if len(text) < 1500 and _challenge(html, text):
        return "сайт показал страницу защиты от ботов"
    return None


# --- Parsers (pure functions, unit-tested) -------------------------------------------


def parse_cymru_origin(txt: str) -> tuple[int | None, str | None]:
    """'13335 | 1.1.1.0/24 | US | arin | 2010-07-14' -> (13335, 'US')."""
    parts = [p.strip() for p in txt.strip('"').split("|")]
    if len(parts) < 3:
        return None, None
    asn_field = parts[0].split()
    asn = int(asn_field[0]) if asn_field and asn_field[0].isdigit() else None
    return asn, (parts[2] or None)


def parse_cymru_asname(txt: str) -> tuple[str | None, str | None]:
    """'13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US' -> ('US', 'CLOUDFLARENET').

    The country here is where the network owner is registered, which matters more
    for sanctions than where a particular prefix happens to be announced.
    """
    parts = [p.strip() for p in txt.strip('"').split("|")]
    if len(parts) < 5:
        return None, None
    return (parts[1] or None), clean_as_name(parts[-1])


def clean_as_name(raw: str) -> str | None:
    """'PAGM-AS - CLOUD.DOG OU, EE' -> 'CLOUD.DOG OU'; 'CLOUDFLARENET, US' -> 'CLOUDFLARENET'."""
    name = re.sub(r",\s*[A-Z]{2}$", "", raw.strip())
    _, sep, org = name.partition(" - ")
    if sep and org.strip():
        name = org
    # Cymru replaces quotes with underscores: 'JSC _ER-Telecom Holding_'.
    name = re.sub(r"_([^_]+)_", r"«\1»", name)
    return name.strip() or None


def parse_mx(records: list[str]) -> list[str]:
    """'10 mx.yandex.net.' -> 'mx.yandex.net'; skips a null MX ('0 .')."""
    hosts: list[tuple[int, str]] = []
    for record in records:
        parts = record.split()
        if len(parts) != 2 or parts[1] in (".", ""):
            continue
        try:
            priority = int(parts[0])
        except ValueError:
            continue
        hosts.append((priority, parts[1].rstrip(".").lower()))
    return [h for _, h in sorted(hosts)]


def parse_rdap_registrar(doc: dict[str, Any]) -> str | None:
    for entity in doc.get("entities", []):
        if "registrar" not in entity.get("roles", []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2:
            for item in vcard[1]:
                if item and item[0] == "fn" and item[3]:
                    return str(item[3])
        return entity.get("handle")
    return None


def parse_whois_registrar(text: str) -> str | None:
    keys = ("registrar", "sponsoring registrar", "registrar name")
    for line in text.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep and key.strip().lower() in keys and value.strip():
            return value.strip()
    return None


def issuer_org(cert: dict[str, Any]) -> str | None:
    """Organisation (or common name) of the issuer from ``SSLSocket.getpeercert()``."""
    fields = {k: v for rdn in cert.get("issuer", ()) for k, v in rdn}
    return fields.get("organizationName") or fields.get("commonName")


# --- Network -----------------------------------------------------------------------


APEX_PAUSE = 1.0  # seconds before the site's own NS, MX or A is asked again


class Collector:
    def __init__(self, resolver: DnsResolver, client: httpx.AsyncClient, timeout: float) -> None:
        self.resolver = resolver
        self.client = client
        self.timeout = timeout
        self._net_cache: dict[str, NetInfo] = {}
        self._insecure: httpx.AsyncClient | None = None
        self.https_unanswered: str | None = None
        self.start_scheme: str | None = None
        self.start_path = "/"
        # The bare name did not open and www. did: (bare host, why it did not open).
        self.www_fallback: tuple[str, str] | None = None
        # Who signs the certificates this computer gets instead of the sites' own.
        self.tls_intercepted = ""
        # The home page came packed in an encoding we cannot unpack ("br"): no HTML.
        self.packed = ""
        self.html_limited = False
        self.web_dns_gap = ""
        # Set-Cookie lines of the redirect hops before the home page (bare name to www.).
        self.hop_cookies: list[str] = []

    async def net_info(self, ip: str) -> NetInfo:
        if ip not in self._net_cache:
            self._net_cache[ip] = await self._lookup_net(ip)
        return self._net_cache[ip]

    async def _lookup_net(self, ip: str) -> NetInfo:
        info = NetInfo(ip)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return info
        # Team Cymru: reversed octets under origin., reversed nibbles under origin6.
        arpa = addr.reverse_pointer.rsplit(".", 2)[0]
        zone = "origin" if addr.version == 4 else "origin6"
        origin = await self._txt_retried(f"{arpa}.{zone}.asn.cymru.com")
        if origin:
            info.asn, info.country = parse_cymru_origin(origin[0])
        if info.asn:
            names = await self._txt_retried(f"AS{info.asn}.asn.cymru.com")
            if names:
                as_country, info.as_name = parse_cymru_asname(names[0])
                info.country = as_country or info.country
        return info

    async def _txt_retried(self, name: str) -> list[str]:
        """Team Cymru's servers fail a query now and then (SERVFAIL through Yandex DoT on
        1 in 8 lookups, 2026-11-21): kamaz.ru, pik.ru and zarina.ru lost the owners of
        their networks in a pre-release run. A failed lookup is retried after a growing
        pause; a lost answer at night once left gosuslugi.ru with no owner either."""
        for attempt in range(CYMRU_TRIES):
            try:
                return await self.resolver.resolve(name, "TXT")
            except DnsLookupError:
                if attempt + 1 == CYMRU_TRIES:
                    return []
                await asyncio.sleep(CYMRU_PAUSE * 2**attempt)
        return []

    async def _host_infos(self, host: str) -> list[HostInfo]:
        """One entry per network the host's addresses live in.

        A server name often has several A records in different networks (ns1 in the US
        and in Russia), returned in rotating order: looking only at the first one made
        the result change from run to run.
        """
        try:
            ips = sorted(set(await self.resolver.resolve(host, "A")))[:MAX_IPS_PER_HOST]
        except DnsLookupError:
            ips = []
        if not ips:
            return [HostInfo(host)]
        nets = await asyncio.gather(*(self.net_info(ip) for ip in ips))
        unique: dict[object, NetInfo] = {}
        for net in nets:
            unique.setdefault(net.asn or net.ip, net)
        return [HostInfo(host, net) for net in unique.values()]

    async def _hosts(self, hosts: list[str]) -> list[HostInfo]:
        found = await asyncio.gather(*(self._host_infos(h) for h in hosts))
        return [info for infos in found for info in infos]

    async def _apex(self, name: str, rtype: str) -> list[str]:
        """NS, MX and A of the site, asked once more after a lost answer: in a batch the
        first sites started together lost all three through Yandex DoT (prerelease run
        2026-11-30), and the report lost its DNS, mail and hosting with them."""
        try:
            return await self.resolver.resolve(name, rtype)
        except DnsLookupError:
            await asyncio.sleep(APEX_PAUSE)
            return await self.resolver.resolve(name, rtype)

    async def ns(self, domain: str) -> list[HostInfo]:
        records = await self._apex(domain, "NS")
        return await self._hosts(sorted({r.rstrip(".").lower() for r in records})[:MAX_HOSTS])

    async def mx(self, domain: str) -> list[HostInfo]:
        return await self._hosts(parse_mx(await self._apex(domain, "MX"))[:MAX_HOSTS])

    async def web(self, host: str) -> list[NetInfo]:
        """Address records seen for the target, with unanswered queries kept distinct."""
        self.web_dns_gap = ""
        gaps: list[str] = []
        try:
            ips = await self._apex(host, "A")
        except DnsLookupError:
            ips = []
            gaps.append("DNS не ответил на запрос A исходного имени.")
        try:
            ips6 = await self.resolver.resolve(host, "AAAA")
        except DnsLookupError:
            ips6 = []
            gaps.append("DNS не ответил на запрос AAAA исходного имени.")
        if not (ips or ips6) and not host.startswith("www."):
            # Use the existing third query for IPv4 of the fallback, not an additional
            # query for another IPv6 name. A fallback is not fully covered.
            try:
                ips = await self._apex(f"www.{host}", "A")
            except DnsLookupError:
                gaps.append("DNS не ответил на запрос A запасного имени www.")
            gaps.append("IPv6 запасного имени www не проверен.")
        unique = sorted(set(ips))[:MAX_HOSTS] + sorted(set(ips6))[:MAX_HOSTS]
        if len(set(ips)) > MAX_HOSTS or len(set(ips6)) > MAX_HOSTS:
            gaps.append("Проверена только часть IP-адресов.")
        self.web_dns_gap = (
            ("IP-адреса сайта проверены не полностью: " + " ".join(gaps)) if gaps else ""
        )
        return list(await asyncio.gather(*(self.net_info(ip) for ip in unique)))

    async def homepage(self, host: str) -> tuple[str, int, str, httpx.Headers]:
        """(final URL, HTTP status, HTML, headers). When the bare name does not answer at
        all, www. is tried: some sites live only there (domix32)."""
        try:
            return await self._homepage(host)
        except ModuleError as exc:
            if self.start_scheme is not None or host.startswith("www.") or offline():
                raise
            # A dead site has no www. either: a DNS question first, not a second round
            # of timeouts for each of them in a batch.
            try:
                if not await self.resolver.resolve(f"www.{host}", "A"):
                    raise
                found = await self._homepage(f"www.{host}")
            except (ModuleError, DnsLookupError):
                raise exc from None
            self.www_fallback = (host, home_reason(exc))
            return found

    async def _homepage(self, host: str) -> tuple[str, int, str, httpx.Headers]:
        """Tolerates certificates Python doesn't trust, such as the Russian НУЦ Минцифры
        root, before falling back to plain HTTP."""
        last_error: Exception | None = None
        path = self.start_path
        attempts: tuple[tuple[httpx.AsyncClient | None, str], ...]
        if self.start_scheme is not None:
            # A named URL is an explicit origin. Do not silently downgrade, substitute
            # www, or relax certificate verification to make that URL appear to work.
            attempts = ((self.client, f"{self.start_scheme}://{host}{path}"),)
        else:
            attempts = (
                (self.client, f"https://{host}{path}"),
                (None, f"https://{host}{path}"),
                (self.client, f"http://{host}{path}"),
            )
        for client, url in attempts:
            if client is None:
                if not _is_tls_error(last_error):
                    continue
                client = self.insecure_client
            try:
                # Tried again after a timeout: one slow answer under a batch's load made the
                # site "not opened" one night and fine the next.
                resp = await get_once_more(client, url)
            except httpx.HTTPError as exc:
                last_error = exc
                continue
            if url.startswith("http://") and isinstance(last_error, _UNANSWERED):
                self.https_unanswered = describe(last_error)
            if PACKED_HEADER in resp.headers:
                self.packed = resp.headers[PACKED_HEADER]
            self.hop_cookies = [v for r in resp.history for v in r.headers.get_list("set-cookie")]
            html = resp.text
            self.html_limited = bool(resp.extensions.get(BODY_LIMIT_REACHED)) or (
                len(html) > MAX_HTML_CHARS
            )
            return str(resp.url), resp.status_code, html[:MAX_HTML_CHARS], resp.headers
        if last_error is not None:
            note_unreachable(last_error)
        raise ModuleError(
            f"сайт не открылся ({describe(last_error) if last_error else 'нет ответа'})"
        )

    @property
    def insecure_client(self) -> httpx.AsyncClient:
        if self._insecure is None:
            self._insecure = make_client(self.timeout, verify=False)
        return self._insecure

    async def aclose(self) -> None:
        if self._insecure is not None:
            await self._insecure.aclose()

    async def registrar(self, domain: str) -> str | None:
        tld = domain.rsplit(".", 1)[-1]
        # The .ru/.рф/.su registry has no RDAP: asking costs seconds for a 404.
        if tld not in NO_RDAP_ZONES:
            with contextlib.suppress(httpx.HTTPError, ValueError):
                resp = await self.client.get(RDAP_URL.format(domain))
                if resp.status_code == 200:
                    name = parse_rdap_registrar(resp.json())
                    if name:
                        return name
        try:
            iana = await whois_query(IANA_WHOIS, tld, self.timeout)
            server = next(
                (
                    line.split(":", 1)[1].strip()
                    for line in iana.splitlines()
                    if line.lower().startswith(("refer:", "whois:"))
                ),
                None,
            )
            if not server:
                return None
            try:
                answer = await whois_query(server, domain, self.timeout)
            except TIMEOUTS:
                # The registrar came and went between nights with WHOIS timeouts.
                answer = await whois_query(server, domain, self.timeout)
            return parse_whois_registrar(answer)
        except (OSError, *TIMEOUTS) as exc:
            raise ModuleError(f"WHOIS недоступен ({describe(exc)})") from exc

    async def tls_issuer(self, host: str) -> tuple[str | None, bool | None]:
        """(issuer organisation, trusted by the standard CA bundle)."""
        try:
            return await self._issuer(host, verify=True), True
        except ssl.SSLCertVerificationError:
            pass
        except (OSError, *TIMEOUTS, ssl.SSLError):
            return None, None
        try:
            issuer = await self._issuer(host, verify=False)
        except (OSError, *TIMEOUTS, ssl.SSLError):
            return None, None
        if issuer and issuer == await local_interceptor(self.timeout):
            # Not the site's certificate: the one a program on this computer made.
            self.tls_intercepted = issuer
            return None, None
        return issuer, False

    async def _issuer(self, host: str, *, verify: bool) -> str | None:
        return await peer_issuer(host, self.timeout, verify=verify)


async def peer_issuer(host: str, timeout: float, *, verify: bool) -> str | None:
    """The organisation that issued the certificate ``host`` shows; with ``verify`` the
    chain is checked as a browser checks it (ssl.SSLCertVerificationError when it fails)."""
    context = browser_trust()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    with trace.step(f"TLS {host}:443" + ("" if verify else " (без проверки цепочки)")):
        _, writer = await open_public(host, 443, timeout, ssl=context, server_hostname=host)
    try:
        sslobj = writer.get_extra_info("ssl_object")
        if sslobj is None:
            return None
        if verify:
            cert = sslobj.getpeercert()
            return issuer_org(cert) if cert else None
        der = sslobj.getpeercert(binary_form=True)
        return issuer_from_der(der) if der else None
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


# A site whose certificate every browser trusts. When its chain fails too, and with the
# same issuer as the checked site's, the certificates come from a program on this
# computer that opens HTTPS to look inside (an antivirus, a corporate proxy), not from
# the sites: Python does not know that program's root, browsers on this computer do.
CONTROL_HOST = "ya.ru"
_interceptors: dict[str, str | None] = {}


async def local_interceptor(timeout: float) -> str | None:
    """Who signs the certificates this computer gets in place of the real ones, or None
    when nobody does (or the control site did not answer). Asked once per run."""
    if CONTROL_HOST in _interceptors:
        return _interceptors[CONTROL_HOST]
    try:
        await peer_issuer(CONTROL_HOST, timeout, verify=True)
        found = None
    except ssl.SSLCertVerificationError:
        try:
            found = await peer_issuer(CONTROL_HOST, timeout, verify=False)
        except (OSError, *TIMEOUTS, ssl.SSLError):
            return None
    except (OSError, *TIMEOUTS, ssl.SSLError):
        return None  # no answer is no proof either way: asked again next time
    _interceptors[CONTROL_HOST] = found
    return found


def interception_note(who: str) -> str:
    return (
        f"HTTPS-соединения на этом компьютере вскрывает программа или прокси (сертификаты "
        f"подписывает «{who}»): так делают антивирусы и корпоративные шлюзы. Suveren видит "
        "её сертификат вместо сертификата сайта, поэтому издатель сертификата сайта не "
        "определён, а проверка TLS не выполнена. Повторите проверку с другого компьютера "
        "или отключите проверку защищённых соединений в этой программе."
    )


async def whois_query(server: str, query: str, timeout: float) -> str:
    with trace.step(f"WHOIS {server}:43 ({query})"):
        reader, writer = await open_public(server, 43, timeout)
        try:
            writer.write(f"{query}\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(reader.read(), timeout)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()
    return data.decode("utf-8", errors="replace")


def parse_whois_org(text: str) -> str | None:
    keys = ("org", "registrant organization", "registrant organisation", "organization")
    for line in text.splitlines():
        key, sep, value = line.strip().partition(":")
        if sep and key.strip().lower() in keys and value.strip():
            return value.strip()
    return None


async def whois_raw(domain: str, timeout: float) -> str | None:
    """Raw WHOIS text from the registry's server (found via IANA)."""
    tld = domain.rsplit(".", 1)[-1]
    try:
        iana = await whois_query(IANA_WHOIS, tld, timeout)
        server = next(
            (
                line.split(":", 1)[1].strip()
                for line in iana.splitlines()
                if line.lower().startswith(("refer:", "whois:"))
            ),
            None,
        )
        return await whois_query(server, domain, timeout) if server else None
    except (OSError, *TIMEOUTS):
        return None


def browser_trust() -> ssl.SSLContext:
    """Verify against Mozilla's root list, as httpx does, not the Windows store.

    Windows adds a root only when something first needs it, so the store often lacks
    newer roots (vk.com's SSL.com 2022, dzen.ru's HARICA 2021) and real chains fail.
    """
    return ssl.create_default_context(cafile=certifi.where())


_META_CHARSET = re.compile(rb"""<meta[^>]+charset\s*=\s*["']?\s*([a-z0-9_-]+)""", re.IGNORECASE)


def guess_encoding(content: bytes) -> str:
    """Encoding of a body whose Content-Type names none (httpx then assumed UTF-8).

    Old Russian sites send windows-1251 with only a <meta charset>, and the page came
    out as «��»: the 152-ФЗ text checks and the ИНН search read nothing.
    """
    if content.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    meta = _META_CHARSET.search(content[:4096])
    if meta:
        name = meta.group(1).decode("ascii").lower()
        try:
            codecs.lookup(name)
            return name
        except LookupError:
            pass
    try:
        content.decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError as exc:
        # A cut multi-byte character at the very end is still UTF-8.
        return "utf-8" if exc.start >= len(content) - 3 else "cp1251"


# HTTPS failures that do not show the site lacks it: a refused connection does.
_UNANSWERED = (httpx.TimeoutException, httpx.ReadError, httpx.RemoteProtocolError)


def home_reason(exc: BaseException) -> str:
    """Why the home page did not open, in words that say whose side the trouble is on."""
    text = describe(exc)
    if text.startswith("сайт не открылся (") and text.endswith(")"):
        text = text[len("сайт не открылся (") : -1]
    if down := offline():
        return f"нет выхода в интернет с этого компьютера ({down})"
    if text == "сервер не ответил вовремя":
        return "сайт не ответил вовремя, возможно, он перегружен или закрыт для вашей сети"
    if text == "не удалось установить защищённое соединение":
        return "не удалось установить защищённое соединение (ошибка TLS на стороне сайта)"
    if text == "имя сервера не найдено в DNS":
        return "адрес сайта не найден в DNS"
    if text in ("нет связи с сервером", "сервер оборвал соединение", "ошибка сети"):
        why = f"{text}, сайт недоступен или закрыт для вашей сети"
        if proxy_note():
            why += ", а прокси из окружения Suveren не использует"
        return why
    return text


def make_client(timeout: float, *, verify: bool = True) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=True,
        transport=guarded_transport(verify=verify),
        default_encoding=guess_encoding,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": ACCEPT_ENCODING,
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.5",
        },
        event_hooks={"response": [bound_body]},
    )


def _is_tls_error(exc: BaseException | None) -> bool:
    """httpx wraps certificate failures in ConnectError; walk the chain."""
    while exc is not None:
        if isinstance(exc, ssl.SSLError):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def issuer_from_der(der: bytes) -> str | None:
    """Issuer organisation from a raw certificate (used when it isn't trusted)."""
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return None
    for oid in (NameOID.ORGANIZATION_NAME, NameOID.COMMON_NAME):
        attrs = cert.issuer.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return None


# The site's own DNS lookups and what goes unseen without them, for "оценка неполная".
DNS_SECTIONS = {
    "ns": "DNS-серверы",
    "mx": "почтовые серверы",
    "web": "IP-адреса и хостинг сайта",
}


async def collect(
    host: str,
    *,
    timeout: float = 10.0,
    dns_mode: ResolverMode = "auto",
    start_path: str = "/",
    start_scheme: str | None = None,
) -> Facts:
    domain = registrable_domain(host)
    facts = Facts(host=host, domain=domain, start_path=start_path or "/", start_scheme=start_scheme)
    if facts.start_path != "/":
        facts.notes.append(
            f"Проверена страница {host}{facts.start_path}, а не главная сайта. DNS, почта, "
            "сертификат и реестры проверены для всего домена."
        )

    async with make_client(timeout) as client:
        resolver, note = await create_resolver(dns_mode, timeout, client)
        if note:
            facts.notes.append(note)
        if not await resolver.exists(domain):
            raise TargetNotFoundError(f"домен {domain} не существует (NXDOMAIN)")
        # The parent existing is not enough: solar.rt.ru has been gone since the company
        # moved, yet it got a B, rt.ru's DNS and mail, and a "page" with code 503 that a
        # proxy made up for a host it could not find.
        if host != domain and not await resolver.exists(host):
            raise TargetNotFoundError(f"адреса {host} не существует (NXDOMAIN)")

        c = Collector(resolver, client, timeout)
        c.start_path = facts.start_path
        c.start_scheme = facts.start_scheme
        tasks = {
            "ns": c.ns(domain),
            "mx": c.mx(domain),
            "web": c.web(host),
            "homepage": c.homepage(host),
            "registrar": c.registrar(domain),
            "tls": c.tls_issuer(host),
            "geo": geoip.load(client),
        }
        labels = {
            "ns": "DNS-серверы",
            "mx": "почтовые серверы",
            "web": "IP-адреса сайта",
            "homepage": "главную страницу",
            "registrar": "регистратора",
            "tls": "SSL-сертификат",
            "geo": "базу расположения серверов",
        }
        try:
            results: list[Any] = await asyncio.gather(*tasks.values(), return_exceptions=True)
        finally:
            await c.aclose()

    for key, value in zip(tasks, results, strict=True):
        if isinstance(value, BaseException):
            if not isinstance(value, (ModuleError, httpx.HTTPError, OSError, *TIMEOUTS)):
                raise value
            if key == "homepage":
                # Said once, with its reason, in the note about the page (analyze.py).
                facts.home_error = home_reason(value)
            else:
                facts.notes.append(f"Не удалось получить {labels[key]}: {describe(value)}")
            if key in DNS_SECTIONS:
                facts.dns_unanswered.append(key)
            continue
        if key == "ns":
            facts.ns = value
        elif key == "mx":
            facts.mx = value
        elif key == "web":
            facts.web = value
            if c.web_dns_gap:
                facts.dns_unanswered.append("web")
                facts.notes.append(c.web_dns_gap)
        elif key == "homepage":
            facts.final_url, facts.page_status, facts.html, headers = value
            facts.headers = {k.lower(): v for k, v in headers.items()}
            facts.set_cookies = c.hop_cookies + headers.get_list("set-cookie")
            facts.http_problem = bot_wall(facts.page_status, facts.html)
            facts.https_unanswered = c.https_unanswered
            if c.packed:
                # The headers are the site's own; only the page's content is unseen.
                facts.html, facts.home_error = "", packed_reason(c.packed)
            elif c.html_limited or facts.page_status == 206:
                facts.html = ""
                facts.home_error = (
                    "получен неполный ответ или достигнут лимит размера; "
                    "содержимое страницы не проверено"
                )
            elif (
                facts.page_status is None
                or facts.page_status < 200
                or 300 <= facts.page_status < 400
            ):
                facts.html = ""
                facts.home_error = f"вместо полной страницы получен HTTP {facts.page_status}"
            elif "html" not in headers.get("content-type", "html").lower():
                facts.html = ""
                facts.home_error = "ответ не содержит HTML-страницу"
            facts.drop_external_page()
            if c.www_fallback:
                bare, why = c.www_fallback
                facts.notes.append(
                    f"{bare} не открылся ({why}), проверен сайт по адресу www.{bare}."
                )
        elif key == "registrar":
            facts.registrar = value
        elif key == "tls":
            facts.tls_issuer, facts.tls_trusted = value
            if c.tls_intercepted:
                facts.tls_intercepted = c.tls_intercepted
                facts.notes.append(interception_note(c.tls_intercepted))
        elif key == "geo":
            locate(facts, value)
    return facts


def locate(facts: Facts, db: geoip.GeoDb) -> None:
    """The physical country of each of the site's servers, when the database has it."""
    if db.problem:
        facts.geo_problem = db.problem
        return
    facts.geo_origin = db.origin
    for net in facts.web:
        net.located = db.country_of(net.ip)
    # DNS and mail servers too: a Russian host's network may be registered abroad, and
    # its own mail server in Russia was called foreign (borisdenis, 2.2.3).
    for h in (*facts.ns, *facts.mx):
        if h.net is not None:
            h.net.located = db.country_of(h.net.ip)
