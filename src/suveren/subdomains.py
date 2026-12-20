"""Subdomains from Certificate Transparency logs and possible subdomain takeovers.

Every publicly trusted TLS certificate is logged, so CT logs list the names a company
has ever got certificates for, including forgotten promo sites. A forgotten name whose
CNAME still points at a service where the project was deleted can be claimed by
anyone who opens an account there, and then serves their page (phishing, cookie
theft) on the company's own domain.

Passive only: one CT query, DNS lookups, and for names pointing at a known service
one GET of the page it serves, as a browser would.
"""

from __future__ import annotations

import asyncio
import json
import re
from dataclasses import dataclass, field
from typing import Any

import httpx

from suveren.cache import age_text, cache_dir, is_fresh
from suveren.checks import Check, Evidence, Status, asked, copy_of
from suveren.checks import source as source_evidence
from suveren.cloud import CloudRanges, load_ranges
from suveren.collect import NO_RDAP_ZONES, RDAP_URL, whois_query
from suveren.dnsutil import DnsLookupError, DnsResolver
from suveren.errors import TIMEOUTS, ModuleError, describe
from suveren.psl import registrable, sold_tld
from suveren.takeover_signatures import SOURCE_URL, Signature, database_source, find_signature
from suveren.utils import plural, visible_text

GROUP_SUB = "Поддомены"

CRTSH_URL = "https://crt.sh/"
CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CRTSH_ATTEMPTS = 2
CRTSH_RETRY_DELAY = 3.0
CERTSPOTTER_PAGES = 5
# The whole stage: certificate logs can take a minute per attempt, and in a batch the
# stage once pushed alfabank.ru and sovcombank.ru past the per-site deadline, losing
# the whole report for want of one section.
STAGE_BUDGET = 120.0
CUT_SHORT_NOTE = (
    f"Не проверено: за {STAGE_BUDGET:.0f} с не успели дойти до этого шага, DNS отвечал на "
    "запросы о поддоменах слишком медленно."
)
STALE_TTL = 14 * 24 * 3600  # an old list, used only when both logs are down
MAX_SUBDOMAINS = 300
MAX_CNAME_HOPS = 4
DNS_CONCURRENCY = 20
MAX_CLOUD_PROBES = 20  # subdomains on cloud addresses whose page is opened
PAGE_BYTES = 200_000
RU_WHOIS = "whois.tcinet.ru"  # .ru, .su and .рф
WHOIS_TIMEOUT = 10.0
_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_NAME = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")


# --- CT logs --------------------------------------------------------------------------


def clean_names(raw: list[str], domain: str) -> list[str]:
    """Unique subdomains of ``domain`` without wildcards, the apex or junk."""
    suffix = "." + domain
    names = set()
    for item in raw:
        for name in item.lower().split():
            name = name.strip().rstrip(".").removeprefix("*.")
            if name.endswith(suffix) and name != domain and _NAME.match(name):
                names.add(name)
    return sorted(names)


def parse_crtsh(rows: Any) -> list[str]:
    if not isinstance(rows, list):
        raise ValueError(f"crt.sh вернул не список ({type(rows).__name__})")
    return [str(r.get("name_value", "")) for r in rows if isinstance(r, dict)]


def parse_certspotter(rows: Any) -> list[str]:
    if not isinstance(rows, list):
        raise ValueError(f"Cert Spotter вернул не список ({type(rows).__name__})")
    names: list[str] = []
    for row in rows:
        if isinstance(row, dict):
            values = row.get("dns_names", [])
            if isinstance(values, list):
                names += [str(n) for n in values]
    return names


async def _crtsh(client: httpx.AsyncClient, domain: str) -> list[str]:
    timeout = httpx.Timeout(15.0, read=60.0)
    params = {"q": f"%.{domain}", "output": "json"}
    for attempt in range(CRTSH_ATTEMPTS):
        try:
            resp = await client.get(CRTSH_URL, params=params, timeout=timeout)
            resp.raise_for_status()
            return parse_crtsh(resp.json())
        except (httpx.HTTPError, ValueError, AttributeError, *TIMEOUTS):
            # crt.sh is often overloaded for a moment; one retry usually helps.
            if attempt + 1 == CRTSH_ATTEMPTS:
                raise
            await asyncio.sleep(CRTSH_RETRY_DELAY)
    return []


async def certspotter_names(client: httpx.AsyncClient, domain: str) -> list[str]:
    """All pages of issuances; the free API returns them in chunks."""
    params = {"domain": domain, "include_subdomains": "true", "expand": "dns_names"}
    names: list[str] = []
    for _ in range(CERTSPOTTER_PAGES):
        resp = await client.get(CERTSPOTTER_URL, params=params, timeout=30.0)
        resp.raise_for_status()
        rows = resp.json()
        if not rows:
            break
        names += parse_certspotter(rows)
        ids = [r for r in rows if isinstance(r, dict) and "id" in r]
        if not ids:
            break
        params["after"] = str(ids[-1]["id"])
    return names


async def ct_subdomains(
    client: httpx.AsyncClient, domain: str, *, refresh: bool = False
) -> tuple[list[str], str]:
    """Subdomains seen in CT logs and the source used; cached for a day."""
    path = cache_dir() / "ct" / f"{domain}.json"
    if not refresh and is_fresh(path):
        cached = json.loads(path.read_text(encoding="utf-8"))
        return cached["names"], cached["source"]
    errors = []
    # An empty list is not trusted from one log: overloaded crt.sh answers 200 with
    # "[]" for big sites. The other log is asked, and an empty answer is not cached.
    empty: str | None = None
    for source, fetch in (("crt.sh", _crtsh), ("Cert Spotter", certspotter_names)):
        try:
            names = clean_names(await fetch(client, domain), domain)
        except (httpx.HTTPError, ValueError, AttributeError, *TIMEOUTS) as exc:
            errors.append(f"{source}: {_why(exc)}")
            continue
        if not names and empty is None:
            empty = source
            continue
        if not names:
            source = f"{empty} и {source}"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"names": names, "source": source}), encoding="utf-8")
        return names, source
    if empty:
        errors.insert(0, f"{empty}: пустой список")
    # Both logs fail often at night: a list from the last days beats "not checked", and
    # the source says how old it is.
    if path.exists() and is_fresh(path, STALE_TTL):
        cached = json.loads(path.read_text(encoding="utf-8"))
        return cached["names"], f"{cached['source']}, сохранённый список ({age_text(path)})"
    raise ModuleError(f"журналы сертификатов недоступны ({'; '.join(errors)}), попробуйте позже")


def _why(exc: BaseException) -> str:
    if isinstance(exc, httpx.HTTPStatusError):
        code = exc.response.status_code
        return "слишком много запросов" if code == 429 else f"HTTP {code}"
    if isinstance(exc, (httpx.TimeoutException, *TIMEOUTS)):
        return "не ответил вовремя"
    return describe(exc)


# --- DNS ------------------------------------------------------------------------------


@dataclass(slots=True)
class Subdomain:
    name: str
    cnames: list[str] = field(default_factory=list)  # CNAME chain, first hop first
    addresses: list[str] = field(default_factory=list)
    # DNS gave no trustworthy answer: whether the name exists is unknown.
    failed: bool = False

    @property
    def alive(self) -> bool:
        return bool(self.addresses)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "cname": self.cnames, "addresses": self.addresses}


async def resolve_subdomain(resolver: DnsResolver, name: str) -> Subdomain:
    sub = Subdomain(name)
    current = name
    try:
        for _ in range(MAX_CNAME_HOPS):
            targets = await resolver.resolve(current, "CNAME")
            if not targets:
                break
            current = targets[0].rstrip(".").lower()
            sub.cnames.append(current)
        sub.addresses = await resolver.resolve(name, "A")
    except DnsLookupError:
        sub.failed = True
    return sub


# --- Takeover -------------------------------------------------------------------------


@dataclass(slots=True)
class Candidate:
    sub: Subdomain
    reason: str
    certain: bool  # the target domain is unregistered: anyone can buy it
    service: str | None = None
    # "Edge case" in the source: the service has hurdles (such as a domain check),
    # and takeover works only sometimes. Listed after the plain cases.
    edge: bool = False


def page_matches(sig: Signature, status: int, body: str) -> bool:
    texts = (body, visible_text(body))
    for fp in sig.fingerprints:
        if fp.startswith("HTTP_STATUS="):
            if str(status) == fp.split("=", 1)[1]:
                return True
            continue
        for text in texts:
            try:
                if re.search(fp, text):
                    return True
            except re.error:
                if fp in text:
                    return True
    return False


def sold_domain(name: str) -> str:
    """The domain of ``name`` that a registry sells (the ICANN section of the list)."""
    return registrable(name, private=False)


async def _fetch(client: httpx.AsyncClient, name: str) -> tuple[int, str] | None:
    for url in (f"https://{name}/", f"http://{name}/"):
        try:
            # Fingerprints were collected with curl-like requests; some services (Netlify)
            # answer a browser's Accept: text/html with a page drawn by scripts instead.
            resp = await client.get(url, headers={"Accept": "*/*"})
        except (httpx.HTTPError, *TIMEOUTS):
            continue
        return resp.status_code, resp.text[:PAGE_BYTES]
    return None


async def _missing_from_dns(resolver: DnsResolver, target: str, own: str) -> str | None:
    """The CNAME target's domain if DNS says it does not exist.

    The domain a registry sells, not a name inside someone's service: for
    my-lb-123.eu-west-1.elb.amazonaws.com or shop.azurewebsites.net (a "domain" by the
    private section of the Public Suffix List) the registry answers 404 as for any name
    it keeps no record of, and nobody can buy it. Those are left to the signatures."""
    reg = sold_domain(target)
    if reg == own or "." not in reg:
        return None
    tld = reg.rsplit(".", 1)[1]
    # Internal names (host.lan, server.corp) are not domains anyone can register.
    if not await resolver.exists(tld) or await resolver.exists(reg):
        return None
    return reg


async def is_registered(client: httpx.AsyncClient, domain: str) -> bool | None:
    """Ask the registry: True if taken, False if free, None if it did not say.

    DNS alone can't tell: a registered domain without name servers (lamoda.tech,
    status "inactive") is missing from DNS too, yet nobody else can buy it.
    """
    tld = domain.rsplit(".", 1)[-1]
    try:
        if tld in NO_RDAP_ZONES:
            text = await whois_query(RU_WHOIS, domain, WHOIS_TIMEOUT)
            if re.search(r"(?im)^\s*domain:", text):
                return True
            return False if "No entries found" in text else None
        resp = await client.get(RDAP_URL.format(domain))
    except (httpx.HTTPError, OSError, *TIMEOUTS):
        return None
    if resp.status_code == 404:
        return False
    return True if resp.status_code == 200 else None


async def find_candidate(
    resolver: DnsResolver, client: httpx.AsyncClient, sub: Subdomain, own: str
) -> Candidate | None:
    # A failed lookup is not a missing resource: no takeover is claimed on it.
    if not sub.cnames or sub.failed:
        return None
    target = sub.cnames[-1]
    if not sub.alive:
        missing = await _missing_from_dns(resolver, target, own)
        registered = await is_registered(client, missing) if missing else True
        if registered is False:
            return Candidate(
                sub,
                f"CNAME ведёт на {target}, а домен {missing} не зарегистрирован: его может "
                "купить кто угодно и показывать на вашем поддомене свой сайт",
                certain=True,
            )
        if registered is None:
            return Candidate(
                sub,
                f"CNAME ведёт на {target}, а домена {missing} нет в DNS, и реестр не ответил: "
                "если домен свободен, его может купить кто угодно",
                certain=False,
            )
    sig = find_signature(sub.cnames)
    if sig is None:
        return None
    if sig.nxdomain:
        if sub.alive:
            return None
        return Candidate(
            sub,
            f"CNAME ведёт на {target} ({sig.service}), но такого ресурса больше нет: его "
            "можно создать заново в чужом аккаунте" + _edge_note(sig),
            certain=False,
            service=sig.service,
            edge=not sig.vulnerable,
        )
    if not sub.alive or not sig.fingerprints:
        return None
    page = await _fetch(client, sub.name)
    if page is None or not page_matches(sig, *page):
        return None
    return Candidate(
        sub,
        f"CNAME ведёт на {target} ({sig.service}), а сервис отвечает, что такого проекта "
        "у него нет: подключить этот поддомен может другой клиент сервиса" + _edge_note(sig),
        certain=False,
        service=sig.service,
        edge=not sig.vulnerable,
    )


def _edge_note(sig: Signature) -> str:
    if sig.vulnerable:
        return ""
    return (
        f". Захват на {sig.service} удаётся не всегда: у сервиса есть ограничения, "
        "например подтверждение владения доменом («Edge case» в «Can I take over XYZ?»)"
    )


# --- Dangling A records ---------------------------------------------------------------


@dataclass(slots=True)
class CloudHost:
    sub: Subdomain
    cloud: str
    address: str
    silent: bool  # neither HTTPS nor HTTP answered


async def find_cloud_hosts(
    client: httpx.AsyncClient, ranges: CloudRanges, subs: list[Subdomain]
) -> tuple[list[CloudHost], int]:
    """Subdomains whose own A record (no CNAME) is a cloud pool address, with whether
    their page answers; the first MAX_CLOUD_PROBES are opened. Also how many there are."""
    found = []
    for sub in subs:
        if sub.cnames or sub.failed:
            continue
        for address in sub.addresses:
            cloud = ranges.cloud_of(address)
            if cloud:
                found.append((sub, cloud, address))
                break
    probed = found[:MAX_CLOUD_PROBES]
    pages = await asyncio.gather(*(_fetch(client, sub.name) for sub, _, _ in probed))
    hosts = [
        CloudHost(s, c, a, page is None) for (s, c, a), page in zip(probed, pages, strict=True)
    ]
    return hosts, len(found)


def dangling_check(scan: SubdomainScan) -> Check:
    title = "Висящие A-записи на облачные адреса"
    if scan.cut_short:
        return Check(GROUP_SUB, title, Status.UNKNOWN, CUT_SHORT_NOTE)
    ranges = scan.ranges
    if ranges is None:
        return Check(
            GROUP_SUB,
            title,
            Status.OK,
            "Ни один поддомен не указывает A-записью прямо на IP-адрес: проверять нечего.",
        )
    sources = [source_evidence(s) for s in ranges.sources]
    if ranges.empty:
        return Check(
            GROUP_SUB,
            title,
            Status.UNKNOWN,
            "Не проверено: списки адресов облаков (" + ", ".join(ranges.missing) + ") не "
            "загрузились.",
        )
    missing = (
        f" Список {', '.join(ranges.missing)} не загрузился, эти облака не проверены."
        if ranges.missing
        else ""
    )
    more = (
        f" Открыты первые {len(scan.cloud)} из {scan.cloud_total}."
        if scan.cloud_total > len(scan.cloud)
        else ""
    )
    silent = [h for h in scan.cloud if h.silent]
    if silent:
        lines = "; ".join(f"{h.sub.name} → {h.address} ({h.cloud})" for h in silent[:5])
        if len(silent) > 5:
            lines += f"; и ещё {len(silent) - 5}"
        check = Check(
            GROUP_SUB,
            title,
            Status.WARN,
            "Поддомены указывают на адреса облаков, а на этих адресах никто не отвечает ни "
            f"по HTTPS, ни по HTTP: {lines}. Если сервер удалён, а запись осталась, адрес "
            "вернулся в облако и может достаться другому клиенту: тогда на вашем поддомене "
            "окажется его "
            "сервер. Это только подозрение: сервер мог быть почтовым, VPN или закрытым для "
            f"внешних запросов.{more}{missing}",
            "Проверьте в консоли облака, что эти адреса ещё закреплены за вашим аккаунтом; "
            "записи на освобождённые адреса удалите.",
        )
        check.evidence = [
            Evidence("dns", f"A {h.sub.name}", ", ".join(h.sub.addresses)) for h in silent[:10]
        ]
        check.evidence += sources
        return check
    if not scan.cloud:
        details = "Ни один поддомен не указывает на адреса AWS, Google Cloud, Oracle Cloud и "
        details += "DigitalOcean из их опубликованных списков."
    else:
        clouds = ", ".join(sorted({h.cloud for h in scan.cloud}))
        details = (
            f"Поддоменов на адресах облаков ({clouds}): {scan.cloud_total}, все открытые "
            f"отвечают.{more}"
        )
    check = Check(GROUP_SUB, title, Status.OK, details + missing)
    check.evidence = sources
    return check


# --- Dangling NS ----------------------------------------------------------------------


@dataclass(slots=True)
class DanglingNs:
    name: str  # the delegated name: the domain itself or a subdomain
    ns: str  # the name server host
    domain: str  # its registrable domain, missing from DNS
    certain: bool  # the registry says the domain is free


async def find_dangling_ns(
    resolver: DnsResolver, client: httpx.AsyncClient, names: list[str], own: str
) -> list[DanglingNs]:
    """Names delegated to name servers whose domain no longer exists. Whoever registers
    that domain answers for the delegated names: the site, its mail, certificates (Can I
    take over XYZ?, "NS delegation takeover")."""
    semaphore = asyncio.Semaphore(DNS_CONCURRENCY)

    async def ns_of(name: str) -> list[str]:
        async with semaphore:
            try:
                return [r.rstrip(".").lower() for r in await resolver.resolve(name, "NS")]
            except DnsLookupError:
                return []

    delegations = await asyncio.gather(*(ns_of(n) for n in names))
    checked: dict[str, bool | None] = {}  # NS domain -> registered?

    async def registered(domain: str) -> bool | None:
        if domain not in checked:
            if await resolver.exists(domain):
                checked[domain] = True
            else:
                checked[domain] = await is_registered(client, domain)
        return checked[domain]

    found = []
    for name, servers in zip(names, delegations, strict=True):
        for ns in servers:
            if not sold_tld(ns):
                # Nobody can buy inno.local; an address (81.19.128.2) has no such zone either.
                continue
            domain = sold_domain(ns)
            if domain == own or "." not in domain:
                continue
            state = await registered(domain)
            if state is not True:
                found.append(DanglingNs(name, ns, domain, certain=state is False))
    return found


def dangling_ns_check(scan: SubdomainScan) -> Check:
    title = "Висящие NS-записи"
    if scan.cut_short:
        return Check(GROUP_SUB, title, Status.UNKNOWN, CUT_SHORT_NOTE)
    if not scan.dangling_ns:
        return Check(
            GROUP_SUB,
            title,
            Status.OK,
            f"Делегирований на несуществующие NS-домены нет ({scan.domain} и "
            f"{len(scan.resolved)} "
            f"{plural(len(scan.resolved), 'поддомен', 'поддомена', 'поддоменов')}).",
        )
    certain = any(d.certain for d in scan.dangling_ns)
    lines = "; ".join(
        f"{d.name} → {d.ns} (домен {d.domain} "
        + ("свободен" if d.certain else "не найден в DNS, реестр не ответил")
        + ")"
        for d in scan.dangling_ns[:5]
    )
    check = Check(
        GROUP_SUB,
        title,
        Status.FAIL if certain else Status.WARN,
        f"Имена делегированы на NS-серверы в несуществующем домене: {lines}. Кто "
        "зарегистрирует этот домен, будет отвечать за эти имена: покажет свой сайт, "
        "получит почту, выпустит сертификат.",
        "Уберите NS-записи, которые указывают на этот домен, или замените их на рабочие "
        "серверы вашего DNS-хостинга.",
        link=SOURCE_URL,
    )
    check.evidence = [Evidence("dns", f"NS {d.name}", d.ns) for d in scan.dangling_ns[:10]]
    return check


# --- Checks ---------------------------------------------------------------------------


@dataclass(slots=True)
class SubdomainScan:
    domain: str
    names: list[str]
    source: str
    resolved: list[Subdomain]
    candidates: list[Candidate]
    cloud: list[CloudHost] = field(default_factory=list)
    cloud_total: int = 0
    # None: no subdomain has its own A record, so the lists were not needed.
    ranges: CloudRanges | None = None
    dangling_ns: list[DanglingNs] = field(default_factory=list)
    # The stage budget ran out: names were not all checked, NS and cloud steps did not run.
    cut_short: bool = False
    # How many names were due for checking (the first MAX_SUBDOMAINS of the list).
    planned: int = 0

    @property
    def truncated(self) -> bool:
        return len(self.names) > len(self.resolved)


def evaluate(scan: SubdomainScan) -> list[Check]:
    alive = [s for s in scan.resolved if s.alive]
    external = [s for s in scan.resolved if s.cnames]
    failed = [s for s in scan.resolved if s.failed]
    if scan.cut_short:
        more = (
            f" За {STAGE_BUDGET:.0f} с успели проверить {len(scan.resolved)} из "
            f"{scan.planned}, остальные не проверены: подождать ответа DNS от каждого не "
            "хватило времени."
        )
    elif scan.truncated:
        more = f" Проверены первые {len(scan.resolved)} по алфавиту, всего их {len(scan.names)}."
    else:
        more = ""
    inventory = Check(
        GROUP_SUB,
        "Поддомены в публичных журналах сертификатов",
        Status.OK,
        f"Найдено поддоменов: {len(scan.names)} (источник: {scan.source}). Сейчас открываются "
        f"{len(alive)}, через CNAME на внешние сервисы указывают {len(external)}.{more} "
        "Этот список видит любой: проверьте, что среди них нет забытых тестовых и "
        "служебных адресов.",
    )
    left = scan.planned - len(scan.resolved) if scan.cut_short else 0
    if not scan.candidates and not scan.resolved and scan.cut_short:
        takeover = Check(
            GROUP_SUB,
            "Захват поддоменов",
            Status.UNKNOWN,
            f"Не проверено: за {STAGE_BUDGET:.0f} с DNS не ответил ни для одного из "
            f"{scan.planned} поддоменов.",
        )
    elif not scan.candidates:
        takeover = Check(
            GROUP_SUB,
            "Захват поддоменов",
            Status.OK,
            f"Признаков захвата не найдено среди {len(scan.resolved)} "
            f"{plural(len(scan.resolved), 'поддомена', 'поддоменов', 'поддоменов')}."
            + (
                f" DNS не ответил для {len(failed)}, они не проверены: "
                + ", ".join(s.name for s in failed[:5])
                # "…" ends the sentence by itself: "a.ru…." read as a typo in the report.
                + ("…" if len(failed) > 5 else ".")
                if failed
                else ""
            )
            + (f" Ещё {left} не успели проверить за {STAGE_BUDGET:.0f} с." if left else ""),
        )
    else:
        certain = any(c.certain for c in scan.candidates)
        lines = "; ".join(f"{c.sub.name}: {c.reason}" for c in scan.candidates[:5])
        rest = len(scan.candidates) - 5
        if rest > 0:
            lines += f"; и ещё {rest} в JSON-отчёте"
        takeover = Check(
            GROUP_SUB,
            "Захват поддоменов",
            Status.FAIL if certain else Status.WARN,
            f"Возможен захват, проверьте вручную. {lines}. Через захваченный поддомен "
            "мошенники размещают фишинговые страницы на настоящем домене компании и могут "
            "читать её cookies.",
            "Удалите DNS-записи поддоменов, которые больше не используются, или заново "
            "подключите их к сервису в своём аккаунте.",
            link=SOURCE_URL,
        )
        # The DNS answer for each candidate: where its CNAME points and what it resolves to.
        takeover.evidence = [
            Evidence(
                "dns",
                f"CNAME {c.sub.name}",
                " → ".join(c.sub.cnames) + f" ({', '.join(c.sub.addresses) or 'адреса нет'})",
            )
            for c in scan.candidates[:10]
        ]
    # A clean answer rests on the signatures too: services added since are not known.
    takeover.evidence.append(source_evidence(database_source()))
    return [inventory, takeover, dangling_check(scan), dangling_ns_check(scan)]


def order_names(scan: SubdomainScan) -> None:
    """Names finish in any order; the report lists them as the log did, candidates first
    by certainty."""
    rank = {name: i for i, name in enumerate(scan.names)}
    scan.resolved.sort(key=lambda s: rank.get(s.name, len(rank)))
    scan.candidates.sort(key=lambda c: (not c.certain, c.edge, c.sub.name))


async def scan_subdomains(
    resolver: DnsResolver,
    client: httpx.AsyncClient,
    page_client: httpx.AsyncClient,
    domain: str,
    *,
    refresh: bool = False,
    scan: SubdomainScan | None = None,
) -> SubdomainScan:
    """Fills ``scan`` as it goes, so a caller whose time ran out keeps what was checked."""
    scan = scan or SubdomainScan(domain, [], "", [], [])
    scan.names, scan.source = await ct_subdomains(client, domain, refresh=refresh)
    due = scan.names[:MAX_SUBDOMAINS]
    scan.planned = len(due)
    semaphore = asyncio.Semaphore(DNS_CONCURRENCY)

    async def one(name: str) -> None:
        # Resolve and look for a takeover under one slot: with a slot for each step, all
        # the resolves queue first and no name is finished until every one is resolved.
        async with semaphore:
            sub = await resolve_subdomain(resolver, name)
            candidate = await find_candidate(resolver, page_client, sub, domain)
        scan.resolved.append(sub)
        if candidate is not None:
            scan.candidates.append(candidate)

    await asyncio.gather(*(one(n) for n in due))
    order_names(scan)
    resolved = scan.resolved
    delegated = [domain] + [s.name for s in resolved if not s.failed]
    scan.dangling_ns = await find_dangling_ns(resolver, client, delegated, domain)
    if any(s.alive and not s.cnames for s in resolved):
        scan.ranges = await load_ranges(client, refresh=refresh)
        scan.cloud, scan.cloud_total = await find_cloud_hosts(page_client, scan.ranges, resolved)
    return scan


async def run_subdomain_checks(
    resolver: DnsResolver,
    client: httpx.AsyncClient,
    page_client: httpx.AsyncClient,
    domain: str,
    *,
    refresh: bool = False,
) -> tuple[list[Check], dict[str, Any]]:
    """Checks for the report and raw data for the JSON facts."""
    scan = SubdomainScan(domain, [], "", [], [])
    try:
        await asyncio.wait_for(
            scan_subdomains(resolver, client, page_client, domain, refresh=refresh, scan=scan),
            STAGE_BUDGET,
        )
    except TIMEOUTS:
        # The logs answered (often from the cache) but checking every name took too long
        # (sberbank.ru, ozon.ru: 300 names, slow DNS): report what was checked.
        if scan.source:
            scan.cut_short = True
            order_names(scan)
            return _finish(scan, domain)
        return [
            Check(
                GROUP_SUB,
                "Поддомены и их захват",
                Status.UNKNOWN,
                f"Не проверено: журналы сертификатов отвечали дольше {STAGE_BUDGET:.0f} с, "
                "попробуйте позже.",
            )
        ], {}
    except ModuleError as exc:
        return [
            Check(GROUP_SUB, "Поддомены и их захват", Status.UNKNOWN, f"Не проверено: {exc}.")
        ], {}
    return _finish(scan, domain)


def _finish(scan: SubdomainScan, domain: str) -> tuple[list[Check], dict[str, Any]]:
    """The report's checks and the JSON facts of a finished or cut-short scan."""
    data = {
        "source": scan.source,
        "total": len(scan.names),
        "cut_short": scan.cut_short,
        "checked": [s.to_dict() for s in scan.resolved],
        "dangling_ns": [
            {"name": d.name, "ns": d.ns, "domain": d.domain, "certain": d.certain}
            for d in scan.dangling_ns
        ],
        "cloud": [
            {"name": h.sub.name, "address": h.address, "cloud": h.cloud, "silent": h.silent}
            for h in scan.cloud
        ],
        "takeover": [
            {
                "name": c.sub.name,
                "reason": c.reason,
                "certain": c.certain,
                "service": c.service,
                "edge": c.edge,
            }
            for c in scan.candidates
        ],
    }
    checks = evaluate(scan)
    # The list is cached for a day: its date is the day the log answered, not the scan's.
    path = cache_dir() / "ct" / f"{domain}.json"
    name = f"журналы сертификатов, {scan.source}"
    origin = copy_of(name, path, "список") if path.exists() else asked(name)
    for check in checks:
        check.evidence.append(source_evidence(origin))
    return checks, data
