"""DNS resolution with three interchangeable backends.

* ``SystemResolver`` — the OS-configured resolver via dnspython.
* ``DotResolver`` — Yandex DNS over TLS (port 853): encrypted, so a filtering router
  can't tamper with it, and the names being checked stay in Russia.
* ``DohResolver`` — DNS-over-HTTPS JSON APIs (Google, then Cloudflare). It sends the
  checked names abroad, so ``auto`` uses it only when nothing else answers and says so.

Some networks (corporate proxies, captive portals, sandboxes, a few home routers)
answer only A queries and return empty answers for TXT/MX/NS. For a security
tool that is dangerous: "no SPF record" would be a false HIGH finding. In
``auto`` mode we therefore probe the system resolver with a record that is known
to exist and fall back to DoH if the answer is missing.

Contract for ``resolve``: an empty list means the name has no records of that
type (NOERROR/NODATA or NXDOMAIN). Anything that prevents a trustworthy answer
(timeout, SERVFAIL, HTTP failure) raises :class:`DnsLookupError` instead.
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Literal

import dns.asyncresolver
import dns.exception
import dns.nameserver
import dns.resolver
import httpx

from suveren import trace
from suveren.errors import ModuleError, describe

# "ru" never sends a query outside Russia: the system resolver is not used either,
# since it may forward to anything.
ResolverMode = Literal["auto", "system", "ru", "doh"]

# Yandex DNS: used when the OS has no resolver configured at all.
_FALLBACK_NAMESERVERS = ["77.88.8.8", "77.88.8.1"]
# Yandex DNS over TLS; the certificate is checked against this name.
YANDEX_DOT = (
    ("77.88.8.8", "common.dot.dns.yandex.net"),
    ("77.88.8.1", "common.dot.dns.yandex.net"),
)
# (name, type) pairs that must always have records; used to detect filtering resolvers.
_CANARIES = (("google.com", "MX"), ("cloudflare.com", "TXT"))

RR_TYPES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "DS": 43,
    "DNSKEY": 48,
    "CAA": 257,
    "TLSA": 52,
}
HEALTH_TIMEOUT = 3.0
# Health answers are remembered for the process (batch scans many sites in a row), but a
# failure only for a while: the nightly run starts as the laptop wakes from sleep, before
# the network is up, and one early failure sent all 300 sites of 2026-10-23 to Google DoH.
HEALTH_RETRY = 120.0
# A system resolver can answer, but slowly: Windows listed a router, a VPN and a Docker
# adapter, dnspython tried them in turn, and every query took 5 s. A scan of ailaba.ru
# took 88 s instead of 12 and the subdomains of sberbank.ru never finished (2026-11-18).
# Slower than this on the probe, the system resolver gives way to Yandex DoT if it is faster.
SLOW_DNS = 1.0
# name -> (answered, when it was asked, seconds the probe took)
_health: dict[str, tuple[bool, float, float]] = {}

DOH_ENDPOINTS = ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query")


class DnsLookupError(ModuleError):
    """The resolver could not give a trustworthy answer."""


class DnsResolver(ABC):
    kind: str

    @abstractmethod
    async def resolve(self, name: str, rtype: str) -> list[str]: ...

    @abstractmethod
    async def exists(self, domain: str) -> bool:
        """False only on a definitive NXDOMAIN."""

    async def node_exists(self, name: str) -> bool | None:
        """True on NOERROR, even with no records (an empty non-terminal, RFC 2308);
        False on NXDOMAIN; None when the answer can't be trusted."""
        return None

    async def is_healthy(self) -> bool:
        async def probe(name: str, rtype: str) -> bool:
            try:
                return bool(await self.resolve(name, rtype))
            except DnsLookupError:
                return False

        results = await asyncio.gather(*(probe(n, t) for n, t in _CANARIES))
        return all(results)


# For --verbose: these are answers, not failures.
_ANSWERS: dict[type[BaseException], str] = {
    dns.resolver.NXDOMAIN: "нет такого имени (NXDOMAIN)",
    dns.resolver.NoAnswer: "нет записей",
}


class SystemResolver(DnsResolver):
    kind = "system"

    def __init__(self, timeout: float) -> None:
        try:
            resolver = dns.asyncresolver.Resolver()
        except dns.resolver.NoResolverConfiguration:
            resolver = dns.asyncresolver.Resolver(configure=False)
        if not resolver.nameservers:
            resolver.nameservers = list(_FALLBACK_NAMESERVERS)
        resolver.lifetime = timeout
        resolver.timeout = max(1.0, timeout / 2)
        # EDNS with a 1232-byte buffer (the DNS Flag Day 2020 size): without it an answer
        # is limited to 512 bytes, and a resolver that trims a big TXT set to fit instead
        # of setting TC hid ozon.ru's SPF among its 33 TXT records ("SPF-записи нет",
        # external review, 30.11). A truncated answer is still retried over TCP.
        resolver.use_edns(0, 0, 1232)
        self._resolver = resolver
        self._configure(resolver)

    def _configure(self, resolver: dns.asyncresolver.Resolver) -> None:
        """Hook for subclasses that talk to specific servers."""

    async def resolve(self, name: str, rtype: str) -> list[str]:
        try:
            with trace.step(f"DNS {rtype} {name} ({self.kind})", _ANSWERS):
                answer = await self._resolver.resolve(name, rtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
            timeout = isinstance(exc, dns.exception.Timeout)
            why = "не ответил вовремя" if timeout else "вернул ошибку"
            raise DnsLookupError(f"DNS {why} на запрос {rtype} {name}") from exc
        if rtype == "TXT":
            # TXT records may be split into several 255-byte strings; join them back.
            return [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
        return [r.to_text() for r in answer]

    async def exists(self, domain: str) -> bool:
        try:
            with trace.step(f"DNS SOA {domain} ({self.kind})", _ANSWERS):
                await self._resolver.resolve(domain, "SOA")
        except dns.resolver.NXDOMAIN:
            return False
        except (dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            return True
        return True

    async def node_exists(self, name: str) -> bool | None:
        try:
            with trace.step(f"DNS TXT {name} ({self.kind})", _ANSWERS):
                await self._resolver.resolve(name, "TXT")
        except dns.resolver.NXDOMAIN:
            return False
        except dns.resolver.NoAnswer:
            return True
        except dns.exception.DNSException:
            return None
        return True


class DotResolver(SystemResolver):
    """Yandex DNS over TLS: same answers as the system resolver, but encrypted."""

    kind = "dot"

    def _configure(self, resolver: dns.asyncresolver.Resolver) -> None:
        resolver.nameservers = [
            dns.nameserver.DoTNameserver(ip, hostname=name) for ip, name in YANDEX_DOT
        ]


def _clean_doh_data(rtype: str, data: str) -> str:
    if rtype != "TXT":
        return data
    # Cloudflare returns '"part1" "part2"', Google returns the joined text.
    if data.startswith('"') and data.endswith('"'):
        return "".join(part for part in data[1:-1].split('" "'))
    return data


def parse_doh_answer(payload: dict, rtype: str) -> list[str]:
    """Extract records of ``rtype`` from a DoH JSON response (skips CNAME hops)."""
    status = payload.get("Status")
    if status == 3:  # NXDOMAIN
        return []
    if status != 0:
        raise DnsLookupError(f"DNS server returned rcode {status}")
    wanted = RR_TYPES[rtype]
    return [
        _clean_doh_data(rtype, str(rr.get("data", "")))
        for rr in payload.get("Answer", [])
        if rr.get("type") == wanted
    ]


class DohResolver(DnsResolver):
    kind = "doh"

    def __init__(self, client: httpx.AsyncClient) -> None:
        self._client = client

    async def _query(self, name: str, rtype: str) -> dict:
        trace.say(f"  DNS {rtype} {name} (doh)")
        last_error: Exception | None = None
        for endpoint in DOH_ENDPOINTS:
            try:
                resp = await self._client.get(
                    endpoint,
                    params={"name": name, "type": rtype},
                    headers={"Accept": "application/dns-json"},
                )
                resp.raise_for_status()
                return resp.json()
            except (httpx.HTTPError, ValueError) as exc:
                last_error = exc
        why = describe(last_error) if last_error else "нет ответа"
        raise DnsLookupError(f"DNS через HTTPS не ответил на запрос {rtype} {name}: {why}")

    async def resolve(self, name: str, rtype: str) -> list[str]:
        return parse_doh_answer(await self._query(name, rtype), rtype)

    async def exists(self, domain: str) -> bool:
        try:
            payload = await self._query(domain, "SOA")
        except DnsLookupError:
            return True
        return payload.get("Status") != 3

    async def node_exists(self, name: str) -> bool | None:
        try:
            status = (await self._query(name, "TXT")).get("Status")
        except DnsLookupError:
            return None
        if status == 0:
            return True
        return False if status == 3 else None


NOTE_DOT = (
    "Системный DNS отвечал неполно, поэтому использовался Яндекс DNS по защищённому "
    "каналу (DNS-over-TLS)."
)
NOTE_DOH = (
    "Системный DNS и Яндекс DNS не ответили, поэтому использовался DNS-over-HTTPS Google и "
    "Cloudflare: имена проверяемых доменов ушли в эти компании (США). Чтобы этого не было, "
    "запускайте с --dns ru."
)


async def create_resolver(
    mode: ResolverMode, timeout: float, client: httpx.AsyncClient
) -> tuple[DnsResolver, str | None]:
    """Return the resolver to use and, if we had to switch, a note for the user."""
    if mode == "doh":
        return DohResolver(client), None
    if mode == "ru":
        return DotResolver(timeout), None
    system = SystemResolver(timeout)
    if mode == "system":
        return system, None
    probe_timeout = min(timeout, HEALTH_TIMEOUT)
    system_ok, system_took = await _healthy("system", SystemResolver(probe_timeout))
    if system_ok and system_took <= SLOW_DNS:
        return system, None
    # DoT is asked only now: a fast system resolver costs no extra query.
    dot_ok, dot_took = await _healthy("dot", DotResolver(probe_timeout))
    if system_ok:
        if dot_ok and dot_took < system_took:
            return DotResolver(timeout), note_slow(system_took)
        return system, None
    if dot_ok:
        return DotResolver(timeout), NOTE_DOT
    return DohResolver(client), NOTE_DOH


def note_slow(seconds: float) -> str:
    return (
        f"Системный DNS отвечал медленно ({seconds:.1f} с на проверочный запрос), поэтому "
        "использовался Яндекс DNS по защищённому каналу (DNS-over-TLS)."
    )


async def _healthy(name: str, resolver: DnsResolver) -> tuple[bool, float]:
    """Whether the resolver answers and how long its probe took. A probe can wait for a
    timeout on a filtering network, so its answer is reused."""
    known = _health.get(name)
    if known and (known[0] or time.monotonic() - known[1] < HEALTH_RETRY):
        return known[0], known[2]
    started = time.monotonic()
    ok = await resolver.is_healthy()
    took = time.monotonic() - started
    _health[name] = (ok, time.monotonic(), took)
    return ok, took
