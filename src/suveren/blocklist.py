"""Is the site blocked in Russia? Checked against the public РКН register dump
republished by antifilter.download (domains, single IPs and aggregated subnets).
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import httpx

from suveren.cache import fetch_cached, stale_days
from suveren.checks import GROUP_BLOCK, Check, Evidence, Status
from suveren.errors import ModuleError
from suveren.utils import registrable_domain

SOURCE = "https://antifilter.download/list/"
DOMAINS = "domains.lst"
# ipsum.lst is deliberately not used: it widens single blocked IPs to whole /24
# networks and would flag innocent neighbours on shared hosting.
IP_LISTS = ("ip.lst", "subnet.lst")


def _parents(host: str) -> list[str]:
    labels = host.lower().strip(".").split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)]


def domain_candidates(host: str) -> list[str]:
    """'a.b.example.ru' -> ['a.b.example.ru', 'b.example.ru', 'example.ru'].

    The climb stops at the registrable domain: above it is a suffix shared by other
    people's sites. The register has "pages.dev", and by it every site of Cloudflare
    Pages came out blocked ("shop.pages.dev" is its own site, as in the Public Suffix
    List)."""
    own = registrable_domain(host.lower().strip("."))
    found = _parents(host)
    return [c for c in found if c == own or c.endswith("." + own)] or found[:1]


def shared_parents(host: str) -> list[str]:
    """The shared suffixes above the host's registrable domain: 'pages.dev' for
    'shop.pages.dev', nothing for 'shop.example.ru'."""
    own = domain_candidates(host)
    return [c for c in _parents(host) if c not in own]


def _normalize(line: str) -> str:
    entry = line.strip().strip('"').strip().lower().removeprefix("*.").rstrip(".")
    # About 7 000 entries are Cyrillic ("01инвест.рф") while the host we look up is
    # punycode, as normalize_domain makes it: a blocked .рф site came out "not blocked".
    if not entry.isascii():
        with contextlib.suppress(UnicodeError):  # not a valid name: kept, matches nothing
            entry = entry.encode("idna").decode("ascii")
    return entry


def find_blocked_domains(lines: Iterable[str], candidates: Iterable[str]) -> set[str]:
    wanted = set(candidates)
    return {entry for line in lines if (entry := _normalize(line)) in wanted}


def find_blocked_ips(lines: Iterable[str], ips: Iterable[str]) -> dict[str, str]:
    """Map of IP -> list entry (IP or subnet) that covers it."""
    addresses = []
    for ip in ips:
        try:
            addresses.append(ipaddress.ip_address(ip))
        except ValueError:
            continue
    hits: dict[str, str] = {}
    for line in lines:
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            continue
        for addr in addresses:
            if addr.version == network.version and addr in network and str(addr) not in hits:
                hits[str(addr)] = entry
    return hits


def _lines(path: Path) -> Iterable[str]:
    with path.open(encoding="utf-8-sig", errors="replace") as fh:
        yield from fh


def _looks_like_list(name: str, path: Path) -> bool:
    """Reject non-list stubs before they can replace a working download."""
    with path.open(encoding="utf-8-sig", errors="replace") as fh:
        sample = fh.read(65536)
    for line in sample.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        if name == DOMAINS:
            if re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", _normalize(entry)):
                return True
        else:
            with contextlib.suppress(ValueError):
                ipaddress.ip_network(entry, strict=False)
                return True
    return False


async def _fetch_list(
    client: httpx.AsyncClient, name: str, refresh: bool
) -> tuple[Path, str | None]:
    def valid(path: Path) -> bool:
        return _looks_like_list(name, path)

    path, note = await fetch_cached(
        client, SOURCE + name, f"blocklist-{name}", refresh=refresh, validate=valid
    )
    if not valid(path):
        # A previous version (or manual edit) may have left an unusable cached copy.
        raise ModuleError(f"в копии {name} не найдены записи ожидаемого формата")
    return path, note


async def ensure_lists(
    client: httpx.AsyncClient, *, refresh: bool = False
) -> tuple[dict[str, int], list[str]]:
    """Download the lists if missing or stale; returns sizes in bytes and notes."""
    sizes: dict[str, int] = {}
    notes: list[str] = []
    for name in (DOMAINS, *IP_LISTS):
        path, note = await _fetch_list(client, name, refresh)
        sizes[name] = path.stat().st_size
        if note:
            notes.append(note)
    return sizes, notes


def source_note(path: Path) -> str:
    """Where the answer comes from: not the register itself (it has no open download)
    but antifilter's copy of it, as of the day the copy was taken."""
    day = datetime.fromtimestamp(path.stat().st_mtime).strftime("%d.%m.%Y")
    return f"antifilter.download, выгрузка реестра РКН от {day}"


def _outdated(old: int | None) -> str:
    if old is None:
        return ""
    return (
        f" Но это по копии реестра {old}-дневной давности: обновить её не удалось, "
        "повторите проверку с --refresh."
    )


def blocked_hosts(lines: Iterable[str], hosts: Iterable[str]) -> dict[str, str]:
    """Map of host -> register entry that blocks it (the host or a parent domain)."""
    candidates = {h: domain_candidates(h) for h in hosts}
    entries = find_blocked_domains(lines, {c for cs in candidates.values() for c in cs})
    return {
        h: next(c for c in cs if c in entries)
        for h, cs in candidates.items()
        if any(c in entries for c in cs)
    }


def third_party_check(hits: dict[str, str], checked: int, old: int | None = None) -> Check:
    """Third-party hosts the page loads that are in the register: for visitors in
    Russia without a VPN they do not load today, whatever the site does."""
    title = "Сторонние сервисы в реестре блокировок"
    if not checked:
        return Check(
            GROUP_BLOCK, title, Status.OK, "Сторонних доменов на проверенных страницах нет."
        )
    if not hits:
        return Check(
            GROUP_BLOCK,
            title,
            Status.UNKNOWN if old is not None else Status.OK,
            (
                f"В сохранённой копии не найден ни один из проверенных доменов ({checked})."
                if old is not None
                else f"Ни один из сторонних доменов, с которых грузится сайт ({checked}), "
                "не найден в списке."
            )
            + _outdated(old),
        )
    by_entry: dict[str, list[str]] = {}
    for host, entry in sorted(hits.items()):
        by_entry.setdefault(entry, []).append(host)
    shown = "; ".join(
        entry if hosts == [entry] else f"{entry} ({', '.join(hosts[:3])})"
        for entry, hosts in by_entry.items()
    )
    return Check(
        GROUP_BLOCK,
        title,
        Status.WARN,
        (
            f"Сайт подключает домены из сохранённой копии списка: {shown}." + _outdated(old)
            if old is not None
            else f"Сайт подключает домены из списка блокировок: {shown}. У посетителей из России "
            "без VPN загрузка этих скриптов, виджетов и картинок может быть недоступна."
        ),
        "Уберите эти подключения или замените сервисы на доступные в России.",
        evidence=[
            Evidence("registry", f"{host}: запись в выгрузке реестра", entry)
            for host, entry in sorted(hits.items())[:10]
        ],
    )


def _domain_checks(host: str, others: list[str] | None, source: _Source) -> list[Check]:
    old = source.old
    # One pass over the register for the site and every third-party host.
    shared = shared_parents(host)
    found = blocked_hosts(_lines(source.path), [host, *(others or []), *shared])
    checks: list[Check] = []
    blocked = {found[host]} if host in found else set()
    shared_hit = next((s for s in shared if found.get(s) == s), None)
    if shared_hit and not blocked:
        # The whole hosting may be blocked or only its own front page: the copy of the
        # register does not keep the difference, so this is not "the site is blocked".
        checks.append(
            Check(
                GROUP_BLOCK,
                "Домен в реестре блокировок",
                Status.WARN,
                f"Самого адреса {host} в реестре нет, но есть {shared_hit}: это общий домен "
                "хостинга, на котором размещены и чужие сайты. Заблокированы ли вместе с ним "
                "все его сайты, по выгрузке реестра не видно." + _outdated(old),
                "Откройте сайт из России без VPN. Если он не открывается, перенесите его на "
                "собственный домен.",
                evidence=[Evidence("registry", "Запись в выгрузке реестра", shared_hit)],
            )
        )
    elif blocked:
        checks.append(
            Check(
                GROUP_BLOCK,
                "Домен в реестре блокировок",
                Status.FAIL,
                f"В {'сохранённой копии' if old is not None else 'реестре'}: "
                f"{', '.join(sorted(blocked))}." + _outdated(old),
                "Выясните причину блокировки на blocklist.rkn.gov.ru и обратитесь в "
                "Роскомнадзор, если блокировка ошибочна.",
                evidence=[Evidence("registry", "Запись в выгрузке реестра", e) for e in blocked],
            )
        )
    else:
        checks.append(
            Check(
                GROUP_BLOCK,
                "Домен в реестре блокировок",
                Status.UNKNOWN if old is not None else Status.OK,
                "Домен не найден в проверенной копии реестра." + _outdated(old),
            )
        )

    if others is not None:
        hits = {h: found[h] for h in others if h in found}
        checks.append(third_party_check(hits, len(others), old))
    for check in checks:
        _cite(check, [source])
    return checks


def _ips_check(
    ips: list[str], sources: list[_Source], missing: list[str], *, incomplete: bool
) -> Check:
    hits: dict[str, tuple[_Source, str]] = {}
    old = max((s.old for s in sources if s.old is not None), default=None)
    for s in sources:
        for ip, entry in find_blocked_ips(_lines(s.path), ips).items():
            hits.setdefault(ip, (s, entry))
    gap = _outdated(old)
    if missing:
        gap += f" Недоступны списки: {', '.join(missing)}."
    if incomplete:
        gap += " DNS ответил не по всем семействам адресов; охват IP неполный."
    if hits:
        shown = ", ".join(f"{ip} (в списке {entry})" for ip, (_, entry) in sorted(hits.items()))
        check = Check(
            GROUP_BLOCK,
            "IP-адреса сайта",
            Status.WARN,
            f"IP сайта найдены в списках блокировок: {shown}." + gap,
            "Сверьте актуальность записи и уточните у хостинга, какие адреса обслуживают сайт.",
            evidence=[
                Evidence("registry", f"IP {ip} в списке {s.name}", entry)
                for ip, (s, entry) in sorted(hits.items())
            ],
        )
    else:
        details = (
            "Проверенные IP сайта не найдены в доступных списках."
            if sources
            else "Не проверено: списки IP-адресов недоступны."
        )
        check = Check(
            GROUP_BLOCK,
            "IP-адреса сайта",
            Status.UNKNOWN if gap else Status.OK,
            details + gap,
        )
    _cite(check, sources)
    return check


@dataclass(frozen=True, slots=True)
class _Source:
    name: str
    path: Path
    old: int | None
    date: str


def _cite(check: Check, sources: list[_Source]) -> None:
    if sources:
        check.link = SOURCE
    for s in sources:
        check.evidence.append(Evidence("registry", f"Источник ({s.name})", s.date))


async def run_blocklist(
    client: httpx.AsyncClient,
    host: str,
    ips: list[str] | None,
    *,
    refresh: bool = False,
    third_party: Iterable[str] | None = None,
    ip_incomplete: bool = False,
) -> tuple[list[Check], list[str]]:
    """``ips``: None when DNS did not answer; ``ip_incomplete`` marks partial coverage.
    ``third_party``: hosts requested by the page; None when the page was not read."""
    sources: dict[str, _Source] = {}
    notes: list[str] = []
    for name in (DOMAINS, *IP_LISTS) if ips else (DOMAINS,):
        try:
            path, note = await _fetch_list(client, name, refresh)
            sources[name] = _Source(name, path, stale_days(path), source_note(path))
            if note:
                notes.append(note)
        except (ModuleError, OSError) as exc:
            notes.append(f"Не удалось проверить источник {name}: {exc}.")

    others = sorted(set(third_party)) if third_party is not None else None
    domains = sources.get(DOMAINS)
    if domains is not None:
        try:
            checks = _domain_checks(host, others, domains)
        except OSError:
            notes.append(f"Не удалось прочитать источник {DOMAINS}.")
            domains = None
    if domains is None:
        checks = [
            Check(
                GROUP_BLOCK,
                "Домен в реестре блокировок",
                Status.UNKNOWN,
                "Не проверено: список доменов недоступен.",
            )
        ]
        if others is not None:
            checks.append(
                Check(
                    GROUP_BLOCK,
                    "Сторонние сервисы в реестре блокировок",
                    Status.UNKNOWN,
                    "Не проверено: список доменов недоступен.",
                )
                if others
                else third_party_check({}, 0)
            )

    if ips:
        try:
            checks.append(
                _ips_check(
                    ips,
                    [sources[n] for n in IP_LISTS if n in sources],
                    [n for n in IP_LISTS if n not in sources],
                    incomplete=ip_incomplete,
                )
            )
        except OSError:
            checks.append(
                Check(
                    GROUP_BLOCK,
                    "IP-адреса сайта",
                    Status.UNKNOWN,
                    "Не проверено: не удалось прочитать списки адресов.",
                )
            )
    elif ips is None or ip_incomplete:
        checks.append(
            Check(
                GROUP_BLOCK,
                "IP-адреса сайта",
                Status.UNKNOWN,
                "DNS не ответил на запрос IP-адресов сайта, поэтому блокировку по IP "
                "проверить не удалось. Повторите проверку позже.",
            )
        )
    return checks, notes
