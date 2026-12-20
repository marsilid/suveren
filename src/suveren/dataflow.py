"""Third-party addresses in page resources and browser requests.

The report records what the scan saw, not a determination that personal data were
transferred. A known provider and an inferred network have separate provenance.
"""

from __future__ import annotations

from typing import Any

from suveren.checks import GROUP_152, Check, Evidence, Status
from suveren.cutoff import HostInfo, classify, known_service
from suveren.models import Dependency
from suveren.utils import country_name, url_host

TITLE = "Куда уходят данные посетителя"
UNKNOWN_COUNTRY = "??"


def flow(
    hosts: dict[str, HostInfo], *, requested_hosts: set[str] | None = None
) -> list[dict[str, Any]]:
    """Group the address evidence by country, retaining the source for every entry."""
    by_country: dict[str, list[dict[str, Any]]] = {}
    requested_hosts = requested_hosts or set()
    for address, info in hosts.items():
        code = (info.country or UNKNOWN_COUNTRY).upper()
        by_country.setdefault(code, []).append(
            {
                "name": info.service or info.host,
                "kind": (
                    "unknown" if not info.country else "network" if info.via_network else "catalog"
                ),
                "requested": address in requested_hosts,
            }
        )
    rows = [
        {
            "country": code,
            "name": "страна не определена" if code == UNKNOWN_COUNTRY else country_name(code),
            "foreign": code not in ("RU", UNKNOWN_COUNTRY),
            "known_owner": any(x["kind"] == "catalog" for x in entries),
            "services": sorted({x["name"] for x in entries}),
            "observations": entries,
        }
        for code, entries in by_country.items()
    ]
    return sorted(rows, key=lambda r: (not r["foreign"], -len(r["services"]), r["name"]))


def flow_check(rows: list[dict[str, Any]]) -> Check:
    if not rows:
        return Check(
            GROUP_152,
            TITLE,
            Status.OK,
            "В просмотренных страницах и доступном журнале запросов сторонних адресов не найдено. "
            "Передача данных сервером не проверялась.",
            law="152-ФЗ, ст. 12",
        )
    foreign = [r for r in rows if r["foreign"]]
    uncertain = any(
        not r.get("known_owner")
        or r["country"] == UNKNOWN_COUNTRY
        or any(o["kind"] != "catalog" for o in r.get("observations", []))
        for r in rows
    )
    listed = "; ".join(f"{r['name']} — {', '.join(r['services'])}" for r in rows)
    end = "" if listed.endswith(".") else "."
    details = (
        f"Найдены признаки подключения сторонних сервисов: {listed}{end} "
        "Сводка различает ссылки в коде и запросы, начатые браузером. "
        "Страна неизвестного сервиса может относиться к сети, а не к владельцу. "
        "Получение и состав персональных данных не проверялись."
    )
    if foreign:
        advice = (
            "Проверьте фактического получателя и состав передаваемых данных; "
            "место сети и принадлежность провайдера сами по себе не доказывают передачу."
        )
        return Check(GROUP_152, TITLE, Status.WARN, details, advice, law="152-ФЗ, ст. 12")
    if uncertain:
        return Check(
            GROUP_152,
            TITLE,
            Status.UNKNOWN,
            details + " Не для всех адресов известна юрисдикция владельца.",
            law="152-ФЗ, ст. 12",
        )
    return Check(GROUP_152, TITLE, Status.OK, details, law="152-ФЗ, ст. 12")


async def run_dataflow(
    urls: list[str],
    site: str,
    collector: Any,
    landed: str | None = None,
    deps: list[Dependency] | None = None,
    *,
    observed_urls: list[str] | None = None,
) -> tuple[Check, list[dict[str, Any]]]:
    """``deps``: services found in the page code (a pixel set up by an inline script is
    found there even when its request was not seen); the map never shows fewer."""
    observations = list(dict.fromkeys(observed_urls or []))
    hosts = await classify([*observations, *urls], site, collector, (landed,) if landed else ())
    found = {info.service for info in hosts.values() if not info.via_network}
    for d in deps or []:
        if d.category.info.visitor_data and d.country and d.service not in found:
            hosts.setdefault(f"service:{d.service}", HostInfo(d.service, d.service, d.country))
    requested_hosts: set[str] = set()
    for url in observations:
        host = url_host(url)
        info = hosts.get(host)
        if info and (
            not info.service
            or info.via_network
            or ((observed := known_service(url)) and observed.service == info.service)
        ):
            requested_hosts.add(host)
    rows = flow(hosts, requested_hosts=requested_hosts)
    check = flow_check(rows)
    check.evidence = [
        Evidence(
            "request" if host in requested_hosts else "url",
            ("Начат запрос: " if host in requested_hosts else "Указатель в коде: ") + info.label(),
            host if not host.startswith("service:") else info.service or "",
        )
        for host, info in hosts.items()
    ][:15]
    return check, rows
