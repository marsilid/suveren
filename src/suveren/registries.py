"""Russian public registries: ЕГРЮЛ/ЕГРИП (ФНС) and the РКН register of
personal-data operators. Both are free public search pages without an API key.
"""

from __future__ import annotations

import asyncio
import html
import re
from dataclasses import dataclass
from datetime import date, datetime
from html.parser import HTMLParser
from typing import Any

import httpx

from suveren.errors import ModuleError, describe
from suveren.inn import is_valid_inn, is_valid_ogrn
from suveren.registry_links import RKN_URL, rkn_card, rkn_card_number

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0 Safari/537.36"
)
EGRUL_URL = "https://egrul.nalog.ru/"
# How reports name these registers next to the date of the query.
EGRUL_SOURCE = "ЕГРЮЛ (egrul.nalog.ru)"
RKN_SOURCE = "Реестр операторов ПДн Роскомнадзора (pd.rkn.gov.ru)"
_ORG_NAME = re.compile(
    r"общество|акционерн|компани|предприяти|учреждени|\b(?:ооо|ао|пао|зао|оао|нко)\b", re.IGNORECASE
)

_NAME_PLACEHOLDERS = frozenset(
    {
        "ИП", "ООО", "АО", "ПАО", "ОАО", "ЗАО", "НКО",
        "ИНДИВИДУАЛЬНЫЙ ПРЕДПРИНИМАТЕЛЬ", "ОБЩЕСТВО С ОГРАНИЧЕННОЙ ОТВЕТСТВЕННОСТЬЮ",
        "ПУБЛИЧНОЕ АКЦИОНЕРНОЕ ОБЩЕСТВО", "АКЦИОНЕРНОЕ ОБЩЕСТВО",
    }
)  # fmt: skip


def _proper_name(value: str | None) -> bool:
    # A legal form alone is not a name we can compare with another registry.
    words = " ".join(re.findall(r"[^\W_]+", (value or "").upper()))
    return any(char.isalpha() for char in words) and words not in _NAME_PLACEHOLDERS


def parse_ru_date(value: str | None) -> date | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.strptime(value.strip(), "%d.%m.%Y").date()
    except ValueError:
        return None


@dataclass(slots=True)
class EgrulRecord:
    name_full: str
    name_short: str | None
    inn: str | None
    ogrn: str | None
    kpp: str | None
    registered: date | None
    terminated: date | None
    head: str | None
    region: str | None
    individual: bool
    termination_unknown: bool = False

    @property
    def has_name(self) -> bool:
        return _proper_name(self.name_full) or _proper_name(self.name_short)

    @property
    def active(self) -> bool | None:
        if self.termination_unknown or not self.has_name:
            return None
        if self.terminated is not None:
            return False
        return True if (self.inn or self.ogrn) and self.registered is not None else None

    @property
    def head_name(self) -> str | None:
        """'ГЕНЕРАЛЬНЫЙ ДИРЕКТОР: Иванов Иван Иванович' -> 'Иванов Иван Иванович'."""
        if not self.head:
            return None
        return self.head.split(":", 1)[-1].strip() or None

    @property
    def person_name(self) -> str | None:
        """Whom to screen as a person: the head, or for a sole trader the trader, without
        the "ИНДИВИДУАЛЬНЫЙ ПРЕДПРИНИМАТЕЛЬ" in front (it was read as surname and name)."""
        if not self.individual:
            return self.head_name
        name = re.sub(
            r"^\s*(индивидуальный\s+предприниматель|ип)\s+", "", self.name_full, flags=re.IGNORECASE
        )
        return name.strip() or None

    @property
    def head_is_org(self) -> bool:
        """The company is run by a managing company rather than a person."""
        name = self.head_name or ""
        return (
            bool(_ORG_NAME.search(name)) or "управляющая организация" in (self.head or "").lower()
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name_full": self.name_full,
            "name_short": self.name_short,
            "inn": self.inn,
            "ogrn": self.ogrn,
            "kpp": self.kpp,
            "registered": self.registered.isoformat() if self.registered else None,
            "terminated": self.terminated.isoformat() if self.terminated else None,
            "termination_unknown": self.termination_unknown,
            "head": self.head,
            "region": self.region,
            "individual": self.individual,
        }


def parse_egrul_rows(payload: dict[str, Any]) -> list[EgrulRecord]:
    rows = payload.get("rows") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        # A changed answer used to read as "no such company".
        raise ModuleError("ЕГРЮЛ ответил в неожиданном формате")
    records = []
    for row in rows:
        if not isinstance(row, dict):
            raise ModuleError("ЕГРЮЛ вернул запись в неожиданном формате")
        if any(
            row.get(k) is not None and not isinstance(row[k], str)
            for k in ("n", "c", "i", "o", "p", "r", "e", "g", "rn", "k")
        ):
            raise ModuleError("ЕГРЮЛ вернул поле записи в неожиданном формате")
        row = {k: v.strip() if isinstance(v, str) else v for k, v in row.items()}
        full, short = row.get("n"), row.get("c")
        name = full if _proper_name(full) else short
        if name is None or not _proper_name(name):
            raise ModuleError(
                "ЕГРЮЛ не дал наименование или ФИО в записи; организация не установлена"
            )
        if (row.get("i") and not is_valid_inn(row["i"])) or (
            row.get("o") and not is_valid_ogrn(row["o"])
        ):
            raise ModuleError("ЕГРЮЛ вернул некорректный ИНН или ОГРН")
        raw_ended = row.get("e")
        ended = parse_ru_date(raw_ended)
        records.append(
            EgrulRecord(
                name_full=name,
                name_short=short if _proper_name(short) else None,
                inn=row.get("i"),
                ogrn=row.get("o"),
                kpp=row.get("p"),
                registered=parse_ru_date(row.get("r")),
                terminated=ended,
                termination_unknown=raw_ended is not None
                and bool(str(raw_ended).strip())
                and ended is None,
                head=row.get("g"),
                region=row.get("rn"),
                individual=row.get("k") == "fl",
            )
        )
    return records


async def egrul_search(client: httpx.AsyncClient, query: str) -> list[EgrulRecord]:
    """Search ЕГРЮЛ/ЕГРИП by ИНН or ОГРН via the public egrul.nalog.ru form."""
    headers = {"User-Agent": BROWSER_UA, "Referer": EGRUL_URL}
    try:
        resp = await client.post(
            EGRUL_URL, data={"query": query, "region": "", "page": ""}, headers=headers
        )
        resp.raise_for_status()
        token = resp.json()
        if token.get("captchaRequired"):
            raise ModuleError("сайт ФНС запросил капчу, попробуйте позже")
        for _ in range(10):
            result = await client.get(f"{EGRUL_URL}search-result/{token['t']}", headers=headers)
            result.raise_for_status()
            data = result.json()
            if data.get("status") != "wait":
                return parse_egrul_rows(data)
            await asyncio.sleep(0.7)
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise ModuleError(f"ЕГРЮЛ недоступен ({describe(exc)})") from exc
    raise ModuleError("ЕГРЮЛ не ответил вовремя")


@dataclass(slots=True)
class RknOperator:
    reg_number: str
    name: str
    inn: str | None
    basis: str
    registered: date | None
    processing_since: date | None

    @property
    def url(self) -> str:
        return rkn_card(self.reg_number)

    def to_dict(self) -> dict[str, Any]:
        return {
            "reg_number": self.reg_number,
            "name": self.name,
            "inn": self.inn,
            "basis": self.basis,
            "registered": self.registered.isoformat() if self.registered else None,
            "processing_since": self.processing_since.isoformat()
            if self.processing_since
            else None,
            "url": self.url,
        }


_ROW_RE = re.compile(r"<tr[^>]*>(.*?)</tr>", re.DOTALL | re.IGNORECASE)
_CELL_RE = re.compile(r"<td[^>]*>(.*?)</td>", re.DOTALL | re.IGNORECASE)
_INN_CELL = re.compile(r"ИНН\s*:\s*([0-9]{10}|[0-9]{12})", re.IGNORECASE)


def _text(fragment: str) -> str:
    fragment = re.sub(r"<br\s*/?>", "\n", fragment, flags=re.IGNORECASE)
    fragment = re.sub(r"<[^>]+>", "", fragment)
    return html.unescape(fragment).replace("\xa0", " ").strip()


class _CardLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.urls.extend(v for k, v in attrs if k == "href" and v is not None)


def parse_rkn_operators(page: str) -> list[RknOperator]:
    operators = []
    for row in _ROW_RE.findall(page):
        if "?id=" not in row:
            continue
        cells = _CELL_RE.findall(row)
        if len(cells) < 5:
            continue
        lines = [ln.strip() for ln in _text(cells[1]).splitlines() if ln.strip()]
        inn = next(
            (m.group(1) for ln in lines if (m := _INN_CELL.fullmatch(ln))),
            None,
        )
        reg_number = _text(cells[0])
        if not rkn_card_number(reg_number) or not lines:
            continue
        # The number in the row must agree with the official card link. Never echo
        # an arbitrary href, query parameter or fragment from a registry response.
        links = _CardLinks()
        links.feed(cells[1])
        links.close()
        if not any(url in (f"?id={reg_number}", rkn_card(reg_number)) for url in links.urls):
            continue
        operators.append(
            RknOperator(
                reg_number=reg_number,
                name=lines[0] if lines else "",
                inn=inn,
                basis=_text(cells[2]),
                registered=parse_ru_date(_text(cells[3])),
                processing_since=parse_ru_date(_text(cells[4])),
            )
        )
    return operators


async def rkn_operator(client: httpx.AsyncClient, inn: str) -> RknOperator | None:
    """Look up an operator in the РКН register by ИНН; None if it is not registered."""
    params = {"act": "search", "name_full": "", "inn": inn, "regn": ""}
    try:
        resp = await client.get(RKN_URL, params=params, headers={"User-Agent": BROWSER_UA})
        resp.raise_for_status()
    except httpx.HTTPError as exc:
        raise ModuleError(f"реестр Роскомнадзора недоступен ({describe(exc)})") from exc
    if "<table" not in resp.text.lower():
        # A captcha or a redesigned page has no results table: that is not "not registered".
        raise ModuleError("реестр Роскомнадзора ответил страницей без таблицы результатов")
    operators = parse_rkn_operators(resp.text)
    matches = [op for op in operators if op.inn == inn]
    if matches:
        return matches[0]
    # The presence of a layout table is not an authoritative empty result.
    empty = re.search(
        r"найдено\s+записей\s*:\s*0(?![0-9])"
        r"|по вашему запросу (?:ничего не найдено|записей не найдено)",
        " ".join(_text(resp.text).split()),
        re.I,
    )
    if empty and not operators:
        return None
    raise ModuleError("реестр Роскомнадзора не вернул подтверждённый результат поиска")
