"""`suveren company`: who is behind an ИНН or a website, and are they sanctioned."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Any

import httpx

from suveren.checks import Check, Status, asked, source
from suveren.collect import make_client, page_problem, parse_whois_org, whois_raw
from suveren.discover import discover_inns
from suveren.errors import InvalidTargetError, ModuleError
from suveren.inn import classify
from suveren.registries import (
    EGRUL_SOURCE,
    RKN_SOURCE,
    EgrulRecord,
    RknOperator,
    egrul_search,
    rkn_operator,
)
from suveren.render import render
from suveren.ruregistries import RuScreening, list_check, not_connected_note
from suveren.ruregistries import screen as ru_screen
from suveren.sanctions import (
    REQUIRED,
    SOURCE_TITLES,
    Hit,
    load_index,
    same_name,
    screen_company,
    screen_person,
)
from suveren.utils import parse_target, registrable_domain, url_host

GROUP = "Проверка компании"
YOUNG_DAYS = 365


@dataclass(slots=True)
class CompanyReport:
    query: str
    domain: str | None = None
    inn: str | None = None
    ogrn: str | None = None
    inn_source: str | None = None
    egrul: EgrulRecord | None = None
    operator: RknOperator | None = None
    # Set when a registry did not answer: "not found" then means "not checked".
    egrul_error: str | None = None
    operator_error: str | None = None
    company_hits: list[Hit] = field(default_factory=list)
    person_hits: list[Hit] = field(default_factory=list)
    sanctions_sources: list[str] = field(default_factory=list)
    # Source key -> age in days of an outdated copy the screening had to use.
    sanctions_stale: dict[str, int] = field(default_factory=dict)
    sanctions_undated: list[str] = field(default_factory=list)
    # Register -> where the answer came from and when: "egrul", "rkn", "sanctions:us"...
    sources: dict[str, str] = field(default_factory=dict)
    whois_org: str | None = None
    site_problem: str | None = None
    # The site sells: a cart, a checkout, an offer with a price (ЗоЗПП, ст. 26.1).
    site_sells: bool = False
    # Russian lists (ruregistries.py); None when screening was switched off.
    ru_screening: RuScreening | None = None
    ru_asked: bool = False
    checks: list[Check] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None

    @property
    def title(self) -> str:
        if self.egrul and self.egrul.has_name:
            return self.egrul.name_short or self.egrul.name_full
        return self.domain or self.query

    @property
    def duration(self) -> float:
        if self.finished_at is None:
            return 0.0
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def hits(self) -> list[Hit]:
        return self.company_hits + self.person_hits

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "suveren",
            "kind": "company",
            "query": self.query,
            "domain": self.domain,
            "inn": self.inn,
            "ogrn": self.ogrn,
            "inn_source": self.inn_source,
            "egrul": self.egrul.to_dict() if self.egrul else None,
            "rkn_operator": self.operator.to_dict() if self.operator else None,
            "sanctions": {
                "sources": [SOURCE_TITLES.get(s, s) for s in self.sanctions_sources],
                "stale_sources_days": self.sanctions_stale,
                "undated_sources": self.sanctions_undated,
                "company": [h.to_dict() for h in self.company_hits],
                "head": [h.to_dict() for h in self.person_hits],
            },
            "whois_org": self.whois_org,
            "checks": [c.to_dict() for c in self.checks],
            "notes": self.notes,
            "started_at": self.started_at.isoformat(),
        }


def _years(n: int) -> str:
    if n % 10 == 1 and n % 100 != 11:
        return f"{n} год"
    if n % 10 in (2, 3, 4) and n % 100 not in (12, 13, 14):
        return f"{n} года"
    return f"{n} лет"


def render_age(registered: date, today: date) -> str:
    days = (today - registered).days
    if days < 60:
        return f"{days} дн."
    if days < 730:
        return f"{days // 30} мес."
    return _years(days // 365)


def build_checks(report: CompanyReport, *, sanctions_ok: bool | None, today: date) -> list[Check]:
    """``sanctions_ok`` is None when screening was switched off."""
    checks = _egrul_checks(report)
    checks += _age_checks(report, today)
    checks += _sanction_checks(report, sanctions_ok)
    checks += _operator_checks(report)

    if report.ru_screening is not None:
        ru = list_check(report.ru_screening, asked=report.ru_asked)
        if report.ru_screening.source:
            ru.evidence.append(source(report.ru_screening.source))
        checks.append(ru)
    if report.domain:
        checks.append(_site_check(report))
    laws = {"SUV-CO-006": "152-ФЗ, ст. 22", "SUV-CO-007": "ЗоЗПП, ст. 26.1"}
    for check in checks:
        check.law = laws.get(check.id)
        for key in SOURCES_BY_CHECK.get(check.id, ()):
            for name, text in report.sources.items():
                if name == key or name.startswith(f"{key}:"):
                    check.evidence.append(source(text))
    return checks


def _egrul_checks(report: CompanyReport) -> list[Check]:
    """Whether ЕГРЮЛ / ЕГРИП has the company, and whether it is active."""
    checks: list[Check] = []
    rec = report.egrul

    if rec is None and report.egrul_error:
        # Offline, Sberbank came out "not found" under a red "ЕСТЬ ПРОБЛЕМЫ".
        checks.append(
            Check(
                GROUP,
                "ЕГРЮЛ / ЕГРИП",
                Status.UNKNOWN,
                f"Не проверено: {report.egrul_error}.",
                "Повторите проверку позже или найдите компанию на egrul.nalog.ru.",
            )
        )
    elif rec is None:
        checks.append(
            Check(
                GROUP,
                "ЕГРЮЛ / ЕГРИП",
                Status.FAIL if report.inn or report.ogrn else Status.UNKNOWN,
                "Организация с такими реквизитами не найдена."
                if report.inn or report.ogrn
                else "Реквизиты компании неизвестны.",
            )
        )
    elif rec.active is None:
        checks.append(
            Check(
                GROUP,
                "ЕГРЮЛ / ЕГРИП",
                Status.UNKNOWN,
                "Запись найдена, но статус деятельности не удалось прочитать из ответа.",
                "Сверьте статус и дату прекращения деятельности в выписке ЕГРЮЛ / ЕГРИП.",
            )
        )
    elif rec.active:
        checks.append(Check(GROUP, "ЕГРЮЛ / ЕГРИП", Status.OK, "Действующая организация."))
    else:
        checks.append(
            Check(
                GROUP,
                "ЕГРЮЛ / ЕГРИП",
                Status.FAIL,
                f"Прекратила деятельность {rec.terminated:%d.%m.%Y}.",
                "Не заключайте договоры с ликвидированной организацией.",
            )
        )
    return checks


def _age_checks(report: CompanyReport, today: date) -> list[Check]:
    """How long ago the company was registered."""
    checks: list[Check] = []
    rec = report.egrul

    if rec and rec.registered:
        days = (today - rec.registered).days
        age = render_age(rec.registered, today)
        if days < YOUNG_DAYS:
            checks.append(
                Check(
                    GROUP,
                    "Возраст компании",
                    Status.WARN,
                    f"Зарегистрирована {rec.registered:%d.%m.%Y}, всего {age} назад.",
                    "Молодые компании чаще оказываются фирмами-однодневками: проверьте "
                    "контрагента внимательнее.",
                )
            )
        else:
            checks.append(
                Check(
                    GROUP,
                    "Возраст компании",
                    Status.OK,
                    f"Зарегистрирована {rec.registered:%d.%m.%Y} ({age}).",
                )
            )
    return checks


def _sanction_checks(report: CompanyReport, sanctions_ok: bool | None) -> list[Check]:
    """The company and its head in the sanctions lists; nothing when screening is off."""
    checks: list[Check] = []
    rec = report.egrul

    sources = ", ".join(SOURCE_TITLES.get(s, s) for s in report.sanctions_sources)
    # "Не найдена в списках: США" read as clean while the EU and UK lists had not loaded:
    # a clean answer from part of the lists is "not checked", with what is missing.
    missing = ", ".join(SOURCE_TITLES[k] for k in REQUIRED if k not in report.sanctions_sources)
    gap = f" Не загрузились: {missing}." if missing else ""
    # A copy kept because the refresh failed may be weeks old; lists change weekly.
    old = ", ".join(
        f"{SOURCE_TITLES.get(k, k)} — {d} дн." for k, d in sorted(report.sanctions_stale.items())
    )
    if old:
        gap += f" Возраст копии или публикации превышает порог актуальности: {old}."
    if report.sanctions_undated:
        names = ", ".join(SOURCE_TITLES.get(k, k) for k in report.sanctions_undated)
        gap += f" Не подтверждена дата публикации: {names}."
    # Without ЕГРЮЛ only the ИНН/ОГРН is screened, and most entries in the lists have none.
    has_name = bool(rec and rec.has_name)
    ids_only = not has_name and bool(report.inn or report.ogrn)
    if ids_only:
        if rec is not None:
            why = "в записи нет названия"
        elif report.egrul_error:
            why = "ЕГРЮЛ не дал запись компании"
        else:
            why = "в ЕГРЮЛ её нет по указанным реквизитам"
        gap += (
            f" Сверены только известные идентификаторы (ИНН/ОГРН): {why}, название не подтверждено."
        )
    clean = Status.UNKNOWN if missing or old or ids_only or report.sanctions_undated else Status.OK
    retry = "Повторите проверку позже с --refresh." if clean is Status.UNKNOWN else ""
    if sanctions_ok is None:
        pass
    elif not sanctions_ok:
        checks.append(Check(GROUP, "Санкционные списки", Status.UNKNOWN, "Списки не загрузились."))
    elif not has_name and not (report.inn or report.ogrn):
        checks.append(
            Check(
                GROUP,
                "Санкционные списки",
                Status.UNKNOWN,
                "Не с чем сверять: ни ИНН, ни название компании не известны.",
            )
        )
    else:
        # FAIL takes the same ИНН/ОГРН: names repeat, and «Арсенал» with its own ИНН was
        # "in the sanctions lists" because an LLC ARSENAL with another one is.
        strong = [h for h in report.company_hits if h.how == "id"]
        named = [h for h in report.company_hits if h.how == "name"]
        partial = [h for h in report.company_hits if h.how == "partial"]
        others = [h for h in report.company_hits if h.how == "other"]
        also = (
            f" Похожие названия у организаций с другими ИНН/ОГРН ({len(others)}) — в таблице "
            "ниже, это другие компании."
            if others
            else ""
        )
        uncertain_dates = set(report.sanctions_stale) | set(report.sanctions_undated)
        fresh_strong = [h for h in strong if h.entry.source not in uncertain_dates]
        if fresh_strong:
            lists = ", ".join(dict.fromkeys(SOURCE_TITLES[h.entry.source] for h in fresh_strong))
            checks.append(
                Check(
                    GROUP,
                    "Санкционные списки",
                    Status.FAIL,
                    ("Предприниматель" if rec and rec.individual else "Организация")
                    + f": совпадение по ИНН или ОГРН в проверенной выгрузке ({lists})."
                    + gap,
                    "Сверьте запись и её применимость в первоисточнике перед принятием решения.",
                )
            )
        elif strong:
            checks.append(
                Check(
                    GROUP,
                    "Санкционные списки",
                    Status.WARN,
                    "ИНН или ОГРН совпал в копии. Актуальный статус не подтверждён." + gap,
                    "Сверьте запись с актуальной выгрузкой первоисточника.",
                )
            )
        elif named:
            lists = ", ".join(dict.fromkeys(SOURCE_TITLES[h.entry.source] for h in named))
            checks.append(
                Check(
                    GROUP,
                    "Санкционные списки",
                    Status.WARN,
                    f"Название совпадает с организацией в списках: {lists}. Реквизитов, "
                    "чтобы сверить, у записи нет или ИНН компании неизвестен.",
                    "Сверьте адрес и руководителя с записью в таблице ниже: под санкциями "
                    "бывают и новые юрлица со старым названием.",
                )
            )
        elif partial:
            checks.append(
                Check(
                    GROUP,
                    "Санкционные списки",
                    Status.WARN,
                    f"Под санкциями есть организации с похожим названием ({len(partial)}).",
                    "Скорее всего, это другие компании, но проверьте таблицу ниже.",
                )
            )
        else:
            checks.append(
                Check(
                    GROUP,
                    "Санкционные списки",
                    clean,
                    (
                        f"В проверенных данных совпадений не найдено: {sources}."
                        if sources
                        else "Совпадение не подтверждено."
                    )
                    + gap
                    + also
                    # The OFAC 50% rule reaches through owners, and they are not screened.
                    + " Учредители и владельцы не сверялись: их нет в открытом ответе ЕГРЮЛ.",
                    retry,
                )
            )
        head = rec.person_name if rec else None
        if head and rec and rec.head_is_org:
            # Screened by name only (no ИНН of the manager here): a lead, not a verdict.
            person_strong = any(h.how == "id" for h in report.person_hits)
            title = "Управляющая организация в санкционных списках"
            if report.person_hits:
                checks.append(
                    Check(
                        GROUP,
                        title,
                        Status.FAIL if person_strong else Status.WARN,
                        f"{head}: "
                        + (
                            "найдена в санкционных списках."
                            if person_strong
                            else "похожие названия."
                        ),
                        "Подробности в таблице ниже.",
                    )
                )
            else:
                checks.append(Check(GROUP, title, clean, f"{head}: совпадений нет.{gap}", retry))
        elif head:
            # A sole trader found by ИНН is that very person: "may be a namesake" next to
            # the ИНН match contradicted it.
            by_inn = {id(h.entry) for h in fresh_strong}
            if rec and rec.individual and any(id(h.entry) in by_inn for h in report.person_hits):
                checks.append(
                    Check(
                        GROUP,
                        "Руководитель в санкционных списках",
                        Status.FAIL,
                        f"{head}: предприниматель в санкционных списках, совпал ИНН.",
                        "Подробности в таблице ниже.",
                    )
                )
            elif report.person_hits:
                checks.append(
                    Check(
                        GROUP,
                        "Руководитель в санкционных списках",
                        Status.WARN,
                        f"{head}: найдены совпадения "
                        + (
                            "по фамилии, имени и отчеству"
                            if any(h.how == "person_full" for h in report.person_hits)
                            else "по фамилии и имени"
                        )
                        + f" ({len(report.person_hits)}). Записи с другим отчеством не учтены.",
                        "Это может быть полный тёзка: сверьте дату рождения и должность в списке.",
                    )
                )
            else:
                checks.append(
                    Check(
                        GROUP,
                        "Руководитель в санкционных списках",
                        clean,
                        f"{head}: совпадений нет.{gap}",
                        retry,
                    )
                )
    return checks


def _operator_checks(report: CompanyReport) -> list[Check]:
    """The register of personal-data operators."""
    checks: list[Check] = []

    if report.inn:
        if report.operator:
            op = report.operator
            since = f" от {op.registered:%d.%m.%Y}" if op.registered else ""
            checks.append(
                Check(
                    GROUP,
                    "Реестр операторов персональных данных",
                    Status.OK,
                    f"№ {op.reg_number}{since}.",
                    link=op.url,
                )
            )
        elif report.operator_error:
            checks.append(
                Check(
                    GROUP,
                    "Реестр операторов персональных данных",
                    Status.UNKNOWN,
                    "Не проверено: реестр Роскомнадзора не ответил.",
                    "Повторите проверку позже или найдите компанию на pd.rkn.gov.ru.",
                )
            )
        else:
            checks.append(
                Check(
                    GROUP,
                    "Реестр операторов персональных данных",
                    Status.WARN,
                    "В реестре Роскомнадзора не найдена.",
                    "Если компания обрабатывает персональные данные клиентов или сотрудников, "
                    "она обязана подать уведомление (152-ФЗ, ст. 22).",
                )
            )
    return checks


# The registers each check rests on; "sanctions" stands for every list that loaded.
SOURCES_BY_CHECK = {
    "SUV-CO-001": ("egrul",),
    "SUV-CO-002": ("egrul",),
    "SUV-CO-003": ("sanctions",),
    "SUV-CO-004": ("egrul", "sanctions"),
    "SUV-CO-005": ("egrul", "sanctions"),
    "SUV-CO-006": ("rkn",),
    "SUV-CO-007": ("egrul",),
}


# Signs of a shop: a cart, a checkout, an offer marked up with its price. A price in an
# article ("5 млн ₽ за квартиру") is not one: habr.com was told a seller's duty.
_SELLS = re.compile(
    r"в\s+корзину|добавить\s+в\s+корзину|оформить\s+заказ|add\s+to\s+cart|"
    r"href=[\"'][^\"']*/(?:cart|basket|korzina|checkout)\b|"
    r"itemprop=[\"']?(?:price|pricecurrency)\b|\"@type\"\s*:\s*\"offer\"",
    re.IGNORECASE,
)


def sells(html: str) -> bool:
    """Whether the page looks like it sells something (a cart, a checkout, an offer)."""
    return bool(_SELLS.search(html))


def _site_check(report: CompanyReport) -> Check:
    title = "Сайт и компания"
    rec = report.egrul
    if not report.inn and report.site_problem:
        return Check(
            GROUP,
            title,
            Status.UNKNOWN,
            f"Сайт {report.domain} проверить не удалось: {report.site_problem}.",
            "Попробуйте параметр --browser или укажите ИНН компании вручную: "
            "suveren company <ИНН>.",
        )
    if not report.inn:
        return Check(
            GROUP,
            title,
            Status.WARN,
            f"На сайте {report.domain} не найден ИНН владельца.",
            "Сайт продаёт товары или услуги, а продавец обязан указывать на сайте "
            "наименование и ОГРН (закон «О защите прав потребителей», ст. 26.1). Отсутствие "
            "реквизитов — повод насторожиться."
            if report.site_sells
            else "Узнать, кто стоит за сайтом, по нему самому не получится. Если вы собираетесь "
            "что-то покупать или передавать данные, спросите реквизиты у владельца или "
            "проверьте компанию по ИНН: suveren company <ИНН>.",
        )
    where = f"ИНН {report.inn} указан на сайте"
    # Nothing to compare with is "not checked", not a match (review of 1.1.2).
    if rec is None:
        return Check(
            GROUP,
            title,
            Status.UNKNOWN,
            f"{where}, но подтверждённая запись ЕГРЮЛ не получена: "
            "с владельцем домена сравнить не с чем.",
            "Повторите проверку позже.",
            link=report.inn_source,
        )
    if not report.whois_org:
        return Check(
            GROUP,
            title,
            Status.UNKNOWN,
            f"{where}. Владелец домена в WHOIS скрыт, поэтому связь сайта с компанией не "
            "подтверждена: ИНН на странице может указать и чужой сайт.",
            "Сверьте реквизиты другим путём: договор, письмо с корпоративной почты, "
            "домен в выписке ЕГРЮЛ.",
            link=report.inn_source,
        )
    names = [rec.name_full, rec.name_short or ""]
    if any(same_name(report.whois_org, n) for n in names if n):
        return Check(
            GROUP,
            title,
            Status.UNKNOWN,
            f"{where}. Названия в WHOIS и ЕГРЮЛ похожи, но связь домена с указанным ИНН "
            "этим не подтверждена.",
            "Сверьте реквизиты в независимом документе, который прямо называет домен.",
            link=report.inn_source,
        )
    return Check(
        GROUP,
        title,
        Status.WARN,
        f"{where}, но домен в WHOIS записан на «{report.whois_org}».",
        "Так бывает, если домен оформлен на агентство или другую компанию группы. Но это и "
        "признак сайта-клона: убедитесь, что сайт действительно принадлежит этой компании.",
        link=report.inn_source,
    )


async def _from_site(
    client: httpx.AsyncClient, report: CompanyReport, timeout: float, *, browser: bool = False
) -> None:
    assert report.domain
    html, base, status = "", f"https://{report.domain}/", None
    for url in (base, f"http://{report.domain}/"):
        try:
            resp = await client.get(url)
            html, base, status = resp.text[:3_000_000], str(resp.url), resp.status_code
            break
        except httpx.HTTPError:
            continue
    problem = page_problem(status, html) if html else "сайт не открылся"
    if problem and browser:
        try:
            page = await render(base, timeout=max(timeout, 25.0))
            html, base = page.html, page.final_url
            problem = page_problem(page.status, html, rendered=True)
        except ModuleError as exc:
            report.notes.append(f"Режим --browser не сработал: {exc}.")
    landed = url_host(base)
    if landed and registrable_domain(landed) != registrable_domain(report.domain):
        problem = "страница переадресовала на другой домен; реквизиты исходного сайта не проверены"
    report.site_problem = problem
    if problem:
        report.notes.append(f"Сайт {report.domain}: {problem}.")
    else:
        report.site_sells = sells(html)
        inns, source = await discover_inns(client, base, html)
        if inns:
            report.inn, report.inn_source = inns[0], source
            if len(inns) > 1:
                report.notes.append(
                    "На сайте указано несколько ИНН: " + ", ".join(inns) + f". Проверен {inns[0]}."
                )
    raw = await whois_raw(registrable_domain(report.domain), timeout)
    report.whois_org = parse_whois_org(raw) if raw else None


def pick_record(rows: list[EgrulRecord], query: str) -> EgrulRecord | None:
    """The row with this ИНН/ОГРН: an active one first, then the latest registered.

    A sole trader who closed and registered again keeps the ИНН under a new ОГРНИП, and
    the first row could be the closed one.
    """
    exact = [r for r in rows if query in (r.inn, r.ogrn)]
    if not exact:
        return None
    return max(
        exact,
        key=lambda r: (r.active is True, r.registered or date.min, r.active is None),
    )


def company_target(raw: str) -> str:
    """Return a verified identifier or a bare, normalised host, never an arbitrary URL."""
    value = raw.strip()
    if classify(value):
        return value
    try:
        return parse_target(value, domain_only=True).host
    except InvalidTargetError:
        # Even rejected pasted text can carry a password or a private query string.
        raise InvalidTargetError(
            "Укажите домен без пути и параметров либо ИНН/ОГРН с верной контрольной цифрой."
        ) from None


async def run_company(
    target: str,
    *,
    timeout: float = 15.0,
    sanctions: bool = True,
    refresh: bool = False,
    browser: bool = False,
) -> CompanyReport:
    value = company_target(target)
    kind = classify(value)
    report = CompanyReport(query=value)
    if kind == "inn":
        report.inn = value
    elif kind == "ogrn":
        report.ogrn = value
    else:
        report.domain = value

    async with make_client(timeout) as client:
        if report.domain:
            await _from_site(client, report, timeout, browser=browser)

        query = report.inn or report.ogrn
        if query:
            try:
                rows = await egrul_search(client, query)
                report.sources["egrul"] = asked(EGRUL_SOURCE)
                report.egrul = pick_record(rows, query)
                if rows and report.egrul is None:
                    # Another company's row would be screened and dated in its place.
                    report.egrul_error = "ЕГРЮЛ вернул записи с другими ИНН и ОГРН"
                    report.notes.append(f"ЕГРЮЛ: {report.egrul_error}.")
            except ModuleError as exc:
                report.egrul_error = str(exc)
                report.notes.append(f"ЕГРЮЛ: {exc}.")
            if report.egrul:
                report.inn = report.inn or report.egrul.inn
                report.ogrn = report.ogrn or report.egrul.ogrn
            if report.inn:
                try:
                    report.operator = await rkn_operator(client, report.inn)
                    report.sources["rkn"] = asked(RKN_SOURCE)
                except ModuleError as exc:
                    report.operator_error = str(exc)
                    report.notes.append(f"Реестр операторов ПДн: {exc}.")

        sanctions_ok: bool | None = None
        if sanctions:
            sanctions_ok = False
            try:
                index = await load_index(client, refresh=refresh)
                sanctions_ok = True
                report.sanctions_sources = index.sources
                report.sanctions_stale = index.stale
                report.sanctions_undated = index.undated
                report.sources |= {f"sanctions:{k}": v for k, v in index.copies.items()}
                report.notes += index.notes
                rec = report.egrul
                ids = [i for i in (report.inn, report.ogrn) if i]
                names = [rec.name_full, rec.name_short or ""] if rec else []
                if ids or names:
                    # A sole trader is a person in the lists: its ИНН sits on a person entry.
                    report.company_hits = screen_company(
                        index, ids, names, persons=bool(rec and rec.individual)
                    )
                head = rec.person_name if rec else None
                if head and rec and rec.head_is_org:
                    # Run by a managing company: screen it as a company, not as a name.
                    report.person_hits = screen_company(index, [], [head])
                elif head:
                    report.person_hits = screen_person(index, head)
            except ModuleError as exc:
                report.notes.append(f"Санкционные списки: {exc}.")
            rec = report.egrul
            ru_ids = {"ИНН": report.inn or "", "ОГРН": report.ogrn or ""}
            person = rec.person_name if rec and not rec.head_is_org else None
            report.ru_asked = bool(report.inn or report.ogrn or person)
            report.ru_screening = (
                await ru_screen(client, ru_ids, person, refresh=refresh)
                if report.ru_asked
                else RuScreening()
            )
            report.notes.append(not_connected_note())

    report.checks = build_checks(report, sanctions_ok=sanctions_ok, today=datetime.now(UTC).date())
    report.finished_at = datetime.now(UTC)
    return report
