"""Draft documents from what a scan found: a privacy policy and a consent form.

A draft, never a finished document: it fills in what Suveren saw (the site, the
signs of services, their catalogue countries and hosting dependencies) and leaves the
rest as [ЗАПОЛНИТЕ: …]. Every draft starts and ends with a warning to seek legal review.
The structure follows the recommendations of Роскомнадзор (152-ФЗ, ст. 18.1).
"""

from __future__ import annotations

from datetime import date
from typing import Any

from suveren.utils import country_name

WARNING = (
    "> **ЧЕРНОВИК, НЕ ЮРИДИЧЕСКИЙ ДОКУМЕНТ.** Составлен Suveren автоматически по тому, что "
    "видно снаружи сайта. Проверьте и дополните его с юристом: Suveren не знает, какие "
    "данные вы собираете на самом деле, зачем и на каком основании."
)
FILL = "[ЗАПОЛНИТЕ: {}]"
KINDS = ("policy", "consent")

# Categories worth asking the owner about; a dependency is not proof of a transfer.
DATA_CATEGORIES = frozenset(
    {"analytics", "ads", "captcha", "chat", "fonts", "js_cdn", "maps", "video", "social", "cdn",
     "payments", "auth"}
)  # fmt: skip


def _services(report: dict[str, Any]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for d in report.get("dependencies", []):
        if d.get("category") in DATA_CATEGORIES:
            seen.setdefault(d.get("service", ""), d)
    return list(seen.values())


def _hosting(report: dict[str, Any]) -> list[dict[str, Any]]:
    return [d for d in report.get("dependencies", []) if d.get("category") == "hosting"]


def _country(d: dict[str, Any]) -> str:
    code = d.get("country")
    return country_name(code) if code else "страна не определена"


def _observation_notes(report: dict[str, Any]) -> list[str]:
    facts = report.get("facts")
    rows = facts.get("dataflow") if isinstance(facts, dict) else None
    if not isinstance(rows, list):
        return []
    by_service: dict[str, set[bool]] = {}
    for row in rows:
        observations = row.get("observations") if isinstance(row, dict) else None
        if not isinstance(observations, list):
            continue
        for obs in observations:
            if (
                isinstance(obs, dict)
                and isinstance(name := obs.get("name"), str)
                and name
                and isinstance(requested := obs.get("requested"), bool)
            ):
                by_service.setdefault(name, set()).add(requested)
    notes = []
    for name, states in sorted(by_service.items()):
        kinds = []
        if False in states:
            kinds.append("признак в коде")
        if True in states:
            kinds.append("наблюдалось начало запроса браузера")
        notes.append(f"- {name}: {', '.join(kinds)}.")
    return notes


def policy(report: dict[str, Any], today: date | None = None) -> str:
    site = report.get("target", FILL.format("адрес сайта"))
    services = _services(report)
    foreign = [s for s in services if s.get("foreign")]
    hosting = _hosting(report)
    where = (
        ", ".join(f"{h.get('service')} ({_country(h)})" for h in hosting)
        if hosting
        else "не определён"
    )
    lines = [
        f"# Политика в отношении обработки персональных данных (черновик для {site})",
        "",
        WARNING,
        "",
        f"Составлено: {(today or date.today()):%d.%m.%Y}",
        "",
        "## 1. Общие положения",
        "",
        f"Оператор — {FILL.format('полное наименование, ИНН, ОГРН, адрес')}. Политика "
        "разработана в соответствии с Федеральным законом от 27.07.2006 № 152-ФЗ «О "
        f"персональных данных» и действует для сайта {site}.",
        "",
        "## 2. Цели обработки",
        "",
        f"- {FILL.format('например: обработка заявок посетителей, исполнение договора')}",
        "",
        "## 3. Правовые основания",
        "",
        f"- {FILL.format('согласие субъекта, договор, закон — статья 6 152-ФЗ')}",
        "",
        "## 4. Категории субъектов и перечень данных",
        "",
        f"- {FILL.format('кто: посетители, клиенты; какие данные: имя, телефон, почта…')}",
        "",
        "## 5. Подключения и возможные получатели",
        "",
        "Сведения о сервисах из отчёта. Страна из каталога не подтверждает передачу данных.",
        "",
    ]
    if services:
        lines += [
            f"- {s.get('service')} ({_country(s)}): {s.get('category_title', s.get('category'))}"
            for s in services
        ]
    else:
        lines.append("В этом отчёте нет сведений о сторонних сервисах.")
    if observations := _observation_notes(report):
        lines += [
            "",
            "Наблюдения в проверенном запуске; они не устанавливают доставку или состав данных:",
            "",
            *observations,
        ]
    lines += [
        "",
        FILL.format("укажите фактических получателей, данные и цели передачи"),
        "",
        "## 6. Трансграничная передача",
        "",
    ]
    if foreign:
        countries = sorted({_country(s) for s in foreign})
        lines.append(
            "Страны из каталога обнаруженных сервисов: " + ", ".join(countries) + ". "
            "Это не устанавливает страну получателя и не доказывает трансграничную передачу."
        )
    lines += [
        FILL.format(
            "подтвердите, есть ли трансграничная передача; если да, укажите страны, "
            "получателей, состав данных и сведения об уведомлении, если оно требуется"
        ),
        "",
        "## 7. Хранение и локализация",
        "",
        f"Хостинг по данным отчёта: {where}. Место базы данных внешней проверкой не установлено.",
        FILL.format(
            "где фактически расположены базы и резервные копии; "
            "сроки хранения и порядок уничтожения"
        ),
        "",
        "## 8. Файлы cookie",
        "",
        FILL.format(
            "проверьте, устанавливаются ли cookie; если да, укажите их назначение, "
            "срок действия и способы управления ими"
        ),
        "",
        "## 9. Права субъекта и порядок запросов",
        "",
        f"Запросы и отзыв согласия: {FILL.format('адрес электронной почты и почтовый адрес')}.",
        "",
        "## 10. Меры защиты",
        "",
        FILL.format("правовые, организационные и технические меры, ст. 18.1 и 19 152-ФЗ"),
        "",
        WARNING,
        "",
    ]
    return "\n".join(lines)


def consent(report: dict[str, Any], today: date | None = None) -> str:
    site = report.get("target", FILL.format("адрес сайта"))
    services = _services(report)
    foreign = sorted({_country(s) for s in services if s.get("foreign")})
    lines = [
        f"# Согласие на обработку персональных данных (черновик для {site})",
        "",
        WARNING,
        "",
        "Согласие оформляется отдельно от других документов (152-ФЗ, ст. 9 ч. 1, с 01.09.2025).",
        "",
        f"Я, {FILL.format('ФИО')}, даю согласие {FILL.format('наименование и адрес оператора')} "
        f"на обработку моих персональных данных: {FILL.format('перечень данных')}, в целях "
        f"{FILL.format('цели')}, с использованием сайта {site}.",
        "",
        f"Действия с данными: {FILL.format('сбор, запись, хранение, …, уничтожение')}.",
    ]
    if foreign:
        lines += [
            "",
            "Справка для редактора: страны сервисов по каталогу — "
            + ", ".join(foreign)
            + ". Само подключение не подтверждает передачу данных.",
        ]
    lines += [
        "",
        FILL.format(
            "проверьте, передаются ли данные третьим лицам и за рубеж; "
            "включите только подтверждённых получателей, страны, цели и перечень данных"
        ),
        "",
        f"Согласие действует {FILL.format('срок')} и может быть отозвано письмом на "
        f"{FILL.format('адрес')}.",
        "",
        WARNING,
        "",
    ]
    return "\n".join(lines)


def draft(report: dict[str, Any], kind: str, today: date | None = None) -> str:
    if kind == "policy":
        return policy(report, today)
    if kind == "consent":
        return consent(report, today)
    raise ValueError(kind)
