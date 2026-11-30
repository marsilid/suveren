"""Data model: categories of dependencies, findings and the final report."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum, IntEnum
from typing import Any

from suveren import __version__
from suveren.checks import Check
from suveren.fines import FineEstimate, estimate
from suveren.history import Changes
from suveren.utils import clean_text, country_name


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3

    @property
    def label(self) -> str:
        return self.name.lower()

    @property
    def ru(self) -> str:
        return {0: "инфо", 1: "низкий", 2: "средний", 3: "высокий"}[self.value]

    def lower(self) -> Severity:
        return Severity(max(self.value - 1, Severity.LOW.value))


@dataclass(frozen=True)
class CategoryInfo:
    title: str
    severity: Severity
    risk: str
    alternatives: str
    # Loaded in the visitor's browser, so visitor data (at least the IP) leaves the country.
    visitor_data: bool = False


class Category(str, Enum):
    ZONE = "zone"
    REGISTRAR = "registrar"
    DNS = "dns"
    MAIL = "mail"
    HOSTING = "hosting"
    BUILDER = "builder"
    CDN = "cdn"
    TLS = "tls"
    PAYMENTS = "payments"
    AUTH = "auth"
    ANALYTICS = "analytics"
    ADS = "ads"
    CAPTCHA = "captcha"
    CHAT = "chat"
    FONTS = "fonts"
    JS_CDN = "js_cdn"
    MAPS = "maps"
    VIDEO = "video"
    SOCIAL = "social"

    @property
    def info(self) -> CategoryInfo:
        return CATEGORIES[self]

    @property
    def title(self) -> str:  # type: ignore[override]  # the category's name, not str.title()
        return CATEGORIES[self].title

    @property
    def rule_id(self) -> str:
        """Stable ID of the "foreign dependency" finding, e.g. "SUV-DEP-HOSTING"."""
        return "SUV-DEP-" + self.name.replace("_", "-")


_PD_NOTE = (
    " Скрипт работает в браузере посетителя и передаёт его IP-адрес и cookies на иностранные "
    "серверы. Это может считаться трансграничной передачей персональных данных (152-ФЗ), "
    "о которой нужно уведомлять Роскомнадзор."
)

CATEGORIES: dict[Category, CategoryInfo] = {
    Category.ZONE: CategoryInfo(
        "Доменная зона",
        Severity.LOW,
        "Зоной управляет иностранный реестр. Реестр и регистраторы обязаны выполнять "
        "санкционные требования своей страны и могут заблокировать домен.",
        "Зарегистрируйте основной или резервный домен в зоне .ru или .рф.",
    ),
    Category.REGISTRAR: CategoryInfo(
        "Регистратор домена",
        Severity.MEDIUM,
        "Иностранный регистратор может заблокировать аккаунт или отказать в продлении домена. "
        "Например, в 2022 году Namecheap прекратил обслуживать клиентов из России.",
        "Перенесите домен к российскому регистратору: RU-CENTER, REG.RU, R01, Beget.",
    ),
    Category.DNS: CategoryInfo(
        "DNS-серверы",
        Severity.HIGH,
        "Если провайдер DNS заблокирует аккаунт, перестанут работать сразу сайт, почта и все "
        "остальные сервисы домена.",
        "Перенесите DNS в Yandex Cloud DNS, Selectel DNS или к российскому регистратору "
        "(RU-CENTER, REG.RU).",
    ),
    Category.MAIL: CategoryInfo(
        "Почта",
        Severity.HIGH,
        "Отключение почтового сервиса означает потерю входящих писем и доступа к архиву "
        "переписки, а вместе с ним — к восстановлению паролей от других сервисов.",
        "Перенесите почту в Яндекс 360 для бизнеса, VK WorkSpace (Mail.ru для бизнеса) "
        "или на собственный сервер в России.",
    ),
    Category.HOSTING: CategoryInfo(
        "Хостинг сайта",
        Severity.HIGH,
        "Сервер сайта у иностранного провайдера. Провайдер может удалить аккаунт или перестать "
        "принимать оплату из России, и сайт пропадёт вместе с данными. Кроме того, данные "
        "граждан РФ по закону нельзя записывать и хранить в базах за рубежом (152-ФЗ, "
        "ст. 18 ч. 5).",
        "Перенесите сайт к российскому провайдеру: Yandex Cloud, Selectel, VK Cloud, "
        "Timeweb Cloud, Beget.",
    ),
    Category.BUILDER: CategoryInfo(
        "Конструктор сайта / CMS",
        Severity.MEDIUM,
        "Сайт работает на платформе иностранной компании. Если она заблокирует аккаунт или "
        "перестанет принимать оплату из России, сайт перестанет работать, а перенести его "
        "на другую платформу непросто: экспорт обычно неполный.",
        "Перенесите сайт на российскую платформу (Nethouse, LPgenerator, InSales) или на "
        "собственный хостинг с WordPress или 1С-Битрикс.",
    ),
    Category.CDN: CategoryInfo(
        "CDN и защита от DDoS",
        Severity.MEDIUM,
        "Весь трафик сайта идёт через иностранную сеть доставки. При отключении сайт будет "
        "недоступен, пока не поменяются DNS-записи. Также фиксировались замедления сайтов за "
        "иностранными CDN для пользователей из России.",
        "Перейдите на российский CDN или защиту от DDoS: DDoS-Guard, Qrator, Servicepipe, "
        "NGENIX, Yandex Cloud CDN.",
    ),
    Category.TLS: CategoryInfo(
        "SSL-сертификат",
        Severity.LOW,
        "Сертификат выпустил иностранный удостоверяющий центр. Он может отозвать сертификат "
        "или отказать в продлении: в 2022 году так поступали с рядом российских организаций.",
        "Настройте автоматический выпуск по ACME, чтобы быстро сменить УЦ. Для аудитории "
        "в России можно дополнительно выпустить сертификат НУЦ Минцифры.",
    ),
    Category.PAYMENTS: CategoryInfo(
        "Приём платежей",
        Severity.MEDIUM,
        "Иностранная платёжная система не принимает карты российских банков и может "
        "заблокировать выплаты." + _PD_NOTE,
        "Подключите ЮKassa, CloudPayments, Т-Кассу, Robokassa или оплату через СБП.",
        visitor_data=True,
    ),
    Category.AUTH: CategoryInfo(
        "Вход через внешний сервис",
        Severity.MEDIUM,
        "При блокировке сервиса пользователи не смогут войти в свои аккаунты." + _PD_NOTE,
        "Замените вход на VK ID, Яндекс ID, Сбер ID или собственную авторизацию.",
        visitor_data=True,
    ),
    Category.ANALYTICS: CategoryInfo(
        "Аналитика и пиксели",
        Severity.LOW,
        "Данные о посетителях собирает иностранный сервис." + _PD_NOTE,
        "Замените на Яндекс Метрику, Top.Mail.ru или Matomo на собственном сервере.",
        visitor_data=True,
    ),
    Category.ADS: CategoryInfo(
        "Реклама",
        Severity.LOW,
        "Рекламный скрипт иностранной сети." + _PD_NOTE,
        "Перейдите на Яндекс Директ и РСЯ или VK Рекламу.",
        visitor_data=True,
    ),
    Category.CAPTCHA: CategoryInfo(
        "Капча",
        Severity.LOW,
        "Если капча не загрузится, посетители не смогут отправить формы." + _PD_NOTE,
        "Замените на Yandex SmartCaptcha.",
        visitor_data=True,
    ),
    Category.CHAT: CategoryInfo(
        "Онлайн-чат и виджеты",
        Severity.LOW,
        "Переписка с клиентами и их контакты хранятся у иностранного сервиса." + _PD_NOTE,
        "Перейдите на Jivo, Битрикс24, Carrot quest или Talk-Me.",
        visitor_data=True,
    ),
    Category.FONTS: CategoryInfo(
        "Шрифты",
        Severity.LOW,
        "При недоступности сервиса сайт будет выглядеть сломанным." + _PD_NOTE,
        "Скачайте шрифты и раздавайте их с собственного сервера.",
        visitor_data=True,
    ),
    Category.JS_CDN: CategoryInfo(
        "Библиотеки с внешнего CDN",
        Severity.LOW,
        "Если CDN недоступен, перестанут работать меню, формы и кнопки. Чужой CDN — ещё и "
        "риск подмены кода, как случилось с polyfill.io в 2024 году." + _PD_NOTE,
        "Соберите библиотеки в бандл и раздавайте с собственного сервера.",
        visitor_data=True,
    ),
    Category.MAPS: CategoryInfo(
        "Карты",
        Severity.LOW,
        "Карта может перестать загружаться или потребовать оплату, недоступную из России."
        + _PD_NOTE,
        "Замените на Яндекс Карты или 2ГИС.",
        visitor_data=True,
    ),
    Category.VIDEO: CategoryInfo(
        "Встроенное видео",
        Severity.LOW,
        "Видео с иностранной платформы." + _PD_NOTE,
        "Перенесите видео на RUTUBE, VK Видео или Kinescope.",
        visitor_data=True,
    ),
    Category.SOCIAL: CategoryInfo(
        "Виджеты соцсетей",
        Severity.LOW,
        "Встроенный виджет иностранной соцсети." + _PD_NOTE,
        "Замените на виджеты VK, Telegram или Одноклассников.",
        visitor_data=True,
    ),
}


@dataclass(slots=True)
class Dependency:
    """One external service the site relies on."""

    category: Category
    service: str
    country: str | None
    evidence: str
    severity: Severity | None = None  # set for foreign dependencies only
    note: str = ""
    alternative: str = ""
    # Hosting only: where the server physically is (a geolocation database), which may
    # differ from ``country``, the network owner's; and the database with its date.
    located: str | None = None
    located_by: str = ""

    def __post_init__(self) -> None:
        self.evidence = clean_text(self.evidence)  # a script or page address of the site

    @property
    def foreign(self) -> bool | None:
        if not self.country:
            return None
        return self.country.upper() != "RU"

    @property
    def country_ru(self) -> str:
        return country_name(self.country)

    @property
    def located_ru(self) -> str:
        return country_name(self.located) if self.located else ""

    @property
    def country_text(self) -> str:
        """ "Россия" or, for a server whose place is known, "сеть: Россия, сервер: Германия"."""
        if not self.located or self.located == self.country:
            return self.country_ru
        return f"сеть: {self.country_ru}, сервер: {self.located_ru}"

    @property
    def place_disputed(self) -> bool:
        """A Russian network that the geolocation database places abroad. The free
        database errs on cloud addresses, which move between regions: "Yandex Cloud,
        сервер: Израиль" and "VK Cloud, сервер: Нидерланды" came out of a 1000-site run
        (2026-11-21). One weak source is not enough to say the data is stored abroad."""
        return bool(
            self.located
            and self.country
            and self.country.upper() == "RU"
            and self.located.upper() != "RU"
        )

    @property
    def place_unconfirmed(self) -> bool:
        """Only the geolocation database places the server abroad: the network's owner
        is unknown (Team Cymru did not answer), so nothing backs the database up."""
        return bool(self.located and not self.country and self.located.upper() != "RU")

    @property
    def stored_abroad(self) -> bool | None:
        """Is the server outside Russia: by its physical place when known, else by the
        network owner (152-ФЗ, ст. 18 ч. 5 is about where the data is)."""
        country = self.located or self.country
        return None if not country else country.upper() != "RU"

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "category_title": self.category.title,
            "service": self.service,
            "country": self.country,
            "foreign": self.foreign,
            "evidence": self.evidence,
            "severity": self.severity.label if self.severity is not None else None,
            "note": self.note,
            "located": self.located,
        }


@dataclass(slots=True)
class Finding:
    category: Category
    title: str
    severity: Severity
    description: str
    recommendation: str
    services: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.category.rule_id,
            "category": self.category.value,
            "title": self.title,
            "severity": self.severity.label,
            "description": self.description,
            "recommendation": self.recommendation,
            "services": self.services,
        }


# Penalty per finding; a category produces at most one finding.
PENALTIES = {Severity.INFO: 0, Severity.LOW: 4, Severity.MEDIUM: 10, Severity.HIGH: 20}
# A means "checked and clean": a grade resting on unseen parts goes no higher than B.
UNSEEN_CAP = 89
# The format of to_dict(), described by data/report.schema.json: the minor number grows
# with new fields, the major one when a field is removed or renamed.
# 1.1: plugin checks; 1.2: "history" (scan --since); 1.3: "overall_incomplete";
# 1.4: "evidence" of each check; 1.5: facts.page_unseen; 1.6: history uneven runs;
# 1.7: facts.dns_unanswered; 1.8: "plugins"; 1.9: "accepted" of each check;
# 1.10: "located" of each dependency; 1.11: fines for small and medium business and the
# notes of the fine model.
SCHEMA_VERSION = "1.11"

GRADE_THRESHOLDS = (("A", 90), ("B", 75), ("C", 60), ("D", 40))


def grade_for(score: int) -> str:
    for grade, threshold in GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"


@dataclass(slots=True)
class Report:
    target: str
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    dependencies: list[Dependency] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    checks: list[Check] = field(default_factory=list)
    # Images for the HTML report (the cutoff experiment's screenshots); not in JSON.
    media: dict[str, bytes] = field(default_factory=dict)
    # What changed since an earlier report of the site (scan --since).
    history: Changes | None = None
    # Third-party plugins that ran (name, source): their checks are not Suveren's.
    plugins: list[dict[str, str]] = field(default_factory=list)

    @property
    def check_groups(self) -> list[tuple[str, list[Check]]]:
        groups: dict[str, list[Check]] = {}
        for check in self.checks:
            groups.setdefault(check.group, []).append(check)
        return list(groups.items())

    @property
    def fines(self) -> FineEstimate:
        """Fines for what the checks found: the maximum risk, not legal advice."""
        return estimate(self.checks)

    @property
    def score(self) -> int:
        score = max(0, 100 - sum(PENALTIES[f.severity] for f in self.findings))
        # Scripts and widgets come from the page, DNS and hosting from the site's DNS:
        # without them they are unseen, not absent.
        return min(score, UNSEEN_CAP) if self.page_unseen or self.dns_unanswered else score

    @property
    def page_unseen(self) -> str | None:
        """Why the site's own page was not seen (nothing came back, a bot wall or an
        error page instead), or None when it was."""
        problem = self.facts.get("page_unseen")
        return str(problem) if problem else None

    @property
    def dns_unanswered(self) -> list[str]:
        """The site's DNS lookups that got no answer: "ns", "mx", "web"."""
        return [str(k) for k in self.facts.get("dns_unanswered") or ()]

    @property
    def grade(self) -> str:
        return grade_for(self.score)

    @property
    def duration(self) -> float:
        if self.finished_at is None:
            return 0.0
        return (self.finished_at - self.started_at).total_seconds()

    @property
    def countries(self) -> list[tuple[str, int]]:
        """Share of dependencies per country, in percent, largest first."""
        known = [d.country.upper() for d in self.dependencies if d.country]
        if not known:
            return []
        counts = Counter(known)
        total = len(known)
        return [(code, round(100 * n / total)) for code, n in counts.most_common()]

    @property
    def foreign_count(self) -> int:
        return sum(1 for d in self.dependencies if d.foreign)

    @property
    def domestic_count(self) -> int:
        return sum(1 for d in self.dependencies if d.foreign is False)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: f.severity, reverse=True)

    def to_dict(self) -> dict[str, Any]:
        from suveren.advice import incomplete, overall_score  # advice reads the report
        from suveren.migration import plan as migration_plan  # migration imports models

        return {
            "tool": "suveren",
            "schema_version": SCHEMA_VERSION,
            "tool_version": __version__,
            "target": self.target,
            "started_at": self.started_at.isoformat(),
            "finished_at": self.finished_at.isoformat() if self.finished_at else None,
            "score": self.score,
            "grade": self.grade,
            "overall_score": overall_score(self),
            "overall_grade": grade_for(overall_score(self)),
            "overall_incomplete": incomplete(self),
            "countries": dict(self.countries),
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "dependencies": [d.to_dict() for d in self.dependencies],
            "checks": [c.to_dict() for c in self.checks],
            "fines": self.fines.to_dict() if self.fines else None,
            "migration": [m.to_dict() for m in migration_plan(self.findings)],
            "facts": self.facts,
            "notes": self.notes,
            **({"history": self.history.to_dict()} if self.history else {}),
            **({"plugins": self.plugins} if self.plugins else {}),
        }
