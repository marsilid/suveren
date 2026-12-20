"""Owner-facing tasks derived from exported observations; never used to score a scan."""

from __future__ import annotations

from dataclasses import dataclass

from suveren.advice import TOPICS, first_sentence
from suveren.checks import Check, Status
from suveren.models import Report

MAIL_AUTH = {
    "SUV-MAIL-001": "Сводка по почте",
    "SUV-MAIL-002": "SPF",
    "SUV-MAIL-003": "DMARC",
}
_HEADERS = {"SUV-WEB-004", "SUV-WEB-006", "SUV-WEB-017"}
_POLICY = {"SUV-PD-001", "SUV-PD-002", "SUV-PD-011"}
_RANK = {Status.FAIL: 0, Status.WARN: 1, Status.UNKNOWN: 2}

_OFFER = {
    "fix": "Исправить",
    "manual": "Проверить вручную",
    "migration": "Варианты миграции",
}


@dataclass(frozen=True, slots=True)
class ActionLink:
    label: str
    anchor: str


@dataclass(frozen=True, slots=True)
class OwnerAction:
    title: str
    detail: str
    owner: str
    links: tuple[ActionLink, ...]
    priority: int
    anchor: str = ""


@dataclass(frozen=True, slots=True)
class ActionGroup:
    key: str
    label: str
    items: tuple[OwnerAction, ...]


def _topic(c: Check) -> str:
    if c.id in MAIL_AUTH or c.id == "SUV-ATK-001":
        return "mail-policy"
    if c.status is Status.UNKNOWN:
        # A missing answer is never a confirmed repair, even if a related check failed.
        return "policy-review" if c.id in _POLICY else f"manual:{c.id or (c.group, c.title)}"
    if c.id in _HEADERS:
        return "headers"
    return TOPICS.get(c.id) or c.id or str((c.group, c.title))


def _assignment(topic: str, c: Check) -> tuple[str, str, str, str]:
    if topic == "mail-policy":
        return (
            "manual",
            "Согласовать защиту почты с владельцем DNS",
            "Уточните, кто меняет записи домена и какие сервисы отправляют от него письма. "
            "Если DNS ваш, сверьте SPF и DMARC с почтовым администратором. "
            "Если DNS ведёт платформа, передайте ей результаты. Отсутствие входящей "
            "почты само по себе не означает, что исходящей тоже нет.",
            "Владелец DNS и администратор почты",
        )
    if topic == "headers":
        return (
            "fix",
            "Настроить защитные заголовки сайта",
            (
                "Проверьте CSP в режиме отчётов перед включением ограничений. "
                if c.id == "SUV-WEB-004"
                else ""
            )
            + "Уточните, где задаются HTTP-заголовки: на сервере, в CDN или на платформе. "
            "Согласуйте изменения с тем, кто управляет этой настройкой.",
            "Студия или хостинг-провайдер",
        )
    if topic == "xborder":
        return (
            "manual",
            "Уточнить, какие данные получают сторонние сервисы",
            "Сопоставьте запросы с назначением каждого сервиса и фактически "
            "отправляемыми данными. Один адрес запроса не показывает, передавались ли cookies.",
            "Студия и ответственный за персональные данные",
        )
    if topic == "dep:dns":
        return (
            "manual",
            "Проверить резерв для домена и инфраструктуры",
            "Уточните у владельца инфраструктуры, есть ли независимый резерв. "
            "Наличие внешнего провайдера само по себе не доказывает, что сайт перестанет работать.",
            "Владелец инфраструктуры и провайдер",
        )
    if topic == "SUV-CUT-002":
        return (
            "manual",
            "Сравнить страницу с внешними сервисами и без них",
            "Сопоставьте снимки или наблюдения браузера. Проверьте, влияет ли изменение "
            "на нужную посетителю функцию; только затем решайте, нужна ли замена сервиса.",
            "Студия",
        )
    if topic == "SUV-BLK-002":
        return (
            "manual",
            "Сверить IP-адреса с хостингом",
            "Уточните у провайдера, обслуживает ли сайт указанный адрес. "
            "Запись об общем IP не подтверждает блокировку самого домена.",
            "Хостинг-провайдер",
        )
    if topic == "policy-review":
        return (
            "manual",
            "Проверить текст политики и сопоставить его с сайтом",
            "Найдите полный опубликованный документ, затем сверьте его содержание "
            "с формами и сервисами сайта. Отсутствие результата не доказывает нарушение.",
            "Владелец сайта и ответственный за персональные данные",
        )
    if c.id in {"SUV-PD-003", "SUV-PD-004", "SUV-PD-005", "SUV-PD-008", "SUV-PD-012", "SUV-PD-013"}:
        owner = "Студия и владелец сайта"
    elif c.id.startswith(("SUV-PD-", "SUV-LAW-")):
        owner = "Владелец сайта и ответственный за документы"
    elif c.id.startswith("SUV-MAIL-"):
        owner = "Администратор почты"
    elif c.id.startswith("SUV-SUB-") or c.id in {"SUV-WEB-012", "SUV-WEB-013"}:
        owner = "Владелец DNS"
    else:
        owner = "Владелец сайта и студия"

    manual = c.status is Status.UNKNOWN or (
        c.status is Status.WARN and c.id.startswith(("SUV-PD-", "SUV-LAW-", "SUV-BLK-"))
    )
    detail = first_sentence(c.recommendation) if c.recommendation else ""
    if not detail:
        detail = (
            "Откройте результат ниже и проверьте то, что не удалось установить автоматически."
            if c.status is Status.UNKNOWN
            else "Сверьте наблюдение в отчёте с настройками сайта и согласуйте следующий шаг."
        )
    return "manual" if manual else "fix", c.title, detail, owner


def owner_action_groups(report: Report, group_anchors: dict[str, str]) -> tuple[ActionGroup, ...]:
    """Group team handoffs, preserving each underlying result and its technical anchor."""
    buckets: dict[str, list[Check]] = {}
    applicable = [c for c in report.checks if not c.accepted and c.status is not Status.OK]
    # Stable: severe first; cite the underlying check before a scenario based on it.
    for c in sorted(applicable, key=lambda x: (_RANK[x.status], x.id.startswith("SUV-ATK-"))):
        buckets.setdefault(_topic(c), []).append(c)

    by_kind: dict[str, list[OwnerAction]] = {k: [] for k in _OFFER}
    for topic, checks in buckets.items():
        kind, title, detail, owner = _assignment(topic, checks[0])
        links = tuple(
            dict.fromkeys(
                ActionLink(MAIL_AUTH.get(c.id, c.title), c.id or group_anchors[c.group].lstrip("#"))
                for c in checks
            )
        )
        anchor = "task-mail-policy" if topic == "mail-policy" else ""
        by_kind[kind].append(
            OwnerAction(title, detail, owner, links, _RANK[checks[0].status], anchor)
        )

    # Choice, rather than a mandatory fix: hosted sites may not control these services.
    choices = tuple(
        dict.fromkeys(
            ActionLink(f.category.title, f"risk-{f.category.value}")
            for f in report.sorted_findings()
        )
    )
    if choices:
        by_kind["migration"].append(
            OwnerAction(
                "Решить, нужен ли перенос сервисов",
                "Сравните зависимость от провайдера с допустимым простоем и затратами. "
                "Если перенос нужен, выберите вариант и согласуйте его с владельцем сервиса.",
                "Владелец сайта и студия",
                choices,
                3,  # optional, after observed failures, warnings and evidence gaps
            )
        )
    return tuple(ActionGroup(k, _OFFER[k], tuple(v)) for k, v in by_kind.items() if v)
