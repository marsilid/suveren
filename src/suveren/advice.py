"""The to-do list: findings and failed checks merged and ranked by urgency."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

from suveren.catalog import BY_ID
from suveren.checks import Check, Status
from suveren.collect import DNS_SECTIONS
from suveren.models import UNSEEN_CAP, Report, Severity, grade_for


def first_sentence(text: str) -> str:
    """Up to the first full stop that is followed by a capital letter (or the end), so
    abbreviations like «ст. 18.1 ч. 2» don't cut the sentence short."""
    match = re.match(r"(.+?[.!?])(?=\s+[А-ЯЁA-Z]|\s*$)", text, re.DOTALL)
    return match.group(1) if match else text


@dataclass(slots=True)
class Action:
    weight: int
    severity: Severity
    action: str
    reason: str
    anchor: str = ""  # the report section the reason links to


def priorities(report: Report) -> list[Action]:
    """Most urgent first: high findings and failed checks, then the rest."""
    # (action, topic, is a scenario): one action per topic, a concrete check before the
    # scenario that cites it.
    ranked: list[tuple[Action, str, bool]] = [
        (
            Action(
                f.severity * 10 + 1,
                f.severity,
                first_sentence(f.recommendation),
                f.title,
                f"risk-{f.category.value}",
            ),
            f"dep:{f.category.value}",
            False,
        )
        for f in report.findings
    ]
    status = {c.id: c.status for c in report.checks}
    for c in report.checks:
        # An accepted problem (.suveren-ignore) is a decision taken: no action, no points.
        if c.status in (Status.FAIL, Status.WARN) and not c.accepted:
            severity = Severity.HIGH if c.status is Status.FAIL else Severity.MEDIUM
            if (
                c.id in SECOND_ORDER
                or (c.id in LOW_WHEN_WARN and c.status is Status.WARN)
                or _spf_behind_reject(c, status)
            ):
                severity = Severity.LOW
            recommendation = c.recommendation or f"Сверьте результат проверки «{c.title}»."
            action = Action(severity * 10, severity, first_sentence(recommendation), c.title, c.id)
            topic = TOPICS.get(c.id) or (c.id[:-1] if c.id.startswith("SUV-MAIL-") else "")
            ranked.append((action, topic or action.action, c.id.startswith("SUV-ATK-")))
    # Several checks say the same thing in different words (the mail verdict, SPF, DMARC
    # and the phishing scenario all mean "fix the mail records"): keep the most urgent.
    unique: dict[str, Action] = {}
    for action, topic, _ in sorted(ranked, key=lambda r: (-r[0].weight, r[2])):
        unique.setdefault(topic, action)
    return list(unique.values())


# Warnings the checks themselves call second-order ("редкая атака"): low urgency.
SECOND_ORDER = frozenset({"SUV-MAIL-005"})
# Their warnings are advice of a standard ("SHOULD"), not a weakness anyone uses today:
# a 1024-bit DKIM key, a zone signed with an old algorithm, no Permissions-Policy.
# Their failures stay urgent.
LOW_WHEN_WARN = frozenset({"SUV-MAIL-006", "SUV-WEB-013", "SUV-WEB-017"})


def _spf_behind_reject(check: Check, status: dict[str, Status]) -> bool:
    """An SPF warning when DMARC already rejects forged mail (SUV-MAIL-001 is OK): what is
    left is deliverability of the real mail, which DKIM also covers, not forgery. A broken
    SPF (FAIL) stays urgent: under p=reject real mail without DKIM is then rejected."""
    return (
        check.id == "SUV-MAIL-002"
        and check.status is Status.WARN
        and status.get("SUV-MAIL-001") is Status.OK
    )


# Checks that give the same advice as another one, by topic.
TOPICS = {
    "SUV-ATK-001": "SUV-MAIL-00",
    "SUV-ATK-002": "scripts",
    # Encrypted inbound mail is its own topic, not "fix the mail records" (SPF, DMARC).
    "SUV-MAIL-005": "mta-sts",
    # A new key under a new selector, not "fix the mail records".
    "SUV-MAIL-006": "dkim-key",
    "SUV-WEB-001": "scripts",
    "SUV-WEB-002": "scripts",
    "SUV-WEB-003": "scripts",
    "SUV-ATK-003": "takeover",
    "SUV-SUB-002": "takeover",
    "SUV-ATK-004": "hsts",
    "SUV-WEB-005": "hsts",
    "SUV-ATK-005": "secrets",
    "SUV-WEB-009": "secrets",
    "SUV-ATK-006": "dep:dns",
    "SUV-CUT-001": "dep:dns",
    # The data-flow map is the evidence for cross-border transfer: one problem.
    "SUV-PD-006": "xborder",
    "SUV-PD-010": "xborder",
}


# The overall grade: every distinct problem costs points once, however many checks
# report it (the mail verdict, SPF and DMARC are one problem).
OVERALL_PENALTY = {Severity.HIGH: 10, Severity.MEDIUM: 3, Severity.LOW: 1, Severity.INFO: 0}


# A means "checked and clean". A coverage gap is not a detection, but it does not
# support a full grade either.
UNCHECKED_CAP = UNSEEN_CAP  # the top of B


def overall_score(report: Report) -> int:
    """All sections together: laws, security, mail, blocks and foreign dependencies."""
    score = max(0, 100 - sum(OVERALL_PENALTY[a.severity] for a in priorities(report)))
    return min(score, UNCHECKED_CAP) if incomplete(report) else score


def overall_grade(report: Report) -> str:
    return grade_for(overall_score(report))


def grade_label(report: Report) -> str:
    """The overall grade as a person sees it: "B?" when it is incomplete. sberbank.ru's
    bot wall hid 10 of 25 checks and the report said a plain "B 89", which read as a real
    grade. The data (JSON, CSV, --fail-under, diff) keeps the bare letter."""
    grade = overall_grade(report)
    return f"{grade}?" if incomplete(report) else grade


# Section words for what the overall grade covered, by the start of the group name.
SCOPE = (
    ("Персональные", "законы"),
    ("Другие требования", "законы"),
    ("Блокировки", "блокировки"),
    ("Защита почты", "почта"),
    ("Безопасность", "безопасность"),
    ("Поддомены", "поддомены"),
    ("Отключение", "отключение"),
    ("Сценарии", "сценарии"),
    ("Свой сайт", "свой сайт"),
    ("Проверки из плагинов", "плагины"),
)


def overall_scope(report: Report) -> str:
    """What the overall grade rests on: only sections that ran (--quick runs none)."""
    # A section counts only if something in it was actually checked: a section whose
    # page did not load holds a single "не проверено" line (gosuslugi.ru, PD-000).
    checked = [c for c in report.checks if c.status is not Status.UNKNOWN]
    ran = [word for prefix, word in SCOPE if any(c.group.startswith(prefix) for c in checked)]
    reasons = incomplete(report)
    note = f"; оценка неполная, не выше B: {'; '.join(reasons)}" if reasons else ""
    if not ran:
        if reasons:
            return "учтены доступные данные о зависимостях" + note
        return "проверены только иностранные зависимости" + note
    return "проверено: " + ", ".join(dict.fromkeys([*ran, "зависимости"])) + note


# What could not run, by the ID that stands for it. Often only the page-based part of a
# section (TLS runs when the headers do not), so the names are narrower than SCOPE's. Its
# problems are missing, so the grade goes up: economy.gov.ru timed out and rose from B 77
# to B 89 in the nightly run of 2026-10-23, amocrm.ru lost its mail checks to a SERVFAIL.
PAGE_SECTION = "скрипты и виджеты на странице"
MISSED_SECTION = {
    "SUV-PD-000": "152-ФЗ на страницах сайта",
    "SUV-WEB-000": "заголовки безопасности",
    "SUV-MAIL-001": "почта",
    "SUV-BLK-000": "реестр блокировок",
    "SUV-SUB-000": "поддомены",
}


def missed_sections(report: Report) -> list[str]:
    """Sections that did not run at all: a grade without them is not comparable with
    one that had them, whichever way it moved."""
    missed = [
        MISSED_SECTION[c.id]
        for c in report.checks
        if c.id in MISSED_SECTION and c.status is Status.UNKNOWN
    ]
    # The page and the site's DNS feed the dependency scan in every profile, --quick too.
    dns = [DNS_SECTIONS[k] for k in report.dns_unanswered if k in DNS_SECTIONS]
    if report.browser_incomplete:
        missed.append("запрошенный сбор в Chromium")
    return ([PAGE_SECTION] if report.page_unseen else []) + dns + missed


def incomplete(report: Report) -> list[str]:
    """Why the overall grade is incomplete (empty when it is not)."""
    gap = unchecked(report)
    reasons = [f"не проверены: {', '.join(missed)}"] if (missed := missed_sections(report)) else []
    if report.unreadable_inner_pages:
        reasons.append(f"не удалось прочитать внутренние страницы: {report.unreadable_inner_pages}")
    if report.unknown_jurisdictions:
        reasons.append(
            f"зависимости без подтверждённой страны владельца: {report.unknown_jurisdictions}"
        )
    return reasons + ([f"не удалось проверить {gap[0]} из {gap[1]}"] if gap else [])


def unchecked(report: Report) -> tuple[int, int] | None:
    """Unresolved checks versus reported checks, not inferred rows from a module failure."""
    checks = [
        c for c in report.checks
        if not ((spec := BY_ID.get(c.id)) is not None and spec.diagnostic)
    ]  # fmt: skip
    n = sum(c.status is Status.UNKNOWN for c in checks)
    return (n, len(checks)) if n else None


def checks_verdict(statuses: Iterable[Status]) -> Status:
    """A headline is clean only when at least one check ran and all were conclusive."""
    seen = set(statuses)
    return next(
        (s for s in (Status.FAIL, Status.WARN, Status.UNKNOWN, Status.OK) if s in seen),
        Status.UNKNOWN,
    )
