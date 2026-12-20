"""Observed page coverage and dependency denominators for both HTML audiences."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from suveren.advice import missed_sections, unchecked
from suveren.checks import Status
from suveren.models import Report, Severity
from suveren.privacy import redact_reference, redact_text
from suveren.utils import country_name, split_url


@dataclass(frozen=True, slots=True)
class ReportOverview:
    requested_path: str | None
    requested_scheme: str | None
    opened_url: str | None
    redirected: bool
    page_count: int | None
    start_page_problem: str | None
    inner_pages: tuple[int, int] | None
    inner_skips: list[tuple[str, int]]
    domain: str | None
    rendered: bool | None
    gap: tuple[int, int] | None
    missed: list[str]
    countries: list[tuple[str, int]]
    known: int
    unidentified: int
    accepted_risks: int


_INNER_SKIP_LABELS = {
    "external": "переходы на другие сайты",
    "truncated": "неполные ответы",
    "unreadable": "непрочитанные страницы",
    "duplicate": "повторные ответы",
}


def report_overview(report: Report) -> ReportOverview:
    facts = report.facts
    requested = redact_reference(report.requested_path) if report.requested_path else None
    if requested and (not requested.startswith("/") or requested.startswith("//")):
        requested = None
    scheme = report.requested_scheme if report.requested_scheme in ("http", "https") else None
    raw_final = facts.get("final_url")
    final_url = redact_reference(raw_final) if isinstance(raw_final, str) else None
    parts = split_url(final_url) if final_url else None
    if not parts or parts.scheme not in ("http", "https") or not parts.hostname:
        parts, final_url = None, None
    redirected = bool(
        parts
        and requested
        and (
            parts.hostname != report.target.lower()
            or (parts.path or "/") != requested
            or (scheme is not None and parts.scheme != scheme)
        )
    )
    # scan_scope.pages is a requested limit, not a count. Extra pages in collected
    # facts have already passed the usability check. Missing facts are not a zero.
    extra = facts.get("extra_pages")
    count = None
    start_problem = report.page_unseen or facts.get("page_problem")
    if isinstance(extra, list) and "page_problem" in facts:
        count = len(extra) + int(not start_problem)
    inner = facts.get("inner_page_coverage")
    inner_pages = None
    inner_skips = []
    if isinstance(inner, dict):
        attempted, readable = inner.get("attempted"), inner.get("readable")
        if (
            type(attempted) is int
            and type(readable) is int
            and attempted > 0
            and 0 <= readable <= attempted
        ):
            inner_pages = readable, attempted
            skips = inner.get("skipped")
            if isinstance(skips, dict):
                inner_skips = [
                    (label, n)
                    for key, label in _INNER_SKIP_LABELS.items()
                    if type(n := skips.get(key)) is int and 0 < n <= attempted - readable
                ]
    counts = Counter(d.country.upper() for d in report.dependencies if d.country)
    known = counts.total()
    rendered = facts.get("rendered")
    domain = facts.get("domain")
    return ReportOverview(
        requested_path=requested,
        requested_scheme=scheme,
        opened_url=final_url,
        redirected=redirected,
        page_count=count,
        start_page_problem=redact_text(start_problem) if isinstance(start_problem, str) else None,
        inner_pages=inner_pages,
        inner_skips=inner_skips,
        domain=domain if isinstance(domain, str) else None,
        rendered=rendered if isinstance(rendered, bool) else None,
        gap=unchecked(report),
        missed=missed_sections(report),
        countries=[(country_name(code), n) for code, n in counts.most_common()],
        known=known,
        unidentified=len(report.dependencies) - known,
        accepted_risks=sum(
            bool(c.accepted) and c.status in (Status.WARN, Status.FAIL) for c in report.checks
        ),
    )


def batch_top_risks(report: Report, limit: int = 3) -> list[str]:
    """The same short, public shortlist for the studio's HTML and machine exports."""
    ranked: list[tuple[int, str]] = []
    for c in report.checks:
        if c.status in (Status.FAIL, Status.WARN):
            # Highlight open failures first; a documented exception is still a risk.
            rank = (0 if c.status is Status.FAIL else 2) + (4 if c.accepted else 0)
            accepted = " (риск принят)" if c.accepted else ""
            ranked.append((rank, f"{c.status.ru}: {redact_text(c.title)}{accepted}"))
    for f in report.sorted_findings():
        ranked.append((1 if f.severity is Severity.HIGH else 3, redact_text(f.title)))
    return list(dict.fromkeys(title for _, title in sorted(ranked, key=lambda x: x[0])))[:limit]


def cutoff_verdict(report: Report) -> tuple[str, str] | None:
    """The browser comparison can show differences, not prove a function is broken."""
    whole = next((c for c in report.checks if c.id == "SUV-CUT-001"), None)
    if whole is not None and whole.status is Status.FAIL:
        return "риск недоступности", "fail"
    cut = next((c for c in report.checks if c.id == "SUV-CUT-002"), None)
    if cut is None:
        return None
    return {
        Status.FAIL: ("высокий риск", "fail"),
        Status.WARN: ("есть отличия", "warn"),
        Status.OK: ("сбоев не выявлено", "ok"),
        Status.UNKNOWN: ("не проверено", "muted"),
    }[cut.status]
