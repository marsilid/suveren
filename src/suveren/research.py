"""`suveren research`: many sites, then only the totals (for a study or an article).

Each site is scanned once (the standard, passive checks) and its raw JSON report kept in
<out>/raw/; a run that broke off goes on from where it stopped, skipping the sites whose
report is already there. Then the totals: for every finding, the share of sites that
have it, overall and by the type of site when the list gives one. Output: summary.csv
and summary.html with bar charts drawn in inline SVG (no outside scripts).

Only aggregates: the HTML names no site unless --show-domains, which is for the one who
ran it, not for publishing (a list of sites with a weakness is a list of targets).

The list: one site a line, optionally a type after a comma, a semicolon or a tab:

    shop.ru, магазин
    clinic.ru; медицина
"""

from __future__ import annotations

import asyncio
import csv
import html
import io
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from suveren.catalog import CATALOG
from suveren.errors import SuverenError, describe
from suveren.history import load_report
from suveren.models import Category, Report
from suveren.utils import list_value, parse_target

PROBLEM = {"warn", "fail"}
# Some catalog titles are patterns for the per-site title ("...от имени @.+").
TITLES = {s.id: s.title.replace("@.+", "домена") for s in CATALOG}
# Checks that a report carries only when they find something: their absence means
# "looked, nothing found", so the share is over the sites where they were looked
# for, not over the few that have them (that read "100% of sites"). Attack scenarios
# are worked out for every site; the rest need the pages, and SUV-WEB-002 is there
# whenever the pages were read.
ONLY_WHEN_FOUND = ("SUV-ATK-", "SUV-LAW-003", "SUV-LAW-004", "SUV-WEB-003", "SUV-WEB-016")
PAGES_READ = "SUV-WEB-002"
_DEP_BY_ID = {category.rule_id: category for category in Category}
ScanFn = Callable[[str], Awaitable[Report]]


@dataclass(slots=True)
class Site:
    domain: str
    label: str = ""


def read_sites(text: str) -> tuple[list[Site], list[str]]:
    """Sites and their types; lines that are not a site come back as skipped."""
    sites, skipped, seen = [], [], set()
    for number, raw in enumerate(text.splitlines(), 1):
        line = list_value(raw)
        if not line:
            continue
        parts = [p.strip() for p in re.split(r"[,;\t]", line, maxsplit=1)]
        try:
            domain = parse_target(parts[0], domain_only=True).host
        except SuverenError as exc:
            skipped.append(f"строка {number}: {exc}")
            continue
        if domain not in seen:
            seen.add(domain)
            sites.append(Site(domain, parts[1] if len(parts) > 1 else ""))
    return sites, skipped


def _raw_path(out: Path, domain: str) -> Path:
    return out / "raw" / f"{domain}.json"


def _done(out: Path, domain: str) -> bool:
    try:
        data = load_report(_raw_path(out, domain))
    except SuverenError:
        return False
    return data["target"] == domain and data.get("requested_page") == {
        "scheme": "auto",
        "path": "/",
    }


async def run_research(
    sites: list[Site], out: Path, scan: ScanFn, *, jobs: int = 4
) -> tuple[int, int, list[tuple[str, str]]]:
    """(scanned now, already there, failures as (domain, why)). Resumable."""
    (out / "raw").mkdir(parents=True, exist_ok=True)
    todo = [s for s in sites if not _done(out, s.domain)]
    semaphore = asyncio.Semaphore(jobs)
    failures: list[tuple[str, str]] = []

    async def one(site: Site) -> bool:
        async with semaphore:
            try:
                report = await scan(site.domain)
            except Exception as exc:  # one site's unexpected failure must not stop the run
                failures.append((site.domain, describe(exc)))
                return False
            path = _raw_path(out, site.domain)
            tmp = path.with_suffix(".part")
            if report.requested_path is None:
                # The research scanner is called with this domain only.
                report.requested_path = "/"
            data = report.to_dict()
            tmp.write_text(json.dumps(data, ensure_ascii=False, default=str), "utf-8")
            tmp.replace(path)  # a half-written report never counts as done
            return True

    done = await asyncio.gather(*(one(s) for s in todo))
    return sum(done), len(sites) - len(todo), failures


# --- Totals ---------------------------------------------------------------------------


@dataclass(slots=True)
class Row:
    key: str  # check ID or SUV-DEP-...
    title: str
    sites: list[str] = field(default_factory=list)  # with the finding
    checked: int = 0  # sites where it could be seen at all
    unchecked: int = 0
    by_label: dict[str, tuple[int, int]] = field(default_factory=dict)  # label -> (with, of)

    @property
    def share(self) -> float:
        return len(self.sites) / self.checked if self.checked else 0.0


def _findings(report: dict[str, Any]) -> tuple[dict[str, str], set[str]]:
    """(key -> title of what the site has, keys that could be seen on it)."""
    has: dict[str, str] = {}
    seen: set[str] = set()
    for c in report.get("checks", []):
        cid = c.get("id") or ""
        if not cid or c.get("status") == "unknown":
            continue  # "not checked" says nothing either way
        seen.add(cid)
        if c.get("status") in PROBLEM:
            has[cid] = c.get("title", cid)
    for f in report.get("findings", []):
        fid = f.get("id") or ""
        if fid:
            # "SSL-сертификат: GlobalSign (Бельгия)" -> the category: the row counts
            # every foreign provider of it, not the one the first site happens to use.
            category = str(f.get("title", fid)).split(":", 1)[0]
            has[fid] = "Иностранная зависимость: " + category
    return has, seen


def _dependency_checked(report: dict[str, Any], category: Category) -> bool:
    facts = report.get("facts")
    if not isinstance(facts, dict):
        return False
    deps = [d for d in report.get("dependencies", ()) if d.get("category") == category.value]
    if any(not d.get("country") for d in deps):
        return False
    dns_layer = {
        Category.DNS: "ns",
        Category.MAIL: "mx",
        Category.CDN: "web",
        Category.HOSTING: "web",
    }.get(category)
    if dns_layer:
        if not isinstance(facts.get(dns_layer), list):
            return False
        if dns_layer in (facts.get("dns_unanswered") or ()):
            return False
        # A CDN or an unknown network may hide the origin.
        return category is not Category.HOSTING or bool(deps)
    if category in (Category.ZONE, Category.REGISTRAR, Category.TLS):
        return bool(deps)
    if not facts.get("final_url") or facts.get("page_problem") or facts.get("page_unseen"):
        return False
    if facts.get("page_status") not in range(200, 300):
        return False
    coverage = facts.get("inner_page_coverage")
    if isinstance(coverage, dict) and coverage.get("attempted") != coverage.get("readable"):
        return False
    scope = facts.get("scan_scope")
    return not (isinstance(scope, dict) and scope.get("browser") and not facts.get("rendered"))


def _looked_at(
    key: str,
    per_site: dict[str, tuple[dict[str, str], set[str]]],
    reports: dict[str, dict[str, Any]],
) -> list[str]:
    """The sites where ``key`` could have been found."""
    if category := _DEP_BY_ID.get(key):
        return [
            d
            for d, (has, _) in per_site.items()
            if key in has or _dependency_checked(reports[d], category)
        ]
    if key.startswith("SUV-ATK-"):
        return list(per_site)  # looked for on every site
    if key.startswith(ONLY_WHEN_FOUND):
        return [d for d, (has, seen) in per_site.items() if PAGES_READ in seen or key in has]
    return [d for d, (_, seen) in per_site.items() if key in seen]


def aggregate(reports: dict[str, dict[str, Any]], labels: dict[str, str]) -> list[Row]:
    rows: dict[str, Row] = {}
    total_by_label: dict[str, int] = {}
    per_site = {d: _findings(r) for d, r in reports.items()}
    for domain in reports:
        label = labels.get(domain, "")
        if label:
            total_by_label[label] = total_by_label.get(label, 0) + 1
    for domain, (has, seen) in per_site.items():
        for key, title in has.items():
            rows.setdefault(key, Row(key, title)).sites.append(domain)
        for key in seen:
            rows.setdefault(key, Row(key, key))
    for row in rows.values():
        if row.title == row.key:
            row.title = TITLES.get(row.key, row.key)
        looked_at = _looked_at(row.key, per_site, reports)
        row.checked = len(looked_at)
        row.unchecked = len(reports) - row.checked
        for label in total_by_label:
            looked = [d for d in looked_at if labels.get(d) == label]
            row.by_label[label] = (sum(1 for d in looked if d in row.sites), len(looked))
    found = [r for r in rows.values() if r.sites]
    return sorted(found, key=lambda r: (-r.share, r.key))


def summary_csv(rows: list[Row], labels: list[str]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        ["Находка", "Название", "Сайтов с находкой", "Проверено сайтов", "Доля, %", "Не проверено"]
        + [f"{label}, %" for label in labels]
    )
    for r in rows:
        writer.writerow(
            [r.key, r.title, len(r.sites), r.checked, f"{100 * r.share:.1f}", r.unchecked]
            + [
                f"{100 * w / of:.1f}" if of else ""
                for w, of in (r.by_label.get(lb, (0, 0)) for lb in labels)
            ]
        )
    return out.getvalue()


def _bar(share: float, width: int = 260) -> str:
    filled = round(share * width)
    return (
        f'<svg width="{width}" height="14" role="img" aria-label="{100 * share:.0f}%">'
        f'<rect width="{width}" height="14" rx="3" fill="#e1e4e8"/>'
        f'<rect width="{filled}" height="14" rx="3" fill="#2b8a8a"/></svg>'
    )


def summary_html(rows: list[Row], total: int, labels: list[str], *, show_domains: bool) -> str:
    esc = html.escape
    lines = [
        '<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'\">",
        "<title>Suveren — сводка исследования</title><style>"
        "body{font:15px/1.5 -apple-system,'Segoe UI',Roboto,Arial,sans-serif;max-width:1000px;"
        "margin:0 auto;padding:24px 16px;color:#1c2024}table{border-collapse:collapse;width:100%}"
        "td,th{padding:6px 8px;border-bottom:1px solid #e1e4e8;text-align:left;vertical-align:top}"
        "th{font-weight:600}.n{text-align:right;white-space:nowrap}small{color:#5f6873}</style>",
        "</head><body>",
        "<h1>Сводка исследования</h1>",
        f"<p>Сайтов в выборке: <b>{total}</b>. Доля считается от сайтов, где находку можно было "
        "увидеть («не проверено» не входит).</p>",
    ]
    if not show_domains:
        lines.append("<p><small>Названия сайтов скрыты: показываются только доли.</small></p>")
    head = "<tr><th>Находка</th><th class=n>Сайтов</th><th>Доля</th>"
    head += "".join(f"<th class=n>{esc(lb)}</th>" for lb in labels)
    if show_domains:
        head += "<th>Сайты</th>"
    lines += ["<table>", head + "</tr>"]
    for r in rows:
        cells = (
            f"<td>{esc(r.title)}<br><small>{esc(r.key)}</small></td>"
            f"<td class=n>{len(r.sites)} из {r.checked}"
            f"{f'<br><small>не проверено: {r.unchecked}</small>' if r.unchecked else ''}</td>"
            f"<td>{_bar(r.share)} {100 * r.share:.0f}%</td>"
        )
        for lb in labels:
            w, of = r.by_label.get(lb, (0, 0))
            cells += f"<td class=n>{f'{100 * w / of:.0f}%' if of else '—'}</td>"
        if show_domains:
            cells += f"<td><small>{esc(', '.join(sorted(r.sites)))}</small></td>"
        lines.append(f"<tr>{cells}</tr>")
    lines += ["</table>", "<p><small>Suveren research</small></p></body></html>"]
    return "\n".join(lines)


def load_raw(out: Path) -> dict[str, dict[str, Any]]:
    reports = {}
    for path in sorted((out / "raw").glob("*.json")):
        try:
            data = load_report(path)
        except SuverenError:
            continue
        if data.get("target") == path.stem and data.get("requested_page") == {
            "scheme": "auto",
            "path": "/",
        }:
            reports[path.stem] = data
    return reports


def write_summary(out: Path, sites: list[Site], *, show_domains: bool) -> tuple[Path, Path, int]:
    labels = {s.domain: s.label for s in sites if s.label}
    wanted = {s.domain for s in sites}
    reports = {d: r for d, r in load_raw(out).items() if d in wanted}
    if not reports:
        raise SuverenError("Нет проверенных сайтов: сводка не сформирована.")
    rows = aggregate(reports, labels)
    label_names = sorted(set(labels.values()))
    csv_path, html_path = out / "summary.csv", out / "summary.html"
    csv_path.write_text(summary_csv(rows, label_names), "utf-8-sig")  # Excel reads it right
    html_path.write_text(
        summary_html(rows, len(reports), label_names, show_domains=show_domains), "utf-8"
    )
    return csv_path, html_path, len(reports)
