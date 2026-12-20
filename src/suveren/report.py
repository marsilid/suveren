"""HTML and JSON report writers."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape
from markupsafe import Markup, escape

from suveren import __version__
from suveren.advice import (
    checks_verdict,
    grade_label,
    missed_sections,
    overall_grade,
    overall_scope,
    overall_score,
    unchecked,
)
from suveren.brand import Brand
from suveren.checks import GROUP_152, GROUP_BLOCK, Status
from suveren.company import CompanyReport
from suveren.fines import DISCLAIMER, MODEL_NOTES, assessed, rub, span
from suveren.migration import plan as migration_plan
from suveren.models import Category, Report
from suveren.privacy import redact_check, redact_data, redact_reference, redact_text
from suveren.report_actions import MAIL_AUTH, owner_action_groups
from suveren.report_evidence import check_rows, hidden_source_path, network_evidence, source_label
from suveren.report_overview import batch_top_risks, cutoff_verdict, report_overview
from suveren.sanctions import SOURCE_TITLES
from suveren.utils import plural, split_url, url_host

# A web address in check texts: a host with a dot, no brackets or quotes, so a link
# written in parentheses keeps its closing bracket out ("…(см. https://x.ru/doc/).").
_URL = re.compile(r"https?://[\w-]+(?:\.[\w-]+)+[^\s<>()\"']*")


# Report sections that check texts refer to by name.
_SECTIONS = {"«Иностранные зависимости»": "#risks"}


def _sections(text: str) -> Markup:
    out = escape(text)
    for name, href in _SECTIONS.items():
        out = Markup(out.replace(name, Markup('<a href="{}">{}</a>').format(href, name)))
    return out


def web_url(url: str | None) -> str | None:
    """The address if it is http(s), else None. A check's link can come from the
    scanned page (the policy link): a "javascript:" href there would run in the
    reader's browser on click, and escaping does not stop that."""
    if not url:
        return None
    parts = split_url(url.strip())
    if parts is not None and parts.hostname and parts.scheme in ("http", "https"):
        return redact_reference(url)
    return None


def linkify(text: str | None) -> Markup:
    """Escaped text with its web addresses turned into short links: the site's name
    instead of a long address nobody reads. Section names link to their sections."""
    out, last = [], 0
    text = redact_text(text or "")
    for match in _URL.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        end = match.start() + len(url)
        host = url_host(url) or url
        label = host.removeprefix("www.")
        out.append(_sections(text[last : match.start()]))
        out.append(Markup('<a href="{}" target="_blank" rel="noopener">{}</a>').format(url, label))
        last = end
    out.append(_sections(text[last:]))
    return Markup("").join(out)


MSK = timezone(timedelta(hours=3))
FONTS = Path(__file__).parent / "data" / "fonts"


def _font_faces() -> Markup:
    """The report's own fonts, inline: it opens offline and looks the same everywhere."""
    faces = []
    for family, file, weight in (
        ("Suveren Sans", "suveren-sans.woff2", "400 700"),
        ("Suveren Mono", "suveren-mono.woff2", "400"),
    ):
        data = base64.b64encode((FONTS / file).read_bytes()).decode()
        faces.append(
            f"@font-face {{ font-family: '{family}'; font-weight: {weight}; font-display: swap; "
            f"src: url(data:font/woff2;base64,{data}) format('woff2'); }}"
        )
    return Markup("\n".join(faces))


def _brief_note(value: str, limit: int = 245) -> str:
    """Keep complete sentences: an ellipsis after a negation could reverse the advice."""
    note = " ".join(value.split())
    if len(note) <= limit:
        return note
    ends = (m.end() for m in re.finditer(r"[.!?](?=\s+[А-ЯЁA-Z]|$)", note))
    end = max((i for i in ends if i <= limit), default=0)
    return note[:end] or "Подробности и порядок действий см. в полном отчёте."


def _environment() -> Environment:
    env = Environment(
        loader=PackageLoader("suveren", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["rub"] = rub
    env.filters["brief_note"] = _brief_note
    env.filters["span"] = span
    env.filters["linkify"] = linkify
    env.filters["web_url"] = web_url
    env.filters["hidden_source_path"] = hidden_source_path
    env.filters["network_evidence"] = network_evidence
    env.globals.update(check_rows=check_rows, source_label=source_label)
    # {{ n | plural("проверка", "проверки", "проверок") }} -> the word for n, without n.
    env.filters["plural"] = plural
    # Readers are in Russia: Moscow time, which has had no daylight saving since 2014.
    env.globals["font_faces"] = _font_faces()
    env.filters["msk"] = lambda dt: dt.astimezone(MSK).strftime("%d.%m.%Y %H:%M МСК")
    env.filters["ru_date"] = lambda iso: date.fromisoformat(iso).strftime("%d.%m.%Y")
    env.globals["mail_auth"] = MAIL_AUTH
    env.globals["fines_disclaimer"] = DISCLAIMER
    env.globals["fines_notes"] = MODEL_NOTES
    return env


def render_html(report: Report, brand: Brand | None = None) -> str:
    report = report.for_export()
    brand = _public_brand(brand)
    template = _environment().get_template("report.html.j2")
    groups = [
        (category, [d for d in report.dependencies if d.category is category])
        for category in Category
    ]
    moves = migration_plan(report.findings)
    shots = {
        k: "data:image/jpeg;base64," + base64.b64encode(v).decode("ascii")
        for k, v in report.media.items()
        if k.startswith("cutoff_")
    }
    graph_svg = report.media.get("script_graph_svg", b"").decode("utf-8")
    return template.render(
        report=report,
        brand=brand,
        version=__version__,
        owner_action_groups=owner_action_groups(report, _group_anchors(report)),
        overview=report_overview(report),
        overall={
            "score": overall_score(report),
            "grade": overall_grade(report),
            "label": grade_label(report),
            "scope": overall_scope(report),
        },
        groups=[(c, deps) for c, deps in groups if deps],
        shots=shots,
        graph_svg=Markup(graph_svg),
        history=report.history,
        plan=moves,
        moves={m.category: m for m in moves},
        risk={f.category: f.severity for f in report.findings},
        tiles=summary_tiles(report),
        nav=navigation(report, bool(moves)),
    )


def _group_anchors(report: Report) -> dict[str, str]:
    """Anchors as the template numbers the sections: scenarios 0, the rest from 1."""
    anchors, n = {}, 0
    for group, _ in report.check_groups:
        if group.startswith("Сценарии"):
            anchors[group] = "#checks-0"
        else:
            n += 1
            anchors[group] = f"#checks-{n}"
    return anchors


def summary_tiles(report: Report) -> list[dict[str, str]]:
    """Headline counts. An empty tile is not a link; other links lead to evidence."""
    anchors = _group_anchors(report)
    by_status = {s: sum(1 for c in report.checks if c.status is s) for s in Status}
    first = {
        s: next((f"#{c.id}" for c in report.checks if c.status is s and c.id), "")
        for s in (Status.FAIL, Status.WARN)
    }
    tiles = [
        {
            "label": "Проблемы",
            "caption": "Проблемные проверки",
            "value": str(by_status[Status.FAIL]),
            "tone": "fail" if by_status[Status.FAIL] else "muted",
            "href": first[Status.FAIL],
            "hint": "К первой проверке со статусом «Проблема»",
        },
        {
            "label": "Внимание",
            "caption": "Проверки с предупреждениями",
            "value": str(by_status[Status.WARN]),
            "tone": "warn" if by_status[Status.WARN] else "muted",
            "href": first[Status.WARN],
            "hint": "К первой проверке со статусом «Внимание»",
        },
    ]
    fines = report.fines
    tiles.append(
        {
            "label": "Штрафы по КоАП",
            # Conditional fines are not "none": they depend on facts unseen from outside.
            # Nothing found is not "none" either: the check is passive, so no verdict colour.
            "value": f"до {rub(fines.total('legal'))}"
            if fines and fines.counted
            else f"возможны: {len(fines.listed)}"
            if fines
            else "нет признаков в проверенном"
            if assessed(report.checks)
            else "не оценивались",
            "tone": "fail" if fines and fines.counted else "warn" if fines else "muted",
            "href": "#fines" if fines else "",
        }
    )
    attacks = [c for c in report.checks if c.id.startswith("SUV-ATK-")]
    tiles.append(
        {
            "label": "Сценарии атак",
            "value": str(len(attacks)),
            "tone": "fail"
            if any(c.status is Status.FAIL for c in attacks)
            else "warn"
            if attacks
            else "muted",
            "href": anchors.get(attacks[0].group, "") if attacks else "",
        }
    )
    cutoff = cutoff_verdict(report)
    if cutoff is None:
        return tiles
    value, tone = cutoff
    cut_anchor = next((a for g, a in anchors.items() if g.startswith("Отключение")), "")
    tiles.append(
        {"label": "Без иностранных сервисов", "value": value, "tone": tone, "href": cut_anchor}
    )
    return tiles


def navigation(report: Report, has_plan: bool) -> list[dict[str, object]]:
    """Sections for the report’s table of contents, including issue counts."""
    anchors = _group_anchors(report)
    groups = dict(report.check_groups)

    def counts(group: str) -> tuple[int, int]:
        items = groups.get(group, [])
        return (
            sum(1 for c in items if c.status is Status.FAIL),
            sum(1 for c in items if c.status is Status.WARN),
        )

    nav: list[dict[str, object]] = [{"href": "#todo", "title": "Что сделать", "fail": 0, "warn": 0}]
    scenarios = next((g for g in groups if g.startswith("Сценарии")), None)
    if scenarios:
        f, w = counts(scenarios)
        nav.append({"href": "#checks-0", "title": "Сценарии атак", "fail": f, "warn": w})
    nav.append({"href": "#risks", "title": "Зависимости", "fail": 0, "warn": len(report.findings)})
    for group, _ in report.check_groups:
        if group == scenarios:
            continue
        f, w = counts(group)
        title = group.split(" (")[0]
        nav.append({"href": anchors[group], "title": title, "fail": f, "warn": w})
    if report.fines:
        nav.append({"href": "#fines", "title": "Штрафы по КоАП", "fail": 0, "warn": 0})
    if has_plan:
        nav.append({"href": "#plan", "title": "План переезда", "fail": 0, "warn": 0})
    nav.append({"href": "#services", "title": "Сервисы", "fail": 0, "warn": 0})
    if report.notes:
        nav.append({"href": "#notes", "title": "Замечания", "fail": 0, "warn": 0})
    return nav


def render_summary_html(report: Report, brand: Brand | None = None) -> str:
    """A compact A4 client brief with coverage and up to three owner actions."""
    report = report.for_export()
    brand = _public_brand(brand)
    template = _environment().get_template("summary.html.j2")
    return template.render(
        report=report,
        brand=brand,
        version=__version__,
        owner_action_groups=owner_action_groups(report, _group_anchors(report)),
        overview=report_overview(report),
        overall={
            "score": overall_score(report),
            "grade": overall_grade(report),
            "label": grade_label(report),
            "scope": overall_scope(report),
        },
    )


def write_summary(report: Report, path: Path, brand: Brand | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_summary_html(report, brand), encoding="utf-8")
    return path


def write_html(report: Report, path: Path, brand: Brand | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report, brand), encoding="utf-8")
    return path


def json_text(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False, default=str)


def write_json(report: Report, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json_text(report), encoding="utf-8")
    return path


def _public_brand(brand: Brand | None) -> Brand | None:
    if brand is None:
        return None
    return replace(brand, name=redact_text(brand.name), url=web_url(brand.url))


def public_company_report(report: CompanyReport) -> CompanyReport:
    return replace(
        report,
        query=report.domain or redact_text(report.query),
        checks=[redact_check(c) for c in report.checks],
        notes=redact_data(report.notes),
    )


def render_company_html(report: CompanyReport, brand: Brand | None = None) -> str:
    report = public_company_report(report)
    brand = _public_brand(brand)
    template = _environment().get_template("company.html.j2")
    return template.render(
        report=report,
        version=__version__,
        sources=SOURCE_TITLES,
        verdict=checks_verdict(c.status for c in report.checks),
        brand=brand,
    )


def write_company(
    report: CompanyReport,
    html_path: Path | None,
    json_path: Path | None,
    brand: Brand | None = None,
) -> None:
    if html_path is not None:
        html_path.parent.mkdir(parents=True, exist_ok=True)
        html_path.write_text(render_company_html(report, brand), encoding="utf-8")
    if json_path is not None:
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(
            json.dumps(
                redact_data(public_company_report(report).to_dict()),
                indent=2,
                ensure_ascii=False,
                default=str,
            ),
            encoding="utf-8",
        )


def write_batch_html(
    reports: list[Report],
    failed: list[tuple[str, str | None]],
    path: Path,
    brand: Brand | None = None,
) -> Path:
    """Summary page for `batch`: one row per site, linking to its own report."""
    brand = _public_brand(brand)
    rows = []
    for r in sorted(reports, key=lambda r: (overall_score(r), r.target)):
        public = r.for_export()
        # The column is "152-ФЗ": only that section's checks, not mail or headers.
        checks = {status: 0 for status in Status}
        for c in r.checks:
            if c.group == GROUP_152:
                checks[c.status] += 1
        rows.append(
            {
                "report": public,
                "grade": overall_grade(r),
                "label": grade_label(r),
                "score": overall_score(r),
                "unchecked": unchecked(r),
                "missed": missed_sections(r),
                "fails": checks[Status.FAIL],
                "warns": checks[Status.WARN],
                "pd_unknown": checks[Status.UNKNOWN],
                "pd_status": checks_verdict(status for status, n in checks.items() if n).value,
                "blocked": any(
                    c.group == GROUP_BLOCK and c.status is Status.FAIL for c in r.checks
                ),
                "top": batch_top_risks(public),
            }
        )
    template = _environment().get_template("batch.html.j2")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        template.render(
            rows=rows,
            failed=redact_data(failed),
            version=__version__,
            generated=datetime.now(),
            brand=brand,
        ),
        encoding="utf-8",
    )
    return path
