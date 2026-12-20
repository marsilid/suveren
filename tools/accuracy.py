"""Honest accuracy: Suveren's answers against a hand-labelled sample of real sites.

The lab (tests/lab.py) guards against regressions; it can't say how often Suveren is
right on sites nobody wrote for it. This script compares saved reports with labels a
person made by looking at each site, and gives precision and recall with 95% Wilson
intervals, so that "100%" on twelve sites reads as what it is.

    python tools/accuracy.py labels.csv reports/            # table in the terminal
    python tools/accuracy.py labels.csv reports/ --markdown # for docs/accuracy.md
    python tools/accuracy.py labels.csv reports/ --mismatches diff.md  # each disagreement
    python tools/accuracy.py template sites.txt --checks pd,mail > labels.csv

labels.csv (UTF-8, one row per site and check; see docs/accuracy-sample.md):

    site,check,expected,labeller,date,note
    example.ru,SUV-WEB-005,warn,ivanov,2026-11-02,нет HSTS

``expected`` is ok / warn / fail / unknown; a problem is warn or fail. Reports are the
JSON files of `suveren scan --json` (or a batch folder); the site is taken from
"target". Nothing is scanned here: the reports are made beforehand, by the owner.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

STATUSES = ("ok", "warn", "fail", "unknown")
PROBLEM = {"warn", "fail"}
Z95 = 1.959964


def wilson(hits: int, total: int, z: float = Z95) -> tuple[float, float]:
    """95% Wilson score interval of a proportion; (0, 1) when there is no data."""
    if total == 0:
        return 0.0, 1.0
    p = hits / total
    denom = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denom
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


@dataclass(slots=True)
class Label:
    site: str
    check: str
    expected: str


class LabelError(ValueError):
    pass


def read_labels(path: Path) -> list[Label]:
    labels = []
    with path.open(encoding="utf-8-sig", newline="") as fh:
        for n, row in enumerate(csv.DictReader(fh), start=2):
            site = (row.get("site") or "").strip().lower()
            check = (row.get("check") or "").strip().upper()
            expected = (row.get("expected") or "").strip().lower()
            if site and check and not expected:
                continue  # a template row the labeller could not judge: left empty
            if not site or not check.startswith("SUV-") or expected not in STATUSES:
                raise LabelError(f"{path}:{n}: нужны site, check (SUV-...) и expected ({STATUSES})")
            labels.append(Label(site, check, expected))
    return labels


def read_reports(folder: Path) -> dict[str, dict[str, str]]:
    """site -> check ID -> status, from every JSON report in the folder."""
    found: dict[str, dict[str, str]] = {}
    for path in sorted(folder.rglob("*.json")):
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or "checks" not in data:
            continue
        site = str(data.get("target", "")).lower()
        found[site] = {c.get("id", ""): c.get("status", "") for c in data["checks"]}
    return found


def read_details(folder: Path) -> dict[tuple[str, str], tuple[str, str]]:
    """(site, check ID) -> (title, details): what the report said, for reading a miss."""
    found: dict[tuple[str, str], tuple[str, str]] = {}
    for path in sorted(folder.rglob("*.json")):
        try:
            data = json.loads(path.read_text("utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict) or "checks" not in data:
            continue
        site = str(data.get("target", "")).lower()
        for c in data["checks"]:
            found[(site, c.get("id", ""))] = (c.get("title", ""), c.get("details", ""))
    return found


def mismatches(
    labels: list[Label],
    reports: dict[str, dict[str, str]],
    details: dict[tuple[str, str], tuple[str, str]],
) -> str:
    """Every label the report disagrees with, false alarms first, as markdown: the list a
    person reads to tell Suveren's mistakes from their own."""
    alarms, missed, unverified = [], [], []
    for label in labels:
        got = reports.get(label.site, {}).get(label.check)
        if label.expected == "unknown":
            continue
        title, said = details.get((label.site, label.check), ("", ""))
        item = (
            f"- **{label.site}**, {label.check} {title}: разметка {label.expected}, "
            f"Suveren {got if got in STATUSES else 'нет результата'}.\n  > {said or 'текста нет'}"
        )
        if got not in STATUSES or got == "unknown":
            unverified.append(item)
            continue
        if (label.expected in PROBLEM) == (got in PROBLEM):
            continue
        (missed if label.expected in PROBLEM else alarms).append(item)
    parts = []
    if alarms:
        parts += ["## Ложные тревоги", "", *alarms, ""]
    if missed:
        parts += ["## Пропущенные проблемы", "", *missed, ""]
    if unverified:
        parts += ["## Известный эталон, но нет уверенного результата Suveren", "", *unverified, ""]
    return "\n".join(parts) if parts else "Расхождений нет.\n"


def template(sites: list[str], checks: list[str]) -> str:
    """A blank labels.csv: one row per site and check, ``expected`` left empty. Made
    without looking at any report, so the labels don't copy Suveren's answers."""
    rows = ["site,check,expected,labeller,date,note"]
    rows += [f"{site},{check},,,," for site in sites for check in checks]
    return "\n".join(rows) + "\n"


def _template_main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="accuracy.py template", description="Пустой labels.csv для разметки."
    )
    parser.add_argument("sites", type=Path, help="файл со списком сайтов, по одному в строке")
    parser.add_argument(
        "--checks", default="pd", help="какие проверки размечать, как у suveren --checks"
    )
    args = parser.parse_args(argv)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
    from suveren.catalog import select

    try:
        checks = sorted(select(args.checks))
    except Exception as exc:  # the catalog says what is wrong with the expression
        print(exc, file=sys.stderr)
        return 2
    lines = args.sites.read_text("utf-8-sig").splitlines()
    sites = [s.strip().lower() for s in lines if s.strip() and not s.lstrip().startswith("#")]
    sys.stdout.write(template(sites, checks))
    return 0


@dataclass(slots=True)
class Row:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    missing: int = 0  # labelled, but the report has no such check (or no report)
    undecided: int = 0  # labelled, and the report explicitly says unknown
    unknown_reference: int = 0  # cannot judge correctness against this label
    misses: list[str] = field(default_factory=list)

    @property
    def judged(self) -> int:
        return self.tp + self.fn + self.fp + self.tn


def compare(labels: list[Label], reports: dict[str, dict[str, str]]) -> dict[str, Row]:
    rows: dict[str, Row] = defaultdict(Row)
    for label in labels:
        row = rows[label.check]
        got = reports.get(label.site, {}).get(label.check)
        if label.expected == "unknown":
            row.unknown_reference += 1
            continue
        if got not in STATUSES:
            row.missing += 1
            continue
        if got == "unknown":
            row.undecided += 1
            continue
        want_problem, got_problem = label.expected in PROBLEM, got in PROBLEM
        if want_problem and got_problem:
            row.tp += 1
        elif want_problem:
            row.fn += 1
            row.misses.append(f"{label.site}: ждали {label.expected}, получили {got}")
        elif got_problem:
            row.fp += 1
            row.misses.append(f"{label.site}: ждали {label.expected}, получили {got}")
        else:
            row.tn += 1
    return dict(sorted(rows.items()))


def _pct(hits: int, total: int) -> str:
    if not total:
        return "—"
    low, high = wilson(hits, total)
    return f"{100 * hits / total:.0f}% ({100 * low:.0f}–{100 * high:.0f}%)"


def markdown(rows: dict[str, Row]) -> str:
    lines = [
        "| Проверка | Нашла | Пропустила | Ложных тревог | Верно «в порядке» | Нет в отчёте "
        "| Без вердикта | Неизвестный эталон | Охват известного эталона | "
        "Полнота среди вердиктов (95% ДИ) | Точность среди вердиктов (95% ДИ) |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for cid, r in rows.items():
        lines.append(
            f"| {cid} | {r.tp} | {r.fn} | {r.fp} | {r.tn} | {r.missing} "
            f"| {r.undecided} | {r.unknown_reference} "
            f"| {r.judged}/{r.judged + r.missing + r.undecided} "
            f"| {_pct(r.tp, r.tp + r.fn)} | {_pct(r.tp, r.tp + r.fp)} |"
        )
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    if argv[:1] == ["template"]:
        return _template_main(argv[1:])
    parser = argparse.ArgumentParser(description="Точность Suveren на размеченной выборке.")
    parser.add_argument("labels", type=Path)
    parser.add_argument("reports", type=Path)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument(
        "--mismatches", type=Path, help="записать каждое расхождение с текстом отчёта (markdown)"
    )
    args = parser.parse_args(argv)
    try:
        labels = read_labels(args.labels)
    except LabelError as exc:
        print(exc, file=sys.stderr)
        return 2
    reports = read_reports(args.reports)
    rows = compare(labels, reports)
    if args.mismatches:
        text = mismatches(labels, reports, read_details(args.reports))
        args.mismatches.write_text(text, "utf-8")
    if args.markdown:
        print(markdown(rows))
        return 0
    for cid, r in rows.items():
        recall, precision = _pct(r.tp, r.tp + r.fn), _pct(r.tp, r.tp + r.fp)
        print(
            f"{cid:13} полнота {recall:18} точность {precision:18} "
            f"(среди вердиктов); охват {r.judged}/{r.judged + r.missing + r.undecided}; "
            f"нет в отчёте {r.missing}, неизвестно {r.undecided}, "
            f"неизвестный эталон {r.unknown_reference}"
        )
        for miss in r.misses:
            print(f"    {miss}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
