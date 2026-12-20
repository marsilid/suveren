"""What changed between two reports of the same site: services and verdicts.

Checks are matched by their stable ID (catalog.py), not by the Russian title, which
may be reworded between versions; reports from before IDs existed fall back to the
title.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from suveren.errors import SuverenError
from suveren.report_format import format_issue
from suveren.utils import parse_target

_RANK = {"ok": 0, "warn": 1, "fail": 2}
_DEP_ATTRIBUTES = ("country", "located", "foreign", "severity")
_DEP_LABELS = {
    "country": "страна владельца",
    "located": "расположение",
    "foreign": "иностранный",
    "severity": "важность",
}


class NotAReport(SuverenError):
    """The file is JSON, but not a report this version reads."""


class MalformedReport(SuverenError):
    """A recognisable but malformed report; a directory reader must not silently skip it."""


def load_report(path: Path) -> dict[str, Any]:
    """A `scan --json` report, or a SuverenError saying why the file is not one. Any
    JSON used to pass: `audit` called {} "no contradictions", `diff` showed every service
    of a real report as removed against it."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise SuverenError(f"{path}: не удалось прочитать ({exc})") from exc
    if not isinstance(data, dict):
        raise NotAReport(f"{path}: это не отчёт suveren scan --json")
    looks_like_report = data.get("tool") == "suveren" or (
        "schema_version" in data and ("target" in data or "dependencies" in data)
    )
    version = data.get("schema_version", "1.0")
    match = re.fullmatch(r"1\.([0-9]{1,6})", version) if isinstance(version, str) else None
    if not match:
        if looks_like_report:
            raise MalformedReport(
                f"{path}: неподдерживаемый формат отчёта, эта версия читает только 1.x"
            )
        raise NotAReport(f"{path}: это не отчёт suveren scan --json")
    minor = int(match[1])
    if minor >= 12 and looks_like_report:
        if issue := format_issue(data, minor):
            raise MalformedReport(f"{path}: неверная структура отчёта ({issue})")
    elif not (
        isinstance(data.get("target"), str)
        and isinstance(data.get("dependencies"), list)
        and all(isinstance(d, dict) for d in data["dependencies"])
        and isinstance(data.get("checks", []), list)
        and all(isinstance(c, dict) for c in data.get("checks", []))
        and isinstance(data.get("facts", {}), dict)
    ):
        error = MalformedReport if looks_like_report else NotAReport
        raise error(f"{path}: это не отчёт suveren scan --json")
    # Older formats were permissive, but their host still flows into file names,
    # diagnostics and history. Never use an arbitrary string as a report's hostname.
    if minor < 12:
        try:
            data["target"] = parse_target(data["target"], domain_only=True).host
        except ValueError as exc:
            raise MalformedReport(f"{path}: неверная структура отчёта ($.target)") from exc
    return data


def _page(data: dict[str, Any]) -> tuple[str, str] | None:
    page = data.get("requested_page")
    if (
        isinstance(page, dict)
        and isinstance(page.get("path"), str)
        and page.get("scheme") in ("https", "http", "auto")
    ):
        return page["scheme"], page["path"]
    return None


def same_site(old: dict[str, Any], new: dict[str, Any]) -> None:
    """Reject measurements of different hosts or different *known* starting pages."""
    if old["target"] != new["target"]:
        raise SuverenError(
            "это отчёты разных сайтов; сравнивать можно только проверки одного сайта"
        )
    a, b = _page(old), _page(new)
    if a is not None and b is not None and a != b:
        raise SuverenError(
            "разные исходные страницы или схемы: эти проверки несопоставимы; "
            "проверьте тот же URL или начните новую историю"
        )


@dataclass(slots=True)
class CheckChange:
    id: str
    title: str
    before: str
    after: str

    @property
    def better(self) -> bool:
        return not self.coverage_changed and _RANK[self.after] < _RANK[self.before]

    @property
    def coverage_changed(self) -> bool:
        """UNKNOWN means lack of evidence, not an intermediate safety rating."""
        return self.before not in _RANK or self.after not in _RANK


@dataclass(slots=True)
class DependencyChange:
    category: str
    service: str
    before: dict[str, Any]
    after: dict[str, Any]

    @property
    def details(self) -> str:
        def display(value: Any) -> str:
            if value is None:
                return "неизвестно"
            if isinstance(value, bool):
                return "да" if value else "нет"
            return str(value)

        return "; ".join(
            f"{_DEP_LABELS.get(field, field)}: {display(value)} → {display(self.after[field])}"
            for field, value in self.before.items()
        )


@dataclass(slots=True)
class Changes:
    since: str  # when the earlier report was made, as it says
    grade: tuple[Any, Any]
    overall: tuple[Any, Any]
    removed: list[tuple[str, str, bool]] = field(default_factory=list)  # category, service, foreign
    added: list[tuple[str, str, bool]] = field(default_factory=list)
    checks: list[CheckChange] = field(default_factory=list)
    # Why each grade was incomplete: a service "removed" may just not have been seen.
    incomplete: tuple[list[str], list[str]] = field(default_factory=lambda: ([], []))
    appeared: list[str] = field(default_factory=list)  # check titles only in the new report
    vanished: list[str] = field(default_factory=list)  # only in the old one
    updated: list[DependencyChange] = field(default_factory=list)
    scores: tuple[Any, Any] = (None, None)
    overall_scores: tuple[Any, Any] = (None, None)
    scope_changed: bool = False
    identity_uncertain: bool = False

    @property
    def empty(self) -> bool:
        return not (
            self.removed or self.added or self.updated or self.checks or self.appeared
            or self.vanished or self.grade_changes or self.scope_changed or self.identity_uncertain
            or self.incomplete[0] != self.incomplete[1]
        )  # fmt: skip

    @property
    def uneven(self) -> bool:
        """The two runs did not see the same: the difference is partly what was missed."""
        return bool(
            self.incomplete[0] or self.incomplete[1] or self.scope_changed
            or self.identity_uncertain
            or self.appeared or self.vanished or any(c.coverage_changed for c in self.checks)
        )  # fmt: skip

    @property
    def grade_changes(self) -> list[str]:
        """Numeric as well as letter changes, without implying an improvement."""
        lines: list[str] = []
        for label, grade, score in (
            ("Общая оценка", self.overall, self.overall_scores),
            ("Независимость", self.grade, self.scores),
        ):
            parts = []
            if None not in grade and grade[0] != grade[1]:
                parts.append(f"{grade[0]} → {grade[1]}")
            if None not in score and score[0] != score[1]:
                parts.append(f"{score[0]} → {score[1]} из 100")
            if parts:
                lines.append(f"{label}: {', '.join(parts)}")
        return lines

    def to_dict(self) -> dict[str, Any]:
        return {
            "since": self.since,
            "grade": list(self.grade),
            "overall_grade": list(self.overall),
            "removed": [{"category": c, "service": s, "foreign": f} for c, s, f in self.removed],
            "added": [{"category": c, "service": s, "foreign": f} for c, s, f in self.added],
            "checks": [
                {"id": c.id, "title": c.title, "before": c.before, "after": c.after}
                for c in self.checks
            ],
            "incomplete": [list(self.incomplete[0]), list(self.incomplete[1])],
            "appeared": self.appeared,
            "vanished": self.vanished,
            "score": list(self.scores),
            "overall_score": list(self.overall_scores),
            "scope_changed": self.scope_changed,
            "identity_uncertain": self.identity_uncertain,
            "updated": [
                {"category": d.category, "service": d.service, "before": d.before, "after": d.after}
                for d in self.updated
            ],
        }


def _dep_key(dep: dict[str, Any]) -> tuple[str, str]:
    return str(dep.get("category") or dep.get("category_title") or "?"), str(
        dep.get("service", "?")
    )


def _category(dep: dict[str, Any]) -> str:
    return str(dep.get("category_title") or dep.get("category") or "?")


def _scope(data: dict[str, Any]) -> dict[str, Any] | None:
    facts = data.get("facts")
    scope = facts.get("scan_scope") if isinstance(facts, dict) else None
    return scope if isinstance(scope, dict) else None


def _incomplete(data: dict[str, Any]) -> list[str]:
    reasons = data.get("overall_incomplete")
    return [str(reason) for reason in reasons] if isinstance(reasons, list) else []


def _score(data: dict[str, Any], key: str) -> int | None:
    value = data.get(key)
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100:
        return value
    return None


def _check_key(check: dict[str, Any]) -> str:
    return str(check.get("id") or check.get("title") or "?")


def compare(old: dict[str, Any], new: dict[str, Any]) -> Changes:
    """Changes from ``old`` to ``new`` (both as Report.to_dict() gives them)."""
    if "target" in old and "target" in new:
        same_site(old, new)
        if _page(old) is None or _page(new) is None:
            return Changes(
                since=str(old.get("started_at", "?")),
                grade=(None, None),
                overall=(None, None),
                identity_uncertain=True,
            )
    a_deps = {_dep_key(d): d for d in old.get("dependencies", [])}
    b_deps = {_dep_key(d): d for d in new.get("dependencies", [])}
    old_scope, new_scope = _scope(old), _scope(new)
    changes = Changes(
        since=str(old.get("started_at", "?")),
        grade=(old.get("grade"), new.get("grade")),
        overall=(old.get("overall_grade"), new.get("overall_grade")),
        removed=[
            (_category(a_deps[k]), k[1], bool(a_deps[k].get("foreign")))
            for k in sorted(a_deps - b_deps.keys())
        ],
        added=[
            (_category(b_deps[k]), k[1], bool(b_deps[k].get("foreign")))
            for k in sorted(b_deps - a_deps.keys())
        ],
        incomplete=(_incomplete(old), _incomplete(new)),
        scores=(_score(old, "score"), _score(new, "score")),
        overall_scores=(_score(old, "overall_score"), _score(new, "overall_score")),
        scope_changed=old_scope is not None and new_scope is not None and old_scope != new_scope,
    )
    for k in sorted(a_deps.keys() & b_deps.keys()):
        a, b = a_deps[k], b_deps[k]
        attributes = [f for f in _DEP_ATTRIBUTES if f in a and f in b and a[f] != b[f]]
        if attributes:
            changes.updated.append(
                DependencyChange(
                    _category(b), k[1], {f: a[f] for f in attributes}, {f: b[f] for f in attributes}
                )
            )
    before = {_check_key(c): c for c in old.get("checks", [])}
    by_title = {
        str(c["title"]): c for c in old.get("checks", []) if c.get("title") and not c.get("id")
    }
    for c in new.get("checks", []):
        # An old report without IDs: find the check by its title instead.
        prev = before.get(_check_key(c)) or by_title.get(str(c.get("title")))
        if prev and prev.get("status") != c.get("status"):
            changes.checks.append(
                CheckChange(
                    _check_key(c),
                    str(c.get("title") or ""),
                    str(prev.get("status") or "unknown"),
                    str(c.get("status") or "unknown"),
                )
            )
        elif prev is None:
            changes.appeared.append(str(c.get("title") or _check_key(c)))
    after = {_check_key(c) for c in new.get("checks", [])}
    titles = {str(c["title"]) for c in new.get("checks", []) if c.get("title")}
    changes.vanished = [
        str(c.get("title") or key)
        for key, c in before.items()
        if key not in after and (c.get("id") or str(c.get("title")) not in titles)
    ]
    return changes
