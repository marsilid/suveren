"""`suveren watch`: check the same sites again and say what changed since last time.

Each round scans every site (the standard, passive checks), keeps the JSON report in
<state>/<site>/, compares it with the previous one (history.compare: services added or
removed, checks that got better or worse) and appends what changed to
<state>/changes.log. Run it once from cron or the Windows Task Scheduler (--once), or
let it repeat itself (--every, at least an hour apart: a monitor that hammers the sites
it watches is a nuisance to them).
"""

from __future__ import annotations

import json
import math
import re
import uuid
from collections.abc import Awaitable, Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx

from suveren.errors import SuverenError
from suveren.errors import describe as explain_error
from suveren.history import Changes, compare, load_report
from suveren.models import Report

MIN_INTERVAL = 3600.0
KEEP_REPORTS = 30  # per site; older ones are deleted
_SNAPSHOT = re.compile(r"[0-9]{8}-[0-9]{6}(?:-[0-9]{6}-[0-9a-f]{8})?\.json")

ScanFn = Callable[[str], Awaitable[Report]]


@dataclass(slots=True)
class WatchResult:
    host: str
    changes: Changes | None  # None: the first round for the site, nothing to compare
    error: str | None = None
    report: Path | None = None
    note: str | None = None
    incomplete: tuple[str, ...] = ()


def parse_interval(text: str) -> float:
    """'24h', '90m', '2d' -> seconds; at least an hour."""
    text = text.strip().lower()
    units = {"m": 60, "h": 3600, "d": 86400}
    try:
        seconds = float(text[:-1]) * units[text[-1]] if text[-1] in units else float(text)
    except (ValueError, IndexError) as exc:
        raise SuverenError(f"--every: «{text}» — нужно число с m, h или d (например 24h)") from exc
    if not math.isfinite(seconds):
        raise SuverenError(f"--every: «{text}» — нужно конечное число секунд (например 24h)")
    if seconds < MIN_INTERVAL:
        raise SuverenError("--every: не чаще раза в час, чтобы не мешать сайтам")
    return seconds


def _snapshot_valid(data: dict[str, Any], host: str) -> bool:
    if data["target"] != host:
        return False
    checks = data.get("checks", [])
    incomplete = data.get("overall_incomplete", [])
    return (
        isinstance(checks, list)
        and all(
            isinstance(c, dict)
            and isinstance(c.get("title"), str)
            and isinstance(c.get("id", ""), str)
            and c.get("status") in ("ok", "unknown", "warn", "fail")
            for c in checks
        )
        and all(
            isinstance(d, dict)
            and isinstance(d.get("category_title", d.get("category")), str)
            and isinstance(d.get("service"), str)
            for d in data["dependencies"]
        )
        and isinstance(incomplete, list)
        and all(isinstance(s, str) for s in incomplete)
    )


def _latest(folder: Path, host: str) -> tuple[dict[str, Any] | None, str | None]:
    skipped = False
    for path in reversed(_snapshots(folder)):
        try:
            data = load_report(path)
        except SuverenError:
            skipped = True
            continue
        if _snapshot_valid(data, host):
            note = (
                "Последний снимок повреждён; взят предыдущий читаемый снимок." if skipped else None
            )
            return data, note
        skipped = True
    return None, "Нет читаемого предыдущего снимка; сравнение не выполнено." if skipped else None


def _write_snapshot(path: Path, data: dict[str, Any]) -> None:
    temporary = path.with_suffix(".part")
    try:
        temporary.write_text(json.dumps(data, ensure_ascii=False, default=str), "utf-8")
        temporary.replace(path)
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)


def _prune(folder: Path) -> None:
    for old in _snapshots(folder)[:-KEEP_REPORTS]:
        old.unlink(missing_ok=True)


def _snapshots(folder: Path) -> list[Path]:
    # Older snapshots also use local wall time in their names. Order committed files
    # by timestamp instead so a clock/timezone change does not favor an old filename.
    files = []
    for path in folder.glob("*.json"):
        # A state directory can also contain the owner's JSON. Never read or remove
        # files this command could not have named, and do not resolve symbolic links.
        if not _SNAPSHOT.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            continue
        with suppress(FileNotFoundError):
            files.append((path.stat().st_mtime_ns, path))
    return [path for _, path in sorted(files)]


def describe(changes: Changes) -> list[str]:
    if changes.identity_uncertain:
        return ["? Исходная страница не сохранена: изменения не оценивались."]
    old_gaps, gaps = changes.incomplete
    lines: list[str] = []
    if old_gaps or gaps:
        if old_gaps:
            lines.append(f"? Прежняя проверка неполная: {'; '.join(old_gaps)}.")
        if gaps:
            lines.append(f"? Новая проверка неполная: {'; '.join(gaps)}.")
    lines += [
        (
            f"? Не обнаружено сейчас: {cat}: {svc} (исчезновение не подтверждено)"
            if gaps
            else f"− {cat}: {svc}"
        )
        for cat, svc, _ in changes.removed
    ]
    lines += [
        (
            f"? Обнаружено сейчас: {cat}: {svc} (прежнее отсутствие не подтверждено)"
            if old_gaps
            else f"+ {cat}: {svc}"
        )
        for cat, svc, _ in changes.added
    ]
    for c in changes.checks:
        if "unknown" in (c.before, c.after):
            lines.append(f"? Изменилось покрытие: {c.title} ({c.id}): {c.before} → {c.after}")
        else:
            lines.append(f"{'✓' if c.better else '✗'} {c.title} ({c.id}): {c.before} → {c.after}")
    lines += [f"• новая проверка: {t}" for t in changes.appeared]
    lines += [f"? Проверки нет в новом отчёте: {t}" for t in changes.vanished]
    lines += [f"• {c.category}: {c.service}: {c.details}" for c in getattr(changes, "updated", ())]
    grade_changes = getattr(changes, "grade_changes", None)
    if grade_changes is None:
        # Older Changes has the two grades but does not format shifts for watch.
        grade_changes = [
            f"{label}: {pair[0]} → {pair[1]}"
            for label, pair in (
                ("Оценка зависимостей", changes.grade),
                ("Общая оценка", changes.overall),
            )
            if pair[0] != pair[1]
        ]
    lines += [f"• {s}" for s in grade_changes]
    if getattr(changes, "scope_changed", False):
        lines.append("? Изменился состав проверок; результаты могут быть несопоставимы.")
    return lines


def has_changes(changes: Changes) -> bool:
    return (
        not changes.empty
        or changes.grade[0] != changes.grade[1]
        or changes.overall[0] != changes.overall[1]
        or set(changes.incomplete[0]) != set(changes.incomplete[1])
    )


async def watch_round(hosts: list[str], state: Path, scan: ScanFn) -> list[WatchResult]:
    results = []
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    for host in hosts:
        folder = state / host
        note = None
        try:
            folder.mkdir(parents=True, exist_ok=True)
            previous, note = _latest(folder, host)
        except OSError as exc:
            why = exc.strerror or type(exc).__name__
            results.append(WatchResult(host, None, f"папка снимков недоступна ({why})"))
            continue
        try:
            report = await scan(host)
        except Exception as exc:  # one site's unexpected failure must not stop the round
            results.append(WatchResult(host, None, explain_error(exc), note=note))
            continue
        # Watch accepts bare domains only, so the intended starting page is root.
        if report.requested_path is None:
            report.requested_path = "/"
        data = report.to_dict()
        try:
            changes = compare(previous, data) if previous is not None else None
        except SuverenError:
            changes = None
            note = (
                f"{note or ''} Снимки относятся к разным целям; изменения не оценивались.".lstrip()
            )
        snapshot = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        path = folder / f"{snapshot}-{uuid.uuid4().hex[:8]}.json"
        try:
            _write_snapshot(path, data)
        except OSError as exc:
            why = exc.strerror or type(exc).__name__
            results.append(WatchResult(host, None, f"снимок не сохранён ({why})", note=note))
            continue
        try:
            _prune(folder)
        except OSError:
            note = f"{note or ''} Не удалось убрать старые снимки.".lstrip()
        incomplete = tuple(data.get("overall_incomplete") or ())
        results.append(WatchResult(host, changes, None, path, note, incomplete))
    try:
        _log(state, stamp, results)
    except OSError as exc:
        why = exc.strerror or type(exc).__name__
        raise SuverenError(f"Не удалось обновить журнал наблюдения ({why}).") from exc
    return results


def _log(state: Path, stamp: str, results: list[WatchResult]) -> None:
    lines = []
    for r in results:
        if r.note:
            lines.append(f"{stamp} {r.host}: {r.note}")
        if r.error:
            lines.append(f"{stamp} {r.host}: не проверен ({r.error})")
        elif r.changes is not None and has_changes(r.changes):
            lines += [f"{stamp} {r.host}: {line}" for line in describe(r.changes)]
        elif r.changes is None and r.incomplete:
            lines.append(f"{stamp} {r.host}: проверка неполная: {'; '.join(r.incomplete)}")
    if lines:
        with (state / "changes.log").open("a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


# --- Telegram -------------------------------------------------------------------------

TELEGRAM_API = "https://api.telegram.org/bot{token}/sendMessage"
TELEGRAM_LIMIT = 4000  # Telegram takes up to 4096 characters a message


def changes_message(results: list[WatchResult], when: datetime | None = None) -> str | None:
    """The text to send, or None when nothing changed: no change, no message."""
    blocks = []
    for r in results:
        if r.changes is not None and has_changes(r.changes):
            blocks.append(r.host + ":\n" + "\n".join(describe(r.changes)))
    if not blocks:
        return None
    head = f"Suveren: изменения на сайтах ({(when or datetime.now()):%d.%m.%Y %H:%M})"
    text = head + "\n\n" + "\n\n".join(blocks)
    if len(text) > TELEGRAM_LIMIT:
        text = text[: TELEGRAM_LIMIT - 40] + "\n… (полностью — в changes.log)"
    return text


async def send_telegram(client: httpx.AsyncClient, token: str, chat: str, text: str) -> None:
    """Raises SuverenError with a message that never contains the token: an httpx error
    names the URL, and the token is part of it."""
    try:
        resp = await client.post(
            TELEGRAM_API.format(token=token),
            json={"chat_id": chat, "text": text, "disable_web_page_preview": True},
        )
    except httpx.HTTPError as exc:
        raise SuverenError(f"Telegram не ответил ({type(exc).__name__})") from None
    if resp.status_code != 200:
        raise SuverenError(f"Telegram не принял сообщение (код {resp.status_code})")
