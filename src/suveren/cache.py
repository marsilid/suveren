"""Download-and-cache for large public datasets (sanctions lists, block lists)."""

from __future__ import annotations

import asyncio
import os
import sys
import time
import uuid
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from weakref import WeakValueDictionary

import httpx

from suveren.errors import ModuleError, describe
from suveren.net import BODY_LIMIT_REACHED, MAX_BODY_KEY, note_unreachable, offline

DEFAULT_TTL = 24 * 3600
# Sanctions lists change weekly and the block register daily: a "not found" against an
# older copy (kept when a refresh fails) is not a clean answer.
STALE_DAYS = 14
MAX_DATASET_BYTES = 1 << 30


def cache_dir() -> Path:
    """Per-user cache directory; ``SUVEREN_CACHE`` overrides it."""
    override = os.environ.get("SUVEREN_CACHE")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "suveren" / "cache"
    base = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return base / "suveren"


def is_fresh(path: Path, ttl: float = DEFAULT_TTL) -> bool:
    try:
        stat = path.stat()
    except OSError:
        return False
    return stat.st_size > 0 and 0 <= time.time() - stat.st_mtime < ttl


def stale_days(path: Path, limit: int = STALE_DAYS) -> int | None:
    """Completed days for display; compare the exact age with the cutoff."""
    days = (time.time() - path.stat().st_mtime) / 86400
    return int(days) if days > limit else None


def age_text(path: Path) -> str:
    hours = (time.time() - path.stat().st_mtime) / 3600
    if hours < 1:
        return "меньше часа назад"
    if hours < 48:
        return f"{int(hours)} ч назад"
    return f"{int(hours / 24)} дн назад"


# One download per file at a time: `research` scans several sites at once, and each
# wanted the block list; on Windows the second writer found the file taken and the
# whole run fell over. Keyed by the event loop too: plugins run in their own loops.
_LOCKS: WeakValueDictionary[tuple[asyncio.AbstractEventLoop, Path], asyncio.Lock] = (
    WeakValueDictionary()
)


def _lock(path: Path) -> asyncio.Lock:
    # Owners and waiters retain the lock while it is in use, not across closed loops.
    return _LOCKS.setdefault((asyncio.get_running_loop(), path), asyncio.Lock())


async def fetch_cached(
    client: httpx.AsyncClient,
    url: str,
    name: str,
    *,
    ttl: float = DEFAULT_TTL,
    refresh: bool = False,
    html: bool = False,
    timeout: httpx.Timeout | None = None,
    validate: Callable[[Path], bool] | None = None,
) -> tuple[Path, str | None]:
    """Return the cached file, downloading it when missing or stale.

    If the download fails but an old copy exists, the old copy is returned with
    a note. Without any copy a :class:`ModuleError` is raised. Once the network is
    known to be unreachable (``net.offline``), nothing is downloaded: it would only
    wait for its timeout. ``validate`` checks the source format before replacing a copy.
    """
    path = cache_dir() / name
    if not refresh and is_fresh(path, ttl):
        return path, None
    async with _lock(path):
        if not refresh and is_fresh(path, ttl):  # another caller has just fetched it
            return path, None
        if down := offline():
            if age := _local_age(path):
                return path, f"сеть недоступна, использована копия {name} от {age}"
            raise ModuleError(f"не удалось скачать {url} (сеть недоступна: {down})")
        return await _download(
            client, url, name, path, html=html, timeout=timeout, validate=validate
        )


async def _download(
    client: httpx.AsyncClient,
    url: str,
    name: str,
    path: Path,
    *,
    html: bool,
    timeout: httpx.Timeout | None = None,
    validate: Callable[[Path], bool] | None = None,
) -> tuple[Path, str | None]:
    # A name of its own, so another process downloading the same list does not collide.
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{uuid.uuid4().hex[:8]}.part")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Sanctions lists and the block list are far bigger than a page.
        big = {MAX_BODY_KEY: MAX_DATASET_BYTES}
        timeout = timeout or httpx.Timeout(30.0, read=120.0)
        async with client.stream("GET", url, timeout=timeout, extensions=big) as resp:
            resp.raise_for_status()
            if resp.status_code == 206:
                raise _NotData("сервер прислал только часть списка")
            size = 0
            with tmp.open("wb") as fh:
                async for chunk in resp.aiter_bytes(1 << 16):
                    size += len(chunk)
                    if size > MAX_DATASET_BYTES:
                        raise _NotData("размер списка превысил лимит, ответ неполный")
                    fh.write(chunk)
            if resp.extensions.get(BODY_LIMIT_REACHED):
                raise _NotData("достигнут лимит чтения, полнота списка не подтверждена")
        if not _looks_like_data(tmp, html=html):
            # A 200 with a stub page or nothing used to replace a good copy, and the
            # empty index made from it lived for a day.
            raise _NotData("вместо списка пришла пустая страница или HTML")
        if validate is not None and not validate(tmp):
            raise _NotData("ответ не соответствует ожидаемому формату списка")
        tmp.replace(path)
        return path, None
    except (httpx.HTTPError, OSError, _NotData) as exc:
        note_unreachable(exc)
        why = str(exc) if isinstance(exc, _NotData) else ""
        if age := _local_age(path):
            prefix = f"{why}; " if why else ""
            return (
                path,
                f"{prefix}не удалось обновить {name}, использована копия от {age}",
            )
        raise ModuleError(f"не удалось скачать {url} ({why or describe(exc)})") from exc
    finally:
        # Also runs on cancellation before replacement; never hide the original error.
        with suppress(OSError):
            tmp.unlink(missing_ok=True)


def _local_age(path: Path) -> str | None:
    try:
        return age_text(path) if path.is_file() and path.stat().st_size > 0 else None
    except OSError:
        return None


class _NotData(Exception):
    pass


def _looks_like_data(path: Path, *, html: bool = False) -> bool:
    """Not empty and not an HTML page (a block page, a CDN challenge, a moved source).
    ``html``: the source is a page itself; its caller checks the content."""
    with path.open("rb") as fh:
        head = fh.read(512).lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if html:
        return bool(head)
    return bool(head) and not head.startswith((b"<!doctype html", b"<html", b"<head"))
