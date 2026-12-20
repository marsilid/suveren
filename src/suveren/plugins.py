"""Checks written by others, run inside a scan: Suveren's answer to Nmap's NSE.

A plugin is a Python file (or an importable module) that defines:

    NAME = "security.txt"                       # shown when it fails
    async def run(ctx: PluginContext) -> list[Check]: ...

It gets what the scan already collected (the home page, its headers, the domain, the
services found) and an HTTP client, and returns ordinary checks. Their IDs must have
the plugin's own prefix, "VENDOR-AREA-001", never "SUV-", so they cannot shadow or
be mistaken for Suveren's checks; an ID that breaks the rule turns into a "not
checked" verdict that says why.

Plugins run only when named: ``suveren scan site.ru --plugin path/to/check.py``.
Only a separate worker imports and runs the code. A worker that hangs, including
on import, is killed at the deadline. The worker runs with the operator's usual
permissions; a process boundary is not a security sandbox. Run only trusted plugins.
"""

from __future__ import annotations

import asyncio
import json
import re
import sys
from asyncio import BaseTransport, SubprocessTransport, WriteTransport
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any, cast

import httpx

from suveren import proxy
from suveren.checks import Check, Evidence, Status
from suveren.errors import SuverenError
from suveren.privacy import redact_text

GROUP_PLUGINS = "Проверки из плагинов"
TIMEOUT = 60.0  # seconds per plugin
MAX_REQUEST = 16 * 1024 * 1024
MAX_RESPONSE = 2 * 1024 * 1024
WORKER_FLAG = "--suveren-plugin-worker"
PLUGIN_ID = re.compile(r"^(?!SUV-)[A-Z][A-Z0-9]{1,15}-[A-Z0-9]{1,15}-[0-9]{3}$")
_DIAGNOSTIC = "PLUGIN-ERROR-"


class PluginError(SuverenError):
    """A plugin could not be loaded."""


@dataclass(frozen=True, slots=True)
class PluginContext:
    """What a plugin may read. The page and headers are those the scan saw."""

    host: str
    domain: str
    final_url: str | None
    html: str
    headers: dict[str, str]
    services: list[dict[str, Any]] = field(default_factory=list)  # Dependency.to_dict()
    client: httpx.AsyncClient | None = None


@dataclass(frozen=True, slots=True)
class Plugin:
    name: str
    source: str
    file: str | None = None  # resolved local path; otherwise source is an import name


def load(spec: str) -> Plugin:
    """Validate the reference without running any code, including a package's __init__."""
    path = Path(spec)
    if path.suffix.lower() == ".py":
        if not path.is_file():
            raise PluginError(f"плагин {spec} не найден")
        return Plugin(path.stem, spec, str(path.absolute()))
    if not all(name.isidentifier() for name in spec.split(".")):
        raise PluginError("плагин должен быть .py-файлом или именем установленного модуля")
    return Plugin(path.stem or spec, spec)


def _broken(plugin: Plugin, why: str) -> Check:
    return Check(
        GROUP_PLUGINS,
        f"Плагин «{plugin.name}»",
        Status.UNKNOWN,
        f"Не проверено: {redact_text(why)}.",
        id="PLUGIN-ERROR-000",
    )


class _WorkerPipe(asyncio.SubprocessProtocol):
    """Bound the result and retain a way to close both pipes before awaiting reaping."""

    def __init__(self) -> None:
        self.closed: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self.transport: SubprocessTransport | None = None
        self.data = bytearray()
        self.too_big = False

    def connection_made(self, transport: BaseTransport) -> None:
        self.transport = cast(SubprocessTransport, transport)

    def pipe_data_received(self, fd: int, data: bytes) -> None:
        if self.too_big:
            return
        if len(self.data) + len(data) > MAX_RESPONSE:
            self.too_big = True
            if self.transport is not None:
                self.transport.close()
        else:
            self.data.extend(data)

    def connection_lost(self, exc: Exception | None) -> None:
        if not self.closed.done():
            self.closed.set_result(None)


def _worker_command() -> tuple[str, ...]:
    if getattr(sys, "frozen", False):
        return (sys.executable, WORKER_FLAG)
    # Do not let the working directory shadow the Suveren installation's worker.
    return (sys.executable, "-P", "-m", "suveren._plugin_worker")


def _encode(data: dict[str, Any]) -> bytes:
    return json.dumps(data, ensure_ascii=False).encode("utf-8", errors="replace")


async def _exchange(request: bytes) -> Any:
    worker = _WorkerPipe()
    transport, _ = await asyncio.get_running_loop().subprocess_exec(
        lambda: worker,
        *_worker_command(),
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        pipe = transport.get_pipe_transport(0)
        if not isinstance(pipe, WriteTransport):
            raise PluginError("не удалось открыть канал процесса плагина")
        pipe.write(request)
        pipe.close()  # worker sees EOF after the request has been written
        await asyncio.shield(worker.closed)
        if worker.too_big:
            raise PluginError("плагин вернул слишком большой ответ")
        if transport.get_returncode():
            raise PluginError(f"процесс плагина завершился (код {transport.get_returncode()})")
        return json.loads(worker.data)
    finally:
        # Also on timeout or a cancelled scan. Closing the transport sends a hard
        # kill to a running worker and closes pipes so a stalled read cannot delay it.
        transport.close()
        await asyncio.shield(worker.closed)


def _request(plugin: Plugin, ctx: PluginContext, timeout: float) -> bytes:
    upstream = proxy.current()
    data = _encode(
        {
            "plugin": asdict(plugin),
            "context": {
                "host": ctx.host,
                "domain": ctx.domain,
                "final_url": ctx.final_url,
                "html": ctx.html,
                "headers": ctx.headers,
                "services": ctx.services,
            },
            "proxy": asdict(upstream) if upstream is not None else None,
            "timeout": min(timeout, 30.0),
        }
    )
    if len(data) > MAX_REQUEST:
        raise PluginError("контекст слишком велик для передачи плагину")
    return data


def _decode_check(item: dict[str, Any]) -> Check:
    id_ = item.get("id")
    if not isinstance(id_, str) or not PLUGIN_ID.fullmatch(id_) or id_.startswith(_DIAGNOSTIC):
        raise ValueError("id")
    for key in ("group", "title", "details", "recommendation"):
        if not isinstance(item.get(key), str):
            raise ValueError(key)
    for key in ("link", "law"):
        if item.get(key) is not None and not isinstance(item[key], str):
            raise ValueError(key)
    if not isinstance(item.get("evidence"), list):
        raise ValueError("evidence")
    return Check(
        group=item["group"],
        title=item["title"],
        status=Status(item["status"]),
        details=item["details"],
        recommendation=item["recommendation"],
        link=item["link"],
        law=item["law"],
        id=id_,
        evidence=[Evidence(**evidence) for evidence in item["evidence"]],
    )


async def _run(plugin: Plugin, ctx: PluginContext, timeout: float) -> tuple[Plugin, list[Check]]:
    try:
        result = await asyncio.wait_for(_exchange(_request(plugin, ctx, timeout)), timeout)
    except TimeoutError:
        return plugin, [_broken(plugin, f"плагин не уложился в {timeout:g} с; процесс остановлен")]
    except PluginError as exc:
        return plugin, [_broken(plugin, str(exc))]
    except Exception as exc:  # the worker's failure does not invalidate other checks
        return plugin, [
            _broken(plugin, f"не удалось получить ответ плагина ({type(exc).__name__})")
        ]

    if not isinstance(result, dict):
        return plugin, [_broken(plugin, "неверный ответ процесса плагина")]
    if isinstance(name := result.get("name"), str) and name:
        plugin = replace(plugin, name=redact_text(name[:200]))
    if isinstance(error := result.get("error"), str):
        return plugin, [_broken(plugin, error[:500])]
    items = result.get("checks")
    if not isinstance(items, list):
        return plugin, [_broken(plugin, "неверный ответ процесса плагина")]
    checks = []
    for item in items:
        if isinstance(item, dict) and isinstance(error := item.get("error"), str):
            checks.append(_broken(plugin, error[:500]))
        else:
            try:
                checks.append(_decode_check(item))
            except (TypeError, ValueError, KeyError, AttributeError):
                checks.append(_broken(plugin, "неверный формат результата проверки"))
    return plugin, checks


async def run_plugin(plugin: Plugin, ctx: PluginContext, timeout: float = TIMEOUT) -> list[Check]:
    _, checks = await _run(plugin, ctx, timeout)
    return checks


async def run_plugins(
    plugins: list[Plugin], ctx: PluginContext, *, metadata: list[dict[str, str]] | None = None
) -> list[Check]:
    checks: list[Check] = []
    seen: set[str] = set()
    errors: list[Check] = []
    first_error_at = 0
    for plugin in plugins:
        resolved, result = await _run(plugin, ctx, TIMEOUT)
        if metadata is not None:
            metadata.append({"name": resolved.name, "source": resolved.source})
        for check in result:
            if check.id in seen:
                check = _broken(resolved, f"результат с ID {check.id} уже получен")
            if check.id == f"{_DIAGNOSTIC}000":
                if not errors:
                    first_error_at = len(checks)
                errors.append(check)
                continue
            seen.add(check.id)
            checks.append(check)
    if errors:
        diagnostic = errors[0]
        if len(errors) > 1:
            diagnostic = replace(
                diagnostic,
                title="Проверки плагинов не завершены",
                details="\n".join(f"{e.title}: {e.details}" for e in errors),
            )
        checks.insert(first_error_at, diagnostic)
    return checks
