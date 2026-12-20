"""Private subprocess entry point; the parent never imports third-party Python."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import json
import os
import sys
from collections.abc import Awaitable, Callable
from types import ModuleType
from typing import Any, cast

from suveren import proxy
from suveren.checks import Check, Status
from suveren.collect import make_client
from suveren.plugins import (
    _DIAGNOSTIC,
    MAX_REQUEST,
    MAX_RESPONSE,
    PLUGIN_ID,
    Plugin,
    PluginContext,
    PluginError,
    _encode,
)
from suveren.privacy import redact_text


def _import(plugin: Plugin) -> ModuleType:
    if plugin.file is None:
        return importlib.import_module(plugin.source)
    spec = importlib.util.spec_from_file_location("_suveren_external_plugin", plugin.file)
    if spec is None or spec.loader is None:
        raise PluginError("плагин не загружается")
    module = importlib.util.module_from_spec(spec)
    # dataclasses and typing look up the module while executing its code.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


async def _call(
    run: Callable[[PluginContext], Awaitable[Any]], context: dict[str, Any], timeout: float
) -> Any:
    async with make_client(timeout) as client:
        return await run(PluginContext(**context, client=client))


def _error(exc: BaseException) -> str:
    # Keep useful user-visible failures without dumping a traceback or HTTP credentials.
    detail = redact_text(repr(exc))
    if (upstream := proxy.current()) is not None and upstream.auth:
        detail = detail.replace(upstream.auth, "[скрыто]")
    return detail[:200]


def _result(check: Check) -> dict[str, Any]:
    if (
        not isinstance(check.status, Status)
        or not isinstance(check.id, str)
        or not PLUGIN_ID.fullmatch(check.id)
        or check.id.startswith(_DIAGNOSTIC)
    ):
        return {
            "error": "недопустимый статус или ID: нужен собственный префикс "
            "(например ACME-WEB-001), никогда SUV- и не PLUGIN-ERROR-"
        }
    try:
        return {k: v for k, v in check.to_dict().items() if k not in {"law_url", "accepted"}}
    except Exception:
        return {"error": "неверный формат результата проверки"}


def _run(request: dict[str, Any]) -> dict[str, Any]:
    plugin = Plugin(**request["plugin"])
    proxy.set_current(proxy.Proxy(**p) if (p := request["proxy"]) is not None else None)
    name = plugin.name
    try:
        module = _import(plugin)
        name = redact_text(str(getattr(module, "NAME", name)))[:200] or name
    except BaseException as exc:
        return {"name": name, "error": f"плагин не загрузился: {_error(exc)}"}
    run = getattr(module, "run", None)
    if not callable(run) or not inspect.iscoroutinefunction(run):
        return {"name": name, "error": "в плагине нет функции async def run(ctx)"}
    callback = cast(Callable[[PluginContext], Awaitable[Any]], run)
    try:
        checks = asyncio.run(_call(callback, request["context"], request["timeout"]))
    except BaseException as exc:  # SystemExit and cancellation belong only to this worker
        return {"name": name, "error": f"плагин завершился с ошибкой {_error(exc)}"}
    if not isinstance(checks, list) or not all(isinstance(check, Check) for check in checks):
        return {"name": name, "error": "плагин вернул не список проверок Check"}
    return {"name": name, "checks": [_result(check) for check in checks]}


def main() -> None:
    # Standard output belongs exclusively to the wire format. Accidental prints in
    # a plugin, including from imported dependencies, cannot corrupt the caller's JSON.
    with os.fdopen(os.dup(1), "wb") as reply, open(os.devnull, "wb") as quiet:
        os.dup2(quiet.fileno(), 1)
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        sys.stdin.close()
        try:
            if len(raw) > MAX_REQUEST:
                raise ValueError("request too large")
            data = _encode(_run(json.loads(raw)))
        except Exception:
            data = _encode({"error": "неверный формат запроса или результата плагина"})
        if len(data) > MAX_RESPONSE:
            data = _encode({"error": "плагин вернул слишком большой ответ"})
        reply.write(data)


if __name__ == "__main__":
    main()
