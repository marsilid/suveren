"""Plugins: loaded only when named, isolated when they misbehave, never SUV- IDs."""

import asyncio
import json
import os
import runpy
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest
from test_e2e import offline, run_cli  # noqa: F401  (the fixture)

from suveren.checks import Status
from suveren.plugins import PluginContext, PluginError, load, run_plugin

EXAMPLE = Path(__file__).parent.parent / "examples" / "plugins" / "security_txt.py"


def plugin_file(tmp_path, body: str) -> Path:
    path = tmp_path / "p.py"
    path.write_text(
        "from suveren.checks import Check, Status\nNAME = 'тест'\n" + body, encoding="utf-8"
    )
    return path


def ctx(client=None):
    return PluginContext("site.ru", "site.ru", "https://site.ru/", "<html></html>", {}, [], client)


def run(plugin, **kw):
    return asyncio.run(run_plugin(plugin, ctx(), **kw))


def test_a_good_plugin_returns_its_checks(tmp_path):
    p = load(str(plugin_file(tmp_path, (
        "async def run(ctx):\n"
        "    return [Check('Плагины', 'Есть страница', Status.OK, ctx.host, id='ACME-WEB-001')]\n"
    ))))  # fmt: skip
    (check,) = run(p)
    assert (check.id, check.status, check.details) == ("ACME-WEB-001", Status.OK, "site.ru")


@pytest.mark.parametrize(
    ("body", "said"),
    [
        ("async def run(ctx):\n    raise RuntimeError('упал')\n", "ошибкой"),
        ("import asyncio\nasync def run(ctx):\n    await asyncio.sleep(30)\n", "не уложился"),
        ("async def run(ctx):\n    return 'не список'\n", "не список"),
        (
            "async def run(ctx):\n    return [Check('x', 'y', Status.OK, id='SUV-WEB-004')]\n",
            "никогда SUV-",
        ),
    ],
)
def test_a_misbehaving_plugin_costs_only_its_own_verdict(tmp_path, body, said):
    timeout = 2 if said == "не уложился" else 10
    (check,) = run(load(str(plugin_file(tmp_path, body))), timeout=timeout)
    assert check.status is Status.UNKNOWN and said in check.details


def test_loading_errors_are_clear(tmp_path):
    with pytest.raises(PluginError, match="не найден"):
        load(str(tmp_path / "missing.py"))
    for body, why in [
        ("def run(ctx):\n    return []\n", "async def run"),
        ("import no_such_module_here\n", "не загрузился"),
    ]:
        [check] = run(load(str(plugin_file(tmp_path, body))))
        assert check.status is Status.UNKNOWN and why in check.details


def test_security_txt_example_follows_rfc_9116():
    verdict = runpy.run_path(str(EXAMPLE))["verdict"]
    now = datetime(2026, 10, 22, tzinfo=UTC)
    good = "Contact: mailto:security@site.ru\nExpires: 2027-10-01T00:00:00Z\n"
    assert verdict(200, "text/plain", good, now).status is Status.OK
    lower = "Contact: https://g.co/vulnz\nExpires: 2030-04-01t00:00:00z\n"  # www.google.com
    assert verdict(200, "text/plain", lower, now).status is Status.OK
    assert verdict(404, "text/html", "", now).status is Status.WARN
    assert verdict(403, "text/html", "", now).status is Status.UNKNOWN  # a bot wall
    expired = "Contact: mailto:s@site.ru\nExpires: 2025-01-01T00:00:00Z\n"
    assert "истёк" in verdict(200, "text/plain", expired, now).details
    assert "Contact" in verdict(200, "text/plain", "Expires: 2027-01-01T00:00:00Z", now).details


def test_scan_with_a_plugin_end_to_end(offline, tmp_path):  # noqa: F811
    case = offline("lab-good")
    # The worker is an actual process; the parent's HTTP mocks cannot leak into it.
    plugin = plugin_file(tmp_path, (
        "from suveren.checks import Evidence\n"
        "from suveren.plugins import GROUP_PLUGINS\n"
        "NAME = 'Моя проверка'\n"
        "print('вывод из импорта не попадёт в JSON')\n"
        "async def run(ctx):\n"
        "    assert ctx.html and ctx.client is not None\n"
        "    print('вывод плагина не попадёт в JSON')\n"
        "    return [Check(GROUP_PLUGINS, 'Проверен контекст', Status.WARN, ctx.host,\n"
        "                  id='EX-LOCAL-001',\n"
        "                  evidence=[Evidence('url', 'Адрес', ctx.final_url)])]\n"
    ))  # fmt: skip
    result = run_cli(
        tmp_path,
        case.host,
        "--plugin",
        str(plugin),
        "--json",
        "-",
        "-o",
        str(tmp_path / "r.html"),
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    plugin_checks = [c for c in data["checks"] if c["id"] == "EX-LOCAL-001"]
    assert plugin_checks and plugin_checks[0]["status"] == "warn"
    assert plugin_checks[0]["group"] == "Проверки из плагинов"
    assert plugin_checks[0]["details"] == case.host
    assert plugin_checks[0]["evidence"][0]["value"] == f"https://{case.host}/"
    assert data["schema_version"] == "1.13"
    # The report says plainly that third-party code took part.
    assert data["plugins"] == [{"name": "Моя проверка", "source": str(plugin)}]
    html = (tmp_path / "r.html").read_text(encoding="utf-8")
    assert "Проверки из плагинов" in html and "Отчёт с плагинами" in html


def _plugin(tmp_path, body, name="bad"):
    path = tmp_path / f"{name}.py"
    path.write_text(body, encoding="utf-8")
    return load(str(path))


def test_plugin_that_calls_sys_exit_costs_only_its_verdict(tmp_path):
    plugin = _plugin(tmp_path, "import sys\nasync def run(ctx):\n    sys.exit(3)\n")
    [check] = asyncio.run(run_plugin(plugin, ctx()))
    assert check.status is Status.UNKNOWN and "SystemExit(3)" in check.details


@pytest.mark.parametrize("phase", ["import", "run"])
def test_synchronous_plugin_stops_instead_of_finishing_after_timeout(tmp_path, phase):
    marker = tmp_path / "work.log"
    loop = (
        "for _ in range(1200):\n"
        "    with marker.open('ab') as out:\n"
        "        out.write(b'.')\n"
        "    time.sleep(0.01)\n"
    )
    header = f"import time\nfrom pathlib import Path\nmarker = Path({str(marker)!r})\n"
    if phase == "import":
        body = header + loop + "async def run(ctx):\n    return []\n"
    else:
        import textwrap

        body = header + "async def run(ctx):\n" + textwrap.indent(loop, "    ")
    plugin = _plugin(tmp_path, body)
    assert not marker.exists()  # loading a reference does not execute its Python
    started = datetime.now(UTC)
    [check] = asyncio.run(run_plugin(plugin, ctx(), timeout=2.0))
    assert (datetime.now(UTC) - started).total_seconds() < 8
    assert "не уложился" in check.details and "процесс остановлен" in check.details
    count = marker.stat().st_size
    assert count > 0  # the worker was really running, not merely queued
    asyncio.run(asyncio.sleep(0.15))
    assert marker.stat().st_size == count  # the worker cannot make progress after return


def test_plugin_with_dataclass_and_future_annotations_loads(tmp_path):
    body = (
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "@dataclass\nclass Row:\n    name: str\n"
        "async def run(ctx):\n    return []\n"
    )
    assert asyncio.run(run_plugin(_plugin(tmp_path, body, "dc"), ctx())) == []


def test_plugin_that_exits_on_import_is_a_diagnostic(tmp_path):
    [check] = run(_plugin(tmp_path, "import sys\nsys.exit(1)\n", "exits"))
    assert check.status is Status.UNKNOWN and "не загрузился: SystemExit(1)" in check.details


# --- Real failures: what plugins out in the wild actually do -------------------------


@pytest.mark.parametrize(
    ("raise_", "said"),
    [
        # Neither is an Exception: raised into the scan's loop they stopped or cancelled
        # the whole scan.
        ("KeyboardInterrupt()", "KeyboardInterrupt"),
        ("asyncio.CancelledError()", "CancelledError"),
        ("GeneratorExit()", "GeneratorExit"),
    ],
)
def test_plugin_base_exceptions_do_not_stop_the_scan(tmp_path, raise_, said):
    body = f"import asyncio\nasync def run(ctx):\n    raise {raise_}\n"
    plugin = _plugin(tmp_path, body, "base")

    async def scan():
        checks = await run_plugin(plugin, ctx())
        return checks, "скан продолжился"

    [check], after = asyncio.run(scan())
    assert after == "скан продолжился"
    assert check.status is Status.UNKNOWN and said in check.details


def test_plugin_whose_request_fails_costs_only_its_verdict(tmp_path):
    # Mock in the worker itself so there is no real request in any process.
    body = (
        "import httpx\n"
        "def refuse(request):\n"
        "    raise httpx.ConnectError('connection refused', request=request)\n"
        "async def run(ctx):\n"
        "    async with httpx.AsyncClient(transport=httpx.MockTransport(refuse)) as client:\n"
        "        await client.get('https://no-network.example/')\n"
        "    return []\n"
    )
    [check] = asyncio.run(run_plugin(_plugin(tmp_path, body, "net"), ctx()))
    assert check.status is Status.UNKNOWN and "ConnectError" in check.details


def test_one_broken_plugin_does_not_take_the_next_one_down(tmp_path):
    from suveren.plugins import run_plugins

    bad = _plugin(tmp_path, "async def run(ctx):\n    raise KeyboardInterrupt\n", "bad")
    good = _plugin(
        tmp_path,
        "from suveren.checks import Check, Status\n"
        "async def run(ctx):\n"
        "    return [Check('Плагины', 'Хорошо', Status.OK, id='ACME-WEB-001')]\n",
        "good",
    )
    checks = asyncio.run(run_plugins([bad, good], ctx()))
    assert [c.id for c in checks] == ["PLUGIN-ERROR-000", "ACME-WEB-001"]


def test_a_bad_id_drops_only_that_check(tmp_path):
    body = (
        "from suveren.checks import Check, Status\n"
        "async def run(ctx):\n"
        "    return [Check('Плагины', 'Хорошо', Status.OK, id='ACME-WEB-001'),\n"
        "            Check('Плагины', 'Чужой', Status.OK, id='SUV-WEB-004')]\n"
    )
    checks = asyncio.run(run_plugin(_plugin(tmp_path, body, "mixed"), ctx()))
    assert [c.id for c in checks] == ["ACME-WEB-001", "PLUGIN-ERROR-000"]


def test_scan_with_a_crashing_plugin_still_reports(offline, tmp_path):  # noqa: F811
    # Any failed plugin crashed the report: its PLUGIN-ERROR-000 was looked up in the
    # catalogue of our own sections (advice.unchecked).
    case = offline("lab-good")
    crash = tmp_path / "crash.py"
    crash.write_text("async def run(ctx):\n    raise RuntimeError('упал')\n", encoding="utf-8")
    out = tmp_path / "r.json"
    result = run_cli(
        tmp_path,
        case.host,
        "--plugin",
        str(crash),
        "--json",
        str(out),
        "-o",
        str(tmp_path / "r.html"),
    )
    assert result.exit_code == 0, result.output
    data = json.loads(out.read_text(encoding="utf-8"))
    ids = {c["id"]: c for c in data["checks"]}
    assert ids["PLUGIN-ERROR-000"]["status"] == "unknown"
    assert "упал" in ids["PLUGIN-ERROR-000"]["details"]
    # The rest of the scan is all there.
    assert {"SUV-MAIL-001", "SUV-WEB-007", "SUV-PD-001"} <= ids.keys()


def test_cancelling_the_scan_still_cancels_the_plugin(tmp_path):
    marker = tmp_path / "work.log"
    body = (
        "import time\nfrom pathlib import Path\n"
        f"marker = Path({str(marker)!r})\n"
        "async def run(ctx):\n"
        "    for _ in range(1200):\n"
        "        with marker.open('ab') as out:\n"
        "            out.write(b'.')\n"
        "        time.sleep(0.01)\n"
    )
    plugin = load(str(plugin_file(tmp_path, body)))

    async def scan():
        task = asyncio.create_task(run_plugin(plugin, ctx()))
        async with asyncio.timeout(10):
            while not marker.exists():
                await asyncio.sleep(0.02)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        count = marker.stat().st_size
        await asyncio.sleep(0.15)
        assert marker.stat().st_size == count

    asyncio.run(scan())


def test_cancel_during_transport_start_still_reaps_the_worker(tmp_path, monkeypatch):
    from suveren import plugins

    plugin = _plugin(tmp_path, "async def run(ctx):\n    return []\n")
    ready = plugins._WorkerPipe.connection_made

    async def scan():
        task = asyncio.create_task(run_plugin(plugin, ctx()))
        started = []

        def cancel_on_connection(self, transport):
            ready(self, transport)
            started.append((self, transport))
            task.cancel()

        monkeypatch.setattr(plugins._WorkerPipe, "connection_made", cancel_on_connection)
        with pytest.raises(asyncio.CancelledError):
            await task
        [(worker, transport)] = started
        await asyncio.wait_for(asyncio.shield(worker.closed), timeout=5)
        assert transport.get_returncode() is not None

    asyncio.run(scan())


def test_failures_from_two_plugins_remain_in_one_stable_diagnostic(tmp_path):
    from suveren.plugins import run_plugins

    source = "async def run(ctx):\n    raise RuntimeError('не выполнено')\n"
    first, second = (_plugin(tmp_path, source, name) for name in ("left", "right"))
    first = replace(first, name="левый")
    second = replace(second, name="правый")
    [diagnostic] = asyncio.run(run_plugins([first, second], ctx()))
    assert diagnostic.id == "PLUGIN-ERROR-000"
    assert "левый" in diagnostic.details and "правый" in diagnostic.details


def test_an_importable_module_and_explicit_proxy_work_in_the_worker(tmp_path, monkeypatch):
    from suveren import proxy

    (tmp_path / "example_plugin_provider.py").write_text(
        "import httpx\n"
        "from suveren import proxy\n"
        "from suveren.checks import Check, Status\n"
        "async def run(ctx):\n"
        "    assert isinstance(ctx.client, httpx.AsyncClient)\n"
        "    assert proxy.current().auth.startswith('Basic ')\n"
        "    return [Check('Плагины', 'Есть маршрут', Status.OK, proxy.current().label,\n"
        "                  id='ACME-WEB-007')]\n",
        encoding="utf-8",
    )
    module_paths = (
        os.pathsep.join([str(tmp_path), os.environ["PYTHONPATH"]])
        if ("PYTHONPATH" in os.environ)
        else str(tmp_path)
    )
    monkeypatch.setenv("PYTHONPATH", module_paths)
    before = proxy.current()
    try:
        proxy.set_proxy("http://test:secret@proxy-fixture.example:8080")
        [check] = run(load("example_plugin_provider"))
    finally:
        proxy.set_current(before)
    assert check.status is Status.OK and check.details == "proxy-fixture.example:8080"


def test_large_result_is_a_diagnostic_instead_of_polluting_output(tmp_path):
    plugin = _plugin(tmp_path, (
        "from suveren.checks import Check, Status\n"
        "async def run(ctx):\n"
        "    return [Check('x', 'Large', Status.OK, 'x' * 3_000_000, id='ACME-WEB-001')]\n"
    ))  # fmt: skip
    [check] = run(plugin)
    assert check.status is Status.UNKNOWN and "слишком большой ответ" in check.details
