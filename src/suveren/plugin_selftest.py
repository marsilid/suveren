"""Offline check that a packaged parent can invoke its own plugin worker."""

import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory

from suveren.checks import Status
from suveren.plugins import PluginContext, load, run_plugin


def main() -> None:
    with TemporaryDirectory(prefix="suveren-plugin-selftest-") as temp:
        path = Path(temp) / "smoke.py"
        path.write_text(
            "from suveren.checks import Check, Status\n"
            "async def run(ctx):\n"
            "    print('stdout from a plugin must not reach the parent')\n"
            "    return [Check('Smoke', 'Worker', Status.OK, ctx.host, id='TEST-WORKER-001')]\n",
            encoding="utf-8",
        )
        host = "plugin-selftest.example"
        result = asyncio.run(run_plugin(load(str(path)), PluginContext(host, host, None, "", {})))
        if [(c.id, c.status, c.details) for c in result] != [("TEST-WORKER-001", Status.OK, host)]:
            raise SystemExit("The plugin worker did not return the expected offline result")
    print("OK")
