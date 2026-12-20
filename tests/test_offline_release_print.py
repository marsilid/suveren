"""The release print check uses local content, rejects skipped/malformed output."""

import asyncio
import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from suveren import egress, render, report_selftest

SPEC = importlib.util.spec_from_file_location(
    "verify_print", Path(__file__).parents[1] / "tools/verify_report_sample.py"
)
verify_print = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify_print)


def test_print_is_offline_and_blocks_http_before_resolution(monkeypatch):
    context = SimpleNamespace(route=AsyncMock())
    session = render.BrowserSession(allow_files=True)
    session._browser = SimpleNamespace(new_context=AsyncMock(return_value=context), version="123")
    asyncio.run(session._new_context())
    args = session._browser.new_context.await_args.kwargs
    assert args["offline"] is True and args["service_workers"] == "block"
    route = SimpleNamespace(
        request=SimpleNamespace(url="https://asset.invalid/font.woff2"),
        abort=AsyncMock(),
        fallback=AsyncMock(),
    )
    monkeypatch.setattr(render, "public_addresses", lambda *_: pytest.fail("unexpected DNS"))
    asyncio.run(session._only_public(route))
    route.abort.assert_awaited_once()
    route.fallback.assert_not_awaited()
    # No public-network fallback in the transport, even for browser activity outside page routes.
    writer = SimpleNamespace(write=lambda _data: None, drain=AsyncMock())
    monkeypatch.setattr(egress, "open_public", lambda *_: pytest.fail("unexpected connection"))
    asyncio.run(session._egress._handle(None, writer))
    writer.drain.assert_awaited_once()
    route.request.url = "file://store.invalid/report.html"
    asyncio.run(session._only_public(route))
    route.fallback.assert_not_awaited()
    route.request.url = "file:///synthetic/report.html"
    asyncio.run(session._only_public(route))
    route.fallback.assert_awaited_once()


def test_selftest_does_not_replace_an_existing_directory(tmp_path):
    with pytest.raises(FileExistsError):
        asyncio.run(report_selftest.write_sample(tmp_path))


@pytest.mark.parametrize("damage", ["missing row", "empty last page", "summary too long", None])
def test_extracted_text_gate_checks_the_last_sheet_and_all_rows(tmp_path, monkeypatch, damage):
    for name in ("full", "summary"):
        (tmp_path / f"{name}.html").write_text("<html>print-check.invalid</html>")
    full = [
        "print-check.invalid " + " ".join(f"Record-{i:02}" for i in range(25)),
        "Release-Sample-End.",
    ]
    summary = ["print-check.invalid Сводка для клиента"]
    if damage == "missing row":
        full[0] = full[0].replace("Record-02", "")
    if damage == "empty last page":
        full.append("")
    if damage == "summary too long":
        summary.append("Лишняя страница.")
    monkeypatch.setattr(verify_print, "pages", lambda p: full if p.stem == "full" else summary)
    if damage:
        with pytest.raises(ValueError):
            verify_print.verify(tmp_path)
    else:
        verify_print.verify(tmp_path)
