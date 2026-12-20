"""Reliability regressions: these tests use only fake responses and local files."""

import asyncio
import errno
import json
import os
import time
from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from typer.testing import CliRunner

from suveren import cache, net, ruregistries, watch
from suveren.blocklist import DOMAINS, IP_LISTS, run_blocklist
from suveren.checks import Check, Status
from suveren.cli import app
from suveren.collect import Collector, NetInfo
from suveren.dnsutil import DnsLookupError
from suveren.errors import ModuleError
from suveren.history import compare
from suveren.models import Report


def test_staleness_changes_as_soon_as_the_cutoff_is_exceeded(tmp_path):
    path = tmp_path / "list.txt"
    path.write_text("entry\n", "utf-8")
    age = time.time() - (cache.STALE_DAYS * 86400 + 600)
    os.utime(path, (age, age))
    assert cache.stale_days(path) == cache.STALE_DAYS


def test_cancelled_download_keeps_previous_file_and_cleans_part(tmp_path, monkeypatch):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))
    path = tmp_path / "list.txt"
    path.write_bytes(b"valid cached list\n")

    async def go():
        wrote_chunk = asyncio.Event()

        class Stream(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield b"a" * 65536
                wrote_chunk.set()
                await asyncio.Event().wait()

        transport = httpx.MockTransport(lambda r: httpx.Response(200, stream=Stream()))
        async with httpx.AsyncClient(transport=transport) as client:
            task = asyncio.create_task(
                cache.fetch_cached(client, "https://source.test/list", path.name, refresh=True)
            )
            await asyncio.wait_for(wrote_chunk.wait(), 2)
            assert list(tmp_path.glob("*.part"))
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(go())
    assert path.read_bytes() == b"valid cached list\n"
    assert not list(tmp_path.glob("*.part"))


@pytest.mark.parametrize("status", [200, 206])
def test_partial_download_is_not_promoted(tmp_path, monkeypatch, status):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))
    monkeypatch.setattr(cache, "MAX_DATASET_BYTES", 8)
    old = tmp_path / "list.txt"
    old.write_bytes(b"good\n")

    class Stream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"new data continues beyond the cap\n"

    async def go():
        transport = httpx.MockTransport(lambda r: httpx.Response(status, stream=Stream()))
        async with httpx.AsyncClient(
            transport=transport, event_hooks={"response": [net.bound_body]}
        ) as client:
            return await cache.fetch_cached(
                client, "https://source.test/list", old.name, refresh=True
            )

    path, note = asyncio.run(go())
    assert note and "копия" in note
    assert path.read_bytes() == b"good\n" and not list(tmp_path.glob("*.part"))


def test_independent_list_timestamps(tmp_path, monkeypatch):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))
    (tmp_path / f"blocklist-{DOMAINS}").write_text("listed.test\n", "utf-8")
    for name in IP_LISTS:
        (tmp_path / f"blocklist-{name}").write_text("192.0.2.3\n", "utf-8")
    stale = tmp_path / f"blocklist-{IP_LISTS[0]}"
    yesterday = time.time() - 40 * 86400
    os.utime(stale, (yesterday, yesterday))

    async def go():
        transport = httpx.MockTransport(lambda r: httpx.Response(503))
        async with httpx.AsyncClient(transport=transport) as client:
            return await run_blocklist(client, "site.test", ["192.0.2.5"])

    checks, notes = asyncio.run(go())
    domain, addresses = checks
    assert domain.status is Status.OK and addresses.status is Status.UNKNOWN
    assert "40-дневной" in addresses.details and notes
    assert len(addresses.evidence) == 2
    assert addresses.evidence[0].value != addresses.evidence[1].value
    assert IP_LISTS[0] in addresses.evidence[0].what


def test_missing_ip_feed_does_not_hide_domain_match(tmp_path, monkeypatch):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))
    (tmp_path / f"blocklist-{DOMAINS}").write_text("listed.test\n", "utf-8")

    async def go():
        transport = httpx.MockTransport(lambda r: httpx.Response(200, text="Temporary error"))
        async with httpx.AsyncClient(transport=transport) as client:
            return await run_blocklist(client, "listed.test", ["192.0.2.5"])

    checks, notes = asyncio.run(go())
    assert [c.status for c in checks] == [Status.FAIL, Status.UNKNOWN]
    assert len(notes) == 2 and not (tmp_path / f"blocklist-{IP_LISTS[0]}").exists()


def test_partial_dns_keeps_positive_ip_evidence_but_cannot_clear_a_site(tmp_path, monkeypatch):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))
    (tmp_path / f"blocklist-{DOMAINS}").write_text("listed.test\n", "utf-8")
    for name in IP_LISTS:
        (tmp_path / f"blocklist-{name}").write_text("192.0.2.3\n", "utf-8")

    async def go(address):
        transport = httpx.MockTransport(lambda r: pytest.fail("fresh lists must stay offline"))
        async with httpx.AsyncClient(transport=transport) as client:
            return await run_blocklist(client, "site.test", [address], ip_incomplete=True)

    ok, _ = asyncio.run(go("192.0.2.5"))
    hits, _ = asyncio.run(go("192.0.2.3"))
    assert ok[1].status is Status.UNKNOWN and "охват IP неполный" in ok[1].details
    assert hits[1].status is Status.WARN and "192.0.2.3" in hits[1].details


def test_old_register_cannot_clear_a_counterparty(tmp_path, monkeypatch):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))
    path = tmp_path / "ru" / "fedsfm.html"
    path.parent.mkdir()
    path.write_text(
        "<h1>Перечень террористов и экстремистов</h1>"
        "<p>Организации</p><ol><li>1. ООО Пример, ИНН: 7707083893</li></ol>",
        "utf-8",
    )
    age = time.time() - 2 * 86400
    os.utime(path, (age, age))

    async def go():
        transport = httpx.MockTransport(lambda r: httpx.Response(503))
        async with httpx.AsyncClient(transport=transport) as client:
            return await ruregistries.screen(client, {"ИНН": "7810962785"}, None)

    result = asyncio.run(go())
    assert result.stale and result.error is None and not result.matches and not result.partial
    assert ruregistries.list_check(result, asked=True).status is Status.UNKNOWN


def test_cached_offline_expires_without_a_probe(monkeypatch):
    ticks = [100.0]
    monkeypatch.setattr(net.time, "monotonic", lambda: ticks[0])
    net.note_unreachable(OSError(errno.ENETUNREACH, "no route"))
    assert net.offline()
    ticks[0] += net.OFFLINE_TTL
    assert net.offline() is None


def test_success_on_existing_fallback_clears_route_failure(monkeypatch):
    monkeypatch.setattr(net.proxy, "current", lambda: None)
    monkeypatch.setattr(
        net, "public_addresses", AsyncMock(return_value=["2001:db8::1", "192.0.2.1"])
    )
    connect = AsyncMock(side_effect=[OSError(errno.ENETUNREACH, "no route"), ("reader", "writer")])
    monkeypatch.setattr(net.asyncio, "open_connection", connect)
    net.note_unreachable(OSError(errno.ENETUNREACH, "prior route failure"))
    assert asyncio.run(net.open_public("example.test", 443, 1)) == ("reader", "writer")
    assert connect.await_count == 2 and net.offline() is None


def test_dns_uses_aaaa_of_the_original_host_and_flags_missing_reply(monkeypatch):
    record = ("example.test", "AAAA")

    class Resolver:
        def __init__(self):
            self.calls = []
            self.dual = False

        async def resolve(self, host, kind):
            self.calls.append((host, kind))
            assert host == "example.test"
            if self.dual and kind == "AAAA":
                raise DnsLookupError("no response")
            if kind == "A":
                return ["192.0.2.3"] if self.dual else []
            return ["2001:db8::3"]

    async def make_net(_, addr):
        return NetInfo(addr)

    monkeypatch.setattr(Collector, "net_info", make_net)
    resolver = Resolver()
    collector = Collector(resolver, None, 1)  # type: ignore[arg-type]
    assert [n.ip for n in asyncio.run(collector.web(record[0]))] == ["2001:db8::3"]
    assert resolver.calls == [(record[0], "A"), record] and not collector.web_dns_gap
    resolver.dual = True
    assert [n.ip for n in asyncio.run(collector.web(record[0]))] == ["192.0.2.3"]
    assert "AAAA" in collector.web_dns_gap


def _report(host, status=Status.OK):
    return Report(
        host,
        requested_path="/",
        checks=[Check("Безопасность сайта", "Принудительный HTTPS (HSTS)", status)],
    )


def test_watch_recovers_from_a_corrupt_latest_snapshot(tmp_path):
    host = "example.test"
    folder = tmp_path / host
    folder.mkdir()
    (folder / "20260101-000000.json").write_text(
        json.dumps(_report(host).to_dict(), default=str), "utf-8"
    )
    (folder / "20260101-000001.json").write_text('{"target": []}', "utf-8")
    bad = time.time() + 1
    os.utime(folder / "20260101-000001.json", (bad, bad))
    run = asyncio.run(
        watch.watch_round([host], tmp_path, AsyncMock(return_value=_report(host, Status.WARN)))
    )
    result = run[0]
    assert result.report and result.report.exists() and not list(folder.glob("*.part"))
    assert result.note and "читаемый" in result.note
    assert result.changes and result.changes.checks[0].before == "ok"


def test_watch_failed_snapshot_write_preserves_the_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "snapshot.json"
    path.write_text('{"old": true}', "utf-8")

    def failed_replace(self, target):
        raise OSError(errno.ENOSPC, "no space")

    monkeypatch.setattr(Path, "replace", failed_replace)
    with pytest.raises(OSError):
        watch._write_snapshot(path, {"new": True})
    assert path.read_text("utf-8") == '{"old": true}'
    assert not list(tmp_path.glob("*.part"))


def test_watch_marks_unknown_transition_and_coverage_only_changes():
    old = _report("example.test", Status.FAIL).to_dict()
    new = _report("example.test", Status.UNKNOWN).to_dict()
    new["overall_incomplete"] = ["страница не прочитана"]
    changes = compare(old, new)
    description = "\n".join(watch.describe(changes))
    assert "страница не прочитана" in description and "fail → unknown" in description
    assert "✓" not in description
    same = {**old, "overall_incomplete": ["страница не прочитана"]}
    assert watch.has_changes(compare(old, same))


def test_watch_once_failure_exits_nonzero(tmp_path, monkeypatch):
    sites = tmp_path / "sites.txt"
    sites.write_text("example.test\n", "utf-8")
    monkeypatch.setattr("suveren.cli.run_scan", AsyncMock(side_effect=ModuleError("нет отчёта")))
    result = CliRunner().invoke(
        app, ["watch", str(sites), "--once", "--state", str(tmp_path / "w")]
    )
    assert result.exit_code == 1 and "нет отчёта" in result.output
