"""Passive and owner-only safety gates using local stubs, with no external connections."""

import asyncio
from contextlib import asynccontextmanager

import httpx
import pytest
from typer.testing import CliRunner

from suveren import cli, ownership, ownsite, scan
from suveren.checks import Check, Status
from suveren.collect import Facts
from suveren.errors import ModuleError
from suveren.models import Report

HOST = "site.example"


def test_cli_passes_the_exact_proved_host_only_after_success(monkeypatch):
    seen = []

    async def verified(host, timeout):
        assert host == HOST
        return ownership.Proof(True, "подтверждено тестовой заглушкой")

    async def refused(host, timeout):
        return ownership.Proof(False, "нет подтверждения")

    async def review(host, **kwargs):
        seen.append((host, kwargs["authorized_host"]))
        return Report(host)

    monkeypatch.setattr(cli, "_prove_ownership", verified)
    monkeypatch.setattr(cli, "run_scan", review)
    monkeypatch.setattr(ownership, "instructions", lambda _: "Проверка владельца не прошла.")
    runner = CliRunner()
    options = ["scan", HOST, "--quick", "--no-report"]
    result = runner.invoke(cli.app, [*options, "--own-site"])
    assert result.exit_code == 0, result.output
    result = runner.invoke(cli.app, options)
    assert result.exit_code == 0, result.output
    monkeypatch.setattr(cli, "_prove_ownership", refused)
    result = runner.invoke(cli.app, [*options, "--own-site"])
    assert result.exit_code != 0
    assert seen == [(HOST, HOST), (HOST, None)]


@pytest.mark.parametrize("authorized_host", [None, "other.example"])
def test_run_scan_rejects_unconfirmed_active_scope_before_collecting(monkeypatch, authorized_host):
    async def no_collect(*args, **kwargs):
        pytest.fail("unconfirmed active checks must not start")

    monkeypatch.setattr(scan, "collect", no_collect)
    with pytest.raises(ModuleError, match="подтверждения именно указанного сайта"):
        asyncio.run(scan.run_scan(HOST, ownsite=True, authorized_host=authorized_host))


def test_owner_only_request_stops_when_a_website_redirect_leaves_scope():
    requested = []

    def handle(request):
        requested.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://www.site.example/info"})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
            await ownsite.get_on_site(client, f"https://{HOST}/info", HOST)

    with pytest.raises(ModuleError, match="перенаправление за пределы"):
        asyncio.run(go())
    assert requested == [f"https://{HOST}/info"]


def test_website_ownership_is_not_assumed_to_authorize_other_service_probes(monkeypatch):
    async def exposed_files(_client, host):
        assert host == HOST
        return Check(
            ownsite.GROUP_OWN, "Открытые служебные файлы (.git, .env)", Status.OK, "Заглушка"
        )

    async def tls(host, _timeout):
        assert host == HOST
        return ownsite.DeepTls()

    async def no_mail(*args, **kwargs):
        pytest.fail("active probes elsewhere require their own authorization")

    monkeypatch.setattr(ownsite, "exposed_files_check", exposed_files)
    monkeypatch.setattr(ownsite, "probe_deep_tls", tls)
    monkeypatch.setattr(ownsite, "collect_mail_transport", no_mail)
    checks = asyncio.run(ownsite.run_own_site_checks(None, HOST, 5, authorized_host=HOST))
    assert checks[-1].id == "SUV-OWN-003"
    assert checks[-1].status is Status.UNKNOWN and "не даёт разрешения" in checks[-1].details

    monkeypatch.setattr(ownsite, "exposed_files_check", no_mail)
    monkeypatch.setattr(ownsite, "probe_deep_tls", no_mail)
    checks = asyncio.run(
        ownsite.run_own_site_checks(None, HOST, 5, authorized_host=HOST, only={"SUV-OWN-003"})
    )
    assert [c.id for c in checks] == ["SUV-OWN-003"]


@pytest.mark.parametrize(("pages", "sitemap_count"), [(1, 0), (2, 1)])
def test_ordinary_pages_and_sitemap_together_stay_within_the_limit(
    monkeypatch, pages, sitemap_count
):
    base = f"https://{HOST}/"
    facts = Facts(
        HOST,
        HOST,
        final_url=base,
        page_status=200,
        html='<a href="/contact">Контакты</a>' + "<p>текст</p>" * 200,
    )
    observed = []
    sitemap_calls = []

    @asynccontextmanager
    async def client(_timeout):
        yield None

    async def sitemap(_client, url):
        sitemap_calls.append(url)
        return [base + "cart", base + "order"]

    async def fetch(_client, urls, *, skipped=None):
        observed.extend(urls)
        return []

    monkeypatch.setattr(scan, "make_client", client)
    monkeypatch.setattr(scan, "sitemap_urls", sitemap)
    monkeypatch.setattr(scan, "fetch_pages", fetch)
    run = scan._Run(HOST, 5, "auto", False, lambda *_: None)
    asyncio.run(scan._load_pages(run, facts, browser=False, pages=pages, consent=False))
    assert len(observed) == pages and observed[0] == base + "contact"
    assert len(sitemap_calls) == sitemap_count
