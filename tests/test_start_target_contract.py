"""Public CLI and persistence contracts; no public network, live browser or active probes."""

import asyncio
import json

import httpx
import pytest
from typer.testing import CliRunner

from suveren import cli
from suveren import scan as scanner
from suveren.collect import Collector, Facts
from suveren.errors import ModuleError, SuverenError
from suveren.history import MalformedReport, NotAReport, compare, load_report
from suveren.models import Report
from suveren.research import read_sites
from suveren.utils import parse_target

HOST = "studio.example"
SECRET = "private-fixture-value"
RUN = CliRunner()


def invoke(*args):
    return RUN.invoke(cli.app, list(args), catch_exceptions=False)


def save(path, data):
    path.write_text(json.dumps(data, ensure_ascii=False), "utf-8")
    return str(path)


@pytest.mark.parametrize(
    "target",
    [
        f"https://{HOST}:8443/catalog?q={SECRET}",
        f"{HOST}:8888/{SECRET}",
        f"ftp://{HOST}/{SECRET}",
        f"https://{HOST}:nonnumeric/?v={SECRET}",
        f"https://login:{SECRET}@{HOST}/",
        f"bad target/{SECRET}",
        f"file:///{SECRET}",
        f"https://[{SECRET}/",
        f"https://{HOST}:",
    ],
)
def test_bad_target_never_enters_scan_or_repeats_raw_data(monkeypatch, target):
    async def never(*args, **kwargs):
        pytest.fail("invalid inputs cannot start a scan")

    monkeypatch.setattr(cli, "run_scan", never)
    result = invoke("scan", target, "--no-report", "-q")
    assert result.exit_code == 2 and result.stderr and SECRET not in result.output


@pytest.mark.parametrize(
    ("raw", "scheme", "path"),
    [
        (f"HTTP://{HOST}:80/Catalog?q={SECRET}#here", "http", "/Catalog"),
        (f"https://{HOST}:443/", "https", "/"),
        (f"{HOST}/MyProject/", None, "/MyProject/"),
    ],
)
def test_target_accepts_only_matching_default_ports_and_preserves_case(raw, scheme, path):
    start = parse_target(raw)
    assert (start.host, start.scheme, start.path) == (HOST, scheme, path)


@pytest.mark.parametrize("scheme", ["http", "https"])
def test_explicit_origin_has_no_implicit_scheme_or_host_retry(scheme):
    calls = []

    def fail(request):
        calls.append(str(request.url))
        raise httpx.ConnectError("fixture unavailable", request=request)

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(fail)) as client:
            collector = Collector(None, client, 1)
            collector.start_scheme, collector.start_path = scheme, "/catalog"
            with pytest.raises(ModuleError):
                await collector.homepage(HOST)

    asyncio.run(run())
    assert calls and set(calls) == {f"{scheme}://{HOST}/catalog"}


def test_list_commands_do_not_merge_named_pages_or_reveal_a_bad_row(tmp_path):
    entries = (
        f"# note\n{HOST} # good\n{HOST}/one\nhttps://{HOST}/two?token={SECRET}\n{HOST}#fragment"
    )
    path = tmp_path / "list.txt"
    path.write_text(entries, "utf-8")
    hosts, bad = cli.read_targets(path)
    sites, also_bad = read_sites(entries)
    assert hosts == [HOST] == [s.domain for s in sites]
    assert len(bad) == len(also_bad) == 3 and bad == also_bad
    assert SECRET not in str(bad) and all(f"строка {i}" in s for i, s in enumerate(bad, 3))


def test_history_identifies_requested_page_not_redirect_or_sensitive_paths(tmp_path):
    a = Report(
        HOST,
        requested_path="/one",
        requested_scheme="https",
        facts={"final_url": "https://studio.example/common"},
    )
    b = Report(HOST, requested_path="/two", requested_scheme="https", facts=a.facts.copy())
    da, db = a.to_dict(), b.to_dict()
    assert da["requested_page"] == {"path": "/one", "scheme": "https"}
    with pytest.raises(SuverenError, match="несопоставимы"):
        compare(da, db)
    old, new = save(tmp_path / "a.json", da), save(tmp_path / "b.json", db)
    result = invoke("diff", old, new)
    assert result.exit_code == 2 and "несопоставимы" in result.output and "→" not in result.output
    for private in ("/session/" + SECRET, "/users/mail%40example.org", "/redacted", None):
        hidden = Report(HOST, requested_path=private).to_dict()
        assert hidden["requested_page"]["path"] is None
        assert SECRET not in json.dumps(hidden)
        change = compare(hidden, da)
        assert change.identity_uncertain and not change.grade_changes and not change.checks
    legacy = {key: value for key, value in da.items() if key != "requested_page"}
    legacy["schema_version"] = "1.12"
    result = invoke("diff", save(tmp_path / "old.json", legacy), new)
    assert result.exit_code == 0 and "изменения не оценивались" in result.output
    assert "→" not in result.output


def test_since_rejects_mismatched_page_before_collecting(tmp_path, monkeypatch):
    async def never(*args, **kwargs):
        pytest.fail("incompatible baseline must fail before collection")

    monkeypatch.setattr(cli, "run_scan", never)
    old = Report(HOST, requested_path="/first", requested_scheme="https").to_dict()
    result = invoke(
        "scan",
        "https://studio.example/second",
        "--since",
        save(tmp_path / "o.json", old),
        "--no-report",
    )
    assert result.exit_code == 2 and "несопоставимы" in result.output


@pytest.mark.parametrize(("threshold", "expected"), [("A", 3), ("B", 6)])
def test_requested_browser_failure_is_incomplete_even_with_clear_html(
    monkeypatch, tmp_path, threshold, expected
):
    async def collect(host, **kwargs):
        return Facts(
            host,
            host,
            start_path=kwargs["start_path"],
            final_url=f"https://{host}/",
            page_status=200,
            html="<html><body>Обычная читаемая стартовая страница.</body></html>",
        )

    async def unavailable(*args, **kwargs):
        raise ModuleError("тестовый браузер недоступен")

    monkeypatch.setattr(scanner, "collect", collect)
    monkeypatch.setattr(scanner, "_render_site", unavailable)
    monkeypatch.setattr(scanner.unknown, "record", lambda *_: None)
    out, html = tmp_path / "r.json", tmp_path / "r.html"
    args = [
        "scan",
        HOST,
        "--quick",
        "--pages",
        "0",
        "--browser",
        "--no-open",
        "-o",
        str(html),
        "--json",
        str(out),
        "--fail-under",
        threshold,
    ]
    result = invoke(*args)
    assert result.exit_code == expected, result.output
    data = json.loads(out.read_text("utf-8"))
    assert data["facts"]["scan_scope"]["browser"] and not data["facts"]["browser_complete"]
    assert data["overall_score"] <= 89 and data["score"] <= 89
    assert any("Chromium" in reason for reason in data["overall_incomplete"])
    page = html.read_text("utf-8")
    assert "запрошенный сбор в Chromium" in page and "тестовый браузер недоступен" in page
    if threshold == "B":
        assert invoke(*args, "--allow-incomplete").exit_code == 0


def test_modern_validation_distinguishes_broken_reports_from_unrelated_files(tmp_path):
    valid = Report(HOST, requested_path="/").to_dict()
    p = tmp_path / "file.json"
    save(p, {"target": HOST, "dependencies": [], "schema_version": "1.12"})
    with pytest.raises(MalformedReport):
        load_report(p)
    for invalid in (
        {**valid, "score": True},
        {**valid, "checks": [{"status": "ok"}]},
        {**valid, "requested_page": {"path": f"/session/{SECRET}", "scheme": "auto"}},
    ):
        save(p, invalid)
        with pytest.raises(MalformedReport) as err:
            load_report(p)
        assert SECRET not in str(err.value)
    save(p, {"target": f"../{SECRET}", "dependencies": []})
    with pytest.raises(MalformedReport) as err:
        load_report(p)
    assert SECRET not in str(err.value)
    save(p, {"unrelated": 1})
    with pytest.raises(NotAReport):
        load_report(p)


def test_scheduler_modes_do_not_report_success_for_empty_or_partial_input(tmp_path, monkeypatch):
    async def good(host, **kwargs):
        return Report(host, requested_path="/")

    async def unavailable(host, **kwargs):
        raise ModuleError("источник недоступен")

    sites = tmp_path / "sites.txt"
    sites.write_text(f"{HOST}\n{HOST}/other\n", "utf-8")
    monkeypatch.setattr(cli, "run_scan", good)
    result = invoke("watch", str(sites), "--state", str(tmp_path / "w"), "--once", "--strict")
    assert result.exit_code == 1 and "пропущена" in result.output
    out = str(tmp_path / "partial")
    result = invoke("research", str(sites), "--out", out, "--strict")
    assert result.exit_code == 1 and "Неполная сводка" in result.output
    monkeypatch.setattr(cli, "run_scan", unavailable)
    result = invoke("research", str(sites), "--out", str(tmp_path / "zero"))
    assert result.exit_code == 1 and "Нет проверенных сайтов" in result.output
    assert not (tmp_path / "zero" / "summary.html").exists()
    empty = invoke("research", str(sites), "--out", str(tmp_path / "missing"), "--summary-only")
    assert empty.exit_code == 1 and not (tmp_path / "missing").exists()


def test_company_validates_before_showing_header_or_reading_sources(monkeypatch):
    async def never(*args, **kwargs):
        pytest.fail("invalid company does not reach external lookups")

    monkeypatch.setattr(cli, "run_company", never)
    result = invoke("company", f"bad target/{SECRET}", "--no-report")
    assert result.exit_code == 2 and SECRET not in result.output


def test_missing_identity_is_not_made_comparable_by_a_second_export():
    report = Report(HOST, requested_path="/catalog;session=" + SECRET)
    assert report.to_dict()["requested_page"]["path"] is None
    assert report.for_export().to_dict()["requested_page"]["path"] is None
