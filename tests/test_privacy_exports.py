"""Synthetic local fixtures: shareable reports must not retain private URL parts."""

import json

import pytest
from typer.testing import CliRunner

from suveren import cli, menu, ownership
from suveren.catalog import BY_ID
from suveren.checks import Check, Evidence, Status
from suveren.company import CompanyReport
from suveren.consent import ConsentProbe, Request
from suveren.errors import SuverenError
from suveren.formleaks import PLAIN, Canaries, FormLeaks, Leak, leak_check
from suveren.models import Category, Dependency, Report
from suveren.privacy import redact_reference, redact_text
from suveren.render import FormProbe
from suveren.report import render_html, render_summary_html, web_url, write_company
from suveren.sarif import sarif_text

FIXTURE_URL = (
    "https://sample-user:sample-pass@example.invalid/invite/sample-path"
    "?reference=sample-query#sample-fragment"
)
RELATIVE = "/public.js?reference=sample-relative#sample-relative-fragment"
FORBIDDEN = (
    "sample-user", "sample-pass", "sample-path", "sample-query", "sample-fragment",
    "sample-relative",
)  # fmt: skip


def report_for(host="example.invalid"):
    spec = BY_ID["SUV-WEB-004"]
    return Report(
        target=host,
        dependencies=[Dependency(Category.JS_CDN, "Пример CDN", "RU", RELATIVE)],
        checks=[
            Check(
                spec.group,
                spec.title,
                Status.WARN,
                f"Материал: {FIXTURE_URL}; скрипт {RELATIVE}.",
                f"Сверьте {RELATIVE}.",
                link=FIXTURE_URL,
                evidence=[Evidence("url", f"На {FIXTURE_URL}", RELATIVE)],
            ),
        ],
        facts={"final_url": FIXTURE_URL, "other": [{"relative": RELATIVE}]},
        notes=[f"Дополнительно: {FIXTURE_URL}"],
    )


def clean(text):
    assert all(value not in text for value in FORBIDDEN)


def test_shareable_formats_use_a_copy_with_sanitised_urls():
    report = report_for()
    data = report.to_dict()
    assert data["facts"]["final_url"] == "https://example.invalid/invite/redacted"
    assert data["checks"][0]["evidence"][0]["value"] == "/public.js"
    assert data["dependencies"][0]["evidence"] == "/public.js"
    html = render_html(report)
    assert 'href="https://example.invalid/invite/redacted"' in html
    for output in (
        json.dumps(data, ensure_ascii=False),
        html,
        render_summary_html(report),
        sarif_text(report),
    ):
        clean(output)
    assert report.facts["final_url"] == FIXTURE_URL and report.checks[0].link == FIXTURE_URL


def test_urls_embedded_in_text_and_relative_sources():
    assert redact_text(f"({RELATIVE}).") == "(/public.js)."
    assert redact_text("скрипт public.js?reference=sample-relative") == "скрипт public.js"
    assert redact_text("(скрипт /public.js?ref=opaque(sample-relative)).") == "(скрипт /public.js)."
    assert redact_text("запрос ?id=sample-relative") == "запрос /"
    assert redact_reference("//example.invalid/path?reference=sample-relative") == (
        "//example.invalid/path"
    )
    assert redact_reference("/contacts;session=sample-path/next") == "/contacts/next"
    assert web_url(FIXTURE_URL) == "https://example.invalid/invite/redacted"


def test_explicit_browser_evidence_never_exports_request_paths_or_query():
    p = ConsentProbe(FIXTURE_URL, before=[Request(RELATIVE, "image", 10)])
    assert p.to_dict()["before"] == ["/"] and p.before[0].url == RELATIVE
    example_fields = [{"kind": "phone", "label": "телефон", "visible": True, "value": "fixture"}]
    browser_page = FormProbe(FIXTURE_URL, FIXTURE_URL, example_fields, [])
    leak = Leak(FIXTURE_URL, "phone", "example.invalid", "GET", RELATIVE, PLAIN)
    experiment = FormLeaks(pages=[browser_page], leaks=[leak])
    dummy = Canaries("email@example.invalid", "1000000000", "example", "Тест", own_phone=True)
    data = experiment.to_dict(dummy)
    assert data["values"]["phone"] == "[скрыто]"
    assert data["leaks"][0]["url"] == "/"
    clean(json.dumps(data))
    clean(json.dumps(leak_check(experiment).to_dict()))


def test_company_file_does_not_repeat_the_pasted_url(tmp_path):
    html_path = tmp_path / "company.html"
    json_path = tmp_path / "company.json"
    write_company(CompanyReport(query=FIXTURE_URL, domain="example.invalid"), html_path, json_path)
    clean(html_path.read_text(encoding="utf-8"))
    clean(json_path.read_text(encoding="utf-8"))
    assert json.loads(json_path.read_text(encoding="utf-8"))["query"] == "example.invalid"


@pytest.fixture
def fake_scan(monkeypatch):
    async def run(host, **kwargs):
        return report_for(host)

    monkeypatch.setattr(cli, "run_scan", run)


@pytest.mark.parametrize("option", ["--json", "--sarif"])
def test_machine_stdout_stays_clean_through_preflight(fake_scan, monkeypatch, option):
    async def proof(*args):
        return ownership.Proof(True, "контрольная фикстура")

    monkeypatch.setattr(cli, "_prove_ownership", proof)
    result = CliRunner().invoke(
        cli.app,
        [
            "scan",
            "example.invalid",
            "--own-site",
            "--no-report",
            "--no-open",
            option,
            "-",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Владение подтверждено" in result.stderr
    assert json.loads(result.stdout)
    clean(result.stdout)


def test_svg_only_records_the_requested_scan_and_quiet_does_not_hide_menu(
    fake_scan, monkeypatch, tmp_path
):
    monkeypatch.setattr(menu, "REPORTS", tmp_path / "reports")
    runner = CliRunner()
    first = runner.invoke(cli.app, ["scan", "earlier.invalid", "--no-report", "--no-open"])
    assert first.exit_code == 0 and "earlier.invalid" in first.stdout
    svg = tmp_path / "export.svg"
    second = runner.invoke(
        cli.app,
        [
            "scan",
            "current.invalid",
            "--no-report",
            "--no-open",
            "-q",
            "--export-svg",
            str(svg),
        ],
    )
    assert second.exit_code == 0 and second.stdout == ""
    text = svg.read_text(encoding="utf-8")
    assert "current.invalid" in text and "earlier.invalid" not in text
    clean(text)
    inside_menu = runner.invoke(
        cli.app,
        ["menu"],
        input="1\nexample.invalid --profile standard --no-open --no-report -q\nн\n\n0\n",
    )
    assert inside_menu.exit_code == 0, inside_menu.output
    assert inside_menu.stdout.count("аудит сайта и компании для России") == 2


@pytest.mark.parametrize("command", ["scan", "company"])
def test_explicit_pdf_failure_is_nonzero_after_other_exports(
    fake_scan, monkeypatch, tmp_path, command
):
    work = []

    async def print_error(html_path, output):
        assert html_path.exists()
        work.append(html_path)
        raise SuverenError("контрольный сбой")

    async def run_company(target, **kwargs):
        return CompanyReport(query=target, domain=target)

    monkeypatch.setattr(cli, "print_pdf", print_error)
    monkeypatch.setattr(cli, "run_company", run_company)
    runner = CliRunner()
    json_file = tmp_path / "result.json"
    pdf_file = tmp_path / "result.pdf"
    for _ in range(2):
        args = [
            command,
            "example.invalid",
            "--no-report",
            "--no-open",
            "--pdf",
            str(pdf_file),
            "--json",
            str(json_file),
        ]
        result = runner.invoke(cli.app, args + (["-q"] if command == "scan" else []))
        assert result.exit_code == 1, result.output
        assert "PDF не создан: контрольный сбой" in result.stderr
        assert json_file.is_file() and not pdf_file.exists()
    assert len(set(work)) == 2 and all(not path.parent.exists() for path in work)
