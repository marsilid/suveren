"""Regression tests for coverage and the CLI, using synthetic results and no sockets."""

import json

import pytest
from typer.testing import CliRunner

from suveren import scan as scan_module
from suveren.advice import grade_label, incomplete, overall_score, unchecked
from suveren.audit import audit
from suveren.catalog import BY_ID
from suveren.checks import Check, Status
from suveren.cli import app
from suveren.collect import Facts, NetInfo
from suveren.company import CompanyReport
from suveren.history import compare
from suveren.models import Report
from suveren.plan import make_plan
from suveren.report import write_batch_html


def _check(i: str, status: Status) -> Check:
    spec = BY_ID[i]
    return Check(spec.group, spec.title, status, "Синтетический результат.", id=i)


@pytest.mark.parametrize(
    ("expression", "options", "reason"),
    [
        (" , ", [], "пустой список"),
        ("SUV-CO-003", ["--own-site"], "suveren company"),
        ("pd, company", [], "suveren company"),
        ("SUV-MAIL-003", ["--no-mail"], "--no-mail"),
        ("SUV-WEB-004,mail", ["--no-mail"], "--no-mail"),
        ("SUV-PD-013", [], "--browser"),
    ],
)
def test_invalid_selection_stops_the_cli_before_any_scan(monkeypatch, expression, options, reason):
    async def forbidden(*args, **kwargs):
        raise AssertionError("an invalid selection must not start work")

    monkeypatch.setattr("suveren.cli.run_scan", forbidden)
    monkeypatch.setattr("suveren.cli._prove_ownership", forbidden)
    result = CliRunner().invoke(
        app, ["scan", "example.com", "--no-report", "--checks", expression, *options]
    )
    assert result.exit_code == 2, result.output
    assert reason in result.stderr


def test_a_wide_alias_does_not_invent_optional_check_requirements():
    plan = make_plan(checks="pd,mail")
    assert plan.only is not None and plan.required is not None
    assert {"SUV-PD-001", "SUV-MAIL-003"} <= plan.required
    assert "SUV-ATK-001" in plan.only and "SUV-ATK-001" not in plan.required
    assert {"SUV-PD-012", "SUV-PD-013", "SUV-CO-006"}.isdisjoint(plan.only)


def _stub_scan(monkeypatch, status: Status | None) -> None:
    async def collect(host, **kwargs):
        return Facts(
            host, host, final_url=f"https://{host}/", page_status=200,
            html="<html><body>Пример страницы с видимым текстом.</body></html>",
            web=[NetInfo("192.0.2.1", 64500, "Synthetic network", "RU")],
        )  # fmt: skip

    async def security(run, facts, report):
        if status is not None:
            report.checks.append(_check("SUV-WEB-005", status))

    monkeypatch.setattr(scan_module, "collect", collect)
    monkeypatch.setattr(scan_module, "_security_stage", security)
    monkeypatch.setattr(scan_module.unknown, "record", lambda *_: None)


@pytest.mark.parametrize("measured", [None, Status.UNKNOWN, Status.OK])
def test_required_result_controls_cli_threshold_and_json(monkeypatch, tmp_path, measured):
    _stub_scan(monkeypatch, measured)
    result_path = tmp_path / "report.json"
    args = [
        "scan", "example.com", "--pages", "0", "--no-report", "--checks", "SUV-WEB-005",
        "--json", str(result_path), "--fail-under", "B",
    ]  # fmt: skip
    runner = CliRunner()
    result = runner.invoke(app, args, catch_exceptions=False)
    data = json.loads(result_path.read_text(encoding="utf-8"))
    assert data["facts"]["scan_scope"] == {
        "modules": ["security"], "browser": False, "pages": 0, "dns_mode": "auto",
        "selected_checks": ["SUV-WEB-005"], "required_checks": ["SUV-WEB-005"],
    }  # fmt: skip
    assert [c["id"] for c in data["checks"]] == ["SUV-WEB-005"]
    assert audit(data) == []
    if measured is Status.OK:
        assert result.exit_code == 0, result.output
        assert data["overall_grade"] == "A" and not data["overall_incomplete"]
    else:
        assert result.exit_code == 6 and "Оценка неполная" in result.stderr, result.output
        assert data["checks"][0]["status"] == "unknown"
        assert data["overall_grade"] == "B" and data["overall_incomplete"]
        allowed = runner.invoke(app, [*args, "--allow-incomplete"], catch_exceptions=False)
        assert allowed.exit_code == 0, allowed.output


def test_a_missing_required_batch_result_does_not_pass_fail_on(monkeypatch, tmp_path):
    _stub_scan(monkeypatch, None)
    sites = tmp_path / "sites.txt"
    sites.write_text("example.com\n", encoding="utf-8")
    folder = tmp_path / "batch"
    result = CliRunner().invoke(
        app,
        [
            "batch", str(sites), "--pages", "0", "--checks", "SUV-WEB-005",
            "--no-open", "--out", str(folder), "--fail-on", "fail",
        ],
        catch_exceptions=False,
    )  # fmt: skip
    assert result.exit_code == 6, result.output
    summary = json.loads((folder / "summary.jsonl").read_text(encoding="utf-8"))
    assert summary["checks"] == {"SUV-WEB-005": "unknown"} and summary["overall_incomplete"]


def test_one_missing_check_and_a_problem_with_no_fixed_advice_are_counted():
    unknown = _check("SUV-PD-001", Status.UNKNOWN)
    report = Report("example.com", checks=[unknown, _check("SUV-PD-008", Status.OK)])
    assert unchecked(report) == (1, 2)
    assert grade_label(report) == "B?" and incomplete(report)
    report.checks = [
        _check("SUV-PD-001", Status.FAIL), _check("SUV-WEB-006", Status.FAIL),
    ]  # fmt: skip
    assert all(not c.recommendation for c in report.checks)
    assert overall_score(report) == 80


def test_partial_company_headline_is_not_green_in_terminal_or_html(monkeypatch, tmp_path):
    report = CompanyReport("example.com")
    report.checks = [_check("SUV-CO-001", Status.OK), _check("SUV-CO-003", Status.UNKNOWN)]

    async def company(*args, **kwargs):
        return report

    monkeypatch.setattr("suveren.cli.run_company", company)
    out = tmp_path / "company.html"
    result = CliRunner().invoke(
        app, ["company", "example.com", "--no-open", "--output", str(out)], catch_exceptions=False
    )
    assert result.exit_code == 0, result.output
    assert "НЕДОСТАТОЧНО ДАННЫХ" in result.output and "ВСЁ В ПОРЯДКЕ" not in result.output
    html = out.read_text(encoding="utf-8")
    assert "Недостаточно данных" in html and "Санкционные списки проверены не полностью" in html


def test_partial_152fz_has_no_positive_batch_badge(tmp_path):
    report = Report("example.com", checks=[
        _check("SUV-PD-008", Status.OK), _check("SUV-PD-001", Status.UNKNOWN),
    ])  # fmt: skip
    html = write_batch_html([report], [], tmp_path / "index.html").read_text(encoding="utf-8")
    rows = html.split("<tbody>", 1)[1]
    assert "не проверено: 1" in rows and 'class="st-ok"' not in rows
    assert 'grade-partial">B?</span>' in html


def test_history_reports_scoring_scope_and_dependency_changes_without_false_upgrade():
    failed = {"id": "SUV-WEB-005", "title": "HSTS", "status": "fail"}
    dep = {"category": "dns", "category_title": "DNS", "service": "Mock", "foreign": False}
    old = {
        "dependencies": [dep], "checks": [failed], "overall_grade": "B", "overall_score": 86,
        "facts": {"scan_scope": {"pages": 0}},
    }  # fmt: skip
    new = {
        "dependencies": [{**dep, "foreign": True}],
        "checks": [{**failed, "status": "unknown"}],
        "overall_grade": "B", "overall_score": 89, "facts": {"scan_scope": {"pages": 2}},
    }  # fmt: skip
    changes = compare(old, new)
    assert changes.scope_changed and changes.uneven and not changes.empty
    assert "86 → 89" in changes.grade_changes[0]
    assert changes.checks[0].coverage_changed and not changes.checks[0].better
    assert changes.updated[0].before == {"foreign": False}
    assert changes.to_dict()["updated"][0]["after"] == {"foreign": True}
    assert not compare(old, {**old, "overall_score": 89}).empty
    assert not compare(old, {**old, "overall_incomplete": ["недоступно"]}).empty
    assert compare(old, old).empty
