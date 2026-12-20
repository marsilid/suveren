"""The owner briefing is a view of findings, not another scoring or scan pipeline."""

from html.parser import HTMLParser

from suveren.advice import overall_score
from suveren.checks import Check, Status
from suveren.models import Category, Finding, Report, Severity
from suveren.report import render_html, render_summary_html
from suveren.report_actions import owner_action_groups


def check(check_id, status=Status.FAIL):
    return Check(
        "Пример",
        check_id,
        status,
        details="Наблюдение",
        recommendation="Исходная техническая рекомендация.",
        id=check_id,
    )


class Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        row = dict(attrs)
        if row.get("id"):
            self.ids.append(row["id"])
        if tag == "a" and (row.get("href") or "").startswith("#"):
            self.hrefs.append(row["href"][1:])


def tasks(report):
    return {g.key: g.items for g in owner_action_groups(report, {"Пример": "#checks-1"})}


def test_mail_is_one_dns_handoff_not_three_site_repairs_and_preserves_each_source():
    ids = ("SUV-MAIL-001", "SUV-MAIL-002", "SUV-MAIL-003")
    report = Report("project.invalid", checks=[check(i) for i in ids])
    before = overall_score(report)
    grouped = tasks(report)
    assert set(grouped) == {"manual"}
    (task,) = grouped["manual"]
    assert task.priority == 0
    assert task.owner == "Владелец DNS и администратор почты"
    assert [r.anchor for r in task.links] == list(ids)
    assert "платформа" in task.detail and "исходящей" in task.detail
    html = render_html(report)
    anchors = Anchors()
    anchors.feed(html)
    assert anchors.ids.count("task-mail-policy") == 1
    assert all(anchors.ids.count(i) == 1 and i in anchors.hrefs for i in ids)
    assert "Доступ к сайту не даёт прав менять DNS" in html
    assert overall_score(report) == before
    assert [c.status for c in report.checks] == [Status.FAIL] * 3


def test_separates_optional_migration_and_manual_observation_from_technical_repairs():
    report = Report(
        "project.invalid",
        findings=[Finding(Category.CDN, "CDN", Severity.MEDIUM, "CDN виден", "Смените CDN")],
        checks=[
            check("SUV-WEB-004", Status.WARN),
            check("SUV-WEB-006", Status.WARN),
            check("SUV-PD-010", Status.WARN),
            check("SUV-BLK-002", Status.WARN),
            check("SUV-CUT-001", Status.WARN),
            check("SUV-CUT-002", Status.WARN),
        ],
    )
    grouped = tasks(report)
    assert list(grouped) == ["fix", "manual", "migration"]
    (headers,) = grouped["fix"]
    assert {r.anchor for r in headers.links} == {"SUV-WEB-004", "SUV-WEB-006"}
    assert "режиме отчётов" in headers.detail
    assert "cookies" in grouped["manual"][0].detail
    assert "не подтверждает блокировку" in grouped["manual"][1].detail
    assert all(t.priority == 1 for t in grouped["manual"])
    assert "резерв" in grouped["manual"][2].detail
    assert "снимки" in grouped["manual"][3].detail
    assert grouped["migration"][0].priority == 3
    assert grouped["migration"][0].links[0].anchor == "risk-cdn"
    html = render_html(report)
    assert 'id="plan"' in html and "только если владелец сайта решил сменить сервис" in html
    assert "Если выбран перенос:" in html


def test_unresolved_checks_stay_manual_and_accepted_or_ok_stay_out_of_tasks():
    report = Report("project.invalid")
    for i in ("SUV-PD-001", "SUV-PD-002", "SUV-PD-011", "SUV-PD-013"):
        report.checks.append(check(i, Status.UNKNOWN))
    accepted = check("SUV-MAIL-001")
    accepted.accepted = {"until": "2027-01-30", "author": "Студия", "reason": "Принято"}
    report.checks.extend([accepted, check("SUV-MAIL-002", Status.OK)])
    grouped = tasks(report)
    assert set(grouped) == {"manual"}
    policy, other = grouped["manual"]
    assert {x.anchor for x in policy.links} == {"SUV-PD-001", "SUV-PD-002", "SUV-PD-011"}
    assert other.links[0].anchor == "SUV-PD-013"
    html = render_html(report)
    note = html.split('id="coverage-notes"', 1)[1].split("</details>", 1)[0]
    assert "Причина указана в каждом результате" in note
    assert "Исходная техническая рекомендация." not in note
    assert 'href="#task-mail-policy"' not in html and 'id="SUV-MAIL-001"' in html
    for status in (Status.OK, Status.UNKNOWN):
        item = Report("project.invalid", checks=[check("SUV-PD-001", status)])
        assert 'id="todo"' in render_html(item)
        assert bool(tasks(item)) == (status is Status.UNKNOWN)


def test_a_confirmed_page_defect_is_not_demoted_to_manual_by_its_section():
    report = Report("project.invalid", checks=[check("SUV-PD-008", Status.FAIL)])
    (task,) = tasks(report)["fix"]
    assert task.priority == 0 and task.owner == "Студия и владелец сайта"


def test_all_eligible_tasks_reachable_even_after_first_two():
    report = Report(
        "project.invalid", checks=[check(f"EXAMPLE-{i}", Status.WARN) for i in range(7)]
    )
    html = render_html(report)
    assert "Ещё 5 задач" in html
    parser = Anchors()
    parser.feed(html)
    assert all(x.anchor in parser.ids for row in tasks(report)["fix"] for x in row.links)
    assert not tasks(Report("empty.invalid"))
    assert 'id="todo"' in render_html(Report("empty.invalid"))
    # Standalone summary still renders against the same source model.
    assert "empty.invalid" in render_summary_html(Report("empty.invalid"))
