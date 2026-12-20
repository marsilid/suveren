"""The manual prerelease gate must fail closed even when a command silently skips a file.

All scanner calls are replaced. No real targets, subscriptions or datasets are used.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from suveren.docx import write_docx
from suveren.models import Report

SPEC = importlib.util.spec_from_file_location(
    "suveren_prerelease", Path(__file__).parents[1] / "tools/prerelease.py"
)
prerelease = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prerelease)


@pytest.mark.parametrize(
    "fault",
    [
        "batch exit",
        "scan exit",
        "batch json",
        "batch html",
        "bulk index",
        "summary mismatch",
        "full json wrong site",
        "legacy schema",
        "different release",
        "full json broken",
        "full sarif",
        "full docx",
        "missing full summary",
        "empty full terminal",
        None,
    ],
)
def test_all_declared_outputs_must_be_accounted_for(tmp_path, monkeypatch, capsys, fault):
    sites = tmp_path / "list.txt"
    sites.write_text("test.invalid\n", "utf-8")
    output = tmp_path / "reports"
    monkeypatch.setattr(prerelease, "OUT", output)
    monkeypatch.setattr(prerelease, "_git", lambda *_: "")
    report = Report("test.invalid")
    sample = json.dumps(report.to_dict(), ensure_ascii=False)

    def fake(args, *, log):
        log.write_text("локальный тест", "utf-8")
        if args[0] == "batch":
            folder = Path(args[args.index("--out") + 1])
            folder.mkdir()
            (folder / "test.invalid.json").write_text(
                "[]" if fault == "batch json" else sample, encoding="utf-8"
            )
            if fault != "batch html":
                (folder / "test.invalid.html").write_text("<html>локально</html>", encoding="utf-8")
            if fault != "bulk index":
                (folder / "index.html").write_text("<html>список</html>", encoding="utf-8")
            (folder / "summary.csv").write_text(
                "domain,error\n"
                + ("other.invalid," if fault == "summary mismatch" else "test.invalid,")
            )
            (folder / "summary.jsonl").write_text('{"domain":"test.invalid"}\n')
            return 7 if fault == "batch exit" else 0
        files = {
            arg: Path(args[args.index(arg) + 1])
            for arg in ("-o", "--summary", "--json", "--sarif", "--docx")
        }
        files["-o"].write_text("<html>полный</html>", encoding="utf-8")
        if fault != "missing full summary":
            files["--summary"].write_text("<html>резюме</html>", encoding="utf-8")
        full_json = (
            sample.replace("test.invalid", "other.invalid")
            if fault == "full json wrong site"
            else ("{" if fault == "full json broken" else sample)
        )
        if fault in {"legacy schema", "different release"}:
            fields = json.loads(full_json)
            if fault == "legacy schema":
                fields["schema_version"] = "1.0"
            else:
                fields["tool_version"] = "0.0.0"
            full_json = json.dumps(fields)
        files["--json"].write_text(full_json, "utf-8")
        files["--sarif"].write_text(
            "{}" if fault == "full sarif" else '{"version":"2.1.0","runs":[{"results":[]}]}'
        )
        if fault == "full docx":
            files["--docx"].write_bytes(b"not a DOCX")
        else:
            write_docx(report, files["--docx"])
        if fault == "empty full terminal":
            log.write_text("")
        return 3 if fault == "scan exit" else 0

    monkeypatch.setattr(prerelease, "_suveren", fake)
    assert prerelease.main([str(sites)]) == int(fault is not None)
    check = next(output.glob("*/check.md")).read_text("utf-8")
    assert ("Все проверились." in check) == (fault is None)
    assert (": чисто" in capsys.readouterr().out) == (fault is None)


def test_empty_list_fails_before_network_or_output_creation(tmp_path, monkeypatch):
    file = tmp_path / "empty.txt"
    file.write_text("# ничего\n", encoding="utf-8")
    monkeypatch.setattr(prerelease, "_suveren", lambda *_args, **_kw: pytest.fail("unexpected"))
    monkeypatch.setattr(prerelease, "OUT", tmp_path / "out")
    assert prerelease.main([str(file)]) == 1
    assert not (tmp_path / "out").exists()
