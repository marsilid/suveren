"""Verify the native smoke controller locally; only Windows executes the actual EXE."""

import hashlib
import importlib.util
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location(
    "windows_smoke", Path(__file__).parents[1] / "tools/windows_smoke.py"
)
windows = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(windows)


@pytest.mark.parametrize("records", [[], ["bad  Suveren.exe"], ["same", "same"]])
def test_manifest_requires_one_exact_filename_and_valid_sha(tmp_path, records):
    p = tmp_path / "SHA256SUMS.txt"
    lines = ["e" * 64 + "  Other.exe", *records]
    p.write_text("\n".join(line.replace("same", "E" * 64 + "  Suveren.exe") for line in lines))
    with pytest.raises(ValueError, match=r"Suveren\.exe"):
        windows.manifest_hash(p, "Suveren.exe")


def test_manifest_accepts_any_hex_case_and_the_projects_entry(tmp_path):
    p = tmp_path / "SHA256SUMS.txt"
    p.write_text("A" * 64 + "  Suveren.EXE\n" + "B" * 64 + "  Suveren.exe\n", encoding="utf-8-sig")
    assert windows.manifest_hash(p, "Suveren.exe") == "b" * 64


@pytest.mark.parametrize(
    "fault",
    ["wrong checksum", "wrong version", "existing directory", "partial PDF", "changed", None],
)
def test_hash_and_native_print_failures(tmp_path, monkeypatch, fault):
    exe = tmp_path / "Suveren.exe"
    data = b"MZoffline-test"
    exe.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    expected = "0" * 64 if fault == "wrong checksum" else digest
    out = tmp_path / "new directory"
    calls = []

    def run(target, command, *args, cwd, timeout):
        assert target == exe and cwd == tmp_path and timeout > 0
        calls.append(command)
        if command == "--version":
            return "Suveren 0.1.0" if fault == "wrong version" else "Suveren 3.0.4"
        assert command == "--self-test-report" and args == (str(out),)
        out.mkdir()
        for stem in ("full", "summary"):
            (out / f"{stem}.html").write_text("<html>print-check.invalid</html>")
            pdf_end = b"" if fault == "partial PDF" and stem == "summary" else b"%%EOF\n"
            (out / f"{stem}.pdf").write_bytes(b"%PDF-1.6\nLocal sample\n" + pdf_end)
        if fault == "changed":
            exe.write_bytes(data + b"different")
        return ""

    monkeypatch.setattr(windows, "_call", run)
    if fault == "existing directory":
        out.mkdir()
        (out / "keep.txt").write_text("do not replace")
    errors = {
        "wrong checksum": "SHA256",
        "wrong version": "ожидалась версия",
        "existing directory": "новую папку",
        "partial PDF": "незавершённый PDF",
        "changed": "EXE изменился",
    }
    if fault:
        with pytest.raises(ValueError, match=errors[fault]):
            windows.smoke(exe, out, "3.0.4", expected)
    else:
        assert windows.smoke(exe, out, "3.0.4", expected) == digest
    if fault in {"wrong checksum", "existing directory"}:
        assert not calls
    elif fault == "wrong version":
        assert calls == ["--version"]
    else:
        assert calls == ["--version", "--self-test-report"]
    if fault == "existing directory":
        assert (out / "keep.txt").read_text() == "do not replace"


def test_linux_cannot_produce_a_native_pass(monkeypatch, capsys):
    monkeypatch.setattr(windows.sys, "platform", "linux")
    with pytest.raises(SystemExit) as exc:
        windows.main(["Suveren.exe", "--local-build"])
    assert exc.value.code == 2
    assert "EXE не запущен" in capsys.readouterr().err
