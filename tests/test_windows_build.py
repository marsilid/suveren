"""The Windows builder must publish the candidate it verified, never an old or partial EXE."""

import importlib.util
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "packaging" / "build_exe.py"
spec = importlib.util.spec_from_file_location("suveren_build_exe", SCRIPT)
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


@pytest.mark.parametrize("failure", ["build", "verify", None])
def test_installed_builder_stages_and_verifies_before_replacing(tmp_path, monkeypatch, failure):
    root = tmp_path / "source with spaces"
    out = root / "dist" / "Suveren.exe"
    out.parent.mkdir(parents=True)
    out.write_bytes(b"previous")
    verified = []

    def fake_pyinstaller(*args, cwd):
        assert cwd == root
        assert args[1:3] == ("-m", "PyInstaller")
        assert args[args.index("--icon") + 1] == root / "packaging/suveren.ico"
        assert args[-1] == root / "packaging/suveren_exe.py"
        assert args[args.index("--collect-data") + 1] == "suveren"
        assert args[args.index("--collect-all") + 1] == "playwright"
        assert args[args.index("--specpath") + 1].is_absolute()
        stage = args[args.index("--distpath") + 1]
        assert stage.is_absolute() and stage != out.parent
        (stage / out.name).write_bytes(b"candidate")
        if failure == "build":
            raise subprocess.CalledProcessError(1, ["PyInstaller"])

    def verify(path, checkout):
        assert path != out and checkout == root
        assert path.read_bytes() == b"candidate" and out.read_bytes() == b"previous"
        verified.append(path)
        if failure == "verify":
            raise ValueError("unusable candidate")

    monkeypatch.setattr(builder, "_run", fake_pyinstaller)
    monkeypatch.setattr(builder, "_verify", verify)
    if failure:
        with pytest.raises(subprocess.CalledProcessError if failure == "build" else ValueError):
            builder.build(root)
        assert out.read_bytes() == b"previous"
        assert len(verified) == int(failure == "verify")
    else:
        assert builder.build(root) == out
        assert out.read_bytes() == b"candidate"
        assert len(verified) == 1
    assert list(out.parent.iterdir()) == [out]


def test_archive_must_contain_current_templates_and_fonts(tmp_path):
    package = tmp_path / "src" / "suveren"
    archive = {}
    for relative in ("templates/report.html.j2", "templates/_part.j2", "data/fonts/body.woff2"):
        path = package / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(relative.encode())
        archive["suveren\\" + relative.replace("/", "\\")] = path.read_bytes()
    builder._check_assets(tmp_path, archive, archive.__getitem__)
    key = "suveren\\templates\\_part.j2"
    archive[key] = b"stale copy"
    with pytest.raises(RuntimeError, match=r"_part\.j2"):
        builder._check_assets(tmp_path, archive, archive.__getitem__)
    del archive[key]
    with pytest.raises(RuntimeError, match=r"_part\.j2"):
        builder._check_assets(tmp_path, archive, archive.__getitem__)
