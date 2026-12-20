"""Build a Windows EXE; keep the last good dist/Suveren.exe until verification passes."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import tomllib
from collections.abc import Callable, Iterable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(*args: object, cwd: Path, capture: bool = False, timeout: int | None = None) -> str:
    env = os.environ.copy()
    for key in ("PYTHONHOME", "PYTHONPATH", "FORCE_COLOR", "PY_COLORS"):
        env.pop(key, None)
    env.update(PYTHONNOUSERSITE="1", PYTHONUTF8="1", NO_COLOR="1")
    result = subprocess.run(
        [str(arg) for arg in args],
        cwd=cwd,
        check=True,
        env=env,
        stdout=subprocess.PIPE if capture else None,
        encoding="utf-8" if capture else None,
        errors="replace" if capture else None,  # help/checks may use a legacy Windows code page
        timeout=timeout,
    )
    return (result.stdout or "").strip()


def _check_assets(root: Path, keys: Iterable[str], extract: Callable[[str], bytes]) -> None:
    """Compare every shipped template and report font to this checkout, not just filenames."""
    pkg = root / "src" / "suveren"
    templates = sorted((pkg / "templates").glob("*.j2"))
    fonts = sorted((pkg / "data" / "fonts").glob("*.woff2"))
    if not templates or not fonts:
        raise RuntimeError("Missing report templates or fonts in the source checkout")
    names = {name.replace("\\", "/"): name for name in keys}
    for asset in [*templates, *fonts]:
        name = asset.relative_to(pkg.parent).as_posix()
        if name not in names or extract(names[name]) != asset.read_bytes():
            raise RuntimeError(f"Missing or different report asset in the EXE: {name}")


def _verify(exe: Path, root: Path) -> None:
    from PyInstaller.archive.readers import CArchiveReader

    version = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    archive = CArchiveReader(str(exe))
    _check_assets(root, archive.toc, archive.extract)
    got = _run(exe, "--version", cwd=exe.parent, capture=True, timeout=180)
    if got != f"Suveren {version}":
        raise RuntimeError(f"Wrong EXE version: expected Suveren {version}, got {got!r}")
    _run(exe, "scan", "--help", cwd=exe.parent, capture=True, timeout=180)
    _run(exe, "checks", cwd=exe.parent, capture=True, timeout=180)
    if _run(exe, "--self-test-plugin", cwd=exe.parent, capture=True, timeout=180) != "OK":
        raise RuntimeError("The frozen plugin worker did not pass its offline self-test")


def build(root: Path) -> Path:
    """Use a fresh spec/work directory and promote only this run's complete artifact."""
    dist = root / "dist"
    dist.mkdir(exist_ok=True)
    with (
        tempfile.TemporaryDirectory(prefix="suveren-work-") as scratch,
        tempfile.TemporaryDirectory(prefix=".staging-", dir=dist) as staging,
    ):
        work, stage = Path(scratch), Path(staging)
        _run(
            sys.executable, "-m", "PyInstaller", "--noconfirm", "--onefile", "--name", "Suveren",
            "--icon", root / "packaging/suveren.ico", "--collect-data", "suveren",
            "--collect-submodules", "dns", "--collect-all", "playwright",
            "--workpath", work / "work", "--specpath", work, "--distpath", stage,
            root / "packaging/suveren_exe.py", cwd=root,
        )  # fmt: skip
        candidate = stage / "Suveren.exe"
        _verify(candidate, root)
        # Same volume: do not leave a half-copied EXE on a failed or interrupted build.
        output = dist / "Suveren.exe"
        os.replace(candidate, output)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", action="store_true", help="use installed, locked build tools")
    args = parser.parse_args()
    if sys.platform != "win32" or sys.version_info[:2] != (3, 13):
        parser.exit(2, "Build on Windows with Python 3.13 (py -3.13).\n")
    if args.prepared:
        print(f"Готово: {build(ROOT)}")
        return
    with tempfile.TemporaryDirectory(prefix="suveren-venv-") as tmp:
        env = Path(tmp) / "venv"
        _run(sys.executable, "-m", "venv", env, cwd=ROOT)
        python = env / "Scripts/python.exe"
        lock = ROOT / "packaging/requirements-release.txt"
        _run(python, "-m", "pip", "install", "--require-hashes", "-r", lock, cwd=ROOT)
        _run(python, "-m", "pip", "install", "--no-deps", "--no-build-isolation", ".", cwd=ROOT)
        _run(python, Path(__file__).resolve(), "--prepared", cwd=ROOT)


if __name__ == "__main__":
    main()
