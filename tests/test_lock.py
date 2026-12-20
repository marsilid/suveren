"""The release builds from packaging/*.txt: they must cover pyproject's dependencies."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _names(lock: str) -> set[str]:
    text = (ROOT / "packaging" / lock).read_text(encoding="utf-8")
    return {m.lower() for m in re.findall(r"^([A-Za-z0-9_.-]+)==", text, re.MULTILINE)}


def _required(*extras: str) -> set[str]:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    deps = project["dependencies"] + [
        d for e in extras for d in project["optional-dependencies"][e]
    ]
    return {re.split(r"[<>=!~;\[ ]", d, maxsplit=1)[0].lower() for d in deps}


def test_locks_cover_pyproject():
    # Out of date after a dependency change: see the commands in packaging/release.in.
    assert _required() <= _names("requirements.txt")
    assert _required("browser") | {"pyinstaller", "hatchling"} <= _names("requirements-release.txt")


def test_typer_floor_supports_the_cli_and_every_lock_meets_it():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    requirement = next(d for d in project["dependencies"] if d.startswith("typer>="))
    floor = tuple(map(int, requirement.removeprefix("typer>=").split(",", 1)[0].split(".")))
    assert floor >= (0, 27, 2)  # typer.exceptions is not available before this release.
    for lock in ("requirements.txt", "requirements-browser.txt", "requirements-release.txt"):
        text = (ROOT / "packaging" / lock).read_text(encoding="utf-8")
        pins = re.findall(r"^typer==(\d+(?:\.\d+)+)", text, re.MULTILINE)
        assert pins and all(tuple(map(int, pin.split("."))) >= floor for pin in pins), lock


def test_bat_checks_the_python_version_pyproject_needs():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    major, minor = re.fullmatch(r">=(\d+)\.(\d+)", project["requires-python"]).groups()
    bat = (ROOT / "Suveren.bat").read_text(encoding="utf-8")
    # Check every candidate, including the launcher itself: where.exe finds Store aliases.
    version_check = f"sys.version_info < ({major}, {minor})"
    for entry in ("py -3.13", "py -3", "python", r'".venv\Scripts\python.exe"'):
        assert f'\n{entry} -c "import sys; sys.exit({version_check}' in bat
    assert f"Python {major}.{minor} или новее" in bat
