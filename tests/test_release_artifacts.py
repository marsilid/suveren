"""Public release assets are explicit and integrity-checked without publishing anything."""

import runpy
from pathlib import Path

import pytest

tool = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/release_artifacts.py"))


@pytest.fixture
def assets(tmp_path):
    for name in tool["public_names"]("9.8.7"):
        (tmp_path / name).write_bytes(name.encode())
    return tmp_path


def test_asset_manifest_round_trip_and_tamper(assets):
    manifest = assets / "SHA256SUMS.txt"
    check = tool["check_artifacts"]
    check(assets, "9.8.7", write=True)
    data = manifest.read_bytes()
    assert data.count(b"\n") == 4 and b"\r" not in data and b"SHA256SUMS.txt" not in data
    check(assets, "9.8.7")
    (assets / "Suveren.exe").write_bytes(b"changed")
    with pytest.raises(ValueError, match="do not match"):
        check(assets, "9.8.7")


@pytest.mark.parametrize("kind", ["report", "directory", "missing", "empty", "wrong-version"])
def test_public_asset_gate_rejects_unexpected_or_incomplete_builds(assets, kind):
    version = "9.8.7"
    if kind == "report":
        (assets / "customer.pdf").write_bytes(b"not a release asset")
    elif kind == "directory":
        (assets / "debug").mkdir()
    elif kind == "missing":
        (assets / "Suveren.exe").unlink()
    elif kind == "empty":
        (assets / "Suveren.exe").write_bytes(b"")
    else:
        version = "9.8.8"
    with pytest.raises(ValueError):
        tool["check_artifacts"](assets, version, write=True)
    assert not (assets / "SHA256SUMS.txt").exists()
