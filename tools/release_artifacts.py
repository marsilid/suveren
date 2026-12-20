"""Write/verify the exact public artifact set; never pick up local reports or other files."""

from __future__ import annotations

import argparse
import hashlib
import tomllib
from pathlib import Path

MANIFEST = "SHA256SUMS.txt"


def public_names(version: str) -> set[str]:
    return {
        "Suveren.exe",
        f"suveren-{version}-py3-none-any.whl",
        f"suveren-{version}.tar.gz",
        "suveren-sbom.cdx.json",
    }


def check_artifacts(directory: Path, version: str, *, write: bool = False) -> None:
    public = public_names(version)
    expected = public if write else public | {MANIFEST}
    entries = {p.name: p for p in directory.iterdir()}
    if expected != entries.keys():
        # Report counts, not arbitrary local filenames, to a possibly public CI log.
        missing = sorted(expected - entries.keys())
        extra_count = len(entries.keys() - expected)
        raise ValueError(f"release set differs: missing={missing}, extra={extra_count}")
    for path in entries.values():
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ValueError(f"expected a nonempty regular file: {path.name}")
    lines = []
    for name in sorted(public):
        with entries[name].open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(f"{digest}  {name}\n")
    # Use the same LF bytes on Windows and Linux; rederive from allowed names only.
    expected_bytes = "".join(lines).encode("ascii")
    manifest = directory / MANIFEST
    if write:
        with manifest.open("xb") as out:
            out.write(expected_bytes)
    elif manifest.read_bytes() != expected_bytes:
        raise ValueError("the release files do not match SHA256SUMS.txt")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("write", "verify"))
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    with (Path(__file__).resolve().parents[1] / "pyproject.toml").open("rb") as source:
        version = tomllib.load(source)["project"]["version"]
    try:
        check_artifacts(args.directory, version, write=args.mode == "write")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Release artifact check failed: {error}\n")


if __name__ == "__main__":
    main()
