"""Verify and print a synthetic report from the exact standalone EXE on Windows."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLE_HOST = "print-check.invalid"
SHA256 = re.compile(r"[0-9a-f]{64}", re.IGNORECASE | re.ASCII)


def manifest_hash(manifest: Path, name: str) -> str:
    """Read the exact filename from the project's SHA256SUMS.txt, not another binary."""
    entries = [
        digest
        for line in manifest.read_text(encoding="utf-8-sig").splitlines()
        for digest, _, filename in [line.partition("  ")]
        if filename == name
    ]
    if len(entries) != 1 or SHA256.fullmatch(entries[0]) is None:
        raise ValueError(f"{manifest.name}: нет одной корректной записи для {name}")
    return entries[0].lower()


def exe_hash(exe: Path) -> str:
    if exe.suffix.casefold() != ".exe" or exe.is_symlink() or not exe.is_file():
        raise ValueError("нужен обычный файл Windows EXE")
    with exe.open("rb") as stream:
        if stream.read(2) != b"MZ":
            raise ValueError("файл не похож на Windows EXE")
        stream.seek(0)
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _call(exe: Path, *args: str, cwd: Path, timeout: int) -> str:
    try:
        process = subprocess.run(
            [str(exe), *args],
            cwd=cwd,
            env={**os.environ, "PYTHONUTF8": "1"},
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"{args[0]}: ожидание EXE превысило {timeout} секунд") from exc
    if process.returncode:
        detail = process.stderr.strip() or process.stdout.strip()
        raise ValueError(f"{args[0]}: код выхода {process.returncode}. {detail[-2000:]}")
    return process.stdout.strip()


def _outputs(folder: Path) -> None:
    """Reject missing files and obviously partial prints without third-party packages."""
    for stem in ("full", "summary"):
        html = folder / f"{stem}.html"
        if SAMPLE_HOST not in html.read_text(encoding="utf-8"):
            raise ValueError(f"{html.name}: нет синтетического домена")
        pdf = folder / f"{stem}.pdf"
        with pdf.open("rb") as stream:
            if stream.read(5) != b"%PDF-":
                raise ValueError(f"{pdf.name}: не PDF")
            stream.seek(max(0, pdf.stat().st_size - 256))
            if not stream.read().rstrip().endswith(b"%%EOF"):
                raise ValueError(f"{pdf.name}: незавершённый PDF")


def smoke(exe: Path, output: Path, version: str, expected_hash: str | None) -> str:
    # Check before launching any process. In local-build mode this is a fingerprint,
    # not proof of an official release.
    digest = exe_hash(exe)
    if expected_hash is not None and digest != expected_hash:
        raise ValueError(f"SHA256 не совпадает. Ожидался {expected_hash}, получен {digest}")
    if output.exists() or output.is_symlink():
        raise ValueError("укажите новую папку результата, существующая не будет изменена")
    exe = exe.resolve()
    got = _call(exe, "--version", cwd=output.parent, timeout=60)
    if got != f"Suveren {version}":
        raise ValueError(f"ожидалась версия Suveren {version}, получено {got!r}")
    _call(exe, "--self-test-report", str(output), cwd=output.parent, timeout=180)
    _outputs(output)
    if exe_hash(exe) != digest:
        raise ValueError("EXE изменился во время проверки")
    return digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    identity = parser.add_mutually_exclusive_group(required=True)
    identity.add_argument("--manifest", type=Path, help="trusted release SHA256SUMS.txt")
    identity.add_argument("--sha256", help="expected SHA256 from a trusted source")
    identity.add_argument("--local-build", action="store_true", help="test your own local build")
    parser.add_argument("--output", type=Path, help="new directory for two HTML and two PDF files")
    args = parser.parse_args(argv)
    if sys.platform != "win32":
        parser.exit(2, "Эта проверка должна выполняться в Windows. EXE не запущен.\n")
    try:
        expected = args.sha256
        if args.manifest:
            expected = manifest_hash(args.manifest, args.exe.name)
        if expected is not None:
            if SHA256.fullmatch(expected) is None:
                raise ValueError("SHA256 должен состоять из 64 шестнадцатеричных цифр")
            expected = expected.lower()
        output = args.output or (Path(tempfile.mkdtemp(prefix="suveren-native-")) / "report")
        output = output.absolute()  # do not resolve a symlink before checking for prior output
        with (ROOT / "pyproject.toml").open("rb") as pyproject:
            version = tomllib.load(pyproject)["project"]["version"]
        digest = smoke(args.exe, output, version, expected)
    except (OSError, ValueError) as exc:
        print(f"Проверка EXE не пройдена: {exc}", file=sys.stderr)
        return 1
    mode = "сверен с ожидаемым" if expected is not None else "отпечаток локальной сборки"
    print(f"Windows EXE проверен: Suveren {version}")
    print(f"SHA256 ({mode}): {digest}")
    print(f"Два HTML и два PDF: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
