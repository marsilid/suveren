"""Read the actual printed pages from the wheel/EXE's local --self-test-report.

Poppler is a release test tool on the Linux runner, not a dependency of Suveren.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path


def pages(path: Path) -> list[str]:
    result = subprocess.run(
        ["pdftotext", "-layout", "-enc", "UTF-8", str(path.resolve()), "-"],
        check=True,
        capture_output=True,
        timeout=30,
    )
    text = result.stdout.decode("utf-8")
    return [s.strip() for s in text.removesuffix("\f").split("\f")]


def verify(folder: Path) -> None:
    for name in ("full", "summary"):
        html = (folder / f"{name}.html").read_text("utf-8")
        if "print-check.invalid" not in html:
            raise ValueError(f"{name}.html: missing sample domain")
        content = pages(folder / f"{name}.pdf")
        if not content or not all(content):
            raise ValueError(f"{name}.pdf: blank or unextractable page")
        joined = "\n".join(content)
        if "print-check.invalid" not in joined:
            raise ValueError(f"{name}.pdf: wrong or missing target")
        if name == "full":
            if not all(f"Record-{i:02}" in joined for i in range(25)):
                raise ValueError("full.pdf: dropped an inventory row")
            if "Release-Sample-End." not in content[-1]:
                raise ValueError("full.pdf: missing the final note or trailing extra page")
        elif len(content) != 1 or "сводка для клиента" not in joined.casefold():
            raise ValueError("summary.pdf: not the one-page client sample")
        print(f"{folder.name}/{name}: {len(content)} readable PDF page(s)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folders", type=Path, nargs="+")
    for folder in parser.parse_args().folders:
        verify(folder)
