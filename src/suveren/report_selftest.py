"""Offline release self-test for the installed wheel and the frozen Windows executable.

Only a built-in synthetic report is used. Write into a new directory, never
overwrite reports and never scan a target or fetch fixtures.
"""

from __future__ import annotations

import argparse
import asyncio
from datetime import UTC, datetime
from pathlib import Path

from suveren.models import Category, Dependency, Report
from suveren.render import print_pdf
from suveren.report import write_html, write_summary


async def write_sample(folder: Path) -> None:
    folder.mkdir()  # exist_ok=False: the verifier cannot use stale or overwrite existing outputs
    report = Report(
        "print-check.invalid",
        started_at=datetime(2026, 1, 1, tzinfo=UTC),
        dependencies=[
            Dependency(Category.CDN, "Example CDN", "RU", f"Record-{i:02}") for i in range(25)
        ],
        notes=["Release-Sample-End."],
    )
    for name, write in (("full", write_html), ("summary", write_summary)):
        html = write(report, folder / f"{name}.html")
        if "print-check.invalid" not in html.read_text("utf-8"):
            raise ValueError(f"{name}: missing target in HTML")
        pdf = await print_pdf(html, folder / f"{name}.pdf")
        with pdf.open("rb") as stream:
            if not stream.read(5).startswith(b"%PDF-"):
                raise ValueError(f"{name}: invalid PDF header")
            stream.seek(-16, 2)
            if not stream.read().rstrip().endswith(b"%%EOF"):
                raise ValueError(f"{name}: incomplete PDF")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path, help="directory to create for the four files")
    args = parser.parse_args(argv)
    asyncio.run(write_sample(args.new_directory))


if __name__ == "__main__":
    main()
