"""Before a release: scan ~30 real sites with the code to be released and look for slips.

    python tools/prerelease.py [sites.txt] [--jobs 4] [--full 3]

The tests and the lab are offline; some mistakes show only on real sites and in the
finished files: "ailaba.ru и 1 поддоменов", "оценка не выше b" on the one-page summary
(2026-11-18), found by eye. This run:

1. scans the list with `suveren batch` (the working tree's code, DNS as users have it);
2. scans the first ``--full`` sites once more with every output: HTML, the summary, DOCX,
   SARIF, JSON and the terminal as text;
3. checks every report with `suveren audit` (logic) and tools/report_lint.py (wording);
4. compares grades and statuses with the previous pre-release run, like the nightly one.

Everything goes to ``reports/prerelease/<date-time>/``, the verdict to ``check.md`` there.
Exit code 1 for a failed command, missing/invalid output, audit issue or lint finding. A changed
grade is not an error by itself (sites change); read the list and judge.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "reports" / "prerelease"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from nightly import compare, load  # noqa: E402
from report_lint import Slip, lint_file  # noqa: E402

from suveren import __version__  # noqa: E402
from suveren.audit import Issue, audit  # noqa: E402
from suveren.errors import InvalidTargetError, SuverenError  # noqa: E402
from suveren.history import load_report  # noqa: E402
from suveren.models import SCHEMA_VERSION  # noqa: E402
from suveren.utils import list_value, parse_target  # noqa: E402


def _git(*args: str) -> str:
    try:
        return subprocess.run(
            ["git", *args], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def read_sites(path: Path) -> list[str]:
    sites = []
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        site = list_value(line)
        if not site:
            continue
        # Hosts also become filenames. Never create paths from an unverified list entry.
        try:
            host = parse_target(site, domain_only=True).host
        except InvalidTargetError as exc:
            raise ValueError(f"строка {number}: {exc}") from exc
        if host not in sites:
            sites.append(host)
    if not sites:
        raise ValueError("список сайтов пуст")
    return sites


def _suveren(args: list[str], *, log: Path | None = None) -> int:
    env = {**os.environ, "PYTHONUTF8": "1", "COLUMNS": "110", "PYTHONPATH": str(ROOT / "src")}
    with open(log, "w", encoding="utf-8") if log else open(os.devnull, "w") as out:
        done = subprocess.run(
            [sys.executable, "-m", "suveren", *args],
            cwd=ROOT, env=env, stdout=out, stderr=subprocess.STDOUT, check=False,
        )  # fmt: skip
    return done.returncode


def _check_file(path: Path, site: str | None, hosts: set[str]) -> dict | None:
    """Reject missing, empty, mismatched and malformed release outputs."""
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError("файл отсутствует или пуст")
    if path.suffix == ".json":
        data = load_report(path)
        # A new run must produce this program's report, not a legacy or arbitrary JSON.
        if (
            data.get("tool") != "suveren"
            or data.get("schema_version") != SCHEMA_VERSION
            or data.get("tool_version") != __version__
            or data["target"] != site
        ):
            raise ValueError("неверный формат или объект отчёта")
        return data
    if path.suffix == ".docx":
        with zipfile.ZipFile(path) as archive:
            if not all(
                name in archive.namelist() for name in ("[Content_Types].xml", "_rels/.rels")
            ) or b"<w:document " not in archive.read("word/document.xml"):
                raise ValueError("неверный формат DOCX")
        return None
    content = path.read_text(encoding="utf-8-sig")
    if not content.strip():
        raise ValueError("файл пуст")
    if path.suffix == ".html":
        if "<html" not in content.lower() or "</html>" not in content.lower():
            raise ValueError("неверный формат HTML")
    elif path.suffix == ".sarif":
        sarif = json.loads(content)
        if not (
            isinstance(sarif, dict)
            and sarif.get("version") == "2.1.0"
            and isinstance(sarif.get("runs"), list)
            and sarif["runs"]
        ):
            raise ValueError("неверный формат SARIF")
    elif path.suffix in {".csv", ".jsonl"}:
        rows = (
            csv.DictReader(content.splitlines())
            if path.suffix == ".csv"
            else (json.loads(line) for line in content.splitlines())
        )
        seen = set()
        for row in rows:
            if (
                not isinstance(row, dict)
                or not isinstance(row.get("domain"), str)
                or row["domain"] in seen
                or row.get("error")
            ):
                raise ValueError("неполная или недостоверная сводка")
            seen.add(row["domain"])
        if seen != hosts:
            raise ValueError("сводка не соответствует списку сайтов")

    return None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument(
        "sites", nargs="?", default=str(Path(__file__).with_name("prerelease-sites.txt"))
    )
    parser.add_argument("--jobs", default="4")
    parser.add_argument("--full", type=int, default=3, help="сколько сайтов во всех форматах")
    args = parser.parse_args(argv)

    if args.full < 0:
        parser.error("--full не может быть отрицательным")
    try:
        sites = read_sites(Path(args.sites))
    except (OSError, ValueError, SuverenError) as exc:
        print(f"Не удалось прочитать список сайтов: {exc}", file=sys.stderr)
        return 1
    previous = sorted(p for p in OUT.glob("[!.]*") if p.is_dir()) if OUT.is_dir() else []
    folder = OUT / datetime.now().strftime("%Y-%m-%d-%H%M%S-%f")
    batch, full = folder / "batch", folder / "full"
    full.mkdir(parents=True)
    (folder / "sites.txt").write_text("\n".join(sites) + "\n", encoding="utf-8")

    print(f"batch: {len(sites)} сайтов → {batch}")
    code = _suveren(
        ["batch", str(folder / "sites.txt"), "--no-open", "-j", args.jobs, "--out", str(batch)],
        log=folder / "batch.txt",
    )
    failed = [f"batch: код выхода {code}"] if code else []
    expected = [(batch / name, None) for name in ("index.html", "summary.csv", "summary.jsonl")]
    for site in sites:
        expected.extend((batch / f"{site}.{ext}", site) for ext in ("json", "html"))
    for site in sites[: args.full]:
        print(f"полный скан: {site}")
        targets = {
            "-o": f"{site}.html",
            "--json": f"{site}.json",
            "--sarif": f"{site}.sarif",
            "--summary": f"{site}-summary.html",
            "--docx": f"{site}.docx",
        }
        terminal = full / f"{site}-terminal.txt"
        code = _suveren(
            [
                "scan",
                site,
                "--no-open",
                *(v for option, name in targets.items() for v in (option, str(full / name))),
            ],
            log=terminal,
        )
        expected.extend((full / name, site) for name in targets.values())
        expected.append((terminal, site))
        if code:  # no thresholds were requested, so any nonzero code is unexpected here
            failed.append(f"{site}: код выхода {code}")

    new: dict[str, dict] = {}
    issues: list[tuple[str, Issue]] = []
    slips: list[Slip] = []
    hosts = set(sites)
    for path, site in expected:
        try:
            data = _check_file(path, site, hosts)
            if data is not None and site is not None:
                issues.extend((site, issue) for issue in audit(data))
                if path.parent == batch:
                    new[site] = data
            slips.extend(lint_file(path))
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            zipfile.BadZipFile,
            SuverenError,
        ) as exc:
            failed.append(f"{path.relative_to(folder)}: {exc}")
    last = next((p for p in reversed(previous) if any((p / "batch").glob("*.json"))), None)
    changed = []
    if last:
        try:
            changed = compare(load(last / "batch"), new)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            failed.append(f"не удалось сравнить с предыдущей проверкой: {exc}")

    head = _git("rev-parse", "--short", "HEAD")
    dirty = " + незакоммиченные правки" if _git("status", "--porcelain", "src") else ""
    text = [
        f"# Проверка перед релизом {folder.name}",
        "",
        f"Код: {head or 'не git'}{dirty}. Сайтов: {len(sites)}, отчётов: {len(new)}.",
        "",
        "## Ошибки в текстах отчётов (tools/report_lint.py)",
        "",
        *([f"- {s.where}: `{s.rule}`: {s.text}" for s in slips] or ["Нет."]),
        "",
        "## Противоречия в отчётах (suveren audit)",
        "",
        *([f"- {s} {i.check} `{i.rule}`: {i.text}" for s, i in issues] or ["Нет."]),
        "",
        "## Не проверились",
        "",
        *([f"- {s}" for s in failed] or ["Все проверились."]),
        "",
        f"## Изменения с прошлой проверки ({last.name if last else 'её нет'})",
        "",
        *(changed or ["Ничего не изменилось." if last else "Сравнивать не с чем."]),
    ]
    (folder / "check.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    verdict = "ЕСТЬ ЧТО ПОСМОТРЕТЬ" if slips or issues or failed else "чисто"
    print(
        f"{folder / 'check.md'}: {verdict} — ошибок в текстах {len(slips)}, противоречий "
        f"{len(issues)}, не проверились {len(failed)}, изменений {len(changed)}"
    )
    return 1 if slips or issues or failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
