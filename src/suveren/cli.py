"""Command-line interface."""

from __future__ import annotations

import asyncio
import contextlib
import csv
import functools
import io
import json
import os
import re
import sys
import tempfile
import time
import webbrowser
from collections import Counter
from collections.abc import Coroutine, Iterator
from dataclasses import dataclass
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from typing import Annotated, Any, TypeVar

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from suveren import __version__, clirus, geoip, ownership, trace, unknown
from suveren.advice import (
    checks_verdict,
    grade_label,
    incomplete,
    overall_grade,
    overall_score,
)
from suveren.blocklist import ensure_lists
from suveren.brand import Brand, brand_from
from suveren.cache import cache_dir
from suveren.catalog import (
    BY_ID,
    CATALOG,
    RUNNER_RISKS,
    SITE_ACTIONS,
    SelectionError,
    all_tags,
    select,
)
from suveren.catalog import markdown as catalog_markdown
from suveren.checks import GROUP_152, GROUP_BLOCK, Check, Status
from suveren.collect import make_client
from suveren.company import run_company
from suveren.dnsutil import create_resolver
from suveren.doctor import run_doctor
from suveren.docx import write_docx
from suveren.errors import TIMEOUTS, InvalidTargetError, SuverenError, describe
from suveren.formleaks import NOTE as FORM_LEAKS_NOTE
from suveren.formleaks import own_phone
from suveren.history import NotAReport, load_report, same_site
from suveren.history import compare as compare_reports
from suveren.ignore import IgnoreEntry
from suveren.ignore import apply as apply_ignore
from suveren.ignore import load as load_ignore
from suveren.menu import run_menu, safe_name
from suveren.models import Report
from suveren.net import proxy_note
from suveren.plan import PROFILE_HELP, Profile, ScanPlan, make_plan
from suveren.plugins import load as load_plugin
from suveren.privacy import public_page_identity, redact_reference, redact_text
from suveren.proxy import set_proxy
from suveren.proxy import unreachable as proxy_unreachable
from suveren.proxy import warning as proxy_warning
from suveren.render import print_pdf
from suveren.report import (
    json_text,
    public_company_report,
    write_batch_html,
    write_company,
    write_html,
    write_json,
    write_summary,
)
from suveren.report_overview import batch_top_risks
from suveren.sanctions import SOURCE_TITLES, load_index
from suveren.sanctions import SOURCES as SANCTION_SOURCES
from suveren.sarif import sarif_text
from suveren.scan import gather_limited, run_scan
from suveren.services import ALL_SERVICES
from suveren.utils import (
    country_name,
    list_value,
    normalize_domain,
    parse_target,
    plural,
    reports_dir,
)
from suveren.view import (
    ACCENT,
    DIM,
    GRADE_STYLE,
    esc,
    header,
    print_changes,
    print_checks,
    print_footer,
    print_scan,
    score_bar,
    section,
)

# The output uses box-drawing and Cyrillic. A legacy Windows console (cp1251/cp866)
# can't encode some of it and would crash, so force UTF-8 output.
for _stream in (sys.stdout, sys.stderr):
    if isinstance(_stream, io.TextIOWrapper):
        with contextlib.suppress(Exception):
            _stream.reconfigure(encoding="utf-8")

clirus.apply()  # --help titles and Typer's errors in Russian

app = typer.Typer(
    add_completion=True,  # --install-completion for bash, zsh, fish and PowerShell
    no_args_is_help=True,
    rich_markup_mode="rich",
    help="[bold]Suveren[/] — аудит сайта и компании: иностранные сервисы, 152-ФЗ, "
    "блокировки, ЕГРЮЛ, санкции.",
)
# No automatic highlighting: it colours every number ("152-ФЗ", dates) at random.
DEFAULT_REPORTS = reports_dir()  # reports/, or the current folder if it is reports
console = Console(highlight=False)
errors_console = Console(stderr=True, highlight=False)
GRADE_ORDER = ("A", "B", "C", "D", "F")
SITE_DEADLINE = 300  # seconds per site in batch
# A single deep scan in the browser takes longer than a batch site; losing the whole report
# to the limit is worse than waiting, so `scan` gets more room.
SCAN_DEADLINE = 600


class DnsChoice(str, Enum):
    auto = "auto"
    system = "system"
    ru = "ru"
    doh = "doh"


BrandName = Annotated[
    str | None,
    typer.Option(
        "--brand-name",
        help="Название студии в шапке отчёта вместо Suveren (или SUVEREN_BRAND_NAME).",
        rich_help_panel="Отчёты",
    ),
]
BrandLogo = Annotated[
    Path | None,
    typer.Option(
        "--brand-logo",
        help="Логотип студии: PNG, JPEG или SVG до 512 КБ.",
        rich_help_panel="Отчёты",
    ),
]
BrandUrl = Annotated[
    str | None, typer.Option("--brand-url", help="Сайт студии в подвале.", rich_help_panel="Отчёты")
]
AllowIncomplete = Annotated[
    bool,
    typer.Option(
        "--allow-incomplete",
        help="С --fail-under/--fail-on: неполную оценку принять, а не выйти с кодом 6.",
    ),
]
MaxTime = Annotated[
    int,
    typer.Option(
        "--max-time",
        min=1,
        help="Предел на всю проверку сайта, секунды: зависший сайт не держит CI.",
    ),
]
IgnorePath = Annotated[
    Path | None,
    typer.Option(
        "--ignore",
        help="Файл принятых находок: ID, сайт, срок, автор и причина в строке. По умолчанию "
        ".suveren-ignore в текущей папке, если он есть.",
        rich_help_panel="Для CI",
    ),
]
PdfPath = Annotated[
    Path | None,
    typer.Option(
        "--pdf",
        help="Сохранить отчёт в PDF (нужен playwright, как для --browser).",
        rich_help_panel="Отчёты",
    ),
]


def _brand(name: str | None, logo: Path | None, url: str | None) -> Brand | None:
    try:
        return brand_from(name, logo, url)
    except SuverenError as exc:
        raise _fail(str(exc)) from exc


def _pdf(
    html_path: Path, pdf_path: Path, *, spin: bool = True, display: Console | None = None
) -> bool:
    try:
        spinner = _spinner("[grey50]Печатаю PDF…[/]", display) if spin else contextlib.nullcontext()
        with spinner:
            asyncio.run(print_pdf(html_path, pdf_path))
    except (SuverenError, OSError) as exc:
        errors_console.print(f"  [#e5534b]✗[/] PDF не создан: {esc(redact_text(str(exc)))}")
        return False
    return True


@contextlib.contextmanager
def _html_for_output(html_path: Path | None, pdf: Path | None) -> Iterator[Path | None]:
    """The HTML used only for printing must not share a name with another command."""
    if html_path is not None or pdf is None:
        yield html_path
        return
    with tempfile.TemporaryDirectory(prefix="suveren-report-") as temporary:
        yield Path(temporary) / "report.html"


class FailOn(str, Enum):
    fail = "fail"
    warn = "warn"

    @property
    def ru(self) -> str:
        return Status(self.value).ru


def failing_checks(report: Report, fail_on: FailOn | None) -> list[Check]:
    """Checks that make ``--fail-on`` exit with code 4; "not checked" never does."""
    if fail_on is None:
        return []
    bad = {Status.FAIL} if fail_on is FailOn.fail else {Status.FAIL, Status.WARN}
    return [c for c in report.checks if c.status in bad and not c.accepted]


T = TypeVar("T")

EXIT_CODES = (
    "Коды выхода: 0 — отчёт сформирован и заданные пороги пройдены; "
    "1 — сбой проверки или не проверен сайт из списка; "
    "2 — неверные аргументы или файл; 3 — оценка хуже --fail-under; 4 — есть проверки по "
    "--fail-on; 5 — audit нашёл противоречия; 6 — пороги заданы, но оценка неполная "
    "(--allow-incomplete отключает)."
)


def ci_exit(
    reports: list[Report],
    threshold: str | None,
    fail_on: FailOn | None,
    *,
    allow_incomplete: bool = False,
) -> int:
    """The CI verdict for one report or the worst of a list: 3, 4, 6 or 0.

    Both thresholds are told when both are crossed; the code is the first one's. An
    incomplete grade passing a threshold is not a pass: a bot wall or a dead source
    hides problems, and the grade only goes up from what was not seen.
    """
    if threshold is None and fail_on is None:
        return 0
    if not reports:
        errors_console.print("[bold #e6b450]! Нет отчётов, чтобы проверить пороги.[/]")
        return 6
    code = 0
    if threshold is not None:
        worst = max(reports, key=lambda r: GRADE_ORDER.index(overall_grade(r)))
        grade = overall_grade(worst)
        if GRADE_ORDER.index(grade) > GRADE_ORDER.index(threshold):
            where = f" ({worst.target})" if len(reports) > 1 else ""
            errors_console.print(
                f"\n[bold #e5534b]✗ Общая оценка {grade}{where} хуже требуемой {threshold}.[/]"
            )
            code = 3
    failing = [(r, c) for r in reports for c in failing_checks(r, fail_on)]
    if failing and fail_on is not None:
        ids = ", ".join(dict.fromkeys(c.id for _, c in failing))
        errors_console.print(
            f"\n[bold #e5534b]✗ Проверки со статусом «{fail_on.ru}» и хуже: {ids}.[/]"
        )
        code = code or 4
    gaps = [r for r in reports if incomplete(r)]
    if not code and gaps and not allow_incomplete:
        why = "; ".join(incomplete(gaps[0]))
        where = f" у {len(gaps)} сайтов, например {gaps[0].target}" if len(reports) > 1 else ""
        errors_console.print(
            f"\n[bold #e6b450]! Оценка неполная{where}: {why}. Чего не увидели, то порог "
            "проверить не может: код выхода 6 (--allow-incomplete — принять неполную).[/]"
        )
        code = 6
    return code


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"Suveren {__version__}")
        raise typer.Exit()


# The commands that go to the network take --proxy and say how they get out.
PROXY_NOTE_COMMANDS = {"scan", "company", "batch", "research", "doctor", "watch"}


@app.callback()
def main(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Версия."),
    ] = False,
) -> None:
    """Подробнее о команде: `suveren КОМАНДА --help`."""
    console.quiet = False  # batch -q sets it for its own run only
    trace.disable()  # --verbose is per command too


def _fail(message: str, code: int = 2) -> typer.Exit:
    # Errors go to stderr always: under -q a bad --checks used to land on stdout, since
    # it was refused before -q took effect.
    errors_console.print(f"[bold #e5534b]✗[/] {esc(redact_text(message))}")
    return typer.Exit(code)


STDOUT = Path("-")


def _emit(path: Path, text: str) -> None:
    """Write a machine-readable result to a file, or to stdout for "-" (`| jq`)."""
    if path == STDOUT:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _validate_grade(value: str | None) -> str | None:
    if value is None:
        return None
    grade = value.strip().upper()
    if grade not in GRADE_ORDER:
        raise SuverenError(f"--fail-under принимает одну из оценок {', '.join(GRADE_ORDER)}")
    return grade


async def _within(seconds: int, work: Coroutine[Any, Any, T]) -> T:
    """``work`` with a limit on the whole of it: --timeout is per request."""
    try:
        return await asyncio.wait_for(work, seconds)
    except TIMEOUTS as exc:
        raise SuverenError(f"проверка не уложилась в {seconds} с (--max-time)") from exc


def _stamp() -> str:
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def _open(path: Path) -> None:
    # In CI or with output redirected nobody is there to look: a browser would start on
    # a build machine or hang a headless job.
    if os.environ.get("CI") or not sys.stdout.isatty():
        return
    with contextlib.suppress(Exception):
        webbrowser.open(path.resolve().as_uri())


ProxyOpt = Annotated[
    str | None,
    typer.Option(
        "--proxy",
        metavar="URL",
        help="HTTP-прокси, через который идут все соединения: http://узел:порт или "
        "http://логин:пароль@узел:порт. Прокси увидит адреса и имена проверяемых сайтов; "
        "DNS-запросы идут мимо него. Переменные HTTPS_PROXY и HTTP_PROXY не используются.",
    ),
]
VerboseOpt = Annotated[
    bool,
    typer.Option(
        "--verbose",
        "-v",
        help="Печатать каждый сетевой шаг (DNS, HTTP, TLS, браузер) при начале и конце, со "
        "временем: видно, какой хост не отвечает. Строки идут в stderr.",
    ),
]


# A DKIM selector is one or more DNS labels (RFC 6376, 3.1).
_SELECTOR = re.compile(r"(?i)^[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?$")


def dkim_selectors(given: list[str]) -> list[str]:
    """--dkim-selector values, lower-cased and without repeats; a bad one is refused."""
    out: list[str] = []
    for raw in given:
        name = raw.strip().lower()
        labels = name.split(".")
        if not name or not all(_SELECTOR.match(x) for x in labels) or "_domainkey" in name:
            raise ValueError(
                "--dkim-selector: нужен селектор из заголовка DKIM-Signature (s=), "
                "например ew или mail2024, без ._domainkey и домена"
            )
        if name not in out:
            out.append(name)
    return out


def _use_proxy(url: str | None) -> None:
    """--proxy for this run, said up front; without it, a proxy in the environment is
    said not to be used (net.proxy_note)."""
    try:
        upstream = set_proxy(url)
    except ValueError as exc:
        raise _fail(f"--proxy: {exc}") from None
    if upstream and (why := proxy_unreachable(upstream)):
        set_proxy(None)
        raise _fail(f"--proxy: {why}. Проверьте адрес и порт или запустите без --proxy.")
    note = proxy_warning(upstream) if upstream else proxy_note()
    if note:
        errors_console.print(f"[#e6b450]{esc(note)}[/]")


def _trace(on: bool) -> None:
    """--verbose: network steps go to stderr, so `--json -` keeps a clean stdout."""
    if on:
        trace.enable(
            lambda line: errors_console.print(line, style="grey50", markup=False, soft_wrap=True)
        )
    else:
        trace.disable()


def _spinner(
    text: str, display: Console | None = None
) -> contextlib.AbstractContextManager[object]:
    """A live spinner in a real terminal; nothing when output is redirected, so logs and
    --export-svg don't fill up with animation frames, and nothing under --verbose, whose
    lines it would overdraw."""
    display = console if display is None else display
    if not display.quiet and display.is_terminal and not trace.enabled():
        return display.status(text, spinner="dots")
    return contextlib.nullcontext()


def plan_label(plan: ScanPlan, profile: str | None = None) -> str:
    """ "профиль deep · браузер · 13 стр. · отключение сервисов" for the header."""
    parts = [f"профиль {profile}"] if profile else []
    if plan.browser:
        parts.append(f"браузер · {plan.pages + 1} стр.")
    if "cutoff" in plan.modules:
        parts.append("отключение сервисов")
    if "formleaks" in plan.modules:
        parts.append("тест форм")
    return " · ".join(parts)


class StageLog:
    """Prints each finished scan stage with its duration under a live spinner, and the
    total when the block ends."""

    def __init__(self, display: Console, *, spinner: bool = True) -> None:
        # No spinner when the screen is exported (--export-svg): its frames get recorded.
        self.console = display
        self.status = (
            display.status("", spinner="dots", spinner_style=ACCENT)
            if spinner and not display.quiet and display.is_terminal and not trace.enabled()
            else None
        )
        self.started = time.monotonic()

    def __enter__(self) -> StageLog:
        if self.status is not None:
            self.status.__enter__()
        return self

    def __exit__(self, *exc: object) -> None:
        if self.status is not None:
            self.status.__exit__(*exc)  # type: ignore[arg-type]
        if exc[0] is None:
            self.console.print(f"  [grey50]готово за {time.monotonic() - self.started:.0f} с[/]")

    def __call__(self, stage: str, seconds: float | None) -> None:
        if seconds is None:
            if self.status is not None:
                self.status.update(f"[grey50]{stage}…[/]")
        else:
            self.console.print(f"  [#7fb069]✓[/]  {stage:<46} [grey50]{seconds:5.1f} с[/]")


# --- scan -----------------------------------------------------------------------------


@app.command(epilog=EXIT_CODES)
def scan(
    target: Annotated[str, typer.Argument(help="Домен или ссылка, например example.ru")],
    browser: Annotated[
        bool,
        typer.Option(
            "--browser",
            "-b",
            help="Открыть сайт в браузере (Edge/Chrome): находит скрипты, подгружаемые "
            "динамически, и проходит часть защит от ботов. Нужен пакет playwright.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    details: Annotated[
        bool,
        typer.Option(
            "--details", "-d", help="Показать все найденные сервисы.", rich_help_panel="Отчёты"
        ),
    ] = False,
    quiet: Annotated[
        bool,
        typer.Option(
            "--quiet",
            "-q",
            help="Ничего не печатать: для CI, вместе с --json, --fail-on и --fail-under.",
            rich_help_panel="Отчёты",
        ),
    ] = False,
    pages: Annotated[
        int | None,
        typer.Option(
            "--pages",
            "-p",
            min=0,
            max=30,
            help="Сколько внутренних страниц проверить помимо главной (0 — только главную).",
            rich_help_panel="Что проверять",
        ),
    ] = None,
    quick: Annotated[
        bool,
        typer.Option(
            "--quick",
            help="Только иностранные сервисы, без 152-ФЗ, блокировок, почты, поддоменов и "
            "проверок безопасности (то же, что --profile quick).",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    profile: Annotated[
        Profile, typer.Option("--profile", "-P", help=PROFILE_HELP, rich_help_panel="Что проверять")
    ] = Profile.standard,
    checks: Annotated[
        str | None,
        typer.Option(
            "--checks",
            "-c",
            help="Только эти проверки: ID (SUV-MAIL-003), префиксы (SUV-WEB), теги (mail, "
            "headers, law) через запятую. Список: suveren checks.",
            rich_help_panel="Что проверять",
        ),
    ] = None,
    cutoff: Annotated[
        bool,
        typer.Option(
            "--cutoff",
            help="Эксперимент: открыть сайт в браузере без иностранных сервисов и показать, "
            "что сломается (ещё 3 загрузки, нужен playwright).",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    form_leaks: Annotated[
        bool,
        typer.Option(
            "--form-leaks",
            help="Эксперимент: заполнить поля тестовыми данными, не отправляя форму. "
            "Только на подтверждённом HTTPS-адресе своего сайта; нужен playwright.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    own_site: Annotated[
        bool,
        typer.Option(
            "--own-site",
            help="Режим «свой сайт»: после подтверждения владения (TXT-запись или файл, "
            "см. suveren verify) ещё служебные файлы и TLS на подтверждённом адресе. "
            "Разрешает --form-leaks. Только один сайт.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    form_phone: Annotated[
        str | None,
        typer.Option(
            "--form-phone",
            help="Для --form-leaks на своём сайте: ваш мобильный номер вместо тестового, если "
            "маска поля принимает только номера на 9. Номера не должно быть на сайте.",
            rich_help_panel="Что проверять",
        ),
    ] = None,
    dkim_selector: Annotated[
        list[str] | None,
        typer.Option(
            "--dkim-selector",
            help="Свой селектор DKIM (s= в заголовке DKIM-Signature ваших писем), можно "
            "несколько раз: проверяется вместе с распространёнными, список ключей домена "
            "снаружи не получить.",
            rich_help_panel="Что проверять",
        ),
    ] = None,
    plugin: Annotated[
        list[str] | None,
        typer.Option(
            "--plugin",
            help="Плагин с проверками: файл .py или модуль (можно несколько раз). Код "
            "плагина выполняется: запускайте только те, которым доверяете.",
            rich_help_panel="Что проверять",
        ),
    ] = None,
    no_152fz: Annotated[
        bool,
        typer.Option(
            "--no-152fz", help="Пропустить проверку по 152-ФЗ.", rich_help_panel="Что проверять"
        ),
    ] = False,
    no_blocklist: Annotated[
        bool,
        typer.Option(
            "--no-blocklist",
            help="Пропустить реестр блокировок РКН.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    no_mail: Annotated[
        bool,
        typer.Option(
            "--no-mail",
            help="Пропустить проверку защиты почты от подделки.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    no_security: Annotated[
        bool,
        typer.Option(
            "--no-security",
            help="Пропустить проверку безопасности сайта: сторонние скрипты, CSP, HSTS, TLS.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    no_subdomains: Annotated[
        bool,
        typer.Option(
            "--no-subdomains",
            help="Пропустить поддомены из журналов сертификатов (crt.sh) и поиск их захвата.",
            rich_help_panel="Что проверять",
        ),
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help="Путь к HTML-отчёту (по умолчанию reports/...).",
            rich_help_panel="Отчёты",
        ),
    ] = None,
    json_path: Annotated[
        Path | None,
        typer.Option(
            "--json", help="Сохранить результат в JSON (нужно для diff).", rich_help_panel="Отчёты"
        ),
    ] = None,
    sarif_path: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            help="Сохранить результат в SARIF 2.1.0 (GitHub/GitLab code scanning, DefectDojo).",
            rich_help_panel="Отчёты",
        ),
    ] = None,
    since: Annotated[
        Path | None,
        typer.Option(
            "--since",
            help="Прошлый JSON-отчёт этого сайта (из --json): показать, что изменилось.",
            rich_help_panel="Для CI",
        ),
    ] = None,
    ignore_file: IgnorePath = None,
    no_report: Annotated[
        bool, typer.Option("--no-report", help="Не создавать HTML-отчёт.", rich_help_panel="Отчёты")
    ] = False,
    open_report: Annotated[
        bool,
        typer.Option(
            "--open/--no-open", help="Открыть отчёт в браузере.", rich_help_panel="Отчёты"
        ),
    ] = True,
    fail_under: Annotated[
        str | None,
        typer.Option(
            "--fail-under",
            help="Код выхода 3, если общая оценка хуже указанной (для CI).",
            rich_help_panel="Для CI",
        ),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on",
            help="Код выхода 4, если есть проверки с этим статусом или хуже: fail — "
            "только «проблема», warn — ещё и «внимание» (для CI).",
            rich_help_panel="Для CI",
        ),
    ] = None,
    allow_incomplete: AllowIncomplete = False,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            "-t",
            min=1.0,
            help="Таймаут одного сетевого запроса, секунды.",
            rich_help_panel="Сеть",
        ),
    ] = 10.0,
    max_time: MaxTime = SCAN_DEADLINE,
    dns_mode: Annotated[
        DnsChoice,
        typer.Option(
            "--dns",
            help="DNS: auto (системный, при сбое Яндекс DNS, затем Google), system, "
            "ru (только Яндекс DNS; журналы сертификатов, RDAP и Team Cymru — как обычно) "
            "или doh (Google/Cloudflare).",
            rich_help_panel="Сеть",
        ),
    ] = DnsChoice.auto,
    refresh: Annotated[
        bool,
        typer.Option(
            "--refresh",
            help="Обновить скачанные списки, не дожидаясь суток.",
            rich_help_panel="Сеть",
        ),
    ] = False,
    export_svg: Annotated[
        Path | None,
        typer.Option(
            "--export-svg", help="Сохранить вывод терминала в SVG.", rich_help_panel="Отчёты"
        ),
    ] = None,
    pdf: PdfPath = None,
    brand_name: BrandName = None,
    brand_logo: BrandLogo = None,
    brand_url: BrandUrl = None,
    docx_path: Annotated[
        Path | None,
        typer.Option(
            "--docx",
            help="Сохранить отчёт ещё и в Word (DOCX): оценка, что сделать, штрафы, проверки.",
            rich_help_panel="Отчёты",
        ),
    ] = None,
    summary: Annotated[
        Path | None,
        typer.Option(
            "--summary",
            help="Сохранить краткую сводку для руководителя: оценка, главные риски, "
            "штрафы, что сделать (HTML).",
            rich_help_panel="Отчёты",
        ),
    ] = None,
    proxy: ProxyOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Проверить сайт: иностранные сервисы, 152-ФЗ и блокировки РКН."""
    # Per invocation, including the interactive menu. Only this scan records anything,
    # and routing applies to preflight messages as well as the completed report.
    display = Console(
        file=io.StringIO() if quiet and export_svg is not None else None,
        quiet=quiet and export_svg is None,
        record=export_svg is not None,
        stderr=STDOUT in (json_path, sarif_path),
        highlight=False,
    )
    _trace(verbose)
    _use_proxy(proxy)
    brand = _brand(brand_name, brand_logo, brand_url)
    try:
        start = parse_target(target)
        host, start_path = start.host, start.path
        threshold = _validate_grade(fail_under)
        if form_phone is not None and not form_leaks:
            raise SuverenError("--form-phone работает только вместе с --form-leaks")
        phone = own_phone(form_phone) if form_phone is not None else None
        selectors = dkim_selectors(dkim_selector or [])
        if output == STDOUT:
            raise SuverenError("-o -: HTML-отчёт в stdout не выводится, укажите файл")
        if json_path == STDOUT and sarif_path == STDOUT:
            raise SuverenError("в stdout можно вывести одно: --json - или --sarif -")
        # Read before the scan: a wrong file said so only after minutes of work.
        previous = load_report(since) if since is not None else None
        accepted = load_ignore(ignore_file)
        if previous is not None and previous["target"] != host:
            raise SuverenError(f"--since: отчёт другого сайта, а проверяется {host}")
        if previous is not None:
            same_site(
                previous,
                {"target": host, "requested_page": public_page_identity(start.path, start.scheme)},
            )
        plan = make_plan(
            Profile.quick if quick else profile,
            checks,
            browser=browser,
            pages=pages,
            cutoff=cutoff,
            form_leaks=form_leaks,
            own_site=own_site,
            skip={
                name
                for name, off in (
                    ("compliance", no_152fz),
                    ("blocklist", no_blocklist),
                    ("mail", no_mail),
                    ("security", no_security),
                    ("subdomains", no_subdomains),
                )
                if off
            },
        )
        if own_site:
            proof = asyncio.run(_prove_ownership(host, timeout))
            if not proof.ok:
                raise SuverenError(
                    f"--own-site: владение {host} не подтверждено ({proof.how}).\n"
                    + ownership.instructions(host)
                )
            display.print(f"  [grey50]Владение подтверждено: {esc(redact_text(proof.how))}[/]")
    except (SuverenError, SelectionError, ValueError) as exc:
        raise _fail(str(exc)) from exc
    try:
        plugins = [load_plugin(p) for p in plugin or []]
    except SuverenError as exc:
        raise _fail(str(exc)) from exc

    meta = plan_label(plan, "quick" if quick else profile.value)
    if plugins:
        meta += " · плагины: " + ", ".join(p.name for p in plugins)
    if checks:
        meta += f" · проверки: {checks}"
    safe_path = redact_reference(start_path)
    display.print(
        header(__version__, host + (safe_path if safe_path != "/" else ""), redact_text(meta))
    )
    display.print()
    if "formleaks" in plan.modules:
        if phone is None:
            display.print(f"[{DIM}]{FORM_LEAKS_NOTE}[/]\n")
        else:
            errors_console.print(
                "[yellow]Эксперимент с формами: используется указанный вами номер, а остальные "
                "данные тестовые. Формы не отправляются, но сайт и его виджеты могут получить "
                "номер. В отчёте номер не сохраняется.[/]"
            )
    try:
        with StageLog(display, spinner=export_svg is None) as log:
            report = asyncio.run(
                _within(
                    max_time,
                    run_scan(
                        host,
                        timeout=timeout,
                        dns_mode=dns_mode.value,
                        refresh=refresh,
                        progress=log,
                        plugins=plugins,
                        authorized_host=host if own_site else None,
                        form_phone=phone,
                        dkim_selectors=selectors,
                        start_path=start_path,
                        start_scheme=start.scheme,
                        **plan.kwargs(),
                    ),
                )
            )
    except SuverenError as exc:
        raise _fail(str(exc), code=1) from exc

    report.notes += apply_ignore(report.checks, accepted, host, date.today())
    display.print()
    if previous is not None:
        report.history = compare_reports(previous, report.to_dict())
    public = report.for_export()
    print_scan(display, public, details=details)
    if public.history is not None:
        section(display, "С прошлой проверки")
        print_changes(display, public.history)

    files: list[tuple[str, Path]] = []
    pdf_failed = False
    permanent_html = (
        None if no_report else output or reports_dir() / f"{safe_name(host)}-{_stamp()}.html"
    )
    try:
        with _html_for_output(permanent_html, pdf) as html_path:
            if html_path is not None:
                write_html(report, html_path, brand)
                if permanent_html is not None:
                    files.append(("отчёт", permanent_html))
                if pdf is not None:
                    pdf_failed = not _pdf(html_path, pdf, spin=export_svg is None, display=display)
                    if not pdf_failed:
                        files.append(("pdf", pdf))
        if permanent_html is not None and open_report:
            _open(permanent_html)
        if summary is not None:
            write_summary(report, summary, brand)
            files.append(("сводка", summary))
        if docx_path is not None:
            write_docx(public, docx_path)
            files.append(("docx", docx_path))
        if json_path is not None:
            _emit(json_path, json_text(report))
            files.append(("json", json_path))
        if sarif_path is not None:
            _emit(sarif_path, sarif_text(report))
            files.append(("sarif", sarif_path))
        print_footer(display, public, files)
        if export_svg is not None:
            export_svg.parent.mkdir(parents=True, exist_ok=True)
            display.save_svg(str(export_svg), title=f"suveren scan {host}")
    except OSError as exc:  # a folder that can't be created: a message, not a traceback
        raise _fail(f"не удалось записать файл: {exc}", code=1) from exc

    code = ci_exit([report], threshold, fail_on, allow_incomplete=allow_incomplete)
    if pdf_failed:
        raise typer.Exit(1)
    if code:
        raise typer.Exit(code)


# --- batch ----------------------------------------------------------------------------


def read_targets(path: Path) -> tuple[list[str], list[str]]:
    """(domains, skipped lines) from a text file: one domain per line, '#' comments and
    blanks ignored. A line that is not a domain is skipped with its number, so one typo
    no longer stops a list of hundreds."""
    hosts: list[str] = []
    skipped: list[str] = []
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        value = list_value(line)
        if not value:
            continue
        try:
            host = parse_target(value, domain_only=True).host
        except InvalidTargetError as exc:
            skipped.append(f"строка {number}: {exc}")
            continue
        if host not in hosts:
            hosts.append(host)
    return hosts, skipped


def batch_row(report: Report) -> dict[str, object]:
    def count(group: str, status: Status) -> int:
        return sum(1 for c in report.checks if c.group == group and c.status is status)

    return {
        "domain": report.target,
        "grade": report.grade,
        "score": report.score,
        "foreign": report.foreign_count,
        "domestic": report.domestic_count,
        "pd_fail": count(GROUP_152, Status.FAIL),
        "pd_warn": count(GROUP_152, Status.WARN),
        "blocked": count(GROUP_BLOCK, Status.FAIL) > 0,
        "top_risks": "; ".join(batch_top_risks(report)),
        # New columns go last: summary.csv may be read by position.
        "fines_max": report.fines.total(),
        "overall_grade": overall_grade(report),
        "overall_score": overall_score(report),
        "overall_incomplete": "; ".join(incomplete(report)),
        "pd_unknown": count(GROUP_152, Status.UNKNOWN),
        "pd_status": checks_verdict(c.status for c in report.checks if c.group == GROUP_152).value,
        "blocklist_status": checks_verdict(
            c.status for c in report.checks if c.group == GROUP_BLOCK
        ).value,
    }


@app.command(epilog=EXIT_CODES)
def batch(
    file: Annotated[Path, typer.Argument(help="Текстовый файл: по одному домену в строке.")],
    quick: Annotated[
        bool, typer.Option("--quick", help="Только иностранные сервисы (быстрее).")
    ] = False,
    profile: Annotated[
        Profile, typer.Option("--profile", "-P", help=PROFILE_HELP)
    ] = Profile.standard,
    checks: Annotated[
        str | None,
        typer.Option("--checks", "-c", help="Только эти проверки: ID, префиксы или теги."),
    ] = None,
    jobs: Annotated[
        int, typer.Option("--jobs", "-j", min=1, max=10, help="Сколько сайтов проверять сразу.")
    ] = 4,
    out_dir: Annotated[
        Path | None, typer.Option("--out", help="Папка для отчётов (по умолчанию reports/...).")
    ] = None,
    open_report: Annotated[
        bool, typer.Option("--open/--no-open", help="Открыть сводный отчёт в браузере.")
    ] = True,
    browser: Annotated[
        bool,
        typer.Option("--browser", "-b", help="Открывать сайты в браузере (точнее, но дольше)."),
    ] = False,
    pages: Annotated[
        int | None,
        typer.Option(
            "--pages",
            "-p",
            min=0,
            max=30,
            help="Сколько внутренних страниц проверить помимо главной (0 — только главную).",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option("--timeout", "-t", min=1.0, help="Таймаут одного сетевого запроса, секунды."),
    ] = 10.0,
    dns_mode: Annotated[
        DnsChoice,
        typer.Option(
            "--dns",
            help="DNS, как у scan: ru — DNS-запросы только через Яндекс DNS.",
        ),
    ] = DnsChoice.auto,
    refresh: Annotated[bool, typer.Option("--refresh", help="Обновить списки.")] = False,
    fail_under: Annotated[
        str | None,
        typer.Option(
            "--fail-under", help="Код выхода 3, если оценка худшего сайта хуже указанной."
        ),
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(
            "--fail-on", help="Код выхода 4, если у какого-то сайта есть проверки с этим статусом."
        ),
    ] = None,
    allow_incomplete: AllowIncomplete = False,
    max_time: MaxTime = SITE_DEADLINE,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Ничего не печатать, кроме ошибок (для CI)."),
    ] = False,
    brand_name: BrandName = None,
    brand_logo: BrandLogo = None,
    brand_url: BrandUrl = None,
    ignore_file: IgnorePath = None,
    dkim_selector: Annotated[
        list[str] | None,
        typer.Option(
            "--dkim-selector",
            help="Свой селектор DKIM, можно несколько раз: проверяется у каждого сайта "
            "списка вместе с распространёнными.",
        ),
    ] = None,
    proxy: ProxyOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Проверить список сайтов: сводная таблица, CSV и отчёт по каждому сайту."""
    _trace(verbose)
    _use_proxy(proxy)
    brand = _brand(brand_name, brand_logo, brand_url)
    try:
        selectors = dkim_selectors(dkim_selector or [])
        threshold = _validate_grade(fail_under)
        accepted = load_ignore(ignore_file)
    except (SuverenError, ValueError) as exc:
        raise _fail(str(exc)) from exc
    try:
        hosts, skipped = read_targets(file)
    except (OSError, SuverenError) as exc:
        raise _fail(f"не удалось прочитать список: {exc}") from exc
    console.quiet = quiet
    # With -q the gaps still have to be seen: they go to stderr.
    warn = errors_console if quiet else console
    if not hosts:
        for skip in skipped:
            warn.print(f"  [#e6b450]![/] пропущена {esc(skip)}")
        raise _fail("в файле нет доменов")
    try:
        plan = make_plan(Profile.quick if quick else profile, checks, browser=browser, pages=pages)
    except SelectionError as exc:
        raise _fail(str(exc)) from exc

    folder = out_dir or reports_dir() / f"batch-{_stamp()}"
    folder.mkdir(parents=True, exist_ok=True)
    console.print(
        header(
            __version__,
            f"{len(hosts)} {plural(len(hosts), 'сайт', 'сайта', 'сайтов')}",
            f"одновременно {jobs} · {plan_label(plan, 'quick' if quick else profile.value)}",
        )
    )
    # After the header: printed before it, the warnings read as part of the shell's output.
    for skip in skipped:
        warn.print(f"  [#e6b450]![/] пропущена {esc(skip)}")
    console.print()

    site = _BatchSite(plan, folder, brand, accepted, selectors, timeout, dns_mode, max_time, warn)
    with _spinner("[grey50]Проверка…[/]"):
        results = asyncio.run(_scan_list(hosts, site, jobs=jobs, refresh=refresh))

    reports = [r for _, r, _ in results if r is not None]
    failed = [(h, err) for h, r, err in results if r is None]
    csv_path, jsonl_path = _write_summaries(reports, failed, folder)
    index_path = write_batch_html(reports, failed, folder / "index.html", brand)
    _print_batch_total(reports, failed, index_path, csv_path, jsonl_path)
    if open_report:
        _open(index_path)
    # The thresholds go by the worst site; a site not checked at all comes first (1).
    code = ci_exit(reports, threshold, fail_on, allow_incomplete=allow_incomplete)
    if failed or skipped:
        # A list with gaps is not a clean run: scripts and CI must be able to tell.
        raise typer.Exit(1)
    if code:
        raise typer.Exit(code)


BatchResult = tuple[str, Report | None, str | None]


@dataclass(frozen=True)
class _BatchSite:
    """How each site of a list is checked and where its reports go."""

    plan: ScanPlan
    folder: Path
    brand: Brand | None
    accepted: list[IgnoreEntry]
    selectors: list[str]
    timeout: float
    dns_mode: DnsChoice
    max_time: float
    warn: Console


async def _scan_list(
    hosts: list[str], site: _BatchSite, *, jobs: int, refresh: bool
) -> list[BatchResult]:
    if "blocklist" in site.plan.modules:
        # Fetched once for the whole list. If the source is down and nothing is
        # cached, each site says "not checked" for the block list instead of the
        # whole batch failing (it took the nightly run down with it).
        try:
            async with make_client(30.0) as client:
                await ensure_lists(client, refresh=refresh)
        except Exception as exc:
            # A list fetch that crashed must not take the whole batch down either.
            console.print(f"[yellow]Реестр блокировок недоступен: {esc(describe(exc))}.[/]")
    return await gather_limited([functools.partial(_scan_one, h, site) for h in hosts], jobs)


async def _scan_one(host: str, site: _BatchSite) -> BatchResult:
    try:
        # One stuck site must not hold up the whole list.
        report = await asyncio.wait_for(
            run_scan(
                host,
                timeout=site.timeout,
                dns_mode=site.dns_mode.value,
                dkim_selectors=site.selectors,
                **site.plan.kwargs(),
            ),
            site.max_time,
        )
        report.notes += apply_ignore(report.checks, site.accepted, host, date.today())
        write_html(report, site.folder / f"{host}.html", site.brand)
        write_json(report, site.folder / f"{host}.json")
        console.print(_batch_line(host, report))
        return host, report, None
    except (SuverenError, *TIMEOUTS) as exc:
        reason = str(exc) or f"не уложилась в {site.max_time} с (--max-time)"
    except Exception as exc:  # one site's crash must not take the whole batch down
        reason = describe(exc)
    site.warn.print(f"  [#e5534b]✗[/] {esc(host):<32} [grey50]{esc(reason)}[/]")
    return host, None, reason


def _batch_line(host: str, report: Report) -> Text:
    grade = overall_grade(report)
    line = Text("  ")
    # Padded to two: "B?" and "B" keep the hosts in one column.
    line.append(f" {grade_label(report):<2} ", style=GRADE_STYLE[grade])
    line.append(f" {host:<28} ")
    line.append(f"{overall_score(report):>3}", style="bold")
    line.append("   независимость ", style="grey50")
    line.append_text(score_bar(report.score, report.grade, width=12))
    line.append(f" {report.score:>3}", style="bold")
    # The line is near 80 columns already: what was missed is in the table and CSV.
    if incomplete(report):
        line.append("  неполная", style="grey50")
    return line


def _write_summaries(
    reports: list[Report], failed: list[tuple[str, str | None]], folder: Path
) -> tuple[Path, Path]:
    """summary.csv and summary.jsonl, worst site first."""
    csv_path = folder / "summary.csv"
    with csv_path.open("w", encoding="utf-8-sig", newline="") as fh:
        columns = list(batch_row(reports[0]).keys()) if reports else ["domain"]
        # Sites that could not be checked are rows too, with the reason in the last column.
        writer = csv.DictWriter(fh, fieldnames=[*columns, "error"], restval="")
        writer.writeheader()
        for r in sorted(reports, key=overall_score):
            writer.writerow(batch_row(r))
        for host, err in failed:
            writer.writerow({"domain": host, "error": err})
    # The same, one JSON object per line (for jq and databases), with every check's
    # status by ID; sites that could not be checked say why.
    jsonl_path = folder / "summary.jsonl"
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for r in sorted(reports, key=overall_score):
            row = {**batch_row(r), "checks": {c.id: c.status.value for c in r.checks if c.id}}
            fh.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
        for host, err in failed:
            fh.write(json.dumps({"domain": host, "error": err}, ensure_ascii=False) + "\n")
    return csv_path, jsonl_path


def _print_batch_total(
    reports: list[Report],
    failed: list[tuple[str, str | None]],
    index_path: Path,
    csv_path: Path,
    jsonl_path: Path,
) -> None:
    grades = Counter(grade_label(r) for r in reports)
    section(console, "Итого")
    line = Text("  ")
    for g in GRADE_ORDER:
        for label in (g, f"{g}?"):
            if grades[label]:
                line.append(f" {label} ", style=GRADE_STYLE[g])
                line.append(f" {grades[label]}   ")
    console.print(line)
    if failed:
        console.print(f"  [#e5534b]Не проверены: {len(failed)}[/]")
    console.print(
        f"\n[bold]Сводка:[/] {index_path}\n[bold]CSV:[/]    {csv_path}"
        f"\n[bold]JSONL:[/]  {jsonl_path}"
    )


# --- diff -----------------------------------------------------------------------------


@app.command()
def diff(
    old: Annotated[Path, typer.Argument(help="Ранний JSON-отчёт (из scan --json).")],
    new: Annotated[Path, typer.Argument(help="Поздний JSON-отчёт того же сайта.")],
) -> None:
    """Сравнить два отчёта: что удалось заменить, а что добавилось."""
    try:
        a, b = load_report(old), load_report(new)
        changes = compare_reports(a, b)
    except SuverenError as exc:
        raise _fail(str(exc)) from exc

    if changes.identity_uncertain:
        print_changes(console, changes)
        return
    target_label = esc(redact_text(str(b["target"])))
    console.print(
        f"\n[bold]{target_label}[/]: общая оценка {a.get('overall_grade', '?')} → "
        f"{b.get('overall_grade', '?')}, {a.get('overall_score', '?')} → "
        f"{b.get('overall_score', '?')} из 100; независимость {a.get('grade')} → "
        f"{b.get('grade')}, {a.get('score')} → {b.get('score')}\n"
    )
    print_changes(console, changes, show_grades=False)


# --- audit ----------------------------------------------------------------------------


@app.command("audit")
def audit_reports(
    paths: Annotated[
        list[Path], typer.Argument(help="JSON-отчёты (scan --json) или папки с ними (batch).")
    ],
) -> None:
    """Проверить отчёты на противоречия: код выхода 5, если они есть."""
    from suveren.audit import audit

    found = checked = 0
    problems: list[str] = []
    for p in paths:
        # A folder (batch) may hold other JSON; a file named on the command line must be
        # a report, and a missing one is an error, not "no contradictions".
        listed = sorted(p.glob("*.json")) if p.is_dir() else [p]
        if p.is_dir() and not listed:
            problems.append(f"{p}: в папке нет JSON-отчётов")
        for f in listed:
            try:
                report = load_report(f)
            except NotAReport as exc:
                if not p.is_dir():
                    problems.append(str(exc))
                continue
            except SuverenError as exc:
                problems.append(str(exc))
                continue
            checked += 1
            for issue in audit(report):
                found += 1
                where = f" {issue.check}" if issue.check else ""
                console.print(
                    f"  [#e5534b]✗[/] {report['target']}{where} "
                    f"[grey50]{issue.rule}[/]: {issue.text}"
                )
    for problem in problems:
        errors_console.print(f"  [#e6b450]![/] {esc(problem)}")
    if found:
        console.print(f"\n[bold #e5534b]Противоречий: {found}[/] в {checked} отчётах.")
        raise typer.Exit(5)
    if problems or not checked:
        raise _fail(f"проверено отчётов: {checked}, не прочитано: {len(problems)}")
    console.print(f"[#7fb069]✓[/] Противоречий нет ({checked} отчётов).")


# --- services -------------------------------------------------------------------------


@app.command()
def services(
    search: Annotated[
        str | None, typer.Argument(help="Фильтр по названию, например google.")
    ] = None,
) -> None:
    """Показать базу сервисов, которые умеет распознавать Suveren."""
    items = [s for s in ALL_SERVICES if not search or search.lower() in s.name.lower()]
    foreign = sum(1 for s in items if s.foreign)
    table = Table(box=None, header_style="bold", padding=(0, 2))
    table.add_column("Сервис")
    table.add_column("Страна")
    table.add_column("Как распознаётся", style="dim")
    for s in sorted(items, key=lambda s: (not s.foreign, s.name.lower())):
        ways = [
            label
            for label, present in (
                ("NS", s.ns),
                ("MX", s.mx),
                ("ASN", s.asn or s.as_names),
                ("регистратор", s.registrar),
                ("сертификат", s.issuer),
                ("код страницы", s.page),
            )
            if present
        ]
        country = Text(country_name(s.country), style="green" if not s.foreign else "")
        table.add_row(s.name, country, ", ".join(ways))
    console.print(table)
    domestic = len(items) - foreign
    console.print(f"\nВсего: [bold]{len(items)}[/] · иностранных {foreign} · российских {domestic}")


# The two labels of a check, short enough for an 80-column table.
_SITE_SHORT = {"none": "нет", "look": "смотрит", "probe": "прощупывает", "input": "вводит"}
_RUNNER_SHORT = {"none": "—", "ip": "IP", "js": "IP, JS"}


@app.command("checks")
def list_checks(
    query: Annotated[
        str | None,
        typer.Argument(help="ID (SUV-MAIL-003), префикс (SUV-WEB) или тег (mail, law)."),
    ] = None,
    as_markdown: Annotated[
        bool, typer.Option("--markdown", help="Вывести документацию в Markdown (docs/checks.md).")
    ] = False,
) -> None:
    """Показать проверки и их модули. Для scan доступны проверки сайта."""
    if as_markdown:
        sys.stdout.write(catalog_markdown() + "\n")
        return
    try:
        ids = select(query) if query else set(BY_ID)
    except SelectionError as exc:
        raise _fail(str(exc)) from exc
    specs = [s for s in CATALOG if s.id in ids]
    if len(specs) == 1:
        s = specs[0]
        console.print(f"[bold]{s.id}[/]  {s.title}")
        console.print(f"Раздел:  {s.group}")
        console.print(f"Модуль:  {s.module}")
        console.print(f"Теги:    {', '.join(s.tags)}")
        site, runner = SITE_ACTIONS[s.site], RUNNER_RISKS[s.runner]
        console.print(f"С сайтом: {site[0]} — {site[1]}")
        console.print(f"Для вас:  {runner[0]} — {runner[1]}")
        console.print(f"\n{s.summary}")
        return
    table = Table(box=None, header_style="bold", padding=(0, 2))
    table.add_column("ID", no_wrap=True)
    table.add_column("Проверка")
    table.add_column("С сайтом", style="dim", no_wrap=True)
    table.add_column("Для вас", style="dim", no_wrap=True)
    group = None
    for s in specs:
        if s.group != group:
            group = s.group
            table.add_row("", Text(group, style="bold"), "", "")
        table.add_row(
            s.id,
            s.title if not s.pattern else s.summary,
            _SITE_SHORT[s.site],
            _RUNNER_SHORT[s.runner],
        )
    console.print(table)
    console.print(
        "\nС сайтом: нет — не обращается к сайту, смотрит — как посетитель, прощупывает — "
        "запросы, которых посетитель не делает, вводит — печатает тестовые данные в формы.\n"
        "Для вас: «—» — сайт вас не видит, IP — видит ваш IP, JS — в браузере выполняется "
        "JavaScript сайта. Подробнее: suveren checks ID.\n"
        f"\nВсего: [bold]{len(specs)}[/]. Теги: {', '.join(all_tags())}.\n"
        "Выбрать: [bold]suveren scan сайт.ru --checks mail,SUV-WEB-004[/]"
    )


# --- watch ----------------------------------------------------------------------------


@app.command()
def watch(
    file: Annotated[Path, typer.Argument(help="Текстовый файл: по одному сайту в строке.")],
    every: Annotated[
        str, typer.Option("--every", help="Как часто: 24h, 12h, 2d (не чаще раза в час).")
    ] = "24h",
    once: Annotated[
        bool, typer.Option("--once", help="Один круг и выход (для cron; код 1 при ошибке).")
    ] = False,
    strict: Annotated[
        bool, typer.Option("--strict", help="С --once: код 1 и при пропущенной строке списка.")
    ] = False,
    state: Annotated[
        Path, typer.Option("--state", help="Папка с отчётами и журналом изменений.")
    ] = DEFAULT_REPORTS / "watch",
    timeout: Annotated[float, typer.Option("--timeout", help="Таймаут, секунды.")] = 10.0,
    telegram_token: Annotated[
        str | None,
        typer.Option(
            "--telegram-token",
            envvar="SUVEREN_TELEGRAM_TOKEN",
            show_envvar=True,
            help="Токен Telegram-бота: присылать изменения в Telegram (только при изменениях).",
        ),
    ] = None,
    telegram_chat: Annotated[
        str | None,
        typer.Option(
            "--telegram-chat",
            envvar="SUVEREN_TELEGRAM_CHAT",
            show_envvar=True,
            help="Куда присылать: ID чата или @канал.",
        ),
    ] = None,
    proxy: ProxyOpt = None,
) -> None:
    """Следить за сайтами: проверять снова и сообщать, что изменилось с прошлого раза."""
    _use_proxy(proxy)
    import time

    from suveren.watch import (
        changes_message,
        describe,
        has_changes,
        parse_interval,
        send_telegram,
        watch_round,
    )

    if strict and not once:
        raise _fail("--strict работает только вместе с --once")
    if bool(telegram_token) != bool(telegram_chat):
        raise _fail("для Telegram нужны оба: --telegram-token и --telegram-chat")

    try:
        interval = parse_interval(every)
        hosts, skipped = read_targets(file)
    except (OSError, SuverenError) as exc:
        raise _fail(str(exc)) from exc
    for skip in skipped:
        console.print(f"  [#e6b450]![/] пропущена {esc(skip)}")
    if not hosts:
        raise _fail("в файле нет доменов")
    plan = make_plan(Profile.standard)

    async def scan_one(host: str) -> Report:
        return await _within(SITE_DEADLINE, run_scan(host, timeout=timeout, **plan.kwargs()))

    while True:
        console.print(
            f"[grey50]Круг проверки: {len(hosts)} сайтов, {datetime.now():%d.%m %H:%M}[/]"
        )
        try:
            results = asyncio.run(watch_round(hosts, state, scan_one))
        except SuverenError as exc:
            raise _fail(str(exc), code=1) from exc
        failed = (strict and bool(skipped)) or any(r.error for r in results)
        for r in results:
            if r.note:
                console.print(f"  [#e6b450]![/] {esc(r.host)}: {esc(r.note)}")
            if r.error:
                console.print(f"  [#e5534b]✗[/] {esc(r.host)}: {esc(r.error)}")
            elif r.changes is None:
                console.print(f"  [grey50]•[/] {esc(r.host)}: первая проверка, сравнивать не с чем")
            elif not has_changes(r.changes) and not r.incomplete:
                console.print(f"  [#7fb069]✓[/] {esc(r.host)}: без изменений")
            elif has_changes(r.changes):
                console.print(f"  [#e6b450]![/] {esc(r.host)}: изменения")
                for line in describe(r.changes):
                    console.print(f"      {esc(line)}")
                continue  # describe already shows incomplete coverage
            if not r.error and r.incomplete:
                console.print(
                    f"  [#e6b450]?[/] {esc(r.host)}: {'; '.join(esc(s) for s in r.incomplete)}"
                )
        message = changes_message(results)
        if message and telegram_token and telegram_chat:
            try:
                asyncio.run(_telegram(telegram_token, telegram_chat, message, send_telegram))
                console.print("  [grey50]Изменения отправлены в Telegram.[/]")
            except SuverenError as exc:
                console.print(f"  [#e6b450]![/] {esc(exc)}")
                failed = True
        if once:
            raise typer.Exit(1 if failed else 0)
        console.print(f"[grey50]Следующий круг через {interval / 3600:.0f} ч (Ctrl+C — выход).[/]")
        try:
            time.sleep(interval)
        except KeyboardInterrupt:
            return


async def _telegram(token: str, chat: str, text: str, send: Any) -> None:
    async with make_client(15.0) as client:
        await send(client, token, chat, text)


# --- research -------------------------------------------------------------------------


@app.command()
def research(
    file: Annotated[
        Path,
        typer.Argument(help="Список сайтов: по одному в строке, через запятую — тип сайта."),
    ],
    out: Annotated[
        Path, typer.Option("--out", help="Папка: сырые отчёты (raw/) и сводка.")
    ] = DEFAULT_REPORTS / "research",
    jobs: Annotated[
        int, typer.Option("--jobs", "-j", min=1, max=10, help="Сколько сайтов проверять сразу.")
    ] = 4,
    show_domains: Annotated[
        bool,
        typer.Option(
            "--show-domains",
            help="Показать в сводке, на каких сайтах что найдено. Только для себя: такой "
            "список не публикуют.",
        ),
    ] = False,
    summary_only: Annotated[
        bool,
        typer.Option("--summary-only", help="Не проверять, только пересобрать сводку из raw/."),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option(
            "--strict", help="Код 1, если хоть одна строка пропущена или сайт не проверен."
        ),
    ] = False,
    timeout: Annotated[float, typer.Option("--timeout", help="Таймаут, секунды.")] = 10.0,
    proxy: ProxyOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Исследование: проверить много сайтов и получить только сводку — доли по находкам."""
    _trace(verbose)
    _use_proxy(proxy)
    from suveren.research import read_sites, run_research
    from suveren.research import write_summary as research_summary

    try:
        sites, skipped = read_sites(file.read_text("utf-8-sig"))
    except OSError as exc:
        raise _fail(f"не удалось прочитать список: {exc}") from exc
    for skip in skipped:
        console.print(f"  [#e6b450]![/] пропущена {esc(skip)}")
    if not sites:
        raise _fail("в файле нет доменов")
    plan = make_plan(Profile.standard)

    async def scan_one(host: str) -> Report:
        return await _within(
            SITE_DEADLINE,
            run_scan(host, timeout=timeout, **plan.kwargs()),
        )

    failures: list[tuple[str, str]] = []
    if not summary_only:
        console.print(
            f"[grey50]Исследование: {len(sites)} сайтов, одновременно {jobs}. Прерванный "
            "прогон продолжится с того же места.[/]"
        )
        with _spinner("[grey50]Проверяю сайты…[/]"):
            scanned, before, failures = asyncio.run(run_research(sites, out, scan_one, jobs=jobs))
        console.print(f"  проверено сейчас: {scanned}, было раньше: {before}")
        for domain, why in failures:
            console.print(f"  [#e5534b]✗[/] {esc(domain)}: {esc(why)}")
    try:
        csv_path, html_path, total = research_summary(out, sites, show_domains=show_domains)
    except (OSError, SuverenError) as exc:
        raise _fail(str(exc), code=1) from exc
    partial = bool(skipped or failures or total < len(sites))
    status = "[#e6b450]![/] Неполная сводка" if partial else "[#7fb069]✓[/] Сводка"
    console.print(f"{status} по {total} сайтам: {esc(html_path)}, {esc(csv_path)}")
    if partial and strict:
        raise typer.Exit(1)


# --- draft ----------------------------------------------------------------------------


@app.command()
def draft(
    report_path: Annotated[
        Path, typer.Argument(help="JSON-отчёт suveren scan (--json), по которому писать.")
    ],
    kind: Annotated[
        str, typer.Option("--kind", "-k", help="policy — политика ПДн, consent — согласие.")
    ] = "policy",
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Куда сохранить (Markdown).")
    ] = None,
) -> None:
    """Черновик политики или согласия по найденному. Только черновик: проверьте с юристом."""
    from suveren.drafts import KINDS
    from suveren.drafts import draft as make_draft

    if kind not in KINDS:
        raise _fail(f"--kind: {kind} — нужно policy или consent")
    try:
        data = load_report(report_path)
    except SuverenError as exc:
        raise _fail(str(exc)) from exc
    text = make_draft(data, kind)
    path = output or report_path.with_name(f"{data.get('target', 'site')}-{kind}-черновик.md")
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as exc:
        raise _fail(f"не удалось записать файл: {exc}", code=1) from exc
    console.print(f"[#e6b450]![/] Черновик сохранён: {esc(path)}. Проверьте его с юристом.")


# --- verify ---------------------------------------------------------------------------


async def _prove_ownership(host: str, timeout: float) -> ownership.Proof:
    async with make_client(timeout) as client:
        resolver, _ = await create_resolver("auto", timeout, client)
        return await ownership.verify(resolver, client, host)


@app.command()
def verify(
    target: Annotated[str, typer.Argument(help="Ваш сайт, например example.ru")],
    timeout: Annotated[float, typer.Option("--timeout", help="Таймаут, секунды.")] = 10.0,
) -> None:
    """Подтвердить, что сайт ваш: нужно для режима --own-site и --form-leaks."""
    try:
        host = normalize_domain(target)
    except SuverenError as exc:
        raise _fail(str(exc)) from exc
    proof = asyncio.run(_prove_ownership(host, timeout))
    if proof.ok:
        console.print(f"[#7fb069]✓[/] Владение {host} подтверждено: {esc(proof.how)}.")
        console.print(f"  Теперь можно: suveren scan {host} --own-site")
        return
    console.print(f"[#e6b450]![/] Владение {host} пока не подтверждено.\n")
    console.print(Text(ownership.instructions(host)))
    raise typer.Exit(4)


# --- company --------------------------------------------------------------------------


@app.command()
def company(
    target: Annotated[
        str, typer.Argument(help="ИНН, ОГРН или домен сайта (ИНН будет найден на сайте).")
    ],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Путь к HTML-отчёту (по умолчанию reports/...)."),
    ] = None,
    json_path: Annotated[Path | None, typer.Option("--json", help="Сохранить в JSON.")] = None,
    no_report: Annotated[
        bool, typer.Option("--no-report", help="Не создавать HTML-отчёт.")
    ] = False,
    open_report: Annotated[
        bool, typer.Option("--open/--no-open", help="Открыть отчёт в браузере.")
    ] = True,
    no_sanctions: Annotated[
        bool, typer.Option("--no-sanctions", help="Не проверять санкционные списки.")
    ] = False,
    browser: Annotated[
        bool,
        typer.Option("--browser", "-b", help="Открыть сайт в браузере, если он закрыт от роботов."),
    ] = False,
    refresh: Annotated[
        bool, typer.Option("--refresh", help="Обновить санкционные списки сейчас.")
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", "-t", min=1.0, help="Сетевой таймаут, секунды.")
    ] = 15.0,
    pdf: PdfPath = None,
    brand_name: BrandName = None,
    brand_logo: BrandLogo = None,
    brand_url: BrandUrl = None,
    proxy: ProxyOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Проверить компанию: ЕГРЮЛ, санкционные списки, реестр операторов ПДн."""
    from suveren.company import company_target

    _trace(verbose)
    _use_proxy(proxy)
    brand = _brand(brand_name, brand_logo, brand_url)
    try:
        target = company_target(target)
    except InvalidTargetError as exc:
        raise _fail(str(exc)) from exc
    console.print(header(__version__, target, "проверка компании"))
    console.print()
    try:
        with _spinner(
            "[grey50]ЕГРЮЛ, реестры, санкционные списки… "
            "(в первый раз списки скачиваются около минуты)[/]"
        ):
            report = asyncio.run(
                run_company(
                    target,
                    timeout=timeout,
                    sanctions=not no_sanctions,
                    refresh=refresh,
                    browser=browser,
                )
            )
    except SuverenError as exc:
        raise _fail(str(exc)) from exc

    report = public_company_report(report)
    rec = report.egrul
    rows = []
    if rec:
        rows.append(Text(rec.name_full, style="bold"))
        rows.append(Text(f"ИНН {rec.inn or '—'} · ОГРН {rec.ogrn or '—'}", style="dim"))
        if rec.registered:
            rows.append(Text(f"Зарегистрирована {rec.registered:%d.%m.%Y}", style="dim"))
        if rec.head:
            rows.append(Text(rec.head, style="dim"))
    elif report.domain:
        rows.append(Text(f"Сайт {report.domain}, ИНН {report.inn or 'не найден'}"))
    worst = checks_verdict(c.status for c in report.checks)
    verdict = {
        Status.FAIL: ("ЕСТЬ ПРОБЛЕМЫ", "bold white on red"),
        Status.WARN: ("ЕСТЬ ВОПРОСЫ", "bold black on yellow"),
        Status.OK: ("ВСЁ В ПОРЯДКЕ", "bold black on green"),
        Status.UNKNOWN: ("НЕДОСТАТОЧНО ДАННЫХ", "bold white on grey35"),
    }[worst]
    rows.insert(0, Text(f" {verdict[0]} ", style=verdict[1]))
    rows.insert(1, Text(""))
    unknown_checks = sum(c.status is Status.UNKNOWN for c in report.checks)
    if unknown_checks:
        rows.insert(
            2, Text(f"Не проверено: {unknown_checks} из {len(report.checks)}.", style="dim")
        )
    console.print(
        Panel(
            Text("\n").join(rows) if rows else Text(report.query),
            title=f"[bold]{report.title}[/]",
            title_align="left",
            padding=(1, 2),
            expand=False,
        )
    )
    section(console, "Результаты")
    print_checks(console, report.checks, verbose=True)

    if report.hits:
        section(console, "Совпадения в санкционных списках")
        table = Table(box=None, header_style="dim", padding=(0, 2), pad_edge=False)
        table.add_column(" Список")
        table.add_column("Запись")
        table.add_column("Как найдено", style="dim")
        for h in report.hits:
            # Text: a name from a list is not Rich markup.
            table.add_row(f" {SOURCE_TITLES[h.entry.source]}", Text(h.entry.names[0]), h.how_ru)
        console.print(table)
    if report.notes:
        section(console, "Замечания")
        for note in report.notes:
            console.print(Text(f" ! {note}", style="dim"))

    console.print()
    slug = report.inn or report.ogrn or report.domain or "company"
    permanent_html = (
        None if no_report else output or reports_dir() / f"company-{slug}-{_stamp()}.html"
    )
    files: list[tuple[str, Path]] = []
    pdf_failed = False
    try:
        with _html_for_output(permanent_html, pdf) as html_path:
            write_company(report, html_path, json_path, brand)
            if permanent_html is not None:
                files.append(("отчёт", permanent_html))
            if html_path is not None and pdf is not None:
                pdf_failed = not _pdf(html_path, pdf)
                if not pdf_failed:
                    files.append(("pdf", pdf))
    except OSError as exc:
        raise _fail(f"не удалось записать файл: {exc}", code=1) from exc
    if permanent_html is not None and open_report:
        _open(permanent_html)
    if json_path is not None:
        files.append(("json", json_path))
    print_footer(console, None, files)
    if pdf_failed:
        raise typer.Exit(1)


# --- update ---------------------------------------------------------------------------


@app.command()
def update() -> None:
    """Скачать свежие санкционные списки, реестр блокировок и базу расположения серверов."""

    async def run() -> None:
        async with make_client(30.0) as client:
            with _spinner("[grey50]Санкционные списки…[/]"):
                index = await load_index(client, refresh=True)
            for note in index.notes:
                console.print(f"  [#e6b450]![/] {esc(note)}")
            for source in SANCTION_SOURCES:
                count = sum(1 for e in index.entries if e.source == source.key)
                console.print(f"  [#7fb069]✓[/] {source.title}: {count} записей")
            with _spinner("[grey50]Реестр блокировок…[/]"):
                sizes, notes = await ensure_lists(client, refresh=True)
            for note in notes:
                console.print(f"  [#e6b450]![/] {esc(note)}")
            total = sum(sizes.values()) / 1_048_576
            console.print(f"  [#7fb069]✓[/] Реестр блокировок РКН: {total:.1f} МБ")
            with _spinner("[grey50]База расположения серверов…[/]"):
                geo = await geoip.load(client, refresh=True)
            if geo.problem:
                console.print(f"  [#e6b450]![/] {esc(geo.problem)}")
            else:
                console.print(f"  [#7fb069]✓[/] {esc(geo.origin)}")
        console.print(f"\n[grey50]Кэш: {cache_dir()}[/]")

    try:
        asyncio.run(run())
    except SuverenError as exc:
        raise _fail(str(exc), code=1) from exc


# --- unknown --------------------------------------------------------------------------


@app.command("unknown")
def unknown_cmd(
    limit: Annotated[int, typer.Option("--limit", "-n", min=1, help="Сколько показать.")] = 30,
    reset: Annotated[bool, typer.Option("--clear", help="Очистить накопленный список.")] = False,
) -> None:
    """Внешние домены, которых нет в базе: с чего начать её пополнение."""
    if reset:
        unknown.clear()
        console.print("[#7fb069]✓[/] Список очищен.")
        return
    data = unknown.load()
    if not data:
        console.print(
            "[grey50]Пока пусто. Домены копятся при каждой проверке сайтов (только на этом "
            "компьютере, никуда не отправляются).[/]"
        )
        return
    rows = sorted(data.items(), key=lambda item: (-item[1]["count"], item[0]))[:limit]
    table = Table(box=None, header_style="bold", padding=(0, 2))
    table.add_column("Домен")
    table.add_column("Сайтов", justify="right")
    table.add_column("Где встречался", style="dim")
    for domain, entry in rows:
        table.add_row(domain, str(entry["count"]), ", ".join(entry["sites"]))
    console.print(table)
    console.print(
        f"\n[grey50]Всего неизвестных доменов: {len(data)}. Чтобы добавить сервис в базу, "
        "откройте issue «Добавить сервис» на GitHub или допишите запись в services.py.[/]"
    )


# --- doctor ---------------------------------------------------------------------------


@app.command()
def doctor(
    timeout: Annotated[float, typer.Option("--timeout", "-t", min=1.0)] = 20.0,
    abroad: Annotated[
        bool,
        typer.Option(
            "--abroad",
            help="Из-за границы: отмечать неответившие российские реестры как непроверенные.",
        ),
    ] = False,
    proxy: ProxyOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Проверить доступность источников и, где возможно, формат ответа."""
    _trace(verbose)
    _use_proxy(proxy)
    with _spinner("[grey50]Проверяю источники данных…[/]"):
        probes = asyncio.run(run_doctor(timeout, abroad=abroad))
    table = Table(box=None, show_header=False, padding=(0, 1))
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(style="dim")
    table.add_column(justify="right", style="dim")
    for p in probes:
        icon = {True: "[#7fb069]✓[/]", False: "[bold #e5534b]✗[/]", None: "[#e6b450]–[/]"}[p.ok]
        table.add_row(f" {icon}", p.name, p.details, f"{p.seconds:.1f} с")
    console.print(table)
    broken = [p for p in probes if p.ok is False]
    skipped = sum(p.ok is None for p in probes)
    if skipped:
        console.print(f"\n[#e6b450]Не проверено компонентов: {skipped}.[/]")
    if broken:
        console.print(f"\n[bold #e5534b]Не работает источников: {len(broken)}.[/]")
        raise typer.Exit(1)
    if not skipped:
        console.print("\n[#7fb069]Все компоненты ответили на диагностические запросы.[/]")


# --- menu -----------------------------------------------------------------------------


@app.command()
def menu() -> None:
    """Меню для работы без командной строки."""
    run_menu(app, Console(highlight=False))


def main_exe() -> None:
    """Entry point of the Windows .exe: a double click opens the menu."""
    if len(sys.argv) == 1:
        menu()
    else:
        app()
