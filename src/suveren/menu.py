"""Interactive menu for people who don't use the command line.

`suveren menu`, or the Windows .exe started with a double click, shows this
menu; every item simply runs the matching command.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import typer
from rich.console import Console
from rich.markup import escape
from typer.exceptions import TyperException

from suveren import __version__
from suveren.clirus import translate
from suveren.errors import InvalidTargetError
from suveren.net import proxy_note
from suveren.privacy import redact_text
from suveren.utils import normalize_domain, reports_dir

REPORTS = reports_dir()
SITES_TEMPLATE = (
    "# Впишите сайты, по одному в строке, сохраните файл и выберите пункт 2 снова.\nexample.ru\n"
)
ACCENT, DIM = "#5fb3b3", "grey50"

# (group, ((key, title, hint), ...))
GROUPS = (
    ("Проверка", (
        ("1", "Сайт", "сервисы, 152-ФЗ, безопасность, сценарии атак"),
        ("2", "Список сайтов", "сводная таблица и отчёт по каждому"),
        ("3", "Компания", "ЕГРЮЛ, санкции, реестр операторов — по ИНН, ОГРН или сайту"),
    )),
    ("Данные", (
        ("4", "Сравнить два отчёта", "что изменилось после переезда (JSON)"),
        ("5", "База сервисов", "какие сервисы распознаёт Suveren"),
        ("6", "Обновить списки", "санкции и реестр блокировок"),
    )),
    ("Сервис", (
        ("7", "Проверить источники", "доступны ли реестры и списки"),
        ("8", "Папка с отчётами", ""),
        ("9", "Следить за сайтами", "проверить список снова, изменения — в журнал и Telegram"),
        ("0", "Выход", ""),
    )),
)  # fmt: skip


def safe_name(target: str) -> str:
    """Use only the domain or company ID, never a pasted URL's credentials or path."""
    if target.isascii() and target.isdecimal() and len(target) in (10, 12, 13, 15):
        return target
    try:
        host = normalize_domain(target)
    except InvalidTargetError:
        return "site"
    first = host.partition(".")[0]
    reserved = {"con", "prn", "aux", "nul"} | {
        f"{kind}{i}" for kind in ("com", "lpt") for i in range(1, 10)
    }
    name = f"site-{host}" if first in reserved else host
    return name[:220].rstrip(".")


def _arguments(text: str) -> list[str]:
    """Whitespace-separated arguments with quotes; backslashes are Windows paths."""
    lexer = shlex.shlex(text, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # a pasted URL can contain a fragment
    lexer.escape = ""
    return list(lexer)


def open_path(path: Path) -> None:
    """Open a file or folder in the system's default application."""
    with contextlib.suppress(Exception):
        if sys.platform == "win32":
            os.startfile(path)  # type: ignore[attr-defined,unused-ignore]  # Windows only
        elif sys.platform == "darwin":
            subprocess.run(["open", str(path)], check=False)
        else:
            subprocess.run(["xdg-open", str(path)], check=False)


def clear_screen(console: Console) -> None:
    """Clear the screen before the menu is drawn again.

    On Windows rich's clear leaves the old output in the buffer, and the menu drawn after
    a scan landed on top of it: ``cls`` clears the whole console, and ESC[3J the
    scrollback of Windows Terminal.
    """
    if sys.platform == "win32" and console.is_terminal:
        os.system("cls")  # a fixed command, no input
        if not console.legacy_windows:
            console.file.write("\x1b[3J")
            console.file.flush()
    else:
        console.clear()


def run_menu(app: typer.Typer, console: Console) -> None:
    _Menu(app, console).loop()


class _Menu:
    def __init__(self, app: typer.Typer, console: Console) -> None:
        self.app = app
        self.console = console
        self.actions: dict[str, tuple[Callable[[], None], bool]] = {
            "1": (self.scan, True),
            "2": (self.batch, True),
            "3": (self.company, True),
            "4": (self.diff, True),
            "5": (lambda: self.call("services"), True),
            "6": (lambda: self.call("update"), True),
            "9": (self.watch, True),
            "7": (lambda: self.call("doctor"), True),
            "8": (self.reports, False),
        }

    def call(self, *args: str) -> None:
        with contextlib.suppress(SystemExit, typer.Exit, typer.Abort):
            try:
                self.app(list(args), standalone_mode=False)
            except TyperException as exc:
                # A mistyped flag ("--json" without a file) is said, not fatal: the menu
                # runs in its own window, which would close.
                format_message = getattr(exc, "format_message", None)
                message = translate(format_message() if format_message else str(exc))
                self.console.print(f"  [red]{escape(redact_text(message))}[/]")

    def ask(self, prompt: str, *, unquote: bool = True) -> str:
        try:
            value = self.console.input(f"  [{DIM}]{prompt}[/]  ").strip()
            return value.strip('"') if unquote else value
        except (EOFError, KeyboardInterrupt):
            return ""

    def pause(self) -> None:
        self.console.print()
        self.ask("Enter — вернуться в меню")

    def yes(self, prompt: str) -> bool:
        answer = self.ask(f"{prompt}  [{ACCENT}]д[/]/[bold]Н[/]")
        return answer.lower() in ("д", "да", "y", "yes")

    def scan(self) -> None:
        # After the address the flags of `suveren scan` may follow, as on the command
        # line ("сайт.ru --pages 30 --pdf отчёт.pdf"); what they set is not asked again.
        entry = self.ask("Адрес сайта (пути с пробелами — в кавычках)", unquote=False)
        try:
            words = _arguments(entry)
        except ValueError:
            self.console.print("  [red]Не закрыты кавычки. Повторите ввод.[/]")
            return
        if not words:
            return
        target, flags = words[0], words[1:]
        options = {flag.partition("=")[0] for flag in flags if flag.startswith("-")}
        REPORTS.mkdir(exist_ok=True)
        args = ["scan", target]
        if not (options & {"--profile", "-P", "--quick"}):
            self.console.print(f"  [bold {ACCENT}]1[/]  Обычная  [{DIM}]~20 с: без браузера[/]")
            self.console.print(
                f"  [bold {ACCENT}]2[/]  Глубокая [{DIM}]~1 мин: браузер, отключение "
                "иностранных сервисов[/]"
            )
            deep = self.ask("Какая проверка? (Enter — обычная)") == "2"
            args += ["--profile", "deep" if deep else "standard"]
        if "--pdf" not in options and self.yes("Сохранить ещё и PDF"):
            args += ["--pdf", str(REPORTS / f"{safe_name(target)}.pdf")]
        self.console.print()
        self.call(*args, *flags)

    def batch(self) -> None:
        self.console.print(f"  [{DIM}]Нужен текстовый файл: по одному сайту в строке.[/]")
        path = self.ask("Файл со списком (Enter — создать шаблон)")
        if not path:
            REPORTS.mkdir(exist_ok=True)
            template = REPORTS / "sites.txt"
            if not template.exists():
                template.write_text(SITES_TEMPLATE, encoding="utf-8")
            open_path(template)
            self.console.print(
                f"  Открыл {template}. Заполните, сохраните и выберите пункт 2 снова."
            )
            return
        self.call("batch", path, "--browser")

    def company(self) -> None:
        self.console.print(
            f"  [{DIM}]Первая проверка скачивает санкционные списки (около 100 МБ).[/]"
        )
        target = self.ask("ИНН, ОГРН или сайт компании")
        if target:
            pdf = ["--pdf", str(REPORTS / f"{safe_name(target)}.pdf")]
            REPORTS.mkdir(exist_ok=True)
            self.call(
                "company", target, "--browser", *(pdf if self.yes("Сохранить ещё и PDF") else [])
            )

    def diff(self) -> None:
        old = self.ask("Старый отчёт (JSON)")
        new = self.ask("Новый отчёт (JSON)") if old else ""
        if old and new:
            self.call("diff", old, new)

    def watch(self) -> None:
        self.console.print(
            f"  [{DIM}]Один круг: сайты проверяются снова и сравниваются с прошлым разом. Чтобы "
            "изменения приходили в Telegram, задайте SUVEREN_TELEGRAM_TOKEN и "
            "SUVEREN_TELEGRAM_CHAT.[/]"
        )
        path = self.ask("Файл со списком сайтов")
        if path:
            self.call("watch", path, "--once")

    def reports(self) -> None:
        REPORTS.mkdir(exist_ok=True)
        open_path(REPORTS.resolve())

    def draw(self) -> None:
        console = self.console
        clear_screen(console)
        console.print()
        console.print(
            f"[bold]SU[/][bold {ACCENT}]V[/][bold]EREN[/] "
            f"[{DIM}]{__version__}   аудит сайта и компании для России[/]"
        )
        if note := proxy_note():
            console.print(f"  [#e6b450]{escape(note)}[/]")
        for group, items in GROUPS:
            console.print()
            console.print(f"  [bold {DIM}]{group}[/]")
            for key, title, hint in items:
                console.print(f"    [bold {ACCENT}]{key}[/]   {title:<22}[{DIM}]{hint}[/]")
        console.print()

    def loop(self) -> None:
        empty = 0
        while True:
            self.draw()
            try:
                choice = self.console.input(f"  [bold {ACCENT}]›[/] ").strip()
            except (EOFError, KeyboardInterrupt):
                choice = ""
            if choice == "0":
                return
            if choice not in self.actions:
                empty += not choice
                if empty >= 5:  # input is closed: don't spin forever
                    return
                continue
            empty = 0
            action, wait = self.actions[choice]
            self.console.print()
            action()
            if wait:
                self.pause()
