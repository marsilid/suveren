"""Russian registers of counterparties: who is on the lists a Russian company checks.

Connected: the list of terrorists and extremists of Росфинмониторинг (fedsfm.ru). It is
a public page. Only typed fields inside recognised list records are compared:
the publisher's footer, contact details and other page text are not records.
Unrecognised structure is an unknown result, never a clean search.

Not connected yet, and named in the report as not checked: foreign agents (Минюст,
published as PDF), disqualified persons, unreliable data and mass addresses (ФНС),
bankruptcies (ЕФРСБ), unfair suppliers (ЕИС). Their formats could not be checked from
outside Russia (the sites answer only Russian addresses), and a parser written blind
would say "not found" when it simply did not understand the file.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

import httpx

from suveren.cache import fetch_cached, is_fresh
from suveren.checks import Check, Status, copy_of
from suveren.errors import ModuleError
from suveren.inn import is_valid_inn, is_valid_ogrn

GROUP = "Проверка компании"
TITLE = "Перечень террористов и экстремистов"

FEDSFM_URL = "https://www.fedsfm.ru/documents/terrorists-catalog-portal-act"
FEDSFM_NAME = "Перечень террористов и экстремистов Росфинмониторинга (fedsfm.ru)"
_IDENTIFIER = re.compile(
    r"(?<![\w/])(?P<label>ИНН|ОГРН(?:ИП)?)[ \t]*[:№]?[ \t]*(?P<value>[0-9]{10,15})(?!\w)"
)
_PERSON_LINE = re.compile(
    r"^(?P<name>[А-Я-]+(?: [А-Я-]+){2,})\s*,?\s*[0-9]{2}\.[0-9]{2}\.[0-9]{4}\s*Г\.?\s*Р\."
)
_ORDINAL = re.compile(r"^\s*[0-9]{1,7}[.)]\s*")
_HEADING_TAGS = ("h1", "h2", "h3", "h4", "p")
_SECTION = re.compile(
    r"ОРГАНИЗАЦИИ|ЮРИДИЧЕСКИЕ ЛИЦА|ФИЗИЧЕСКИЕ ЛИЦА|"
    r"(?:НАЦИОНАЛЬНАЯ|МЕЖДУНАРОДНАЯ) ЧАСТЬ(?: ПЕРЕЧНЯ)?"
)
_IGNORED = frozenset(
    {
        "head",
        "header",
        "footer",
        "nav",
        "aside",
        "script",
        "style",
        "template",
        "noscript",
        "form",
        "tfoot",
    }
)
_VOID = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

# What is not checked, for the report: the register and why.
NOT_CONNECTED = (
    ("Реестр иностранных агентов (Минюст)", "публикуется в PDF, разбор не сверен"),
    ("Реестр дисквалифицированных лиц (ФНС)", "нужен российский IP"),
    ("Недостоверность сведений и массовый адрес (ФНС)", "нужен российский IP"),
    ("ЕФРСБ (Федресурс)", "нужен российский IP"),
    ("Реестр недобросовестных поставщиков (ЕИС)", "нужен российский IP"),
)


def normalize(text: str) -> str:
    """Page text for searching: no tags, upper case, Ё as Е, one space between words."""
    text = html.unescape(re.sub(r"<[^>]+>", " ", text))
    return " ".join(text.upper().replace("Ё", "Е").replace("*", " ").split())


@dataclass(slots=True)
class ListMatch:
    by: str  # "ИНН", "ОГРН" or "ФИО"
    value: str
    excerpt: str  # the text around the match

    @property
    def strong(self) -> bool:
        return self.by != "ФИО"


@dataclass(slots=True)
class _Record:
    ids: set[tuple[str, str]]
    person: str | None
    excerpt: str


def _typed(label: str, value: str) -> tuple[str, str] | None:
    if label == "ИНН" and is_valid_inn(value):
        return ("ИНН", value)
    if label in ("ОГРН", "ОГРНИП") and is_valid_ogrn(value):
        return ("ОГРН", value)
    return None


class _ListPage(HTMLParser):
    """Recognise only ordered list entries, or named columns in a register table."""

    def __init__(self) -> None:
        super().__init__()
        self.stack: list[str] = []
        self.ignored: list[int] = []
        self.heading: list[str] = []
        self.title_seen = False
        self.in_section = False
        self.row: list[str] | None = None
        self.row_depth = 0
        self.row_ambiguous = False
        self.cells: list[tuple[str, list[str]]] = []
        self.columns: list[str] = []
        self.records: list[_Record] = []
        self.incomplete = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in _VOID:
            return
        self.stack.append(tag)
        landmarks = {
            word.lower()
            for k, v in attrs
            if v and k in {"id", "role", "class"}
            for word in v.split()
        }
        if tag in _IGNORED or landmarks & {
            "banner",
            "contentinfo",
            "navigation",
            "footer",
            "header",
            "sidebar",
        }:
            self.ignored.append(len(self.stack))
        if self.ignored:
            return
        if tag in _HEADING_TAGS and self.row is None:
            self.heading = []
        if tag == "table":
            self.columns = []
        if self.in_section and (
            (tag == "li" and "ol" in self.stack) or (tag == "tr" and "table" in self.stack)
        ):
            if self.row is not None:
                self.row_ambiguous = True
                self.incomplete = True
                return
            self.row, self.cells = [], []
            self.row_depth, self.row_ambiguous = len(self.stack), False
        if self.row is not None and tag in ("td", "th"):
            self.cells.append((tag, []))

    def handle_data(self, data: str) -> None:
        if self.ignored:
            return
        if self.row is None:
            if any(tag in _HEADING_TAGS for tag in self.stack):
                self.heading.append(data)
            elif data.strip() and not any(tag in ("ol", "table") for tag in self.stack):
                # Search/status text even without a heading (e.g. a paragraph-free
                # result panel) breaks the association with the register heading.
                self.in_section = False
        if self.row is not None:
            self.row.append(data)
            if self.cells and ("td" in self.stack or "th" in self.stack):
                self.cells[-1][1].append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag not in self.stack:
            return
        depth = len(self.stack) - self.stack[::-1].index(tag)
        if not self.ignored:
            if tag in _HEADING_TAGS and self.row is None:
                heading = normalize(" ".join(self.heading)).rstrip(" :")
                if (
                    tag != "p"
                    and heading.startswith("ПЕРЕЧЕН")
                    and all(word in heading for word in ("ТЕРРОРИСТ", "ЭКСТРЕМИСТ"))
                ):
                    self.title_seen = self.in_section = True
                else:
                    # "Контакты организации" and "Результаты поиска" are not
                    # sections of the register, even if they contain typed numbers.
                    self.in_section = self.title_seen and bool(_SECTION.fullmatch(heading))
            if tag in ("ol", "table") and self.in_section:
                # A following list may concern the publisher, not the register.
                # Require a new recognised section heading before accepting it.
                self.in_section = False
            if self.row is not None and depth <= self.row_depth:
                if tag in ("li", "tr") and depth == self.row_depth and not self.row_ambiguous:
                    self._finish_row(tag)
                else:
                    self.incomplete = True
                self.row = None
            if tag == "table":
                self.columns = []
        self.stack = self.stack[: depth - 1]
        while self.ignored and self.ignored[-1] >= depth:
            self.ignored.pop()

    def _finish_row(self, tag: str) -> None:
        assert self.row is not None
        text = _ORDINAL.sub("", normalize(" ".join(self.row)))
        cells = [normalize(" ".join(bits)) for _, bits in self.cells]
        if tag == "tr" and self.cells and all(t == "th" for t, _ in self.cells):
            self.columns = cells
            return
        if tag == "tr":
            # Never infer a column's meaning from an unlabelled number or a row
            # from an arbitrary layout table. Require an identity column as well.
            if not self.columns or len(cells) != len(self.columns):
                self.incomplete = True
                return
            columns = dict(zip(self.columns, cells, strict=True))
            name = next(
                (
                    columns[k]
                    for k in ("НАИМЕНОВАНИЕ", "НАИМЕНОВАНИЕ ОРГАНИЗАЦИИ", "ФИО")
                    if columns.get(k)
                ),
                None,
            )
            ids = {typed for label, value in columns.items() if (typed := _typed(label, value))}
            if (
                not name
                or not any(c.isalpha() for c in name)
                or (not ids and not columns.get("ФИО"))
            ):
                self.incomplete = True
                return
            self.records.append(_Record(ids, columns.get("ФИО"), text[:160]))
            return
        # The value must follow its own label, after the name within this record.
        ids = {
            typed
            for m in _IDENTIFIER.finditer(text)
            if text[: m.start()].rstrip().endswith((",", ";", "("))
            and any(c.isalpha() for c in text[: m.start()])
            and (typed := _typed(m["label"], m["value"]))
        }
        person = _PERSON_LINE.match(text)
        if not ids and not person:
            self.incomplete = True
            return
        self.records.append(_Record(ids, person["name"] if person else None, text[:160]))


def _parse(page: str) -> _ListPage:
    parsed = _ListPage()
    parsed.feed(page)
    parsed.close()
    if parsed.row is not None:
        parsed.incomplete = True
    return parsed


def _find(records: list[_Record], ids: dict[str, str], person: str | None) -> list[ListMatch]:
    name = normalize(person) if person else ""
    if len(name.split()) < 3:
        name = ""
    found: dict[str, ListMatch] = {}
    for record in records:
        for label, value in ids.items():
            if label not in found and (label, value) in record.ids:
                found[label] = ListMatch(label, value, record.excerpt)
        if name and person and record.person == name and "ФИО" not in found:
            found["ФИО"] = ListMatch("ФИО", person, name)
    return list(found.values())


def find(page: str, ids: dict[str, str], person: str | None) -> list[ListMatch]:
    """Accept the source HTML, not flattened text without record boundaries."""
    return _find(_parse(page).records, ids, person)


PERSON = "руководителя по полному ФИО"


def searched(ids: dict[str, str], person: str | None) -> tuple[str, ...]:
    """What find() really looks for: the identifiers that are known and the head's name
    when it has three words. The clean answer names these and nothing else."""
    what = [f"{by} компании" for by, value in ids.items() if value]
    if person and len(normalize(person).split()) >= 3:
        what.append(PERSON)
    return tuple(what)


@dataclass(slots=True)
class RuScreening:
    matches: list[ListMatch] = field(default_factory=list)
    source: str | None = None  # the copy used and its date
    error: str | None = None
    # What was looked for (searched()); None when the caller did not say.
    searched: tuple[str, ...] | None = None
    stale: bool = False
    partial: bool = False


def _read_list(path: Path) -> _ListPage:
    return _parse(path.read_text("utf-8", "replace"))


async def screen(
    client: httpx.AsyncClient, ids: dict[str, str], person: str | None, *, refresh: bool = False
) -> RuScreening:
    try:
        path, fallback = await fetch_cached(
            client,
            FEDSFM_URL,
            "ru/fedsfm.html",
            refresh=refresh,
            html=True,
            validate=lambda p: bool(_read_list(p).records),
        )
        parsed = _read_list(path)
        if not parsed.records:
            return RuScreening(error="структура записей перечня не распознана")
        covered = {label for record in parsed.records for label, _ in record.ids}
        partial = (
            parsed.incomplete
            or any(value and label not in covered for label, value in ids.items())
            or bool(
                person
                and PERSON in searched({}, person)
                and not any(r.person for r in parsed.records)
            )
        )
        return RuScreening(
            _find(parsed.records, ids, person),
            copy_of(FEDSFM_NAME, path, "локальная копия"),
            searched=searched(ids, person),
            stale=fallback is not None or not is_fresh(path),
            partial=partial,
        )
    except (ModuleError, OSError) as exc:
        return RuScreening(error=str(exc))


def not_connected_note() -> str:
    names = "; ".join(f"{n} — {why}" for n, why in NOT_CONNECTED)
    return f"Российские реестры, которые Suveren пока не проверяет: {names}."


def list_check(result: RuScreening, *, asked: bool) -> Check:
    if not asked:
        return Check(
            GROUP,
            TITLE,
            Status.UNKNOWN,
            "Не проверено: нет ни ИНН, ни ОГРН, ни руководителя, искать нечего.",
        )
    if result.error:
        return Check(
            GROUP,
            TITLE,
            Status.UNKNOWN,
            f"Не удалось подтвердить содержимое перечня Росфинмониторинга ({result.error}).",
            "Повторите проверку с российского IP или найдите компанию на fedsfm.ru.",
        )
    if result.stale and not result.matches:
        return Check(
            GROUP,
            TITLE,
            Status.UNKNOWN,
            "В сохранённой копии совпадений не найдено. Актуальность копии не подтверждена; "
            "текущий перечень Росфинмониторинга не проверен.",
            "Проверьте актуальную запись на fedsfm.ru.",
        )
    strong = [m for m in result.matches if m.strong]
    if strong:
        what = ", ".join(f"{m.by} {m.value}" for m in strong)
        if result.stale:
            return Check(
                GROUP,
                TITLE,
                Status.WARN,
                f"В ранее сохранённой копии перечня найдено совпадение: {what}. "
                "Совпадение в актуальном перечне не подтверждено.",
                "Сверьте актуальный перечень Росфинмониторинга.",
            )
        return Check(
            GROUP,
            TITLE,
            Status.FAIL,
            f"В записи проверенной копии перечня Росфинмониторинга совпали реквизиты: {what} "
            f"(«{strong[0].excerpt}»).",
            "Сделки с лицами из перечня запрещены или ограничены (115-ФЗ, ст. 7): сверьте "
            "запись на fedsfm.ru и обратитесь к юристу.",
        )
    if result.matches:
        m = result.matches[0]
        return Check(
            GROUP,
            TITLE,
            Status.WARN,
            f"В {'ранее сохранённой копии перечня' if result.stale else 'перечне'} "
            "Росфинмониторинга есть человек с тем же ФИО, что у руководителя: "
            f"{m.value} («{m.excerpt}»). Это может быть тёзка: сверьте дату и место рождения.",
            "Сверьте запись на fedsfm.ru: дата рождения в перечне указана.",
        )
    if result.partial or result.searched is None:
        return Check(
            GROUP,
            TITLE,
            Status.UNKNOWN,
            "Совпадение не подтверждено: не все запрошенные поля или записи перечня распознаны.",
            "Сверьте запись с актуальным перечнем Росфинмониторинга.",
        )
    if not result.searched:
        return Check(
            GROUP,
            TITLE,
            Status.UNKNOWN,
            "Не проверено: нет ни ИНН, ни ОГРН, а руководителя ищут только по полному ФИО "
            "из трёх слов (фамилия и имя совпадают у слишком многих).",
        )
    # Only what was looked for: "нет руководителя" about a head nobody searched for
    # would claim a check that was not made.
    items = result.searched
    listed = items[0] if len(items) == 1 else f"{', '.join(items[:-1])} и {items[-1]}"
    details = f"В распознанных записях перечня Росфинмониторинга искали {listed}: совпадений нет."
    if PERSON not in result.searched:
        details += " Руководителя по ФИО не искали: полное ФИО не известно."
    return Check(GROUP, TITLE, Status.OK, details)
