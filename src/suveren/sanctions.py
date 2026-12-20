"""Sanctions screening against the official US, EU and UK lists.

The raw files are downloaded once a day and reduced to a compact index
(names, identifiers, programmes). Matching is done three ways:

* by ИНН/ОГРН found in the list entry — a reliable match;
* by the full company name after transliteration — a likely match;
* by a person's surname and first name — a possible match that a human must
  confirm (namesakes are common).
"""

from __future__ import annotations

import csv
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import httpx

from suveren.cache import STALE_DAYS, cache_dir, fetch_cached, stale_days
from suveren.errors import ModuleError
from suveren.inn import classify

INDEX_VERSION = 2  # bump when the cached index format changes


@dataclass(frozen=True)
class Source:
    key: str
    title: str
    url: str
    filename: str
    # A required list that did not load makes a clean answer "not checked". The extra
    # ones are added when they load: their files could not be checked against the
    # parser from the cloud where they were added (2026-10-31).
    required: bool = True


SOURCES = (
    Source(
        "us",
        "США (OFAC SDN)",
        "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML",
        "sanctions-us-sdn.xml",
    ),
    Source(
        "eu",
        "ЕС (сводный санкционный список)",
        "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/"
        "content?token=dG9rZW4tMjAxNw",
        "sanctions-eu.csv",
    ),
    Source(
        "uk",
        "Великобритания (UK Sanctions List)",
        "https://sanctionslist.fcdo.gov.uk/docs/UK-Sanctions-List.csv",
        "sanctions-uk.csv",
    ),
    Source(
        "un",
        "ООН (сводный список Совета Безопасности)",
        "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
        "sanctions-un.xml",
        required=False,
    ),
    Source(
        "us-cons",
        "США (OFAC, списки вне SDN)",
        "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/"
        "CONSOLIDATED.XML",
        "sanctions-us-cons.xml",
        required=False,
    ),
)
REQUIRED = tuple(s.key for s in SOURCES if s.required)
SOURCE_TITLES = {s.key: s.title for s in SOURCES}


# --- Names --------------------------------------------------------------------------

_TRANSLIT = str.maketrans(
    {
        "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e", "ж": "zh",
        "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n", "о": "o",
        "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f", "х": "kh", "ц": "ts",
        "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu",
        "я": "ya", "і": "i", "ї": "i", "є": "e", "ґ": "g",
    }
)  # fmt: skip
_SPELLING = (
    ("shch", "sh"), ("sch", "sh"), ("tch", "ch"), ("kh", "h"), ("ks", "x"), ("zh", "z"),
    ("ts", "c"), ("tz", "c"), ("ph", "f"), ("w", "v"), ("ck", "k"), ("q", "k"), ("h", "g"),
)  # fmt: skip
_VOWELS = re.compile(r"[aeiouy]")

# Legal forms and filler words, compared after transliteration.
_STOP = frozenset(
    """
    obshchestvo ogranichennoy ogranichennoi otvetstvennostyu aktsionernoe publichnoe
    nepublichnoe zakrytoe otkrytoe ooo oao zao pao ao nao ip gup fgup mup ano nko
    federalnoe gosudarstvennoe unitarnoe munitsipalnoe predpriyatie uchrezhdenie
    kompaniya korporatsiya gruppa limited liability company joint stock public open
    closed llc jsc pjsc ojsc cjsc ltd inc co the of and i a imeni named after
    """.split()  # noqa: SIM905 - long word list reads better as text
)


def translit(text: str) -> str:
    return text.lower().translate(_TRANSLIT)


def skeleton(word: str) -> str:
    """Spelling-insensitive key: 'Сбербанк' and 'SBERBANK' give the same result.

    Transliterate, unify common spelling variants, then keep the first letter and
    the consonants. Different romanisations (Dmitriy/Dmitry/Dmitrii) collapse.
    """
    w = re.sub(r"[^a-z0-9]", "", translit(word))
    for src, dst in _SPELLING:
        w = w.replace(src, dst)
    if not w:
        return ""
    key = w[0] + _VOWELS.sub("", w[1:])
    return re.sub(r"(.)\1+", r"\1", key)


def soft(word: str) -> str:
    """Gentler key for personal names: keeps vowels, so Lyubimov != Lyubimova.

    Unifies romanisation variants only: Dmitriy/Dmitry/Dmitrii, Yevgeny/Evgeny,
    Herman/German.
    """
    w = re.sub(r"[^a-z0-9]", "", translit(word))
    for src, dst in _SPELLING:
        w = w.replace(src, dst)
    w = w.replace("y", "i").replace("j", "i")
    w = re.sub(r"^ie", "e", w)
    # «ье/ьё» and «ё» lose the soft sign in Cyrillic and keep a y in romanisation:
    # Васильев/Vasilyev/Vasiliev, Соловьёв/Solovyov, Фёдор/Fyodor.
    w = w.replace("ie", "e").replace("io", "e")
    return re.sub(r"(.)\1+", r"\1", w)


def tokens(name: str) -> list[str]:
    words = re.findall(r"[0-9a-zа-яёіїєґ]+", name.lower())
    return [w for w in words if translit(w) not in _STOP]


def name_key(name: str) -> frozenset[str]:
    return frozenset(k for w in tokens(name) if len(k := skeleton(w)) >= 2)


# The one word lists translate rather than transliterate: «Сбербанк России» is
# SBERBANK OF RUSSIA. Other translations differ in their consonants anyway.
_RUSSIA = frozenset({"rosi", "rosia", "rosiskaia", "rosiskoi", "rosiski", "rusia", "rusian"})


def _word(w: str) -> str:
    s = soft(w)
    return "rusia" if s in _RUSSIA else s


def same_name(a: str, b: str) -> bool:
    """The same words, vowels and numbers included, across scripts and romanisations."""
    return frozenset(_word(w) for w in tokens(a)) == frozenset(_word(w) for w in tokens(b))


def brand(name: str) -> str | None:
    """Innermost quoted part of a Russian company name.

    'ООО "Ромашка"' -> 'Ромашка'; 'ПАО "НК "РОСНЕФТЬ"' -> 'РОСНЕФТЬ'. Only a single
    distinctive word (6+ letters) qualifies, otherwise matching would be too noisy.
    """
    parts = re.split(r"[\"«»“”„]", name)
    if len(parts) < 2:
        return None
    candidate = next((p.strip() for p in reversed(parts) if re.search(r"\w", p)), "")
    words = tokens(candidate)
    return candidate if len(words) == 1 and len(words[0]) >= 6 else None


# --- Index ------------------------------------------------------------------------------


@dataclass(slots=True)
class Entry:
    source: str
    ref: str
    kind: str  # "entity" | "person"
    names: list[str]
    ids: list[str]
    programs: str

    def to_json(self) -> list[Any]:
        return [self.source, self.ref, self.kind, self.names, self.ids, self.programs]

    @classmethod
    def from_json(cls, row: list[Any]) -> Entry:
        return cls(*row)


def extract_ids(*texts: str) -> list[str]:
    """Valid ИНН/ОГРН mentioned anywhere in the given strings."""
    found = []
    for text in texts:
        for digits in re.findall(r"(?<!\d)(\d{10}|\d{12}|\d{13}|\d{15})(?!\d)", text or ""):
            if classify(digits) and digits not in found:
                found.append(digits)
    return found


_RU = frozenset({"ru", "rus", "russia", "russian federation", "россия", "российская федерация"})
_RU_ID = re.compile(r"(?<!\w)(?:инн|inn|огрнип|ogrnip|огрн|ogrn)(?!\w)", re.I)


def _declared_id(number: str, kind: str = "", country: str = "") -> list[str]:
    """Accept an exact Russian identifier only from a field that says what it is.

    A passport, other jurisdiction's tax number or digits in narrative text may pass
    the ИНН/ОГРН checksum by accident. A checksum checks the format, not the issuer.
    """
    kind = (kind or "").strip().casefold()
    country = " ".join((country or "").casefold().split())
    number = (number or "").strip()
    if country and country not in _RU:
        return []
    # Some feeds label the identifier inline rather than in a separate type column.
    label = re.match(r"^(инн|inn|огрнип|ogrnip|огрн|ogrn)\s*[:№#]?\s*(\d+)$", number, re.I)
    if label:
        kind, number = label.group(1).casefold(), label.group(2)
    marker = _RU_ID.search(kind)
    if marker:
        expected = "inn" if marker.group(0).casefold() in {"инн", "inn"} else "ogrn"
    elif country in _RU and re.search(r"tax (?:id|identification)|налогов", kind):
        expected = "inn"
    elif country in _RU and re.search(r"registration (?:number|no)", kind):
        expected = "ogrn"
    else:
        return []
    return [number] if classify(number) == expected else []


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_ofac_xml(path: Path) -> Iterator[Entry]:
    for _, elem in ET.iterparse(path, events=("end",)):
        if _local(elem.tag) != "sdnEntry":
            continue
        fields: dict[str, str] = {}
        names: list[str] = []
        ids: list[str] = []
        programs: list[str] = []
        for child in elem:
            tag = _local(child.tag)
            if tag in ("uid", "sdnType", "lastName", "firstName"):
                fields[tag] = (child.text or "").strip()
            elif tag == "programList":
                programs = [(p.text or "").strip() for p in child]
            elif tag == "akaList":
                for aka in child:
                    parts = {_local(x.tag): (x.text or "").strip() for x in aka}
                    alias = " ".join(filter(None, (parts.get("firstName"), parts.get("lastName"))))
                    if alias:
                        names.append(alias)
            elif tag == "idList":
                for item in child:
                    parts = {_local(x.tag): (x.text or "").strip() for x in item}
                    ids += _declared_id(
                        parts.get("idNumber", ""),
                        parts.get("idType", ""),
                        parts.get("idCountry", ""),
                    )
        elem.clear()
        kind = {"Entity": "entity", "Individual": "person"}.get(fields.get("sdnType", ""))
        if kind is None:
            continue
        main = " ".join(filter(None, (fields.get("firstName"), fields.get("lastName"))))
        yield Entry(
            "us", fields.get("uid", ""), kind, [main, *names], _unique(ids), ", ".join(programs)
        )


def _grouped_csv(rows: Iterable[dict[str, str]], key: str) -> Iterator[list[dict[str, str]]]:
    group: list[dict[str, str]] = []
    current = None
    for row in rows:
        if row.get(key) != current and group:
            yield group
            group = []
        current = row.get(key)
        group.append(row)
    if group:
        yield group


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(v.strip() for v in values if v and v.strip()))


def parse_eu_csv(path: Path) -> Iterator[Entry]:
    csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh, delimiter=";")
        for group in _grouped_csv(reader, "Entity_LogicalId"):
            first = group[0]
            subject = first.get("Entity_SubjectType_ClassificationCode") or first.get(
                "Entity_SubjectType", ""
            )
            kind = {"person": "person", "P": "person", "enterprise": "entity", "E": "entity"}.get(
                subject
            )
            if kind is None:
                continue
            names = _unique(r.get("NameAlias_WholeName", "") for r in group)
            ids = _unique(
                ident
                for r in group
                for ident in _declared_id(
                    r.get("Identification_Number", ""),
                    r.get("Identification_IdentificationTypeDescription", "")
                    or r.get("Identification_IdentificationTypeCode", ""),
                    r.get("Identification_CountryIso2Code", "")
                    or r.get("Identification_CountryDescription", ""),
                )
            )
            programs = ", ".join(_unique(r.get("Entity_Regulation_Programme", "") for r in group))
            ref = first.get("Entity_EU_ReferenceNumber") or first.get("Entity_LogicalId", "")
            yield Entry("eu", ref, kind, names, ids, programs)


def parse_uk_csv(path: Path) -> Iterator[Entry]:
    csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
    with path.open(encoding="utf-8-sig", newline="") as fh:
        first_line = fh.readline()
        if first_line.startswith("Last Updated"):  # no "Report Date" preamble
            fh.seek(0)
        reader = csv.DictReader(fh)
        for group in _grouped_csv(reader, "Unique ID"):
            first = group[0]
            kind = {"Individual": "person", "Entity": "entity"}.get(
                first.get("Designation Type", "")
            )
            if kind is None:
                continue
            names = []
            for r in group:
                given = " ".join(r.get(f"Name {i}", "") for i in range(1, 6))
                names.append(" ".join(f"{given} {r.get('Name 6', '')}".split()))
                names.append(r.get("Name non-latin script", ""))
            ids = _unique(
                ident
                for r in group
                for column in ("National Identifier number", "Business registration number (s)")
                for ident in _declared_id(r.get(column, ""))
            )
            yield Entry(
                "uk", first.get("Unique ID", ""), kind, _unique(names), ids,
                first.get("Regime Name", ""),
            )  # fmt: skip


def parse_un_xml(path: Path) -> Iterator[Entry]:
    """The UN Security Council consolidated list: INDIVIDUAL and ENTITY elements with
    FIRST_NAME…FOURTH_NAME, aliases (ALIAS_NAME) and documents (NUMBER)."""
    for _, elem in ET.iterparse(path, events=("end",)):
        tag = _local(elem.tag)
        if tag not in ("INDIVIDUAL", "ENTITY"):
            continue
        get = {_local(c.tag): (c.text or "").strip() for c in elem}
        parts = [get.get(k, "") for k in ("FIRST_NAME", "SECOND_NAME", "THIRD_NAME", "FOURTH_NAME")]
        names = [" ".join(p for p in parts if p)]
        ids: list[str] = []
        for child in elem:
            ctag = _local(child.tag)
            if ctag.endswith("_ALIAS"):
                alias = next(
                    ((x.text or "").strip() for x in child if _local(x.tag) == "ALIAS_NAME"), ""
                )
                if alias:
                    names.append(alias)
            elif ctag.endswith("_DOCUMENT"):
                fields = {_local(x.tag): (x.text or "").strip() for x in child}
                ids += _declared_id(
                    fields.get("NUMBER", ""),
                    fields.get("TYPE_OF_DOCUMENT", ""),
                    fields.get("ISSUING_COUNTRY", ""),
                )
        kind = "person" if tag == "INDIVIDUAL" else "entity"
        program = get.get("UN_LIST_TYPE", "")
        elem.clear()
        if names[0]:
            yield Entry("un", get.get("DATAID", ""), kind, _unique(names), ids, program)


def parse_ofac_cons_xml(path: Path) -> Iterator[Entry]:
    """OFAC's lists outside SDN come in the same format as SDN.XML."""
    for entry in parse_ofac_xml(path):
        yield Entry("us-cons", entry.ref, entry.kind, entry.names, entry.ids, entry.programs)


PARSERS = {
    "us": parse_ofac_xml,
    "eu": parse_eu_csv,
    "uk": parse_uk_csv,
    "un": parse_un_xml,
    "us-cons": parse_ofac_cons_xml,
}


class SanctionsIndex:
    def __init__(
        self,
        entries: list[Entry],
        notes: list[str] | None = None,
        stale: dict[str, int] | None = None,
        copies: dict[str, str] | None = None,
        undated: list[str] | None = None,
    ) -> None:
        self.entries = entries
        self.notes = notes or []
        # Source key -> "США (OFAC SDN), выгрузка от 31.10.2026": the copy screened.
        self.copies = copies or {}
        # Source key -> age in days of a copy kept because the refresh failed.
        self.stale = stale or {}
        self.undated = undated or []
        self.sources = sorted({e.source for e in entries})
        self.by_id: dict[str, list[Entry]] = {}
        self.by_key: dict[frozenset[str], list[Entry]] = {}
        self.by_token: dict[str, list[Entry]] = {}
        self.by_person: dict[str, list[Entry]] = {}
        for entry in entries:
            if entry.kind == "person":
                for word in {soft(w) for n in entry.names for w in tokens(n)}:
                    if len(word) >= 2:
                        self.by_person.setdefault(word, []).append(entry)
            for ident in entry.ids:
                self.by_id.setdefault(ident, []).append(entry)
            for name in entry.names:
                key = name_key(name)
                if not key:
                    continue
                self.by_key.setdefault(key, []).append(entry)
                for tok in key:
                    bucket = self.by_token.setdefault(tok, [])
                    if not bucket or bucket[-1] is not entry:
                        bucket.append(entry)


@dataclass(slots=True)
class Hit:
    entry: Entry
    how: str  # "id" | "name" | "partial" | "person" | "person_full"
    matched: str

    @property
    def how_ru(self) -> str:
        return {
            "id": "совпадение по ИНН/ОГРН",
            "name": "совпадение по названию",
            "partial": "похожее название",
            "other": "похожее название, другие ИНН/ОГРН — другая организация",
            "person": "возможное совпадение по ФИО",
            "person_full": "совпадение по фамилии, имени и отчеству",
        }[self.how]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.entry.source,
            "source_title": SOURCE_TITLES.get(self.entry.source, self.entry.source),
            "ref": self.entry.ref,
            "name": self.entry.names[0] if self.entry.names else "",
            "how": self.how,
            "matched": self.matched,
            "programs": self.entry.programs,
        }


def _other_ids(ours: list[str], theirs: Iterable[str]) -> bool:
    """True when both sides have an identifier of the same kind (ИНН: 10 or 12 digits,
    ОГРН: 13 or 15) and none is shared. Our ИНН against an entry with only an ОГРН
    proves nothing: the UK list gives Kalashnikov Concern its ОГРН alone."""
    theirs = list(theirs)
    if set(ours) & set(theirs):
        return False

    def kind(i: str) -> str:
        return "inn" if len(i) in (10, 12) else "ogrn" if len(i) in (13, 15) else "?"

    return bool({kind(i) for i in ours} & {kind(i) for i in theirs} - {"?"})


def screen_company(
    index: SanctionsIndex,
    ids: Iterable[str],
    names: Iterable[str],
    max_partial: int = 5,
    *,
    persons: bool = False,
) -> list[Hit]:
    """``persons``: a sole trader, whose ИНН is on a person entry; matched by ИНН only,
    the trader's name goes through screen_person."""
    hits: list[Hit] = []
    seen: set[int] = set()
    known = [i for i in ids if i]

    def add(entry: Entry, how: str, matched: str) -> None:
        if id(entry) not in seen and entry.kind == "entity":
            seen.add(id(entry))
            # Names repeat (hundreds of «Арсенал»): a listed entry with its own ИНН/ОГРН,
            # none of them ours, is another organisation. Shown, not a finding.
            if how != "id" and _other_ids(known, entry.ids):
                how = "other"
            hits.append(Hit(entry, how, matched))

    for ident in known:
        for entry in index.by_id.get(ident, []):
            if persons and entry.kind == "person" and id(entry) not in seen:
                seen.add(id(entry))
                hits.append(Hit(entry, "id", ident))
            add(entry, "id", ident)
    names = [n for n in names if n]
    if hits:  # identifier matches are exact; same-name entries would only add noise
        return hits
    for name in names:
        key = name_key(name)
        if len(key) >= 1 and sum(len(k) for k in key) >= 4:
            for entry in index.by_key.get(key, []):
                # The consonant key is the lookup only: «Гранит» and GARANTIYA share
                # "grnt", «Арсенал» and «5 ARSENAL» differ by a number it drops.
                if any(same_name(name, n) for n in entry.names):
                    add(entry, "name", name)
    if not hits:
        partial = 0
        for name in names:
            mark = brand(name)
            if not mark:
                continue
            tok, word = skeleton(mark), soft(mark)
            for entry in index.by_token.get(tok, []):
                if partial >= max_partial:
                    break
                # The same word, not just its consonants: «Гранит» is not GARANTIYA.
                if entry.kind == "entity" and any(
                    len(name_key(n)) <= 3 and word in {soft(w) for w in tokens(n)}
                    for n in entry.names
                ):
                    add(entry, "partial", mark)
                    partial += 1
    return hits


def _patronymic(word: str) -> bool:
    """A Russian patronymic in its soft() form, where "h" became "g": Viktorovich ->
    viktorovicg, Olegovna, Ilyich -> ilicg, Ilyinichna -> ilinicgna."""
    return bool(re.search(r"(?:vicg|vna|icg|icgna)$", word))


def screen_person(index: SanctionsIndex, full_name: str) -> list[Hit]:
    """'Фамилия Имя Отчество' — surname and first name must both match. When both the
    head and the list entry have a patronymic, a different one is another person (the
    lists usually write it: "Sergei Viktorovich IVANOV"); the same one is a full match."""
    words = [w for w in re.findall(r"[^\s]+", full_name) if len(w) >= 2]
    if len(words) < 2:
        return []
    surname, given = soft(words[0]), soft(words[1])
    patronymic = soft(words[2]) if len(words) > 2 and _patronymic(soft(words[2])) else None
    hits = []
    for entry in index.by_person.get(surname, []):
        best: str | None = None
        for name in entry.names:
            key = {soft(w) for w in tokens(name)}
            if surname not in key or given not in key:
                continue
            others = [w for w in key - {surname, given} if _patronymic(w)]
            if patronymic and patronymic in key:
                best = "person_full"
                break
            if patronymic and others:
                continue  # this spelling names another patronymic
            best = best or "person"
        if best:
            hits.append(Hit(entry, best, full_name))
    return hits


def _source_date(key: str, path: Path) -> date | None:
    """Only whole-list metadata, never a particular entry's designation/update date."""
    try:
        if key == "eu":
            with path.open(encoding="utf-8-sig", newline="") as stream:
                row = next(csv.DictReader(stream, delimiter=";"), {})
            value = row.get("fileGenerationDate") or ""
            return datetime.strptime(value.strip(), "%d/%m/%Y").date()
        if key == "uk":
            with path.open(encoding="utf-8-sig") as stream:
                value = stream.readline(256).strip()
            m = re.fullmatch(r"Report Date:\s*([0-9]{1,2})-([A-Za-z]{3})-([0-9]{4})", value)
            if m:
                months = (
                    "jan",
                    "feb",
                    "mar",
                    "apr",
                    "may",
                    "jun",
                    "jul",
                    "aug",
                    "sep",
                    "oct",
                    "nov",
                    "dec",
                )
                return date(int(m[3]), months.index(m[2].lower()) + 1, int(m[1]))
        if key in {"us", "us-cons", "un"}:
            with path.open("rb") as stream:
                elements = ET.iterparse(stream, events=("start", "end"))
                ancestors: list[str] = []
                for action, el in elements:
                    tag = _local(el.tag)
                    if action == "start":
                        ancestors.append(tag)
                        if key == "un":
                            if len(ancestors) == 1 and tag == "CONSOLIDATED_LIST":
                                return datetime.fromisoformat(
                                    el.attrib.get("dateGenerated", "")
                                ).date()
                            return None
                        if tag == "sdnEntry":
                            break  # later dates belong to entries, not the publication
                    else:
                        if (
                            ancestors[-2:] == ["publshInformation", "Publish_Date"]
                            and len(ancestors) == 3
                        ):
                            return datetime.strptime((el.text or "").strip(), "%m/%d/%Y").date()
                        ancestors.pop()
    except (OSError, UnicodeError, ET.ParseError, csv.Error, ValueError):
        return None
    return None


async def load_index(client: httpx.AsyncClient, *, refresh: bool = False) -> SanctionsIndex:
    """Download (if stale) and parse all lists; a failed source is skipped with a note."""
    entries: list[Entry] = []
    notes: list[str] = []
    stale: dict[str, int] = {}
    copies: dict[str, str] = {}
    undated: list[str] = []
    today = datetime.now(UTC).date()
    for source in SOURCES:
        try:
            raw, note = await fetch_cached(client, source.url, source.filename, refresh=refresh)
        except ModuleError as exc:
            notes.append(f"{source.title}: {exc}")
            continue
        if note:
            notes.append(f"{source.title}: {note}")
        found = _cached_entries(source, raw, notes)
        if not found:
            # A list in a new format parses to nothing: it must not pass for "checked".
            notes.append(f"{source.title}: в файле не найдено ни одной записи")
        if found:
            received = datetime.fromtimestamp(raw.stat().st_mtime, UTC).date()
            published = _source_date(source.key, raw)
            days = stale_days(raw)
            if published is None or published > today:
                dated = "дата публикации не подтверждена"
                undated.append(source.key)
            else:
                dated = f"дата публикации источника: {published:%d.%m.%Y}"
                age = (today - published).days
                if age > STALE_DAYS:
                    days = max(days or 0, age)
            if days is not None:
                stale[source.key] = days
            copies[source.key] = f"{source.title}, копия получена {received:%d.%m.%Y}; {dated}"
        entries += found
    if not entries:
        raise ModuleError("не удалось загрузить ни один санкционный список")
    return SanctionsIndex(entries, notes, stale, copies, undated)


def _cached_entries(source: Source, raw: Path, notes: list[str]) -> list[Entry]:
    index_path = cache_dir() / f"{source.filename}.index.json"
    if index_path.exists() and index_path.stat().st_mtime >= raw.stat().st_mtime:
        try:
            data = json.loads(index_path.read_text(encoding="utf-8"))
            if data.get("version") == INDEX_VERSION:
                return [Entry.from_json(row) for row in data["entries"]]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
    try:
        entries = list(PARSERS[source.key](raw))
    except (OSError, ET.ParseError, csv.Error, UnicodeDecodeError):
        notes.append(f"{source.title}: файл не разобран, он в неожиданном формате")
        return []
    index_path.write_text(
        json.dumps(
            {"version": INDEX_VERSION, "entries": [e.to_json() for e in entries]},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    return entries
