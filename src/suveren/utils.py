"""Small helpers: domain normalisation and country names."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import SplitResult, urldefrag, urljoin, urlsplit

from suveren.errors import InvalidTargetError

_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def split_url(url: str) -> SplitResult | None:
    """``urlsplit`` that returns None for an address urllib cannot read.

    A page's link, a sitemap line or a server's Location header may have a broken
    IPv6 bracket (``https://[object Object]``) or a port that is not a number: one
    such address must not stop a scan, a batch or a watch round."""
    try:
        parts = urlsplit(url)
        parts.hostname  # noqa: B018  (validates the brackets on older Python too)
        parts.port  # noqa: B018  (an unreadable port is not a usable address)
    except (ValueError, UnicodeError):
        return None
    return parts


def join_url(base: str, url: str) -> str | None:
    """``urljoin`` that returns None when either side is not a readable URL."""
    try:
        joined = urljoin(base, url)
        parts = urlsplit(joined)
        parts.hostname  # noqa: B018
        parts.port  # noqa: B018
    except (ValueError, UnicodeError):
        return None
    return joined


def defrag_url(url: str) -> str | None:
    """``urldefrag`` without the fragment, or None for an address urllib cannot read."""
    if split_url(url) is None:
        return None
    try:
        return urldefrag(url)[0]
    except (ValueError, UnicodeError):
        return None


def url_host(url: str) -> str:
    """Lower-case host of ``url``, or "" when the address cannot be read."""
    parts = split_url(url)
    return (parts.hostname or "").lower() if parts is not None else ""


COUNTRY_NAMES = {
    "RU": "Россия",
    "US": "США",
    "DE": "Германия",
    "NL": "Нидерланды",
    "FR": "Франция",
    "GB": "Великобритания",
    "IE": "Ирландия",
    "FI": "Финляндия",
    # Offshore zones where foreign services often register (Telegram: VG).
    "VG": "Британские Виргинские острова",
    "KY": "Каймановы острова",
    "BZ": "Белиз",
    "PA": "Панама",
    "SC": "Сейшелы",
    "AZ": "Азербайджан",
    "TW": "Тайвань",
    "BR": "Бразилия",
    "MX": "Мексика",
    "ZA": "ЮАР",
    "GR": "Греция",
    "IS": "Исландия",
    "SE": "Швеция",
    "LU": "Люксембург",
    "BE": "Бельгия",
    "AT": "Австрия",
    "CH": "Швейцария",
    "PL": "Польша",
    "CZ": "Чехия",
    "LT": "Литва",
    "LV": "Латвия",
    "EE": "Эстония",
    "SI": "Словения",
    "MT": "Мальта",
    "CY": "Кипр",
    "IL": "Израиль",
    "IN": "Индия",
    "CN": "Китай",
    "HK": "Гонконг",
    "SG": "Сингапур",
    "JP": "Япония",
    "CA": "Канада",
    "AU": "Австралия",
    "KZ": "Казахстан",
    "BY": "Беларусь",
    "AM": "Армения",
    "TR": "Турция",
    "AE": "ОАЭ",
    "BS": "Багамы",
    "CO": "Колумбия",
    "ME": "Черногория",
    "AI": "Ангилья",
    "KR": "Южная Корея",
    "UA": "Украина",
    "NO": "Норвегия",
    "DK": "Дания",
    "IT": "Италия",
    "ES": "Испания",
    "PT": "Португалия",
    "RO": "Румыния",
    "BG": "Болгария",
    "HU": "Венгрия",
    "MD": "Молдова",
    "GE": "Грузия",
    "UZ": "Узбекистан",
    "KG": "Киргизия",
    "RS": "Сербия",
    "EU": "ЕС",
}


def country_name(code: str | None) -> str:
    if not code:
        return "неизвестно"
    return COUNTRY_NAMES.get(code.upper(), code.upper())


@dataclass(frozen=True, slots=True)
class ScanTarget:
    host: str
    path: str
    # None selects the historical HTTPS-first discovery for a bare domain.
    scheme: str | None


def parse_target(raw: str, *, domain_only: bool = False) -> ScanTarget:
    """Parse once and never silently remove part of the authority or change the page.

    Diagnostics deliberately do not interpolate the pasted value: even malformed
    URLs and list entries can contain credentials or personal information.
    """
    value = raw.strip()
    if not value or clean_text(value) != value or any(c.isspace() for c in value) or "\\" in value:
        raise InvalidTargetError("это не доменное имя или адрес страницы")
    if domain_only and any(c in value for c in "/:?#@"):
        raise InvalidTargetError(
            "в списке нужен домен без схемы, порта и пути; для URL используйте scan"
        )
    explicit = re.match(r"^([a-z][a-z0-9+.-]*)://", value, re.I)
    scheme = explicit[1].lower() if explicit else None
    if scheme is not None and scheme not in {"http", "https"}:
        raise InvalidTargetError("поддерживаются только схемы http и https")
    parts = split_url(value if scheme else "https://" + value)
    if parts is None or not parts.hostname or parts.netloc.endswith(":"):
        raise InvalidTargetError("это не доменное имя или адрес страницы")
    if parts.username is not None or parts.password is not None:
        raise InvalidTargetError("адрес с логином или паролем не поддерживается")
    if parts.port is not None and (
        scheme is None or parts.port != (443 if scheme == "https" else 80)
    ):
        raise InvalidTargetError("поддерживается только стандартный порт явно указанной схемы")
    try:
        host = parts.hostname.lower().rstrip(".").encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidTargetError("это не доменное имя") from exc
    labels = host.split(".")
    if (
        len(host) > 253
        or len(labels) < 2
        or not all(_LABEL_RE.fullmatch(label) for label in labels)
        or labels[-1].isdigit()
    ):
        raise InvalidTargetError("это не доменное имя")
    # Queries/fragments do not select separate audit targets and can contain secrets.
    return ScanTarget(host, parts.path or "/", scheme)


def normalize_domain(raw: str) -> str:
    """The lower-case ASCII hostname of a supported scan target (IDN allowed)."""
    return parse_target(raw).host


def target_path(raw: str) -> str:
    """The requested path, retaining case and discarding query and fragment."""
    return parse_target(raw).path


def list_value(line: str) -> str:
    """Comments start a line or follow whitespace; a URL fragment is not a comment."""
    return re.split(r"(?:^|\s)#", line.strip(), maxsplit=1)[0].strip()


def registrable_domain(domain: str) -> str:
    """'example.co.uk' from 'www.shop.example.co.uk', by the Public Suffix List with its
    private section: 'mysite.github.io', not 'github.io' (psl.py)."""
    from suveren.psl import registrable

    return registrable(domain)


def host_matches(host: str, pattern: str) -> bool:
    """True if ``host`` is ``pattern`` or a subdomain of it. ``*`` is a wildcard."""
    host = host.lower().rstrip(".")
    if "*" in pattern:
        regex = re.escape(pattern).replace(r"\*", "[a-z0-9.-]*")
        return re.fullmatch(regex, host) is not None
    return host == pattern or host.endswith("." + pattern)


def plural(n: int, one: str, few: str, many: str) -> str:
    """Russian plural form: 1 домен, 2 домена, 5 доменов, 21 домен."""
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


# C0 controls except tab and newline, DEL, C1 controls, and the bidi embeddings and
# isolates. A site's text (a quote from its policy, a consent label) with ESC sequences
# would otherwise reach the terminal: OSC 52 rewrites the clipboard, others the screen;
# bidi controls make "evil.ru" read as "ur.live".
# Code points, not a regex range: what is removed is listed exactly.
_CONTROL = dict.fromkeys(
    [
        *range(0x09),  # C0 before tab
        *range(0x0B, 0x20),  # C0 after newline (CR included)
        *range(0x7F, 0xA0),  # DEL and C1
        *range(0x202A, 0x202F),  # LRE, RLE, PDF, LRO, RLO
        *range(0x2066, 0x206A),  # LRI, RLI, FSI, PDI
    ]
)


def visible_text(page: str) -> str:
    """What a reader sees: no scripts, styles or tags, entities decoded, spaces collapsed.
    Tags can split a phrase ("Request ID:<span>…"), so matching runs on this text."""
    text = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>", " ", page)
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", text)).split())


def clean_text(text: str) -> str:
    """Text from a site, safe to show: control characters and bidi controls removed."""
    return text.translate(_CONTROL)


def reports_dir() -> Path:
    """Where reports go by default: ``reports/`` under the current folder.

    An .exe put inside a folder named ``reports`` and started there writes into that
    folder rather than into ``reports\reports``.
    """
    return Path(".") if Path.cwd().name.lower() == "reports" else Path("reports")
