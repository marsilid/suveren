"""Keys and secrets in the site's own JavaScript: what every visitor's browser receives.

Passive: only the scripts the page itself loads from the site's domain, and the
scripts written into its HTML, are read; nothing is guessed or probed. Libraries from
other companies' CDNs are not the site's secrets and are skipped.

Two kinds of findings:

* a secret that must never reach a browser (a private key, a bot token, a server API
  key): a problem — whoever opens the site can use it;
* a key that is public by design but must be restricted (a Google API key): a warning.

Values are masked everywhere (AKIA…7Q): the report must not leak them further.
Signatures follow the providers' documented key formats (AWS, GitHub, Stripe, Slack,
Telegram, OpenAI, Anthropic, SendGrid, Yandex), as in gitleaks and GitHub secret
scanning; placeholders ("your-key", "xxxx") are ignored.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from typing import Any

import httpx

from suveren.checks import Check, Evidence, Status
from suveren.net import BODY_LIMIT_REACHED, PACKED_HEADER

TITLE = "Ключи и секреты в коде сайта"
GROUP_WEB = "Безопасность сайта"
MAX_SCRIPTS = 15
MAX_BYTES = 3_000_000
HEAD_CHARS = 6000  # where a library's banner and version are
SHOWN = 6


@dataclass(frozen=True, slots=True)
class Signature:
    name: str
    regex: re.Pattern[str]
    secret: bool  # True: must never be public; False: public but must be restricted


def _sig(name: str, pattern: str, secret: bool = True) -> Signature:
    return Signature(name, re.compile(pattern), secret)


SIGNATURES = (
    # The whole key, not its header: JSEncrypt and node-forge carry the header line as a
    # constant of their PEM writer.
    _sig(
        "приватный ключ",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        r"(?:[A-Za-z0-9+/=\s]|\\[rn]){100,}?-----END",
    ),
    # Real key IDs always hold digits: "ASIAPACIFICSOUTHEAST" is a region name.
    _sig("ключ доступа AWS", r"\b(?:AKIA|ASIA)(?=[0-9A-Z]{0,15}\d)[0-9A-Z]{16}\b"),
    _sig("секретный ключ Stripe", r"\b[sr]k_live_[0-9a-zA-Z]{24,}\b"),
    _sig("токен GitHub", r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b"),
    _sig("токен Slack", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    _sig("вебхук Slack", r"hooks\.slack\.com/services/T[0-9A-Z]{6,}/B[0-9A-Z]{6,}/[0-9A-Za-z]{20,}"),  # noqa: E501
    # In code it sits in a URL, ".../bot123:AA...": no word boundary before the digits.
    _sig("токен Telegram-бота", r"(?<!\d)\d{8,10}:AA[0-9A-Za-z_-]{33}(?![0-9A-Za-z_-])"),
    _sig("ключ OpenAI", r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,}"),
    _sig("ключ Anthropic", r"\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}"),
    _sig("ключ SendGrid", r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"),
    _sig("OAuth-токен Яндекса", r"\by0_[A-Za-z0-9_-]{55,}"),
    _sig("API-ключ Yandex Cloud", r"\bAQVN[A-Za-z0-9_-]{35,}"),
    _sig("ключ Google API", r"\bAIza[0-9A-Za-z_-]{35}(?![\w-])", secret=False),
)  # fmt: skip

AWS_ID = "ключ доступа AWS"
_AWS_SECRET = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+=])")
_PLACEHOLDER = re.compile(
    r"x{5,}|X{5,}|example|your|dummy|placeholder|sample|0{10,}", re.IGNORECASE
)
# Browsers also end a script at "</script foo>": the closing tag runs to ">".
_INLINE = re.compile(
    r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script\b[^>]*>", re.IGNORECASE | re.DOTALL
)


@dataclass(frozen=True, slots=True)
class Leak:
    kind: str
    masked: str
    where: str
    secret: bool

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "value": self.masked, "where": self.where, "secret": self.secret}


def mask(value: str) -> str:
    """Enough to find the key in the code, not enough to use it."""
    if value.startswith("-----BEGIN"):
        return value.split("-----")[1].join(("-----", "-----"))
    return f"{value[:4]}…{value[-2:]}" if len(value) > 10 else "…"


def find_leaks(text: str, where: str) -> list[Leak]:
    found: list[Leak] = []
    seen: set[str] = set()
    for sig in SIGNATURES:
        for m in sig.regex.finditer(text):
            value = m.group(0)
            if value in seen or _PLACEHOLDER.search(value):
                continue
            seen.add(value)
            if sig.name == AWS_ID and not _AWS_SECRET.search(
                text, max(0, m.start() - 300), m.end() + 300
            ):
                # The key ID alone opens nothing: the secret access key is needed too.
                found.append(Leak(f"{AWS_ID} без секретной части", mask(value), where, False))
                continue
            found.append(Leak(sig.name, mask(value), where, sig.secret))
    return found


def inline_scripts(html: str) -> str:
    return "\n".join(m.group(1) for m in _INLINE.finditer(html))


@dataclass(slots=True)
class ScriptCoverage:
    pages: int = 0  # nonempty HTML documents inspected for inline code
    pages_missing: int = 0
    inline: int = 0  # documents containing nonempty inline code
    listed: int = 0  # distinct referenced, in-scope scripts
    attempted: int = 0
    read: int = 0  # fully inspected files
    partial: int = 0  # hit the byte limit

    @property
    def sources(self) -> int:
        return self.inline + self.read

    @property
    def incomplete(self) -> bool:
        return self.pages_missing > 0 or self.read < self.listed

    def summary(self) -> str:
        return (
            f"Страниц прочитано: {self.pages}; со встроенным кодом: {self.inline}. "
            f"JS-файлов полностью прочитано: {self.read} из {self.listed}; "
            f"частично: {self.partial}; недоступно: {self.attempted - self.read - self.partial}; "
            f"не запрошено из-за лимита: {self.listed - self.attempted}."
            + (f" Недоступно страниц: {self.pages_missing}." if self.pages_missing else "")
        )

    def to_dict(self) -> dict[str, int]:
        return {
            "pages_read": self.pages,
            "pages_missing": self.pages_missing,
            "pages_with_inline_code": self.inline,
            "scripts_listed": self.listed,
            "scripts_attempted": self.attempted,
            "scripts_read": self.read,
            "scripts_partial": self.partial,
            "scripts_unavailable": self.attempted - self.read - self.partial,
            "scripts_skipped": self.listed - self.attempted,
        }


async def scan_scripts(
    client: httpx.AsyncClient,
    urls: list[str],
    pages: list[tuple[str, str]],
    heads: dict[str, str] | None = None,
) -> tuple[list[Leak], ScriptCoverage]:
    """Return findings together with their coverage; unread files are never clean negatives."""
    coverage = ScriptCoverage()
    leaks: list[Leak] = []
    for where, html in pages:
        if not html.strip():
            coverage.pages_missing += 1
            continue
        coverage.pages += 1
        code = inline_scripts(html)
        if code.strip():
            coverage.inline += 1
            leaks += find_leaks(code, f"код страницы {where}")

    urls = list(dict.fromkeys(urls))
    coverage.listed = len(urls)
    coverage.attempted = min(coverage.listed, MAX_SCRIPTS)

    async def one(url: str) -> list[Leak]:
        try:
            # Do not silently include the body of a different (redirected) resource.
            async with client.stream("GET", url, follow_redirects=False) as resp:
                mime = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if (
                    resp.status_code != 200
                    or PACKED_HEADER in resp.headers
                    or mime
                    not in {
                        "",
                        "text/plain",
                        "application/octet-stream",
                        "application/javascript",
                        "text/javascript",
                        "application/x-javascript",
                        "text/ecmascript",
                        "application/ecmascript",
                    }
                ):
                    return []
                buf = bytearray()
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    buf.extend(chunk[: MAX_BYTES + 1 - len(buf)])
                    if len(buf) > MAX_BYTES:
                        break
                partial = len(buf) > MAX_BYTES or bool(resp.extensions.get(BODY_LIMIT_REACHED))
                text = buf[:MAX_BYTES].decode(
                    resp.encoding or "utf-8", errors="replace" if partial else "strict"
                )
        except (httpx.HTTPError, httpx.InvalidURL, UnicodeDecodeError, LookupError):
            return []
        if not text.strip() or text.lstrip().lower().startswith(("<!doctype html", "<html")):
            return []
        if partial:
            coverage.partial += 1
        else:
            coverage.read += 1
        short = re.sub(r"^https?://", "", url).split("?")[0]
        if heads is not None:
            heads[url] = text[:HEAD_CHARS]
        return find_leaks(text, short[:80])

    for found in await asyncio.gather(*(one(u) for u in urls[:MAX_SCRIPTS])):
        leaks += found
    unique: dict[tuple[str, str], Leak] = {}
    for leak in leaks:
        unique.setdefault((leak.kind, leak.masked), leak)
    return list(unique.values()), coverage


def leak_check(leaks: list[Leak], reading: ScriptCoverage | int) -> Check:
    # Plain source counts remain supported for pre-existing, fully-read fixture data.
    coverage = reading if isinstance(reading, ScriptCoverage) else None
    sources = reading.sources if isinstance(reading, ScriptCoverage) else reading
    if not leaks and (not sources or (coverage is not None and coverage.incomplete)):
        check = Check(
            GROUP_WEB,
            TITLE,
            Status.UNKNOWN,
            "В прочитанном коде признаков секретов не найдено."
            if sources or (coverage and coverage.partial)
            else "Нет доступного кода для заключения об отсутствии секретов.",
            "Проверьте опубликованные файлы сборки у себя, включая недоступные при аудите.",
        )
    else:
        check = _verdict(leaks, sources)
    if coverage is not None:
        check.details += " " + coverage.summary()
    check.evidence = [Evidence("html", f"{x.kind} в {x.where}", x.masked) for x in leaks[:10]]
    return check


def _verdict(leaks: list[Leak], sources: int) -> Check:
    secrets = [x for x in leaks if x.secret]
    public = [x for x in leaks if not x.secret]

    def listed(items: list[Leak]) -> str:
        text = "; ".join(f"{x.kind} {x.masked} ({x.where})" for x in items[:SHOWN])
        return text + (f" и ещё {len(items) - SHOWN}" if len(items) > SHOWN else "")

    if secrets:
        return Check(
            GROUP_WEB,
            TITLE,
            Status.FAIL,
            f"В коде, который получает браузер каждого посетителя, есть секреты: "
            f"{listed(secrets)}. Любой, кто откроет сайт, может их взять и использовать."
            + (f" Ещё публичные ключи: {listed(public)}." if public else ""),
            "Немедленно отзовите эти ключи у провайдера и выпустите новые. Секреты храните "
            "только на сервере: браузер должен обращаться к вашему API, а не к сервису напрямую.",
        )
    if public:
        return Check(
            GROUP_WEB,
            TITLE,
            Status.WARN,
            f"В коде сайта есть ключи, которые видит любой посетитель: {listed(public)}. "
            "Это не секреты: такие ключи публичны по задумке или ничего не открывают без "
            "секретной части. Но публичный ключ без ограничений можно использовать с чужих "
            "сайтов за ваш счёт, а идентификатор подсказывает, какой секрет искать.",
            "Ограничьте публичный ключ в консоли провайдера: только ваши домены (HTTP "
            "referrer) и только нужные API. Идентификатор без секретной части уберите из "
            "кода, если браузеру он не нужен.",
        )
    return Check(
        GROUP_WEB,
        TITLE,
        Status.OK,
        f"Секретов и ключей не найдено (проверено источников кода: {sources}).",
    )
