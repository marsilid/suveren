"""Ground-truth lab: synthetic sites with known problems, run through the real checks.

Every case is a small site written for the lab: a home page, headers, cookies, files,
DNS records and a TLS result. Its ``expect`` says what a careful auditor would conclude
from the standard or the law (RFC, OWASP, 152-ФЗ), written before looking at Suveren's
answer. The runner feeds the case to the same code `suveren scan` uses, offline: pages
come from an httpx MockTransport, DNS from a fake resolver, TLS from the case.

    python tests/lab.py              # accuracy table per check
    python tests/lab.py --markdown   # the same, for docs/accuracy.md

``test_lab.py`` fails when a result differs from the expectation, except the known
misses in KNOWN, each with the reason; so the table in docs stays honest.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from suveren import websec
from suveren.analyze import analyze
from suveren.checks import Check, Status
from suveren.collect import Collector, Facts, NetInfo
from suveren.compliance import run_compliance
from suveren.consent import ConsentProbe, Request, consent_check
from suveren.crawl import DEFAULT_PAGES, fetch_pages, pick_from_sitemap, pick_links, sitemap_urls
from suveren.dnsutil import DnsLookupError
from suveren.dnszone import run_zone_checks
from suveren.mailsec import collect_mail
from suveren.mailsec import evaluate as mail_checks
from suveren.ownsite import exposed_files_check
from suveren.page import parse_page
from suveren.render import foreign_frame
from suveren.subdomains import run_subdomain_checks
from suveren.websec import TlsInfo, run_web_checks

NOW = datetime.now(UTC)
POSITIVE = {Status.WARN.value, Status.FAIL.value}

# Keys are put together at run time, so that no scanner takes this file for a leak.
AWS_KEY = "AKIA" + "Z7QX4M2KD9WPL3T8"
AWS_SECRET = "wJalr" + "XUtnFEMI/K7MDENG/bPxRfiCY" + "Zq3x8LmN9p"
GOOGLE_KEY = "AIza" + "SyD3x9Kq7Lm2Pn8Rt4Vw6Yz1Ab5Cd0Ef7Gh"

# --- Building blocks ------------------------------------------------------------------

GOOD_HEADERS = {
    "content-type": "text/html; charset=utf-8",
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'; "
    "frame-ancestors 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "SAMEORIGIN",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
}
SESSION_OK = "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"

FOOTER = (
    '<footer><a href="/privacy">Политика обработки персональных данных</a> '
    '<a href="/consent">Согласие на обработку персональных данных</a></footer>'
)
FORM_OK = """<form action="/lead" method="post">
<input name="name" placeholder="Ваше имя"><input type="tel" name="phone" placeholder="Телефон">
<label><input type="checkbox" name="agree" required> Я даю согласие на обработку
персональных данных в соответствии с <a href="/privacy">политикой</a></label>
<button>Отправить</button></form>"""
FORM_NO_CONSENT = """<form action="/lead" method="post">
<input name="name" placeholder="Ваше имя"><input type="tel" name="phone" placeholder="Телефон">
<button>Перезвоните мне</button></form>"""
FORM_PRECHECKED = """<form action="/lead" method="post">
<input name="name" placeholder="Ваше имя"><input type="tel" name="phone" placeholder="Телефон">
<label><input type="checkbox" name="agree" checked> Я даю согласие на обработку
персональных данных</label><button>Отправить</button></form>"""
# Consent folded into the acceptance of another document: ст. 9 ч. 1 since 01.09.2025.
FORM_BUNDLED = """<form action="/signup" method="post">
<input type="email" name="email" placeholder="E-mail"><input type="tel" name="phone">
<label><input type="checkbox" name="agree" required> Я принимаю условия пользовательского
соглашения и даю согласие на обработку персональных данных</label>
<button>Зарегистрироваться</button></form>"""

POLICY_FULL = (
    """<h1>Политика в отношении обработки персональных данных</h1>
<p>1. Общие положения. Оператор — ООО «Лаборатория», ИНН 7700000000, адрес: 101000, г. Москва,
ул. Тестовая, д. 1. Политика разработана в соответствии с Федеральным законом от 27.07.2006
№ 152-ФЗ «О персональных данных».</p>
<p>2. Цели обработки персональных данных: обработка заявок посетителей сайта, обратная связь,
заключение и исполнение договоров.</p>
<p>3. Правовые основания обработки: согласие субъекта персональных данных, договор, стороной
которого является субъект, статья 6 Федерального закона № 152-ФЗ.</p>
<p>4. Категории субъектов и перечень обрабатываемых персональных данных: посетители сайта и
клиенты; фамилия, имя, номер телефона, адрес электронной почты.</p>
<p>5. Порядок и условия обработки: сбор, запись, систематизация, накопление, хранение,
уточнение, извлечение, использование, удаление, уничтожение персональных данных
с использованием средств автоматизации и без них.</p>
<p>6. Сроки обработки и хранения: персональные данные хранятся не дольше, чем этого требуют
цели обработки, и не более 3 лет с момента последнего обращения. Порядок уничтожения:
по достижении целей обработки или при отзыве согласия данные уничтожаются в течение 30 дней.</p>
<p>7. Права субъекта персональных данных: получать сведения об обработке, требовать уточнения,
блокирования или уничтожения данных, отозвать согласие на обработку.</p>
<p>8. Порядок направления запросов: запрос или отзыв согласия направляется оператору на адрес
privacy@lab.example или по почте по адресу оператора.</p>
<p>9. Меры по обеспечению безопасности персональных данных: оператор принимает правовые,
организационные и технические меры защиты в соответствии со статьей 19 Закона: назначен
ответственный за организацию обработки, применяются средства защиты информации, ведется
учет машинных носителей, проводится внутренний контроль.</p>
<p>10. Сведения о реализуемых требованиях к защите персональных данных опубликованы в этом
документе. Оператор не осуществляет трансграничную передачу персональных данных.</p>
<p>11. Файлы cookie: сайт использует файлы cookie и сервисы веб-аналитики, чтобы считать
посещения; посетитель может отключить cookie в настройках браузера.</p>
"""
    + "<p>Дополнительные положения. "
    + "Текст раздела. " * 120
    + "</p>"
)
POLICY_STUB = """<h1>Политика конфиденциальности</h1>
<p>Мы уважаем вашу конфиденциальность и бережно относимся к вашим данным. Мы используем
данные только для улучшения сервиса. По вопросам пишите на info@lab.example.</p>"""
CONSENT_DOC = """<h1>Согласие на обработку персональных данных</h1>
<p>Я, субъект персональных данных, даю согласие ООО «Лаборатория» на обработку моих
персональных данных: имени и номера телефона, в целях обработки заявки.</p>"""

MAP_URL = "https://www.google.com/maps/embed?pb=!1m18!1m12!1m3!1d2245.3!2d37.6!3d55.7"
MAP_FRAME = f'<iframe src="{MAP_URL}" width="600" height="450" loading="lazy"></iframe>'
GSC_META = '<meta name="google-site-verification" content="lab-AbCdEf0123456789">'
# A consent script's list of what to hold back until the visitor agrees: names, not loads.
BLOCKLIST_SCRIPT = (
    "<script>window.consentConfig={block:['googleadservices.com','doubleclick.net',"
    '"googlesyndication.com"],mode:"opt-in"};</script>'
)
GA = (
    '<script async src="https://www.googletagmanager.com/gtag/js?id=G-LAB1234"></script>'
    "<script>window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}"
    "gtag('js',new Date());gtag('config','G-LAB1234');</script>"
)
COOKIE_BANNER = (
    '<div class="cookie-banner">Мы используем файлы cookie. Продолжая пользоваться сайтом, '
    "вы соглашаетесь с их использованием. <button>Принять</button></div>"
)


# A real site has a menu and some text: a near-empty page with scripts is taken for a
# shell built by JavaScript and not judged (collect.page_problem).
NAV = "<nav>" + "".join(
    f'<a href="/{p}">{t}</a> '
    for p, t in [
        ("about", "О компании"), ("services", "Услуги"), ("prices", "Цены"),
        ("projects", "Проекты"), ("team", "Команда"), ("news", "Новости"),
        ("blog", "Блог"), ("jobs", "Вакансии"), ("faq", "Вопросы"), ("contacts", "Контакты"),
    ]
) + "</nav>"  # fmt: skip
ABOUT = (
    "<p>Лаборатория делает сайты и мобильные приложения для малого бизнеса с 2015 года. "
    "Мы проектируем интерфейсы, пишем код, настраиваем хостинг и сопровождаем проекты после "
    "запуска. Среди клиентов — магазины, клиники, школы и службы доставки в разных городах. "
    "Оставьте заявку, и менеджер перезвонит в течение рабочего дня, чтобы обсудить задачу, "
    "сроки и бюджет. Первая консультация бесплатна. Работаем по договору, с актами и "
    "гарантией на результат. Офис находится в Москве, но мы работаем со всей страной.</p>"
)


def page(body: str, *, footer: bool = True) -> str:
    return (
        '<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Лаборатория</title>'
        f"</head><body>{NAV}<main><h1>Лаборатория</h1>{ABOUT}{body}</main>"
        f"{FOOTER if footer else ''}</body></html>"
    )


def good_tls(host: str) -> TlsInfo:
    return TlsInfo(host, "TLSv1.3", NOW + timedelta(days=200), {"TLS 1.0": False, "TLS 1.1": False})


def _der(tag: int, body: bytes) -> bytes:
    n = len(body)
    size = bytes([n]) if n < 128 else bytes([0x82]) + n.to_bytes(2, "big")
    return bytes([tag]) + size + body


def dkim_key(bits: int, *, spki: bool = True) -> str:
    """The p= value of an RSA DKIM key with a modulus of ``bits`` bits: SubjectPublicKeyInfo,
    as RFC 6376 (3.6.1) asks, or the bare RSAPublicKey some publishers put instead. Only
    the size matters to the check, so the modulus is not a real product of primes."""
    import base64

    n = (1 << (bits - 1)) | 0x1D
    modulus = _der(0x02, b"\x00" + n.to_bytes((bits + 7) // 8, "big"))
    rsa = _der(0x30, modulus + _der(0x02, b"\x01\x00\x01"))
    if spki:
        alg = _der(0x30, _der(0x06, bytes.fromhex("2a864886f70d010101")) + b"\x05\x00")
        rsa = _der(0x30, alg + _der(0x03, b"\x00" + rsa))
    return base64.b64encode(rsa).decode()


def dnskey(seed: int = 0, algorithm: int = 13) -> str:
    """A DNSKEY record (KSK) of the given algorithm; the key bytes are made up, which is
    enough for the DS digest the check compares."""
    import base64

    key = bytes((seed + i) % 256 for i in range(64))
    return f"257 3 {algorithm} {base64.b64encode(key).decode()}"


def ds_for(zone: str, key: str, digest: str = "SHA256") -> str:
    """The DS record a registrar publishes in the parent zone for ``key``."""
    import dns.dnssec
    import dns.name
    import dns.rdata

    rdata = dns.rdata.from_text("IN", "DNSKEY", key)
    # validating=True: dnspython refuses to make a SHA-1 DS otherwise, and the lab needs one.
    return dns.dnssec.make_ds(dns.name.from_text(zone), rdata, digest, validating=True).to_text()


DKIM_2048 = f"v=DKIM1; k=rsa; p={dkim_key(2048)}"


def good_dns(host: str) -> dict[tuple[str, str], list[str]]:
    return {
        (host, "MX"): ["10 mx.yandex.net."],
        (host, "TXT"): ["v=spf1 include:_spf.yandex.net -all"],
        ("_spf.yandex.net", "TXT"): ["v=spf1 ip4:77.88.0.0/18 ip4:5.45.198.0/23 ~all"],
        (f"_dmarc.{host}", "TXT"): [f"v=DMARC1; p=reject; rua=mailto:dmarc@{host}"],
        (f"mail._domainkey.{host}", "TXT"): [DKIM_2048],
        (f"_mta-sts.{host}", "TXT"): ["v=STSv1; id=20261022"],
        (f"_smtp._tls.{host}", "TXT"): [f"v=TLSRPTv1; rua=mailto:tls@{host}"],
        (host, "CAA"): ['0 issue "letsencrypt.org"', f'0 iodef "mailto:security@{host}"'],
        (host, "DNSKEY"): [dnskey(), "256 3 13 " + dnskey(7).split()[-1]],
        (host, "DS"): [ds_for(host, dnskey())],
    }


MTA_STS_OK = "version: STSv1\nmode: enforce\nmx: mx.yandex.net\nmax_age: 604800\n"


# The address lists of the clouds, cut down to a few prefixes in the published formats.
CLOUD_LISTS = {
    "https://ip-ranges.amazonaws.com/ip-ranges.json": (
        '{"syncToken": "1", "createDate": "2026-10-30-20-00-00", "prefixes": ['
        '{"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "EC2"},'
        '{"ip_prefix": "13.32.0.0/15", "region": "GLOBAL", "service": "CLOUDFRONT"}],'
        ' "ipv6_prefixes": []}'
    ),
    "https://www.gstatic.com/ipranges/cloud.json": (
        '{"syncToken": "1", "prefixes": [{"ipv4Prefix": "34.0.0.0/15", "scope": "us"}]}'
    ),
    "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json": (
        '{"regions": [{"region": "eu-frankfurt-1", "cidrs": [{"cidr": "130.61.0.0/16"}]}]}'
    ),
    "https://digitalocean.com/geo/google.csv": "104.131.0.0/18,US,US-NY,New York,10001\n",
}

# Requests the browser makes for counters (--browser, the cookie banner experiment).
METRIKA_JS = Request("https://mc.yandex.ru/metrika/tag.js", "script", 350)
METRIKA_HIT = Request("https://mc.yandex.ru/watch/12345?page-url=https%3A%2F%2Fx", "ping", 1200)
GTAG_JS = Request("https://www.googletagmanager.com/gtag/js?id=G-1", "script", 300)

# A DNS record whose lookup times out (put as the value in Case.dns).
NO_ANSWER: list[str] = ["<нет ответа>"]


class SilentOnce(list[str]):
    """Records whose first lookup times out and the next ones answer (a nightly-run
    hiccup): ``dns={(name, "TXT"): SilentOnce(["v=spf1 ..."])}``."""


@dataclass
class Case:
    name: str  # also the host: <name>.lab-suveren.ru
    about: str  # what is broken, in one line
    expect: dict[str, str]  # check ID -> ok / warn / fail / unknown
    html: str = ""
    headers: dict[str, str] = field(default_factory=lambda: dict(GOOD_HEADERS))
    cookies: list[str] = field(default_factory=lambda: [SESSION_OK])
    files: dict[str, str] = field(default_factory=dict)  # path or URL -> body
    hosting: tuple[str, str] = ("Selectel", "RU")
    # Where the IPv4 server physically is, by the geolocation database; None: no answer.
    located: str | None = None
    # The site's IPv6 address, when it has one: (address, network name, country).
    hosting6: tuple[str, str, str] | None = None
    tls: TlsInfo | None = None  # None: a good certificate
    dns: dict[tuple[str, str], list[str]] | None = None  # changes over good_dns
    mta_sts: str | None = MTA_STS_OK
    http: bool = False  # the site answers over plain HTTP
    # With ``http``: how its HTTPS fails instead of a 404 (httpx.ConnectTimeout, ...).
    https_error: type[httpx.HTTPError] | None = None
    # Subdomains in the certificate logs; the subdomain checks run only when set. A
    # subdomain page not in ``files`` does not answer at all.
    subdomains: list[str] | None = None
    clouds_down: bool = False  # the clouds' address lists do not download
    # What http://<host>/ does when the site is on HTTPS: "redirect" to https, "page"
    # (serves the site in plain text), "closed" (nothing listens on port 80).
    plain_http: str = "redirect"
    # Domains DNS answers NXDOMAIN for, and the registry (RDAP) says are free.
    missing: frozenset[str] = frozenset()
    own_site: bool = False  # the owner's own site: the "own site" checks run too
    # The site lives on www.<host>: the bare host answers the service-file paths with a
    # redirect there (their bodies are in ``files`` under the full www URL).
    www_redirect: bool = False
    # What the browser loaded (--browser): (URL, the frames it was requested from, the
    # innermost first, without the page itself). Empty: a scan without a browser.
    loaded: list[tuple[str, tuple[str, ...]]] = field(default_factory=list)
    # The cookie banner experiment (--browser): what the browser saw; None: not run.
    consent: ConsentProbe | None = None

    @property
    def host(self) -> str:
        return f"{self.name}.ru"


def site_files(extra: dict[str, str] | None = None) -> dict[str, str]:
    return {"/privacy": page(POLICY_FULL), "/consent": page(CONSENT_DOC), **(extra or {})}


CASES: list[Case] = [
    # --- the reference: everything right --------------------------------------------
    Case(
        "lab-good",
        "всё сделано правильно",
        {
            "SUV-WEB-004": "ok",
            "SUV-WEB-005": "ok",
            "SUV-WEB-006": "ok",
            "SUV-WEB-007": "ok",
            "SUV-WEB-008": "ok",
            "SUV-WEB-009": "ok",
            "SUV-WEB-010": "ok",
            "SUV-WEB-016": "нет проверки",
            "SUV-WEB-017": "ok",
            "SUV-MAIL-007": "ok",
            "SUV-PD-001": "ok",
            "SUV-PD-002": "ok",
            "SUV-PD-003": "ok",
            "SUV-PD-006": "ok",
            "SUV-PD-007": "unknown",
            "SUV-PD-008": "ok",
            "SUV-PD-011": "ok",
            "SUV-MAIL-001": "ok",
            "SUV-MAIL-002": "ok",
            "SUV-MAIL-003": "ok",
            "SUV-MAIL-004": "ok",
            "SUV-MAIL-005": "ok",
            "SUV-MAIL-006": "ok",
            "SUV-MAIL-008": "ok",
            "SUV-WEB-012": "ok",
            "SUV-WEB-013": "ok",
            "SUV-WEB-014": "ok",
            "SUV-WEB-015": "ok",
        },
        html=page(FORM_OK + '<script src="/app.js"></script>'),
        files=site_files({"/app.js": "console.log('ok');"}),
    ),
    # --- headers (OWASP Secure Headers, RFC 6797) ------------------------------------
    Case(
        "lab-no-hsts",
        "нет Strict-Transport-Security",
        {"SUV-WEB-005": "warn"},
        html=page(FORM_OK),
        headers={k: v for k, v in GOOD_HEADERS.items() if k != "strict-transport-security"},
        files=site_files(),
    ),
    Case(
        "lab-hsts-day",
        "HSTS на сутки (меньше 180 дней)",
        {"SUV-WEB-005": "warn"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "strict-transport-security": "max-age=86400"},
        files=site_files(),
    ),
    Case(
        "lab-hsts-off",
        "HSTS выключен (max-age=0)",
        {"SUV-WEB-005": "warn"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "strict-transport-security": "max-age=0"},
        files=site_files(),
    ),
    Case(
        "lab-hsts-repeated",
        "HSTS отдаётся несколько раз (после сверки с Mozilla Observatory на bi.zone)",
        {"SUV-WEB-005": "warn"},
        html=page(FORM_OK),
        headers={
            **GOOD_HEADERS,
            # httpx joins repeated headers with ", ", as the browser's network stack does.
            "strict-transport-security": "max-age=15552000;, max-age=31536000, max-age=7200",
        },
        files=site_files(),
    ),
    Case(
        "lab-no-csp",
        "нет Content-Security-Policy, защита от фреймов через X-Frame-Options",
        {"SUV-WEB-004": "warn", "SUV-WEB-006": "ok"},
        html=page(FORM_OK),
        headers={k: v for k, v in GOOD_HEADERS.items() if k != "content-security-policy"},
        files=site_files(),
    ),
    Case(
        "lab-csp-inline",
        "CSP с 'unsafe-inline' в script-src",
        {"SUV-WEB-004": "warn"},
        html=page(FORM_OK),
        headers={
            **GOOD_HEADERS,
            "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "object-src 'none'",
        },
        files=site_files(),
    ),
    Case(
        "lab-csp-nonce",
        "CSP с nonce и 'unsafe-inline' для старых браузеров: 'unsafe-inline' игнорируется",
        {"SUV-WEB-004": "ok"},
        html=page(FORM_OK),
        headers={
            **GOOD_HEADERS,
            "content-security-policy": "script-src 'nonce-r4nd0m' 'strict-dynamic' "
            "'unsafe-inline' https:; object-src 'none'; base-uri 'none'",
        },
        files=site_files(),
    ),
    Case(
        "lab-csp-wildcard",
        "CSP с script-src * — скрипты откуда угодно",
        {"SUV-WEB-004": "warn"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "content-security-policy": "script-src *; object-src 'none'"},
        files=site_files(),
    ),
    Case(
        "lab-csp-report-only",
        "CSP только в режиме Report-Only: ничего не блокирует",
        {"SUV-WEB-004": "warn"},
        html=page(FORM_OK),
        headers={
            **{k: v for k, v in GOOD_HEADERS.items() if k != "content-security-policy"},
            "content-security-policy-report-only": "script-src 'self'; object-src 'none'",
        },
        files=site_files(),
    ),
    Case(
        "lab-xfo-allow-from",
        "X-Frame-Options: ALLOW-FROM (браузеры его игнорируют), CSP без frame-ancestors",
        {"SUV-WEB-006": "warn"},
        html=page(FORM_OK),
        headers={
            **GOOD_HEADERS,
            "x-frame-options": "ALLOW-FROM https://partner.example",
            "content-security-policy": "default-src 'self'; object-src 'none'",
        },
        files=site_files(),
    ),
    Case(
        "lab-frame-ancestors",
        "нет X-Frame-Options, но есть CSP frame-ancestors: защита есть",
        {"SUV-WEB-006": "ok"},
        html=page(FORM_OK),
        headers={k: v for k, v in GOOD_HEADERS.items() if k != "x-frame-options"},
        files=site_files(),
    ),
    Case(
        "lab-headers-twice",
        "X-Frame-Options и X-Content-Type-Options отдаются дважды (склеиваются через запятую)",
        {"SUV-WEB-006": "ok"},
        html=page(FORM_OK),
        headers={
            **GOOD_HEADERS,
            "content-security-policy": "default-src 'self'; script-src 'self'; object-src 'none'",
            "x-frame-options": "SAMEORIGIN, SAMEORIGIN",
            "x-content-type-options": "nosniff, nosniff",
        },
        files=site_files(),
    ),
    Case(
        "lab-csp-default-self",
        "CSP default-src 'self' без object-src: object-src берётся из default-src, плагины "
        "только со своего сайта",
        {"SUV-WEB-004": "ok"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "content-security-policy": "default-src 'self'"},
        files=site_files(),
    ),
    Case(
        "lab-frame-ancestors-any",
        "CSP frame-ancestors * без X-Frame-Options: встроить сайт может кто угодно",
        {"SUV-WEB-006": "warn"},
        html=page(FORM_OK),
        headers={
            **{k: v for k, v in GOOD_HEADERS.items() if k != "x-frame-options"},
            "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors *",
        },
        files=site_files(),
    ),
    Case(
        "lab-csp-two-policies",
        "две CSP: строгая script-src и отдельная frame-ancestors (браузер применяет обе)",
        {"SUV-WEB-004": "ok", "SUV-WEB-006": "ok"},
        html=page(FORM_OK),
        headers={
            **{k: v for k, v in GOOD_HEADERS.items() if k != "x-frame-options"},
            "content-security-policy": "script-src 'self'; object-src 'none', "
            "frame-ancestors 'self'",
        },
        files=site_files(),
    ),
    Case(
        "lab-no-nosniff",
        "нет X-Content-Type-Options",
        {"SUV-WEB-006": "warn"},
        html=page(FORM_OK),
        headers={k: v for k, v in GOOD_HEADERS.items() if k != "x-content-type-options"},
        files=site_files(),
    ),
    Case(
        "lab-cookie-flags",
        "сессионная cookie без Secure и HttpOnly",
        {"SUV-WEB-007": "warn"},
        html=page(FORM_OK),
        cookies=["PHPSESSID=9f8e7d6c5b4a; path=/"],
        files=site_files(),
    ),
    Case(
        "lab-cookie-not-session",
        "без флагов только удаляемая сессия (Max-Age=0) и счётчик визитов sbjs_session",
        {"SUV-WEB-007": "ok"},
        html=page(FORM_OK),
        cookies=[
            SESSION_OK,
            "PHPSESSID=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0; path=/",
            "sbjs_session=pgs%3D1; Secure; path=/",
        ],
        files=site_files(),
    ),
    Case(
        "lab-cookie-analytics",
        "только cookie аналитики без HttpOnly: так и задумано, скрипт её читает",
        {"SUV-WEB-007": "ok"},
        html=page(FORM_OK),
        cookies=["_ym_uid=1729600000123456789; Path=/; Secure; Max-Age=31536000"],
        files=site_files(),
    ),
    # --- TLS (RFC 8996, browser validation) ------------------------------------------
    Case(
        "lab-tls-legacy",
        "сервер принимает TLS 1.0 и 1.1",
        {"SUV-WEB-008": "warn"},
        html=page(FORM_OK),
        tls=TlsInfo("x", "TLSv1.3", NOW + timedelta(days=200), {"TLS 1.0": True, "TLS 1.1": True}),
        files=site_files(),
    ),
    Case(
        "lab-tls-unverified",
        "проверяющее рукопожатие не ответило, TLS 1.0/1.1 не проверить: «в порядке» сказать нельзя",
        {"SUV-WEB-008": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        tls=TlsInfo(
            "lab-tls-unverified.ru",
            "TLSv1.3",
            NOW + timedelta(days=200),
            {"TLS 1.0": None, "TLS 1.1": None},
            verified=False,
        ),
    ),
    Case(
        "lab-tls-legacy-unknown",
        "сертификат в порядке, но поддержку TLS 1.0/1.1 проверить не удалось",
        {"SUV-WEB-008": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        tls=TlsInfo(
            "lab-tls-legacy-unknown.ru",
            "TLSv1.3",
            NOW + timedelta(days=200),
            {"TLS 1.0": None, "TLS 1.1": False},
        ),
    ),
    Case(
        "lab-tls-expiring",
        "сертификат истекает через 5 дней",
        {"SUV-WEB-008": "fail"},
        html=page(FORM_OK),
        tls=TlsInfo("x", "TLSv1.3", NOW + timedelta(days=5), {"TLS 1.0": False, "TLS 1.1": False}),
        files=site_files(),
    ),
    Case(
        "lab-tls-short-lived",
        "короткоживущий сертификат на 6 дней (Let's Encrypt), выпущен 3 дня назад: продление "
        "ещё не пора",
        {"SUV-WEB-008": "ok"},
        html=page(FORM_OK),
        tls=TlsInfo(
            "x",
            "TLSv1.3",
            NOW + timedelta(days=3),
            {"TLS 1.0": False, "TLS 1.1": False},
            issued=NOW - timedelta(days=3),
        ),
        files=site_files(),
    ),
    Case(
        "lab-tls-short-lived-late",
        "сертификат на 47 дней, осталось 5: продление пропущено",
        {"SUV-WEB-008": "fail"},
        html=page(FORM_OK),
        tls=TlsInfo(
            "x",
            "TLSv1.3",
            NOW + timedelta(days=5),
            {"TLS 1.0": False, "TLS 1.1": False},
            issued=NOW - timedelta(days=42),
        ),
        files=site_files(),
    ),
    Case(
        "lab-tls-revoked",
        "OCSP-сервер удостоверяющего центра отвечает, что сертификат отозван (RFC 6960)",
        {"SUV-WEB-008": "fail"},
        html=page(FORM_OK),
        tls=TlsInfo(
            "x",
            "TLSv1.3",
            NOW + timedelta(days=200),
            {"TLS 1.0": False, "TLS 1.1": False},
            revoked=NOW - timedelta(days=3),
        ),
        files=site_files(),
    ),
    Case(
        "lab-tls-wrong-host",
        "сертификат выписан на другое имя",
        {"SUV-WEB-008": "fail"},
        html=page(FORM_OK),
        tls=TlsInfo(
            "x",
            "TLSv1.3",
            NOW + timedelta(days=200),
            {"TLS 1.0": False, "TLS 1.1": False},
            "Hostname mismatch, certificate is not valid for 'lab-tls-wrong-host.ru'.",
        ),
        files=site_files(),
    ),
    # --- code: secrets and libraries --------------------------------------------------
    Case(
        "lab-leak-aws",
        "ключ AWS с секретной частью в собственном скрипте сайта",
        {"SUV-WEB-009": "fail"},
        html=page(FORM_OK + '<script src="/static/app.js"></script>'),
        files=site_files(
            {
                "/static/app.js": f"const s3 = new S3({{accessKeyId: '{AWS_KEY}', "
                f"secretAccessKey: '{AWS_SECRET}', region: 'eu'}});"
            }
        ),
    ),
    Case(
        "lab-leak-aws-id",
        "только идентификатор ключа AWS, без секретной части: сам по себе ничего не открывает",
        {"SUV-WEB-009": "warn"},
        html=page(FORM_OK + '<script src="/static/app.js"></script>'),
        files=site_files({"/static/app.js": f"const bucketOwner = '{AWS_KEY}';"}),
    ),
    Case(
        "lab-pem-header",
        "библиотека шифрования (как JSEncrypt) со строкой заголовка PEM, но без ключа",
        {"SUV-WEB-009": "ok"},
        html=page(FORM_OK + '<script src="/static/jsencrypt.js"></script>'),
        files=site_files(
            {
                "/static/jsencrypt.js": 'var h="-----BEGIN RSA PRIVATE KEY-----\n";'
                'function pem(b){return h+b+"\n-----END RSA PRIVATE KEY-----";}'
            }
        ),
    ),
    Case(
        "lab-leak-google",
        "ключ Google Maps в коде страницы: публичный по задумке, но должен быть ограничен",
        {"SUV-WEB-009": "warn"},
        html=page(
            FORM_OK + f'<script>window.mapsKey = "{GOOGLE_KEY}"; initMap(window.mapsKey);</script>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-leak-placeholder",
        "в коде пример ключа из документации, не настоящий",
        {"SUV-WEB-009": "ok"},
        html=page(FORM_OK + '<script>const key = "AKIAIOSFODNN7EXAMPLE";</script>'),
        files=site_files(),
    ),
    Case(
        "lab-jquery-old",
        "jQuery 1.12.4 с CDN (CVE-2015-9251, CVE-2019-11358, CVE-2020-11022/11023)",
        {"SUV-WEB-010": "warn", "SUV-WEB-003": "warn"},
        html=page(
            FORM_OK
            + '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/1.12.4/jquery.min.js">'
            "</script>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-jquery-new",
        "jQuery 3.7.1 с CDN и integrity",
        {"SUV-WEB-010": "ok", "SUV-WEB-003": "ok"},
        html=page(
            FORM_OK + '<script src="https://code.jquery.com/jquery-3.7.1.min.js" '
            'integrity="sha256-/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo=" '
            'crossorigin="anonymous"></script>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-moment-old",
        "moment.js 2.15.1 на своём сервере (CVE-2017-18214)",
        {"SUV-WEB-010": "warn"},
        html=page(FORM_OK + '<script src="/js/moment-2.15.1.min.js"></script>'),
        files=site_files({"/js/moment-2.15.1.min.js": "//! moment.js\n//! version : 2.15.1\n"}),
    ),
    # --- library versions by the retire.js database --------------------------------
    Case(
        "lab-bootstrap-3",
        "Bootstrap 3.4.1: CVE-2024-6485 и CVE-2025-1647, ветка 3.x больше не поддерживается",
        {"SUV-WEB-010": "warn"},
        html=page(
            FORM_OK + '<script src="https://cdn.jsdelivr.net/npm/bootstrap@3.4.1/dist/js/'
            'bootstrap.min.js" integrity="sha384-x" crossorigin="anonymous"></script>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-lodash-4-17-21",
        "lodash 4.17.21: CVE-2025-13465 (загрязнение прототипа), исправлено в 4.17.23",
        {"SUV-WEB-010": "warn"},
        html=page(FORM_OK + '<script src="/js/lodash-4.17.21.min.js"></script>'),
        files=site_files({"/js/lodash-4.17.21.min.js": "/* lodash */"}),
    ),
    Case(
        "lab-moment-2-29-4",
        "moment.js 2.29.4: у браузерной копии известных уязвимостей нет (серверные не в счёт)",
        {"SUV-WEB-010": "ok"},
        html=page(FORM_OK + '<script src="/js/moment-2.29.4.min.js"></script>'),
        files=site_files({"/js/moment-2.29.4.min.js": "//! moment.js\n//! version : 2.29.4\n"}),
    ),
    Case(
        "lab-angularjs",
        "AngularJS 1.8.2: CVE-2022-25869 и другие, поддержка прекращена в 2022 году",
        {"SUV-WEB-010": "warn"},
        html=page(FORM_OK + '<script src="/js/angular-1.8.2.min.js"></script>'),
        files=site_files({"/js/angular-1.8.2.min.js": "/** @license AngularJS v1.8.2 */"}),
    ),
    Case(
        "lab-vue-2",
        "Vue.js 2.6.14 на своём сервере: CVE-2024-9506 (ReDoS в разборе шаблонов), ветка 2.x "
        "больше не поддерживается",
        {"SUV-WEB-010": "warn"},
        html=page(FORM_OK + '<script src="/js/vue.min.js"></script>'),
        files=site_files(
            {"/js/vue.min.js": "/*!\n * Vue.js v2.6.14\n * (c) 2014-2021 Evan You\n */"}
        ),
    ),
    Case(
        "lab-vue-3",
        "Vue.js 3.4.21 с CDN и integrity: известных уязвимостей нет",
        {"SUV-WEB-010": "ok"},
        html=page(
            FORM_OK + '<script src="https://unpkg.com/vue@3.4.21/dist/vue.global.prod.js" '
            'integrity="sha384-x" crossorigin="anonymous"></script>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-react-16-4",
        "React 16.4.1: CVE-2018-6341 касается только отрисовки на сервере, в браузере не в счёт",
        {"SUV-WEB-010": "ok"},
        html=page(
            FORM_OK + '<script src="/js/react.production.min.js"></script>'
            '<script src="/js/react-dom.production.min.js"></script>'
        ),
        files=site_files(
            {
                "/js/react.production.min.js": "/** @license React v16.4.1\n * "
                "react.production.min.js\n */",
                "/js/react-dom.production.min.js": "/** @license React v16.4.1\n * "
                "react-dom.production.min.js\n */",
            }
        ),
    ),
    Case(
        "lab-react-0-13",
        "React 0.13.3 с CDN: XSS через подменённые элементы (GHSA-hg79-j56m-fxgv), "
        "исправлено в 0.14",
        {"SUV-WEB-010": "warn"},
        html=page(
            FORM_OK + '<script src="https://cdnjs.cloudflare.com/ajax/libs/react/0.13.3/'
            'react.min.js" integrity="sha384-x" crossorigin="anonymous"></script>'
        ),
        files=site_files(),
    ),
    # --- CMS version: shown, never judged without a vulnerability database ----------
    Case(
        "lab-cms-wordpress",
        "WordPress 6.4.3 по тегу generator и пути wp-includes: версия видна, а уязвима ли "
        "она, без базы уязвимостей WordPress не сказать",
        {"SUV-WEB-016": "unknown"},
        html=page(
            FORM_OK + '<meta name="generator" content="WordPress 6.4.3">'
            '<link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css'
            '?ver=6.4.3"><img src="/wp-content/uploads/2024/01/logo.png">'
        ),
        files=site_files(),
    ),
    Case(
        "lab-cms-bitrix",
        "1С-Битрикс по путям /bitrix/: версия снаружи не видна",
        {"SUV-WEB-016": "unknown"},
        html=page(
            FORM_OK + '<script src="/bitrix/js/main/core/core.min.js?1700000000"></script>'
            '<link href="/bitrix/templates/main/styles.css?1700000001" rel="stylesheet">'
        ),
        files=site_files(),
    ),
    Case(
        "lab-cms-foreign-image",
        "картинка с чужого блога на WordPress и ссылка «Сайт на 1С-Битрикс»: CMS самого "
        "сайта не видна",
        {"SUV-WEB-016": "нет проверки"},
        html=page(
            FORM_OK + '<img src="https://blog.other.ru/wp-content/uploads/a.png">'
            '<a href="https://www.1c-bitrix.ru/">Сайт на 1С-Битрикс</a>'
        ),
        files=site_files(),
    ),
    # --- 152-ФЗ ----------------------------------------------------------------------
    Case(
        "lab-no-policy",
        "нет политики обработки персональных данных и ссылок на неё",
        {"SUV-PD-001": "warn"},  # no publication claim from a bounded crawl
        html=page(FORM_PRECHECKED, footer=False),
        files={},
    ),
    Case(
        "lab-policy-404",
        "ссылка на политику ведёт на несуществующую страницу (404)",
        {"SUV-PD-001": "warn"},
        html=page(FORM_OK),
        files={"/consent": page(CONSENT_DOC)},
    ),
    Case(
        "lab-policy-stub",
        "«политика» из трёх предложений без обязательных разделов",
        {"SUV-PD-001": "ok", "SUV-PD-002": "warn"},
        html=page(FORM_OK),
        files=site_files({"/privacy": page(POLICY_STUB)}),
    ),
    Case(
        "lab-form-no-consent",
        "форма заявки (имя, телефон) без согласия",
        {"SUV-PD-003": "warn"},
        html=page(FORM_NO_CONSENT),
        files=site_files(),
    ),
    Case(
        "lab-form-in-sitemap",
        "форма без согласия только на странице «Контакты», на которую главная не ссылается",
        {"SUV-PD-003": "warn"},
        html=page("<p>Звоните нам.</p>"),
        files=site_files(
            {
                "/robots.txt": "User-agent: *\nSitemap: https://lab-form-in-sitemap.ru/sitemap.xml\n",
                "/sitemap.xml": '<?xml version="1.0"?><urlset>'
                "<url><loc>https://lab-form-in-sitemap.ru/blog/news-1</loc></url>"
                "<url><loc>https://lab-form-in-sitemap.ru/kontakty</loc></url></urlset>",
                "/kontakty": page(FORM_NO_CONSENT),
            }
        ),
    ),
    Case(
        "lab-form-prechecked",
        "галочка согласия стоит заранее",
        {"SUV-PD-003": "warn"},
        html=page(FORM_PRECHECKED),
        files=site_files(),
    ),
    Case(
        "lab-consent-bundled",
        "согласие спрятано в принятии пользовательского соглашения (ст. 9 ч. 1)",
        {"SUV-PD-004": "warn"},
        html=page(FORM_BUNDLED),
        files=site_files(),
    ),
    Case(
        "lab-ga-no-banner",
        "Google Analytics без уведомления о cookies и без уведомления о трансграничной передаче",
        {"SUV-PD-005": "warn", "SUV-PD-006": "warn"},
        html=page(FORM_OK + GA),
        files=site_files(),
    ),
    Case(
        "lab-ga-banner",
        "В HTML есть текст баннера и Google Analytics; видимость баннера не установлена",
        {"SUV-PD-005": "unknown", "SUV-PD-006": "warn"},
        html=page(FORM_OK + GA + COOKIE_BANNER),
        files=site_files(),
    ),
    # --- what other services do is not the site's (DVORYAN, Habr, 2.2.2) ---------------
    Case(
        "lab-map-frame",
        "карта Google в iframe: её собственные запросы (реклама Google) — не сервисы сайта",
        # The map itself sends the visitor's address to Google: that transfer is real.
        # Google Ads, which the map loads, is not the site's (test_render.py).
        {"SUV-PD-006": "warn"},
        html=page(FORM_OK + MAP_FRAME),
        files=site_files(),
        loaded=[
            ("https://lab-map-frame.ru/", ()),
            (MAP_URL, ()),
            ("https://maps.gstatic.com/maps-api-v3/embed/js/main.js", (MAP_URL,)),
            ("https://www.googleadservices.com/pagead/conversion_async.js", (MAP_URL,)),
            ("https://googleads.g.doubleclick.net/pagead/id", ("about:blank", MAP_URL)),
        ],
    ),
    Case(
        "lab-ads-own",
        "реклама Google загружается самой страницей (не из чужого iframe): передача остаётся",
        {"SUV-PD-006": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        loaded=[
            ("https://lab-ads-own.ru/", ()),
            ("https://www.googleadservices.com/pagead/conversion_async.js", ()),
            # A frame of the site itself (or an empty one) is still the site.
            ("https://googleads.g.doubleclick.net/pagead/id", ("about:blank",)),
        ],
    ),
    Case(
        "lab-gsc-meta",
        "только мета-тег подтверждения Google Search Console: данные посетителей не уходят",
        {"SUV-PD-006": "ok"},
        html=page(FORM_OK).replace("<head>", "<head>" + GSC_META, 1),
        files=site_files(),
    ),
    Case(
        "lab-ads-mentioned",
        "адреса рекламы Google только перечислены строками в настройках скрипта (что блокировать)",
        {"SUV-PD-006": "ok"},
        html=page(FORM_OK + BLOCKLIST_SCRIPT),
        files=site_files(),
    ),
    # --- the policy against the site (152-ФЗ, ст. 18.1 ч. 1 п. 2) ---------------------
    Case(
        "lab-policy-copied",
        "политика скопирована с другого сайта: говорит о other-shop.ru, этот сайт не называет",
        {"SUV-PD-002": "ok", "SUV-PD-011": "warn"},
        html=page(FORM_OK),
        files=site_files(
            {
                "/privacy": page(
                    "<p>Настоящая Политика применяется ко всей информации, которую сайт "
                    "www.other-shop.ru может получить о посетителе.</p>" + POLICY_FULL
                )
            }
        ),
    ),
    Case(
        "lab-policy-two-sites",
        "одна политика на два сайта компании, этот среди них: не копия",
        {"SUV-PD-011": "ok"},
        html=page(FORM_OK),
        files=site_files(
            {
                "/privacy": page(
                    "<p>Политика действует на сайтах lab-policy-two-sites.ru и "
                    "www.brand-shop.ru.</p>" + POLICY_FULL
                )
            }
        ),
    ),
    Case(
        "lab-vk-widget-inn",
        "сайт частного лица: в политике оператор — физическое лицо, единственный ИНН на "
        "странице — ООО «ВК» из виджета ВКонтакте",
        {"SUV-PD-009": "unknown", "SUV-PD-011": "ok"},
        html=page(FORM_OK + '<div class="vk_groups">ООО «ВК», ИНН 7842349892</div>'),
        files=site_files(
            {
                "/privacy": page(
                    POLICY_FULL.replace(
                        "Оператор — ООО «Лаборатория», ИНН 7700000000",
                        "Оператор — физическое лицо Петров Пётр Петрович",
                    )
                )
            }
        ),
    ),
    Case(
        "lab-policy-other-inn",
        "в реквизитах сайта ИНН 7700000016, в политике оператор с ИНН 7700000023",
        {"SUV-PD-011": "warn"},
        html=page(FORM_OK + "<p>ООО «Лаборатория», ИНН 7700000016</p>"),
        files=site_files(
            {"/privacy": page(POLICY_FULL.replace("ИНН 7700000000", "ИНН 7700000023"))}
        ),
    ),
    Case(
        "lab-requisites-inn-kpp",
        "реквизиты «ИНН/КПП: 7700000016/770001001», в политике оператор с другим ИНН",
        {"SUV-PD-011": "warn"},
        html=page(FORM_OK + "<p>ООО «Лаборатория», ИНН/КПП: 7700000016/770001001</p>"),
        files=site_files(
            {"/privacy": page(POLICY_FULL.replace("ИНН 7700000000", "ИНН 7700000023"))}
        ),
    ),
    Case(
        "lab-policy-no-email",
        "форма просит e-mail, а в перечне данных политики его нет",
        {"SUV-PD-011": "warn"},
        html=page(
            FORM_OK.replace(
                'placeholder="Телефон">', 'placeholder="Телефон"><input type="email" name="email">'
            )
        ),
        files=site_files(
            {
                "/privacy": page(
                    POLICY_FULL.replace("номер телефона, адрес электронной почты", "номер телефона")
                )
            }
        ),
    ),
    Case(
        "lab-policy-no-cookies",
        "на сайте Google Analytics, а политика о cookies молчит",
        {"SUV-PD-011": "warn"},
        html=page(FORM_OK + GA + COOKIE_BANNER),
        files=site_files({"/privacy": page(POLICY_FULL.split("<p>11. Файлы cookie")[0])}),
    ),
    Case(
        "lab-policy-lies",
        "политика: «не передаём третьим лицам», а на сайте Google Analytics",
        {"SUV-PD-011": "warn"},
        html=page(FORM_OK + GA + COOKIE_BANNER),
        files=site_files(
            {
                "/privacy": page(
                    POLICY_FULL + "<p>Оператор не передает персональные данные третьим лицам.</p>"
                )
            }
        ),
    ),
    Case(
        "lab-hosting-abroad",
        "сайт с формой: IP геолоцируется в Германии, место базы неизвестно",
        {"SUV-PD-007": "warn"},
        html=page(FORM_OK),
        hosting=("Hetzner Online GmbH", "DE"),
        located="DE",
        files=site_files(),
    ),
    Case(
        "lab-hosting-abroad-ipv6",
        "IPv6 принадлежит иностранной сети, но физическое место неизвестно",
        {"SUV-PD-007": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        hosting6=("2001:db8::10", "Hetzner Online GmbH", "DE"),
    ),
    Case(
        "lab-hosting-abroad-crm-form",
        "иностранная сеть и форма с внешней CRM: место базы неизвестно",
        {"SUV-PD-007": "unknown"},
        html=page(FORM_OK.replace('action="/lead"', 'action="https://crm.bitrix24.ru/lead"')),
        hosting=("Hetzner Online GmbH", "DE"),
        files=site_files(),
    ),
    # Owner of the network vs. where the server stands (152-ФЗ, ст. 18 ч. 5 is about the
    # place of the database, not the owner's flag).
    # Only the geolocation database says "abroad" here. It is right for a Russian host's
    # own servers in Germany, and wrong on cloud addresses moved between regions ("Yandex
    # Cloud, сервер: Израиль" in the 1000-site run, 2026-11-21): one free database is not
    # enough for the gravest finding of 152-ФЗ, so the sources' disagreement is a warning.
    Case(
        "lab-hosting-ru-network-abroad",
        "сеть российского хостинга, но база расположения ставит сервер с формой в Германию: "
        "источники расходятся",
        {"SUV-PD-007": "warn"},
        html=page(FORM_OK),
        located="DE",
        files=site_files(),
    ),
    # The network's owner is unknown (Team Cymru did not answer) and only the database
    # says "abroad": the same single weak source, so a warning, not a failure (external
    # review, 30.11: rbc.ru and foxford.ru behind Qrator came out "abroad, Czechia").
    Case(
        "lab-hosting-unknown-owner-abroad",
        "владелец сети неизвестен, а база расположения ставит сервер с формой в Чехию",
        {"SUV-PD-007": "warn"},
        html=page(FORM_OK),
        hosting=("", ""),
        located="CZ",
        files=site_files(),
    ),
    Case(
        "lab-qrator-header-unknown-owner",
        "владелец сети неизвестен, но ответ пришёл через Qrator (заголовок Server): это "
        "узел защиты от DDoS, а не сервер с данными",
        {"SUV-PD-007": "unknown"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "server": "QRATOR"},
        hosting=("", ""),
        located="CZ",
        files=site_files(),
    ),
    Case(
        "lab-hosting-foreign-network-in-russia",
        "сеть иностранной компании, но сервер стоит в России",
        {"SUV-PD-007": "unknown"},
        html=page(FORM_OK),
        hosting=("Example Hosting B.V.", "NL"),
        located="RU",
        files=site_files(),
    ),
    Case(
        "lab-cdn-located",
        "сайт за CDN: база расположения называет страну узла CDN, а не сервера с данными",
        {"SUV-PD-007": "unknown"},
        html=page(FORM_OK),
        hosting=("Cloudflare, Inc.", "US"),
        located="RU",
        files=site_files(),
    ),
    # --- mail (RFC 7208, 7489, 8461) -------------------------------------------------
    Case(
        "lab-spf-plus-all",
        "SPF +all: отправлять от имени домена может кто угодно",
        {"SUV-MAIL-002": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-spf-plus-all.ru", "TXT"): ["v=spf1 include:_spf.yandex.net +all"]},
    ),
    Case(
        "lab-spf-broken-include",
        "SPF include на домен без SPF-записи: permerror (RFC 7208, 5.2)",
        {"SUV-MAIL-002": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-broken-include.ru", "TXT"): [
                "v=spf1 include:_spf.yandex.net include:spf.gone.example -all"
            ]
        },
    ),
    # --- SPF and the clouds' pool addresses: renting a server passes SPF and DMARC -----
    Case(
        "lab-spf-cloud",
        "в SPF диапазон EC2 (ip4:3.5.140.0/22): любой арендатор AWS проходит SPF и DMARC",
        {"SUV-MAIL-008": "fail", "SUV-MAIL-001": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-spf-cloud.ru", "TXT"): ["v=spf1 ip4:3.5.140.0/22 include:_spf.yandex.net -all"]},
    ),
    Case(
        "lab-spf-cloud-include",
        "диапазон Google Cloud пришёл через include стороннего сервиса",
        {"SUV-MAIL-008": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-cloud-include.ru", "TXT"): [
                "v=spf1 include:_spf.yandex.net include:spf.mailer.example -all"
            ],
            ("spf.mailer.example", "TXT"): ["v=spf1 ip4:34.0.0.0/16 -all"],
        },
    ),
    Case(
        "lab-spf-cloud-own-server",
        "в SPF один адрес в AWS: это свой сервер, его никто другой не арендует",
        {"SUV-MAIL-008": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-cloud-own-server.ru", "TXT"): [
                "v=spf1 ip4:3.5.140.7 include:_spf.yandex.net -all"
            ]
        },
    ),
    Case(
        "lab-spf-cloud-block",
        "в SPF блок /29 внутри EC2: AWS может закрепить его за одним клиентом, а может и нет",
        {"SUV-MAIL-008": "warn", "SUV-MAIL-001": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-cloud-block.ru", "TXT"): [
                "v=spf1 ip4:3.5.140.8/29 include:_spf.yandex.net -all"
            ]
        },
    ),
    Case(
        "lab-spf-cloud-lists-down",
        "в SPF диапазоны, а списки облаков не скачались: проверить нельзя",
        {"SUV-MAIL-008": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        clouds_down=True,
        dns={("lab-spf-cloud-lists-down.ru", "TXT"): ["v=spf1 ip4:3.5.140.0/22 -all"]},
    ),
    # --- BIMI: information only, never a problem --------------------------------------
    Case(
        "lab-bimi",
        "запись BIMI с логотипом и DMARC p=reject: логотип покажут, это для сведения",
        {"SUV-MAIL-007": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("default._bimi.lab-bimi.ru", "TXT"): ["v=BIMI1; l=https://lab-bimi.ru/logo.svg; a="]},
    ),
    Case(
        "lab-bimi-weak-dmarc",
        "запись BIMI есть, но DMARC p=none: логотип не покажут, и всё равно не проблема",
        {"SUV-MAIL-007": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("default._bimi.lab-bimi-weak-dmarc.ru", "TXT"): [
                "v=BIMI1; l=https://lab-bimi-weak-dmarc.ru/logo.svg"
            ],
            ("_dmarc.lab-bimi-weak-dmarc.ru", "TXT"): ["v=DMARC1; p=none"],
        },
    ),
    Case(
        "lab-dmarc-none",
        "DMARC p=none: поддельные письма доходят, на вопрос «можно ли подделать» ответ «да»",
        {"SUV-MAIL-001": "fail", "SUV-MAIL-003": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_dmarc.lab-dmarc-none.ru", "TXT"): ["v=DMARC1; p=none"]},
    ),
    Case(
        "lab-dmarc-lowercase",
        "v=dmarc1 строчными: по RFC 7489 (6.3) значение должно точно совпадать с DMARC1",
        {"SUV-MAIL-003": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("_dmarc.lab-dmarc-lowercase.ru", "TXT"): [
                "v=dmarc1; p=reject; rua=mailto:dmarc@lab-dmarc-lowercase.ru"
            ]
        },
    ),
    Case(
        "lab-no-dmarc",
        "нет DMARC: письмо от имени домена может прийти от кого угодно",
        {"SUV-MAIL-001": "fail", "SUV-MAIL-003": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_dmarc.lab-no-dmarc.ru", "TXT"): []},
    ),
    Case(
        "lab-mta-sts-mx",
        "MTA-STS enforce, но MX нет в политике: Gmail не доставит письма",
        {"SUV-MAIL-005": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        mta_sts="version: STSv1\nmode: enforce\nmx: mx.old-provider.example\nmax_age: 604800\n",
    ),
    # --- harder cases, added after the first round ------------------------------------
    Case(
        "lab-csp-meta",
        "строгая CSP только в <meta>; frame-ancestors в <meta> не действует, X-Frame-Options нет",
        {"SUV-WEB-004": "ok", "SUV-WEB-006": "warn"},
        html=page(FORM_OK).replace(
            "<head>",
            '<head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'; '
            "script-src 'self'; object-src 'none'; frame-ancestors 'self'\">",
        ),
        headers={
            k: v
            for k, v in GOOD_HEADERS.items()
            if k not in ("content-security-policy", "x-frame-options")
        },
        files=site_files(),
    ),
    Case(
        "lab-cookie-samesite-none",
        "сессионная cookie с SameSite=None без Secure: браузер её отвергнет",
        {"SUV-WEB-007": "warn"},
        html=page(FORM_OK),
        cookies=["session=8c1f2e; Path=/; HttpOnly; SameSite=None"],
        files=site_files(),
    ),
    Case(
        "lab-jquery-banner",
        "старый jQuery без версии в адресе: версия только в заголовке файла",
        {"SUV-WEB-010": "warn"},
        html=page(FORM_OK + '<script src="/js/vendor/jquery.min.js"></script>'),
        files=site_files(
            {
                "/js/vendor/jquery.min.js": "/*! jQuery v1.11.0 | (c) 2005, 2014 jQuery "
                "Foundation, Inc. | jquery.org/license */\n!function(a,b){}(window);"
            }
        ),
    ),
    Case(
        "lab-leak-telegram",
        "токен Telegram-бота во встроенном скрипте (уведомления о заявках)",
        {"SUV-WEB-009": "fail"},
        html=page(
            FORM_OK
            + "<script>fetch('https://api.telegram.org/bot"
            + "7012345678:AA"
            + "Fq9xV2mL7kP3sT8wY1zB4cD6eG0hJ5nR9"
            + "/sendMessage', {method: 'POST'});</script>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-tls-mintsifry",
        "сертификат НУЦ Минцифры: браузеры без российского корня покажут ошибку",
        {"SUV-WEB-008": "warn"},
        html=page(FORM_OK),
        tls=TlsInfo(
            "x",
            "TLSv1.3",
            NOW + timedelta(days=200),
            {"TLS 1.0": False, "TLS 1.1": False},
            "self-signed certificate in certificate chain",
            "CN=Russian Trusted Sub CA,O=The Ministry of Digital Development,C=RU",
        ),
        files=site_files(),
    ),
    Case(
        "lab-metrika-no-banner",
        "Яндекс Метрика без уведомления о cookies; передачи за рубеж нет",
        {"SUV-PD-005": "warn", "SUV-PD-006": "ok"},
        html=page(
            FORM_OK + '<script src="https://mc.yandex.ru/metrika/tag.js"></script>'
            "<script>ym(98765432, 'init', {clickmap: true});</script>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-consent-below-form",
        "согласие фразой «нажимая кнопку, вы соглашаетесь» под формой, без галочки",
        {"SUV-PD-003": "warn"},
        html=page(
            FORM_NO_CONSENT + "<p>Нажимая кнопку «Перезвоните мне», вы соглашаетесь "
            'с <a href="/privacy">политикой обработки персональных данных</a>.</p>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-consent-provided",
        "в форме фраза «вы предоставляете согласие на обработку» (cloudpayments.ru), без галочки",
        {"SUV-PD-003": "ok"},
        html=page(
            '<form action="/lead"><input type="tel" name="phone" placeholder="Телефон">'
            "<button>Отправить</button><p>Нажимая «Отправить», вы предоставляете Согласие "
            "на обработку персональных данных в соответствии с Политикой</p></form>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-search-only",
        "на сайте только поиск по городам и билетам: персональные данные не собираются",
        {"SUV-PD-003": "unknown"},
        html=page(
            '<form action="/search"><input name="city_name_from" placeholder="Откуда">'
            '<input name="city_name_to" placeholder="Куда"><input name="date" type="date">'
            "<button>Найти</button></form>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-catalog-filter",
        "форма с согласием и фильтр каталога: поиск с подсказкой «Имя, город, интересы» и "
        "выпадающие списки (exoway.ru) — это не сбор данных",
        {"SUV-PD-003": "ok"},
        html=page(
            '<form action="/send" method="post"><input type="email" name="email">'
            '<textarea name="message"></textarea><label><input type="checkbox" name="consent" '
            "required> Я даю согласие на обработку персональных данных</label>"
            "<button>Отправить</button></form>"
            '<form method="GET" action="/users/" class="catalog-filters">'
            '<input type="text" name="q" class="search" placeholder="Имя, город, интересы...">'
            '<select name="city"><option>Москва</option></select>'
            '<select name="sort"><option>По имени</option></select>'
            "<button>Найти</button></form>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-newsletter-box",
        "в форме только галочка «согласен получать рассылку»: это не согласие на обработку",
        {"SUV-PD-003": "warn"},
        html=page(
            '<form action="/lead"><input name="name" placeholder="Ваше имя">'
            '<input type="tel" name="phone"><label><input type="checkbox" name="news"> '
            "Согласен получать рассылку</label><button>Отправить</button></form>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-marketing-prechecked",
        "согласие на обработку без галочки, а заранее отмечена подписка на новости",
        {"SUV-PD-003": "ok"},
        html=page(
            '<form action="/lead"><input name="name" placeholder="Ваше имя">'
            '<input type="tel" name="phone"><label><input type="checkbox" name="agree" '
            "required> Я даю согласие на обработку персональных данных</label>"
            '<label><input type="checkbox" name="newsletter" checked> Хочу получать новости'
            "</label><button>Отправить</button></form>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-consent-with-ads",
        "согласие на обработку одной фразой с согласием на рекламную рассылку",
        {"SUV-PD-004": "warn"},
        html=page(
            '<form action="/lead"><input name="name" placeholder="Ваше имя">'
            '<input type="tel" name="phone"><label><input type="checkbox" name="agree" '
            "required> Даю согласие на обработку персональных данных и на получение "
            "рекламной рассылки</label><button>Отправить</button></form>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-cookie-footer-link",
        "Google Analytics, а про cookies только ссылка в подвале на документ",
        {"SUV-PD-005": "warn"},
        html=page(
            FORM_OK + GA + '<p><a href="/cookies">Политика использования файлов cookie</a> '
            '<a href="/terms">Пользовательское соглашение</a></p>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-http-no-forms",
        "сайт-визитка без HTTPS и без форм: данных из форм нет, но соединение открытое",
        {"SUV-PD-008": "warn"},
        html=page("<p>Звоните: +7 495 000-00-00</p>"),
        files=site_files(),
        http=True,
    ),
    Case(
        "lab-https-timeout",
        "по HTTPS сайт не отвечает (блокировка по стране), по HTTP открывается",
        {"SUV-PD-008": "unknown"},
        html=page("<p>Звоните: +7 495 000-00-00</p>"),
        files=site_files(),
        http=True,
        https_error=httpx.ConnectTimeout,
    ),
    Case(
        "lab-https-refused",
        "порт HTTPS закрыт, сайт работает только по HTTP",
        {"SUV-PD-008": "warn"},
        html=page("<p>Звоните: +7 495 000-00-00</p>"),
        files=site_files(),
        http=True,
        https_error=httpx.ConnectError,
    ),
    Case(
        "lab-spf-too-many",
        "SPF требует 11 DNS-запросов при лимите 10 (RFC 7208, 4.6.4)",
        {"SUV-MAIL-002": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-too-many.ru", "TXT"): [
                "v=spf1 " + " ".join(f"include:s{i}.lab.example" for i in range(11)) + " -all"
            ],
            **{(f"s{i}.lab.example", "TXT"): ["v=spf1 ip4:192.0.2.1 -all"] for i in range(11)},
        },
    ),
    Case(
        "lab-dmarc-sp-none",
        "DMARC p=reject, но sp=none: письма от поддоменов подделать можно",
        {"SUV-MAIL-001": "warn", "SUV-MAIL-003": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_dmarc.lab-dmarc-sp-none.ru", "TXT"): ["v=DMARC1; p=reject; sp=none"]},
    ),
    Case(
        "lab-no-mail",
        "null MX и отсутствие SPF не подтверждают отсутствие отправителей",
        {"SUV-MAIL-002": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-no-mail.ru", "MX"): ["0 ."], ("lab-no-mail.ru", "TXT"): []},
        mta_sts=None,
    ),
    Case(
        "lab-mta-sts-testing",
        "MTA-STS в режиме testing: шифрование не обязательно",
        {"SUV-MAIL-005": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        mta_sts="version: STSv1\nmode: testing\nmx: mx.yandex.net\nmax_age: 86400\n",
    ),
    Case(
        "lab-mta-sts-absent",
        "MTA-STS не настроен, как у большинства доменов: заметка, а не предупреждение",
        {"SUV-MAIL-005": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_mta-sts.lab-mta-sts-absent.ru", "TXT"): []},
        mta_sts=None,
    ),
    Case(
        "lab-mta-sts-file-missing",
        "TXT _mta-sts есть, а файла политики нет (404): MTA-STS настроен с ошибкой",
        {"SUV-MAIL-005": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        mta_sts=None,
    ),
    # --- found by the fresh-eyes review --------------------------------------------
    Case(
        "lab-spf-shared-include",
        "два include ведут к одной большой записи: она вычисляется дважды, 14 запросов",
        {"SUV-MAIL-002": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-shared-include.ru", "TXT"): [
                "v=spf1 include:a.lab.example include:b.lab.example -all"
            ],
            ("a.lab.example", "TXT"): ["v=spf1 include:big.lab.example -all"],
            ("b.lab.example", "TXT"): ["v=spf1 include:big.lab.example -all"],
            ("big.lab.example", "TXT"): [
                "v=spf1 " + " ".join(f"a:m{i}.lab.example" for i in range(5)) + " -all"
            ],
        },
    ),
    Case(
        "lab-spf-void",
        "в SPF три имени a: без адресов: больше двух пустых ответов — permerror (4.6.4)",
        {"SUV-MAIL-002": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-void.ru", "TXT"): [
                "v=spf1 a:old1.lab.example a:old2.lab.example a:old3.lab.example "
                "include:_spf.yandex.net -all"
            ]
        },
    ),
    Case(
        "lab-spf-redirect-chain",
        "redirect ведёт на redirect, в конце -all: запись в порядке",
        {"SUV-MAIL-002": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-spf-redirect-chain.ru", "TXT"): ["v=spf1 redirect=_spf.lab.example"],
            ("_spf.lab.example", "TXT"): ["v=spf1 redirect=_spf2.lab.example"],
            ("_spf2.lab.example", "TXT"): ["v=spf1 include:_spf.yandex.net -all"],
        },
    ),
    Case(
        "lab-dmarc-pct-zero",
        "DMARC p=quarantine; pct=0: политика не применяется ни к одному письму",
        {"SUV-MAIL-001": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_dmarc.lab-dmarc-pct-zero.ru", "TXT"): ["v=DMARC1; p=quarantine; pct=0"]},
    ),
    Case(
        "lab-mta-sts-incomplete",
        "файл MTA-STS без version и max_age: отправители его игнорируют",
        {"SUV-MAIL-005": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        mta_sts="mode: enforce\nmx: mx.yandex.net\n",
    ),
    Case(
        "lab-dmarc-rua-outside",
        "отчёты DMARC на чужой домен без его TXT-записи _report._dmarc (RFC 7489, 7.1)",
        {"SUV-MAIL-001": "ok", "SUV-MAIL-003": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("_dmarc.lab-dmarc-rua-outside.ru", "TXT"): [
                "v=DMARC1; p=reject; rua=mailto:dmarc@reports.example"
            ]
        },
    ),
    Case(
        "lab-dmarc-rua-outside-ok",
        "отчёты DMARC на чужой домен, который их принимает: запись в порядке",
        {"SUV-MAIL-003": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("_dmarc.lab-dmarc-rua-outside-ok.ru", "TXT"): [
                "v=DMARC1; p=reject; rua=mailto:dmarc@reports.example"
            ],
            ("lab-dmarc-rua-outside-ok.ru._report._dmarc.reports.example", "TXT"): ["v=DMARC1"],
        },
    ),
    Case(
        "lab-dmarc-rua-no-policy",
        "DMARC без p=, но с rua=: по RFC 7489 (6.6.3) это p=none, а не сломанная запись",
        {"SUV-MAIL-001": "fail", "SUV-MAIL-003": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("_dmarc.lab-dmarc-rua-no-policy.ru", "TXT"): [
                "v=DMARC1; rua=mailto:dmarc@lab-dmarc-rua-no-policy.ru"
            ]
        },
    ),
    Case(
        "lab-dmarc-bad-sp",
        "DMARC p=reject с неверным sp= и без rua=: запись не применяется (RFC 7489, 6.6.3)",
        {"SUV-MAIL-001": "fail", "SUV-MAIL-003": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_dmarc.lab-dmarc-bad-sp.ru", "TXT"): ["v=DMARC1; p=reject; sp=all"]},
    ),
    # --- DKIM without a known selector (RFC 2308: an empty non-terminal is NOERROR) ---
    Case(
        "lab-dkim-odd-selector",
        "ключ DKIM под редким селектором: узел _domainkey есть, DKIM, вероятно, настроен",
        {"SUV-MAIL-004": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-odd-selector.ru", "TXT"): [],
            ("k2026q4._domainkey.lab-dkim-odd-selector.ru", "TXT"): [DKIM_2048],
        },
    ),
    # --- DKIM key strength (RFC 8301, sections 3.1 and 3.2; RFC 8463) ----------------
    Case(
        "lab-dkim-testing",
        "единственный ключ DKIM в тестовом режиме (t=y): по RFC 6376 (3.6.1) получатель "
        "не должен отличать такие письма от неподписанных",
        {"SUV-MAIL-004": "warn", "SUV-MAIL-006": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-testing.ru", "TXT"): [
                f"v=DKIM1; t=y; k=rsa; p={dkim_key(2048)}"
            ]
        },
    ),
    Case(
        "lab-dkim-1024",
        "ключ DKIM RSA 1024 бита: допустимо, но RFC 8301 советует не меньше 2048",
        {"SUV-MAIL-004": "ok", "SUV-MAIL-006": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("mail._domainkey.lab-dkim-1024.ru", "TXT"): [f"v=DKIM1; k=rsa; p={dkim_key(1024)}"]},
    ),
    Case(
        "lab-dkim-512",
        "ключ DKIM RSA 512 бит: получатели обязаны не принимать такие подписи, ключ "
        "раскладывается за часы",
        {"SUV-MAIL-006": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-512.ru", "TXT"): [f"v=DKIM1; k=rsa; p={dkim_key(512)}"],
            ("selector1._domainkey.lab-dkim-512.ru", "TXT"): [DKIM_2048],
        },
    ),
    Case(
        "lab-dkim-sha1",
        "ключ DKIM только для SHA-1 (h=sha1): подписи rsa-sha1 недействительны",
        {"SUV-MAIL-006": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-sha1.ru", "TXT"): [
                f"v=DKIM1; h=sha1; k=rsa; p={dkim_key(2048)}"
            ]
        },
    ),
    Case(
        "lab-dkim-pkcs1",
        "ключ DKIM 2048 бит в виде RSAPublicKey без обёртки: проверяющие его принимают",
        {"SUV-MAIL-006": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-pkcs1.ru", "TXT"): [
                f"v=DKIM1; k=rsa; p={dkim_key(2048, spki=False)}"
            ]
        },
    ),
    Case(
        "lab-dkim-ed25519",
        "ключ DKIM Ed25519 (RFC 8463): 256 бит этого алгоритма надёжнее RSA 2048",
        {"SUV-MAIL-006": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-ed25519.ru", "TXT"): [
                "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
            ]
        },
    ),
    Case(
        "lab-dkim-garbled",
        "в p= не ключ, а мусор: длину не узнать",
        {"SUV-MAIL-004": "ok", "SUV-MAIL-006": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("mail._domainkey.lab-dkim-garbled.ru", "TXT"): ["v=DKIM1; k=rsa; p=QUJD"]},
    ),
    Case(
        "lab-dkim-none",
        "под _domainkey ничего нет: про DKIM ничего сказать нельзя",
        {"SUV-MAIL-004": "unknown", "SUV-MAIL-006": "нет проверки"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("mail._domainkey.lab-dkim-none.ru", "TXT"): []},
    ),
    Case(
        "lab-dkim-wildcard",
        "в зоне *-запись: на любое имя NOERROR, узел _domainkey ничего не доказывает",
        {"SUV-MAIL-004": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("mail._domainkey.lab-dkim-wildcard.ru", "TXT"): [],
            ("*.lab-dkim-wildcard.ru", "TXT"): ["v=spf1 -all"],
        },
    ),
    # --- CAA (RFC 8659) --------------------------------------------------------------
    Case(
        "lab-caa-none",
        "CAA нет: выпускать сертификаты может любой центр, но это не нарушение стандарта",
        {"SUV-WEB-012": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-caa-none.ru", "CAA"): []},
    ),
    Case(
        "lab-caa-critical",
        "CAA с неизвестным тегом и флагом critical: центры обязаны отказать в выпуске",
        {"SUV-WEB-012": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-caa-critical.ru", "CAA"): ['0 issue "letsencrypt.org"', '128 tbs "x"']},
    ),
    Case(
        "lab-caa-forbid",
        'CAA issue ";" без разрешённых центров, а сайт работает по HTTPS: сертификат не продлить',
        {"SUV-WEB-012": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-caa-forbid.ru", "CAA"): ['0 issue ";"']},
    ),
    Case(
        "lab-caa-trailing-dot",
        'CAA issue "letsencrypt.org." с точкой на конце: не по грамматике RFC 8659 (4.2), '
        "центр обязан читать это как запрет, а сайт работает по HTTPS",
        {"SUV-WEB-012": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-caa-trailing-dot.ru", "CAA"): ['0 issue "letsencrypt.org."']},
    ),
    Case(
        "lab-caa-one-malformed",
        "одна запись CAA по грамматике, другая с адресом https://: разрешения складываются, "
        "сертификат выпустит первый центр",
        {"SUV-WEB-012": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-caa-one-malformed.ru", "CAA"): [
                '0 issue "letsencrypt.org"',
                '0 issue "https://globalsign.com"',
            ]
        },
    ),
    Case(
        "lab-caa-silent",
        "DNS не ответил на запрос CAA: проверить нельзя",
        {"SUV-WEB-012": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-caa-silent.ru", "CAA"): NO_ANSWER},
    ),
    # --- DNSSEC (RFC 4035, section 5; RFC 9904, RFC 9905) ---------------------------------------
    Case(
        "lab-dnssec-unsigned",
        "зона не подписана: подмену ответов DNS не заметят, но это не ошибка настройки",
        {"SUV-WEB-013": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-dnssec-unsigned.ru", "DS"): [], ("lab-dnssec-unsigned.ru", "DNSKEY"): []},
    ),
    Case(
        "lab-dnssec-no-dnskey",
        "DS у регистратора есть, а ключей в зоне нет: проверяющие резолверы не откроют сайт",
        {"SUV-WEB-013": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-dnssec-no-dnskey.ru", "DNSKEY"): []},
    ),
    Case(
        "lab-dnssec-mismatch",
        "DS у регистратора не подходит ни к одному ключу зоны (ключ сменили, DS забыли)",
        {"SUV-WEB-013": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-dnssec-mismatch.ru", "DS"): [ds_for("lab-dnssec-mismatch.ru", dnskey(99))]},
    ),
    Case(
        "lab-dnssec-sha1",
        "зона подписана RSASHA1 (алгоритм 5): по RFC 9905 подписывать им запрещено",
        {"SUV-WEB-013": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-dnssec-sha1.ru", "DNSKEY"): [dnskey(algorithm=5)],
            ("lab-dnssec-sha1.ru", "DS"): [ds_for("lab-dnssec-sha1.ru", dnskey(algorithm=5))],
        },
    ),
    Case(
        "lab-dnssec-island",
        "ключи в зоне есть, DS у регистратора нет: подпись никто не проверяет",
        {"SUV-WEB-013": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-dnssec-island.ru", "DS"): []},
    ),
    Case(
        "lab-dnssec-silent",
        "DNS не ответил на запрос DS: проверить нельзя",
        {"SUV-WEB-013": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("lab-dnssec-silent.ru", "DS"): NO_ANSWER},
    ),
    # --- the cookie banner in a browser: counters before any action, after "reject" ---
    Case(
        "lab-consent-before",
        "Метрика получила данные сразу при загрузке; после «Отклонить» молчит",
        {"SUV-PD-013": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        consent=ConsentProbe(
            "https://lab-consent-before.ru/",
            before=[METRIKA_JS, METRIKA_HIT],
            button="Отклонить",
            after=[METRIKA_JS],
        ),
    ),
    Case(
        "lab-consent-ignored",
        "после «Отклонить» и повторного открытия Метрика снова получает данные",
        {"SUV-PD-013": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        consent=ConsentProbe(
            "https://lab-consent-ignored.ru/",
            before=[METRIKA_JS, METRIKA_HIT],
            button="Только необходимые",
            after=[METRIKA_JS, METRIKA_HIT],
        ),
    ),
    Case(
        "lab-consent-waits",
        "счётчик загружен, но данных не шлёт до согласия; после отказа тоже",
        {"SUV-PD-013": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        consent=ConsentProbe(
            "https://lab-consent-waits.ru/",
            before=[METRIKA_JS, Request("https://lab-consent-waits.ru/app.js", "script", 90)],
            button="Отклонить все",
            after=[METRIKA_JS],
        ),
    ),
    Case(
        "lab-consent-no-button",
        "данные уходят при загрузке, а кнопки отказа нет: работает ли отказ, не проверить",
        {"SUV-PD-013": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        consent=ConsentProbe("https://lab-consent-no-button.ru/", before=[METRIKA_JS, METRIKA_HIT]),
    ),
    Case(
        "lab-consent-google-ping",
        "после отказа Google шлёт запросы без cookies (Consent Mode, gcs=G100): так задумано",
        {"SUV-PD-013": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        consent=ConsentProbe(
            "https://lab-consent-google-ping.ru/",
            before=[GTAG_JS],
            button="Reject all",
            after=[
                GTAG_JS,
                Request(
                    "https://region1.google-analytics.com/g/collect?v=2&tid=G-1&gcs=G100",
                    "ping",
                    800,
                ),
            ],
        ),
    ),
    Case(
        "lab-consent-browser-failed",
        "браузер не открыл страницу второй раз: проверка не выполнена",
        {"SUV-PD-013": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        consent=ConsentProbe(
            "https://lab-consent-browser-failed.ru/",
            problem="браузер не открыл https://lab-consent-browser-failed.ru/ (Timeout)",
        ),
    ),
    # --- dangling A records on cloud addresses (warning only) -------------------------
    Case(
        "lab-cloud-silent",
        "old. указывает на адрес AWS, а там никто не отвечает: адрес мог уйти другому",
        {"SUV-SUB-003": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["old"],
        dns={("old.lab-cloud-silent.ru", "A"): ["3.5.140.7"]},
    ),
    Case(
        "lab-cloud-alive",
        "app. на адресе Google Cloud отвечает: подозревать нечего",
        {"SUV-SUB-003": "ok"},
        html=page(FORM_OK),
        files=site_files({"https://app.lab-cloud-alive.ru/": page("<p>Кабинет</p>")}),
        subdomains=["app"],
        dns={("app.lab-cloud-alive.ru", "A"): ["34.1.2.3"]},
    ),
    Case(
        "lab-cloud-elsewhere",
        "vpn. молчит, но адрес не облачный (свой сервер): адрес не раздаётся другим",
        {"SUV-SUB-003": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["vpn"],
        dns={("vpn.lab-cloud-elsewhere.ru", "A"): ["198.51.100.20"]},
    ),
    Case(
        "lab-cloud-cdn",
        "cdn. на адресе CloudFront молчит: это общий фронт AWS, а не адрес клиента",
        {"SUV-SUB-003": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["cdn"],
        dns={("cdn.lab-cloud-cdn.ru", "A"): ["13.32.1.1"]},
    ),
    Case(
        "lab-cloud-lists-down",
        "списки адресов облаков не скачались: про old. ничего сказать нельзя",
        {"SUV-SUB-003": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["old"],
        clouds_down=True,
        dns={("old.lab-cloud-lists-down.ru", "A"): ["3.5.140.7"]},
    ),
    # --- HTTP to HTTPS, Referrer-Policy, base-uri (OWASP, W3C Referrer Policy) --------
    Case(
        "lab-http-no-redirect",
        "по http:// сайт отдаёт ту же страницу без перенаправления на HTTPS",
        {"SUV-WEB-014": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        plain_http="page",
    ),
    Case(
        "lab-http-closed",
        "порт 80 закрыт: открытого текста сайт не отдаёт вовсе",
        {"SUV-WEB-014": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        plain_http="closed",
    ),
    Case(
        "lab-permissions-missing",
        "нет Permissions-Policy: встроенные чужие фреймы могут просить камеру и геолокацию",
        {"SUV-WEB-017": "warn"},
        html=page(FORM_OK),
        headers={k: v for k, v in GOOD_HEADERS.items() if k != "permissions-policy"},
        files=site_files(),
    ),
    Case(
        "lab-permissions-feature-syntax",
        "Permissions-Policy в синтаксисе старого Feature-Policy (camera 'none'): браузер "
        "отбрасывает такой заголовок целиком",
        {"SUV-WEB-017": "warn"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "permissions-policy": "camera 'none'; microphone 'none'"},
        files=site_files(),
    ),
    Case(
        "lab-permissions-self",
        "Permissions-Policy: geolocation=(self) — свои страницы могут, чужие фреймы нет",
        {"SUV-WEB-017": "ok"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "permissions-policy": 'geolocation=(self "https://maps.ru")'},
        files=site_files(),
    ),
    Case(
        "lab-referrer-unsafe",
        "Referrer-Policy: unsafe-url — полный адрес страницы с параметрами уходит всем сайтам",
        {"SUV-WEB-015": "warn"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "referrer-policy": "unsafe-url"},
        files=site_files(),
    ),
    Case(
        "lab-referrer-downgrade",
        "Referrer-Policy: no-referrer-when-downgrade — полный адрес уходит сторонним сайтам",
        {"SUV-WEB-015": "warn"},
        html=page(FORM_OK),
        headers={**GOOD_HEADERS, "referrer-policy": "no-referrer-when-downgrade"},
        files=site_files(),
    ),
    Case(
        "lab-referrer-meta",
        "заголовка нет, но <meta name=referrer content=strict-origin-when-cross-origin>",
        {"SUV-WEB-015": "ok"},
        html=page(FORM_OK).replace(
            "<title>", '<meta name="referrer" content="strict-origin-when-cross-origin"><title>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-csp-nonce-no-base-uri",
        "CSP на nonce без base-uri: внедрённый <base> подменит адреса скриптов",
        {"SUV-WEB-004": "warn"},
        html=page(FORM_OK),
        headers={
            **GOOD_HEADERS,
            "content-security-policy": "script-src 'nonce-r4nd0m' 'strict-dynamic'; "
            "object-src 'none'",
        },
        files=site_files(),
    ),
    # --- dangling NS (Can I take over XYZ?, "NS delegation") ---------------------------
    Case(
        "lab-ns-dangling",
        "поддомен old. делегирован на NS-серверы в домене, который никто не продлил",
        {"SUV-SUB-004": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["old"],
        dns={("old.lab-ns-dangling.ru", "NS"): ["ns1.expired-dns-host.com."]},
        missing=frozenset({"expired-dns-host.com"}),
    ),
    Case(
        "lab-ns-fine",
        "поддомен делегирован на живые NS-серверы",
        {"SUV-SUB-004": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["dev"],
        dns={("dev.lab-ns-fine.ru", "NS"): ["ns1.selectel.org."]},
    ),
    Case(
        "lab-ns-internal",
        "поддомены делегированы на внутренний DNS (.local) и на IP-адрес вместо имени: "
        "такие имена никто не может зарегистрировать, захватывать нечего",
        {"SUV-SUB-004": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["corp", "ivc"],
        dns={
            ("corp.lab-ns-internal.ru", "NS"): ["ns2.inno.local."],
            ("ivc.lab-ns-internal.ru", "NS"): ["81.19.128.2."],
        },
        missing=frozenset({"inno.local", "128.2"}),
    ),
    # --- own site mode: exposed service files (OWASP WSTG-CONF-04, -05) ------------
    Case(
        "lab-own-git",
        "свой сайт: открыта папка .git — по ней скачивается весь исходный код",
        {"SUV-OWN-001": "fail"},
        html=page(FORM_OK),
        files=site_files({"/.git/HEAD": "ref: refs/heads/main\n"}),
        own_site=True,
    ),
    Case(
        "lab-own-env",
        "свой сайт: открыт файл .env с паролем базы данных",
        {"SUV-OWN-001": "fail"},
        html=page(FORM_OK),
        files=site_files({"/.env": "APP_ENV=production\nDB_PASSWORD=s3cret\n"}),
        own_site=True,
    ),
    Case(
        "lab-own-soft404",
        "свой сайт: на любой адрес, и на /.git/HEAD, отдаётся страница «не найдено» с кодом 200",
        {"SUV-OWN-001": "ok"},
        html=page(FORM_OK),
        files=site_files(
            {
                "/.git/HEAD": page("<p>Страница не найдена</p>"),
                "/.env": page("<p>Страница не найдена</p>"),
            }
        ),
        own_site=True,
    ),
    Case(
        "lab-own-clean",
        "свой сайт: служебных файлов снаружи не видно",
        {"SUV-OWN-001": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        own_site=True,
    ),
    Case(
        "lab-own-www-env",
        "свой сайт: www после редиректа не входит в подтверждённую область",
        {"SUV-OWN-001": "unknown"},
        html=page(FORM_OK),
        files=site_files(
            {"https://www.lab-own-www-env.ru/.env": "APP_ENV=production\nDB_PASSWORD=s3cret\n"}
        ),
        own_site=True,
        www_redirect=True,
    ),
    Case(
        "lab-own-www-clean",
        "свой сайт: www с неизвестным результатом не даёт положительную проверку",
        {"SUV-OWN-001": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        own_site=True,
        www_redirect=True,
    ),
    # --- subdomain takeover: a free domain, a deleted app, a deleted load balancer -----
    Case(
        "lab-takeover-expired",
        "promo. указывает через CNAME на домен, который никто не продлил: его можно купить",
        {"SUV-SUB-002": "fail"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["promo"],
        dns={("promo.lab-takeover-expired.ru", "CNAME"): ["shop.expired-shop.com."]},
        missing=frozenset({"expired-shop.com"}),
    ),
    Case(
        "lab-takeover-app",
        "old. указывает на удалённое приложение Azure: имя можно занять заново, но это не "
        "свободный домен",
        {"SUV-SUB-002": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["old"],
        dns={("old.lab-takeover-app.ru", "CNAME"): ["oldshop.azurewebsites.net."]},
        missing=frozenset({"oldshop.azurewebsites.net"}),
    ),
    Case(
        "lab-takeover-balancer",
        "lb. указывает на удалённый балансировщик AWS: его имя со случайными цифрами "
        "никто не займёт, и это не домен на продажу",
        {"SUV-SUB-002": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        subdomains=["lb"],
        dns={
            ("lb.lab-takeover-balancer.ru", "CNAME"): [
                "my-lb-1234567890.eu-west-1.elb.amazonaws.com."
            ]
        },
        missing=frozenset({"my-lb-1234567890.eu-west-1.elb.amazonaws.com"}),
    ),
    # --- a record that times out: only the checks resting on it are unknown -----------
    Case(
        "lab-mta-sts-silent",
        "DNS не ответил на _mta-sts: MTA-STS не проверить, SPF, DMARC и DKIM — можно",
        {
            "SUV-MAIL-001": "ok",
            "SUV-MAIL-002": "ok",
            "SUV-MAIL-003": "ok",
            "SUV-MAIL-004": "ok",
            "SUV-MAIL-005": "unknown",
        },
        html=page(FORM_OK),
        files=site_files(),
        dns={("_mta-sts.lab-mta-sts-silent.ru", "TXT"): NO_ANSWER},
    ),
    Case(
        "lab-spf-include-hiccup",
        "DNS не ответил на include SPF с первого раза, со второго ответил: SPF в порядке",
        {"SUV-MAIL-001": "ok", "SUV-MAIL-002": "ok"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("_spf.yandex.net", "TXT"): SilentOnce(
                ["v=spf1 ip4:77.88.0.0/18 ip4:5.45.198.0/23 ~all"]
            )
        },
    ),
    Case(
        "lab-spf-include-silent",
        "DNS не ответил на include SPF и при повторе: проверить цепочку не удалось",
        {"SUV-MAIL-002": "warn"},
        html=page(FORM_OK),
        files=site_files(),
        dns={("_spf.yandex.net", "TXT"): NO_ANSWER},
    ),
    # --- recommendation technologies (149-ФЗ, ст. 10.2-2) -----------------------------
    Case(
        "lab-recs-no-rules",
        "блок «Рекомендуем для вас», правил рекомендательных технологий нет",
        {"SUV-LAW-002": "warn"},
        html=page(FORM_OK + "<section><h2>Рекомендуем для вас</h2><p>Товар 1</p></section>"),
        files=site_files(),
    ),
    Case(
        "lab-recs-rules",
        "персональные рекомендации и ссылка на правила их применения в подвале",
        {"SUV-LAW-002": "unknown"},
        html=page(
            FORM_OK
            + "<section><h2>Вам может понравиться</h2></section>"
            + '<a href="/recommendations">Правила применения рекомендательных технологий</a>'
        ),
        files=site_files({"/recommendations": page("<p>Правила применения…</p>")}),
    ),
    Case(
        "lab-recs-popular",
        "«Популярные товары» одинаковы для всех: это не рекомендательная технология",
        {"SUV-LAW-002": "нет проверки"},
        html=page(FORM_OK + "<section><h2>Популярные товары</h2></section>"),
        files=site_files(),
    ),
    # --- advertising labels (38-ФЗ, ст. 18.1): only the facts, no "violation" -------
    Case(
        "lab-ad-erid",
        "баннер партнёра с пометкой «Реклама» и erid в ссылке: маркировка видна, но вся ли "
        "реклама промаркирована, снаружи не проверить — «не ясно», а не «в порядке»",
        {"SUV-LAW-003": "unknown"},
        html=page(
            FORM_OK + '<a href="https://partner.example/?erid=2SDnjcVm4Kd">Реклама. ООО «Партнёр»'
            "</a>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-ad-erid-unmarked",
        "баннер с токеном в data-erid, а слова «реклама» на странице нет: пометка может быть "
        "на картинке, поэтому только «не ясно» с советом посмотреть глазами",
        {"SUV-LAW-003": "unknown"},
        html=page(FORM_OK + '<div class="banner" data-erid="Kra23f4Xy"><img src="b.png"></div>'),
        files=site_files(),
    ),
    # --- Instagram and Facebook links without the Meta note (a warning only) --------
    Case(
        "lab-meta-noted",
        "ссылка на Instagram в подвале и пометка: «Meta признана экстремистской "
        "организацией и запрещена в РФ»",
        {"SUV-LAW-004": "ok"},
        html=page(
            FORM_OK + '<p><a href="https://www.instagram.com/lab/">Мы в Instagram</a>*</p>'
            "<p><small>* Instagram принадлежит компании Meta, признанной экстремистской "
            "организацией и запрещённой на территории РФ.</small></p>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-meta-no-note",
        "ссылки на Instagram и Facebook без пометки о запрете Meta",
        {"SUV-LAW-004": "warn"},
        html=page(
            FORM_OK + '<p><a href="https://instagram.com/lab">Instagram</a> '
            '<a href="https://www.facebook.com/lab">Facebook</a></p>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-meta-commented",
        "ссылку на Instagram закомментировали в коде, а не удалили: посетитель её не видит",
        {"SUV-LAW-004": "нет проверки"},
        html=page(
            FORM_OK + '<!-- <a href="https://www.instagram.com/lab/">Мы в Instagram</a> -->'
            '<p><a href="https://vk.com/lab">Мы ВКонтакте</a></p>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-meta-none",
        "ссылок на Instagram и Facebook нет: проверки нет",
        {"SUV-LAW-004": "нет проверки"},
        html=page(FORM_OK + '<p><a href="https://vk.com/lab">Мы ВКонтакте</a></p>'),
        files=site_files(),
    ),
    Case(
        "lab-ad-none",
        "рекламы и маркировки не видно: про 38-ФЗ сказать нечего, проверки нет",
        {"SUV-LAW-003": "нет проверки"},
        html=page(FORM_OK),
        files=site_files(),
    ),
    # --- pages that used to fool a check (the review of 2026-11-11) -------------------
    Case(
        "lab-cookie-doc-only",
        "Метрика; баннера нет, есть только ссылка на документ о cookie и document.cookie в коде",
        {"SUV-PD-005": "warn"},
        html=page(
            FORM_OK + '<script src="https://mc.yandex.ru/metrika/tag.js"></script>'
            "<script>function uid(){return document.cookie.match(/uid=(\\w+)/)}</script>"
            "<p>Мы используем только проверенные материалы.</p>"
            '<p><a href="/cookie-policy">Политика использования файлов cookie</a></p>'
        ),
        files=site_files({"/cookie-policy": page("<p>Какие файлы cookie ставит сайт.</p>")}),
    ),
    Case(
        "lab-banner-in-script",
        "Метрика; текст баннера о cookies есть в скрипте, его показ не наблюдался",
        {"SUV-PD-005": "unknown"},
        html=page(
            FORM_OK + '<script src="https://mc.yandex.ru/metrika/tag.js"></script>'
            "<script>showBar('Мы используем файлы cookie. Оставаясь на сайте, вы "
            "соглашаетесь с этим.');</script>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-fbq-leftover",
        "пикселя Meta нет, в коде остался вызов события fbq('track'): передачи за рубеж нет",
        {"SUV-PD-006": "ok"},
        html=page(
            FORM_OK + "<script>function lead(){if(window.fbq){fbq('track','Lead');}}</script>"
        ),
        files=site_files(),
    ),
    Case(
        "lab-json-mention",
        "Google Analytics и YouTube только упомянуты в JSON-данных страницы (JSON-LD, текст "
        "статьи): передачи за рубеж нет",
        {"SUV-PD-006": "ok"},
        html=page(
            FORM_OK + '<script type="application/ld+json">{"@type":"Organization","sameAs":'
            '["https://www.youtube.com/embed/lab12345"]}</script>'
            '<script id="__NEXT_DATA__" type="application/json">{"text":"Как поставить '
            'https://www.googletagmanager.com/gtm.js на сайт"}</script>'
        ),
        files=site_files(),
    ),
    Case(
        "lab-policy-shell",
        "страница политики отдаёт оболочку сайта, текст рисует скрипт: сверять с сайтом нечего",
        {"SUV-PD-001": "unknown", "SUV-PD-002": "unknown", "SUV-PD-011": "unknown"},
        html=page(FORM_OK + '<script src="https://mc.yandex.ru/metrika/tag.js"></script>'),
        files=site_files({"/privacy": page('<div id="app"></div><script src="/app.js"></script>')}),
    ),
    Case(
        "lab-tls-intercepted",
        "HTTPS вскрывает антивирус на компьютере проверяющего: сертификат не сайта",
        {"SUV-WEB-008": "unknown"},
        html=page(FORM_OK),
        tls=TlsInfo(
            "x",
            "TLSv1.2",
            NOW + timedelta(days=300),
            {"TLS 1.0": True, "TLS 1.1": True},
            "self-signed certificate in certificate chain",
            "CN=Kaspersky Anti-Virus Personal Root Certificate",
            intercepted="Kaspersky Anti-Virus Personal Root Certificate",
        ),
        files=site_files(),
    ),
    Case(
        "lab-dnssec-gost",
        "DS с хэшем ГОСТ (тип 3), который проверка не считает: не «цепочка разорвана»",
        {"SUV-WEB-013": "unknown"},
        html=page(FORM_OK),
        files=site_files(),
        dns={
            ("lab-dnssec-gost.ru", "DS"): ["12345 23 3 " + "ab" * 32],
            ("lab-dnssec-gost.ru", "DNSKEY"): [dnskey(algorithm=23)],
        },
    ),
]

# Expected and actual differ here for a stated reason; the table counts them as misses.
KNOWN: dict[tuple[str, str], str] = {}


# --- Runner ---------------------------------------------------------------------------


class FakeResolver:
    kind = "lab"

    def __init__(
        self, records: dict[tuple[str, str], list[str]], missing: frozenset[str] = frozenset()
    ) -> None:
        self.records = records
        self.missing = missing
        self.asked: set[tuple[str, str]] = set()

    async def resolve(self, name: str, rtype: str) -> list[str]:
        records = self.records.get((name, rtype), [])
        once = isinstance(records, SilentOnce) and (name, rtype) not in self.asked
        self.asked.add((name, rtype))
        if records is NO_ANSWER or once:
            raise DnsLookupError(f"DNS не ответил вовремя на запрос {rtype} {name}")
        return list(records)

    async def exists(self, domain: str) -> bool:
        return domain not in self.missing

    async def node_exists(self, name: str) -> bool | None:
        # A name exists when it, or a name under it, holds records (RFC 2308), or a
        # wildcard covers it.
        names = {n for (n, _), v in self.records.items() if v}
        if "*." + name.partition(".")[2] in names:
            return True
        return any(n == name or n.endswith("." + name) for n in names)


DOTFILES = ("/.git/HEAD", "/.git/config", "/.env", "/.env.production")


def _transport(case: Case) -> httpx.MockTransport:
    base = f"{'http' if case.http else 'https'}://{case.host}"
    bodies = {(k if "://" in k else base + k): v for k, v in case.files.items()}
    if case.mta_sts is not None:
        bodies[f"https://mta-sts.{case.host}/.well-known/mta-sts.txt"] = case.mta_sts

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url).split("#")[0]
        if url in CLOUD_LISTS:
            if case.clouds_down:
                return httpx.Response(503, text="")
            return httpx.Response(200, text=CLOUD_LISTS[url])
        if request.url.host == "crt.sh":
            return httpx.Response(
                200, json=[{"name_value": f"{n}.{case.host}"} for n in case.subdomains or []]
            )
        if case.www_redirect and request.url.host == case.host and request.url.path in DOTFILES:
            return httpx.Response(
                301, headers={"location": f"https://www.{case.host}{request.url.path}"}
            )
        if case.www_redirect and request.url.host == f"www.{case.host}" and url not in bodies:
            return httpx.Response(404, text="нет такой страницы")
        if request.url.host.endswith("." + case.host) and url not in bodies:
            raise httpx.ConnectError("lab: nothing listens", request=request)
        if not case.http and url in (f"http://{case.host}/", f"http://{case.host}"):
            if case.plain_http == "closed":
                raise httpx.ConnectError("lab: port 80 closed", request=request)
            if case.plain_http == "redirect":
                return httpx.Response(301, headers={"location": f"https://{case.host}/"})
            return httpx.Response(200, headers=case.headers, text=case.html)
        if request.url.host == "rdap.org":
            name = url.rsplit("/", 1)[-1]
            return httpx.Response(404 if name in case.missing else 200, json={})
        if case.https_error and url == f"https://{case.host}/":
            raise case.https_error("lab", request=request)
        if url in (base, base + "/"):
            return httpx.Response(200, headers=case.headers, text=case.html)
        body = bodies.get(url)
        if body is None:
            return httpx.Response(404, text="нет такой страницы")
        kind = {".js": "text/javascript", ".mjs": "text/javascript", ".txt": "text/plain"}.get(
            Path(request.url.path).suffix.lower(), "text/html; charset=utf-8"
        )
        return httpx.Response(200, headers={"content-type": kind}, text=body)

    return httpx.MockTransport(handler)


async def run_case(case: Case) -> dict[str, Check]:
    """A case with a cache of its own: nothing downloaded before (a database, a list)
    changes the answer, and the user's cache is left alone."""
    with tempfile.TemporaryDirectory() as cache:
        saved = os.environ.get("SUVEREN_CACHE")
        os.environ["SUVEREN_CACHE"] = cache
        try:
            return await _run_case(case)
        finally:
            if saved is None:
                os.environ.pop("SUVEREN_CACHE", None)
            else:
                os.environ["SUVEREN_CACHE"] = saved


async def _run_case(case: Case) -> dict[str, Check]:
    host = case.host
    final_url = f"{'http' if case.http else 'https'}://{host}/"
    facts = Facts(
        host,
        host,
        # hosting ("", ""): the network's owner is unknown, as when Team Cymru is silent.
        web=[
            NetInfo(
                "192.0.2.10",
                64500 if case.hosting[0] else None,
                case.hosting[0] or None,
                case.hosting[1] or None,
                case.located,
            )
        ]
        + (
            [NetInfo(case.hosting6[0], 64501, case.hosting6[1], case.hosting6[2])]
            if case.hosting6
            else []
        ),
        final_url=final_url,
        page_status=200,
        html=case.html,
        headers={k.lower(): v for k, v in case.headers.items()},
        set_cookies=list(case.cookies),
        geo_origin="DB-IP, https://db-ip.com, база от 01.11.2026" if case.located else "",
    )
    facts.loaded_urls = [u for u, chain in case.loaded if not foreign_frame(chain, final_url)]
    records = {**good_dns(host), **(case.dns or {})}
    tls = case.tls or good_tls(host)

    async def probe(_host: str, _timeout: float) -> TlsInfo:
        return tls

    saved = websec.probe_tls
    websec.probe_tls = probe
    try:
        async with httpx.AsyncClient(transport=_transport(case), follow_redirects=True) as client:
            links = pick_links(parse_page(case.html), final_url, DEFAULT_PAGES)
            links += pick_from_sitemap(await sitemap_urls(client, final_url), final_url, set(links))
            facts.extra_pages = await fetch_pages(client, links)
            if case.https_error:
                # The real fallback from HTTPS to HTTP, to see why HTTPS failed.
                collector = Collector(FakeResolver(records, case.missing), client, 5)
                await collector.homepage(host)
                facts.https_unanswered = collector.https_unanswered
            report = analyze(facts)
            checks = await run_compliance(
                client,
                final_url,
                case.html,
                report.dependencies,
                extra_pages=facts.extra_pages,
                https_unanswered=facts.https_unanswered,
            )
            web, _ = await run_web_checks(facts, FakeResolver(records, case.missing), client, 5)
            checks += web
            checks += await run_zone_checks(
                FakeResolver(records, case.missing), host, https=not case.http
            )
            checks += mail_checks(
                await collect_mail(FakeResolver(records, case.missing), client, host)
            )
            if case.consent is not None:
                checks.append(consent_check(case.consent, host))
            if case.own_site:
                checks.append(await exposed_files_check(client, host))
            if case.subdomains is not None:
                sub, _ = await run_subdomain_checks(
                    FakeResolver(records, case.missing), client, client, host
                )
                checks += sub
    finally:
        websec.probe_tls = saved
    return {c.id: c for c in checks if c.id}


def run_all() -> list[tuple[Case, dict[str, Check]]]:
    async def go() -> list[tuple[Case, dict[str, Check]]]:
        return [(case, await run_case(case)) for case in CASES]

    return asyncio.run(go())


def mismatches(results: list[tuple[Case, dict[str, Check]]]) -> list[str]:
    out = []
    for case, got in results:
        for cid, want in case.expect.items():
            check = got.get(cid)
            have = check.status.value if check else "нет проверки"
            if have != want:
                out.append(f"{case.name} {cid}: ждали {want}, получили {have}")
    return out


def table(results: list[tuple[Case, dict[str, Check]]]) -> list[tuple[str, int, int, int, int]]:
    """Per check ID: true positives, false negatives, false positives, true negatives.
    A problem is "warn" or "fail"; a check that did not run counts as a miss."""
    counts: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0, 0])
    for case, got in results:
        for cid, want in case.expect.items():
            check = got.get(cid)
            have = check.status.value if check else "unknown"
            row = counts[cid]
            if want in POSITIVE:
                row[0 if have in POSITIVE else 1] += 1
            else:
                row[2 if have in POSITIVE else 3] += 1
    return [(cid, *row) for cid, row in sorted(counts.items())]


def _pct(a: int, b: int) -> str:
    return f"{100 * a // b}%" if b else "—"


def markdown(results: list[tuple[Case, dict[str, Check]]]) -> str:
    lines = [
        "| Проверка | Нашла проблем | Пропустила | Ложных тревог | Верно «в порядке» "
        "| Полнота | Точность |",
        "|---|---|---|---|---|---|---|",
    ]
    for cid, tp, fn, fp, tn in table(results):
        lines.append(
            f"| {cid} | {tp} | {fn} | {fp} | {tn} | {_pct(tp, tp + fn)} | {_pct(tp, tp + fp)} |"
        )
    return "\n".join(lines)


def main(argv: list[str]) -> None:
    results = run_all()
    if "--markdown" in argv:
        print(markdown(results))
        return
    for cid, tp, fn, fp, tn in table(results):
        print(f"{cid:13} TP {tp:2}  FN {fn:2}  FP {fp:2}  TN {tn:2}")
    bad = mismatches(results)
    print(f"\nСлучаев: {len(CASES)}, расхождений: {len(bad)}")
    for line in bad:
        print(" ", line)


if __name__ == "__main__":
    main(sys.argv[1:])
