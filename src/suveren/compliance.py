"""152-ФЗ checklist: what a visitor-facing website must have to collect personal data.

The checks are heuristics over the home page and the privacy policy it links to.
They point at likely problems; they are not a legal opinion.
"""

from __future__ import annotations

import contextlib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import unquote

import httpx

from suveren.admarking import ad_marking_check
from suveren.checks import GROUP_152, Check, Evidence, Status, asked, source
from suveren.collect import bot_wall
from suveren.collect import page_problem as detect_page_problem
from suveren.crawl import MAX_HTML_CHARS, FetchedPage, get_once_more, same_page_site
from suveren.discover import discover_inns, is_requisites_path
from suveren.errors import ModuleError, describe
from suveren.inn import drop_third_party, find_inns, own_ad_inns
from suveren.leaks import inline_scripts
from suveren.logins import (
    LoginEvidence,
    find_evidence,
    find_login_page,
    login_check,
    short_path,
    unresolved_login,
)
from suveren.metanote import meta_note_check
from suveren.models import Category, Dependency
from suveren.net import BODY_LIMIT_REACHED, PACKED_HEADER
from suveren.page import Form, FormInput, Link, Page, active_markup, page_code, parse_page
from suveren.pdpolicy import (
    REALITY_TITLE,
    ConsentFinding,
    bundled_in_form,
    bundled_in_text,
    consent_check,
    consent_doc_link,
    cookie_doc_link,
    implied_in_document,
    individual_operator,
    policy_content,
    policy_identifies_site,
    policy_reality,
)
from suveren.recommend import recommendation_check
from suveren.registries import RKN_SOURCE, RknOperator, rkn_operator
from suveren.utils import (
    defrag_url,
    join_url,
    registrable_domain,
    split_url,
    url_host,
)

_PLATFORM_DOMAINS = frozenset(
    {
        "yandex.ru", "yandex.com", "ya.ru", "google.com", "google.ru", "vk.com", "vk.ru",
        "mail.ru", "ok.ru", "apple.com", "microsoft.com", "facebook.com", "2gis.ru",
        "jivo.ru", "jivosite.com", "cloudflare.com", "tilda.cc", "youtube.com",
    }
)  # fmt: skip
_PD_PHRASE = re.compile(r"персональн\w* данн|обработк\w* (?:персональн|данн)", re.IGNORECASE)
_POLICY_HREF = re.compile(r"privacy|polit|policy|konfiden|confiden|personal|pdn|152", re.IGNORECASE)
# Fallback documents that often contain the personal-data section on big sites.
_LEGAL_TEXT = re.compile(
    r"соглашени|правов|юридическ|оферт|условия использования|terms", re.IGNORECASE
)
_LEGAL_HREF = re.compile(r"legal|terms|agreement|usage|oferta|soglash|rules", re.IGNORECASE)
_PD_FIELD = re.compile(
    r"phone|tel|e-?mail|mail|name|fio|фио|имя|телефон|почт|фамили|contact|whatsapp|telegram",
    re.IGNORECASE,
)
# What a consent checkbox is about: processing, the policy. "Согласен получать рассылку"
# is a newsletter opt-in, not consent to processing.
_CONSENT_TEXT = re.compile(
    r"обработк|персональн|политик\w* конфиденциальн|политик\w* обработк|privacy|consent",
    re.IGNORECASE,
)
# A checkbox for news or ads: ticked in advance, it is not the consent to processing.
_MARKETING_BOX = re.compile(
    r"news|subscri|mailing|promo|advert|реклам|рассыл|новост", re.IGNORECASE
)
# A statement the visitor makes ("нажимая кнопку, вы соглашаетесь с политикой", "даю
# согласие на обработку"), not the title of a document linked in the footer. The verb
# varies: cloudpayments.ru has "вы предоставляете Согласие на обработку".
_CONSENT_NEARBY = re.compile(
    r"(?:соглаша\w*|согласен|согласна|согласны|(?:даю|да[её]те|да[её]м|предоставля\w*|"
    r"предоставить|выража\w*|подтвержда\w*)\s+(?:сво[её]\s+)?"
    r"согласие)(?:\s+[\w-]+){0,3}?\s+(?:на|с|со)\s+(?:обработк|политик|услови|правил)|"
    r"обработк\w* моих персональных",
    re.IGNORECASE,
)
# Marks of a banner in the page's code (class names, script addresses). "cookie-policy"
# is not one: it is the address of a document, linked from many footers.
_COOKIE_WIDGETS = re.compile(
    r"cookiebot|onetrust|cookieyes|cookie-?notice|cookie-?consent|cookieconsent|cookie-?banner|"
    r"cookies?-?(?:popup|alert|bar|warning|accept)|t-cookies|klaro|ccm19|cookie_agree",
    re.IGNORECASE,
)
_COOKIE_TEXT = re.compile(r"cookie|куки", re.IGNORECASE)
# Verbs of a notice ("мы используем cookie", "вы соглашаетесь", "принять"), not the nouns
# of a document title: a footer link "Политика использования файлов cookie" next to
# "Пользовательское соглашение" is no notice.
_COOKIE_VERBS = r"соглаша|согласн|использу(?:ем|ет|ют|ю)(?!\w)|принять|принимаю|продолжая"
_COOKIE_CONTEXT = re.compile(_COOKIE_VERBS + r"|accept|we use|site uses", re.IGNORECASE)
# In a script only Russian words count: its code says "accept" and "cookie" on its own.
_COOKIE_CONTEXT_CODE = re.compile(_COOKIE_VERBS, re.IGNORECASE)
_COOKIE_WINDOW = 150  # a notice is a sentence or two
# Visitor-tracking categories: signatures are not proof that cookies were set.
_TRACKING = frozenset({Category.ANALYTICS, Category.ADS, Category.CHAT})
# Who receives visitor data as a third party, and who sets cookies, for policy claims.
_THIRD_PARTIES = frozenset({Category.ANALYTICS, Category.ADS, Category.CHAT, Category.SOCIAL})
_COOKIE_SETTERS = frozenset({Category.ANALYTICS, Category.ADS})


def _names(deps: Iterable[Dependency]) -> list[str]:
    return list(dict.fromkeys(d.service for d in deps))


@dataclass(slots=True)
class PolicyInfo:
    url: str | None = None
    text: str = ""
    fetched: bool = False
    is_pdf: bool = False
    error: str | None = None
    # Found inside a general legal document (user agreement) rather than a policy link.
    indirect_label: str | None = None
    # The link works but the text could not be read (bot wall, JS shell).
    unreadable: str | None = None
    scripted: bool = True  # the page has scripts that may draw the text
    document_url: str | None = None  # final URL, including redirects


@dataclass(slots=True)
class ComplianceInput:
    final_url: str | None
    page: Page
    deps: list[Dependency]
    policy: PolicyInfo = field(default_factory=PolicyInfo)
    inns: list[str] = field(default_factory=list)
    # The ИНН came from the site's own ad label: the advertiser's name, as quoted.
    inn_from_ad: str | None = None
    operator: RknOperator | None = None
    operator_error: str | None = None
    page_problem: str | None = None
    # Inner pages: (path, raw HTML, parsed page).
    extra: list[tuple[str, str, Page]] = field(default_factory=list)
    # The sign-in page, if found: (where, parsed page).
    login: tuple[str, Page] | None = None
    # The sign-in page answered with a bot wall: (where, why).
    login_blocked: tuple[str, str] | None = None
    login_external: str | None = None  # the sign-in page redirected to this host
    # The pages were opened in a browser: a footer added by scripts was seen too.
    rendered: bool = False
    # HTTPS did not answer and the page came over HTTP (see Facts.https_unanswered).
    https_unanswered: str | None = None


# Checks that are concluded from the page markup; meaningless if the page is an
# anti-bot stub or an empty JavaScript shell.
# Checks that read the page's HTML (catalog.py IDs): unproven when the page is a shell.
_HTML_CHECKS = frozenset({"SUV-PD-001", "SUV-PD-003", "SUV-PD-005", "SUV-PD-006", "SUV-PD-004"})


def _mark_unverifiable(checks: list[Check], problem: str) -> None:
    for c in checks:
        if c.id not in _HTML_CHECKS:
            continue
        found_something = c.status is Status.OK and c.link  # e.g. a policy link was found
        if c.id == "SUV-PD-001":
            if c.link:  # a policy, maybe inside another document, was found after all
                continue
        elif found_something or (c.status is Status.WARN and c.id != "SUV-PD-005"):
            continue
        c.status = Status.UNKNOWN
        c.details = f"Не проверено: {problem}."
        c.recommendation = "Проверьте вручную или запустите проверку с параметром --browser."


def find_policy_link(links: list[Link], base: str) -> str | None:
    """Best candidate for the privacy-policy link on the page.

    The link text must be about personal data or privacy ("персональный ассистент"
    is not), and the site's own policy beats a third party's (a map widget often
    links to Yandex's policy).
    """
    site = registrable_domain(url_host(base))
    scored: list[tuple[bool, int, str]] = []
    for link in links:
        href = link.href.strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        text = link.text.lower()
        if re.match(r"^(?:я )?(?:даю )?согласи[ея] (?:на|с) обработк", text):
            continue
        score = 0
        if _PD_PHRASE.search(text):
            score += 3
        if "конфиденциальн" in text or "privacy" in text:
            score += 2
        if "политик" in text or "policy" in text:
            score += 1
        if score == 0:
            continue  # the URL alone (/personal/, /premium/) is not evidence
        if _POLICY_HREF.search(href):
            score += 1
        url = join_url(base, href)
        if url is None:
            continue
        domain = registrable_domain(url_host(url))
        own = domain == site
        if not own and domain in _PLATFORM_DOMAINS:
            continue  # a widget's own policy (Yandex Maps, Google) is not the site's
        if score >= 2:
            scored.append((own, score, url))
    if not scored:
        return None
    scored.sort(key=lambda item: (not item[0], -item[1]))
    return scored[0][2]


def find_legal_link(links: list[Link], base: str) -> tuple[str, str] | None:
    """(URL, link text) of a user agreement / legal page, used when no policy link exists."""
    for link in links:
        href = link.href.strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        if _LEGAL_TEXT.search(link.text) or (_LEGAL_HREF.search(href) and link.text.strip()):
            joined = join_url(base, href)
            if joined is None:
                continue
            return joined, link.text.strip() or href
    return None


_SIGN_IN = re.compile(
    r"(?<![\w-])(?:login|log[- ]?in|sign[- ]?in|войти|вход)(?![\w-])",
    re.IGNORECASE,
)
_SIGN_UP = re.compile(
    r"(?<![\w-])(?:signup|sign[- ]up|register|регистраци\w*|зарегистрир\w*|"
    r"создать (?:аккаунт|уч[её]тную запись))(?![\w-])",
    re.IGNORECASE,
)


def _sign_in_form(form: Form, fields: list[FormInput]) -> bool:
    passwords = [i for i in fields if i.type == "password"]
    if not passwords:
        return False
    intent = f"{form.action} {form.text}"
    if _SIGN_UP.search(intent) or any("new-password" in i.autocomplete.split() for i in passwords):
        return False
    return bool(
        _SIGN_IN.search(intent)
        or any("current-password" in i.autocomplete.split() for i in passwords)
    )


def pd_forms(page: Page) -> list[Form]:
    """Forms that collect personal data (not search boxes or newsletters with no fields)."""
    result = []
    for form in page.forms:
        fields = [i for i in form.inputs if i.type not in ("hidden", "submit", "button", "image")]
        if not fields:
            continue
        if _sign_in_form(form, fields):
            continue  # clearly an existing-account sign-in, not registration
        # A search box, alone or with lists to narrow it, is a catalog filter: exoway.ru's
        # people search hints "Имя, город, интересы" and has city and sort lists.
        if any(_search_box(i) for i in fields) and all(
            _search_box(i) or i.type in ("select", "checkbox", "radio") for i in fields
        ):
            continue
        if any(
            (i.type in ("email", "tel") or _PD_FIELD.search(f"{i.name} {i.hint}"))
            and not _irrelevant_field(i)
            for i in fields
        ):
            result.append(form)
    return result


def _search_box(i: FormInput) -> bool:
    return i.type == "search" or i.name.lower() in ("q", "s", "search", "query")


# A gift card, promo code or SMS code typed into a "tel" field is not personal data
# (vkusvill.ru's cart: <input type="tel" name="GIFT_CARD">). Only the field's name is
# read: CSS classes say "card" for an e-mail field in a card layout (banki.ru) and
# "SignInBySms" for a phone (citilink.ru).
# "name" and "tel" also sit in the names of things: tutu.ru's ticket search has
# city_name_from, a hotel search has hotel_name.
_NOT_PD_TOKENS = frozenset(
    [
        "card",
        "gift",
        "giftcard",
        "promo",
        "promocode",
        "coupon",
        "otp",
        "sms",
        "cvv",
        "cvc",
        "captcha",
        "amount",
        "qty",
        "quantity",
        "city",
        "town",
        "station",
        "airport",
        "country",
        "region",
        "hotel",
        "product",
        "goods",
        "item",
        "file",
        "filename",
        "upload",
    ]
)


def _irrelevant_field(field: FormInput) -> bool:
    if field.type in {"file", "search", "password"}:
        return True
    # Skip named concepts, not substrings: profile_email is not a file input.
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", field.name)
    return bool(_NOT_PD_TOKENS.intersection(re.findall(r"[a-z0-9]+", name.lower())))


_FIRST_STEP = re.compile(
    r"(?<!\w)(?:продолжить|далее|получить код|отправить код|выбрать станцию|next|continue)(?!\w)",
    re.IGNORECASE,
)


def _unique_forms(
    located: list[tuple[str, Form]], page_urls: dict[str, str], nearby: set[str]
) -> list[tuple[str, Form]]:
    """Coalesce shared markup unless the action or consent evidence differs."""
    seen: set[
        tuple[str, str, tuple[str, ...], bool, tuple[tuple[str, str, str, str, bool, bool], ...]]
    ] = set()
    unique = []
    for path, form in located:
        # Keep a real action distinct, resolving relative actions against each page.
        # A missing/blank action is a shared-markup observation, not a known target.
        raw_action = form.action.strip()
        action = (join_url(page_urls[path], raw_action) or raw_action) if raw_action else ""
        signature = (
            action,
            form.text,
            tuple(form.statements),
            not _form_has_consent(form) and path in nearby,
            tuple(
                (i.type, i.name, i.hint, i.label, i.checked, i.required)
                for i in form.inputs
                if i.type != "hidden"
            ),
        )
        if signature not in seen:
            seen.add(signature)
            unique.append((path, form))
    return unique


def has_cookie_notice(html: str) -> bool:
    """Static evidence of a possible notice; does not establish that it was displayed.
    Includes a widget marker, candidate text or the text of a scripted notice.

    The raw HTML is not searched as a whole: there "cookie" is document.cookie of any
    counter, "accept" is accept-charset of a form, and a page with either next to
    "мы используем…" about anything was "showing a notice"."""
    html = active_markup(html)
    if _COOKIE_WIDGETS.search(page_code(html, links=False)):
        return True
    for text, context in (
        (parse_page(html).text, _COOKIE_CONTEXT),
        (inline_scripts(html), _COOKIE_CONTEXT_CODE),
    ):
        for match in _COOKIE_TEXT.finditer(text):
            # Back to the start of the sentence only: "Мы используем лучшие материалы."
            # before a footer link "Политика использования файлов cookie" is no notice.
            start = max(0, match.start() - _COOKIE_WINDOW)
            ends = [m.end() for m in _SENTENCE_END.finditer(text, start, match.start())]
            if context.search(text, ends[-1] if ends else start, match.end() + _COOKIE_WINDOW):
                return True
    return False


_SENTENCE_END = re.compile(r"[.!?…]\s")
# A document about cookies or personal data says "сайт использует cookie" too, and it
# is not a banner: only the pages a visitor lands on are searched for one.
_DOCUMENT_PATH = re.compile(
    r"cookie|polic|polit|privacy|konfiden|confiden|agreement|soglas|oferta|offer|terms|legal|"
    r"rules|pravila|personal|pdn|152",
    re.IGNORECASE,
)


def notice_pages(data: ComplianceInput, html: str) -> list[str]:
    """HTML of the pages where a cookie banner is looked for: the home page and the
    inner pages, without the site's legal documents."""
    parts = split_url(data.policy.url or "")
    policy = parts.path if parts is not None else ""
    return [html] + [
        h for path, h, _ in data.extra if path != policy and not _DOCUMENT_PATH.search(path)
    ]


@dataclass(frozen=True, slots=True)
class _Seen:
    """What the sections of ``evaluate`` look at, worked out once."""

    located: list[tuple[str, Form]]
    forms: list[Form]
    pages_checked: int
    foreign_visitor: list[Dependency]
    tracking: list[Dependency]
    consent_nearby: set[str]


def _seen(data: ComplianceInput) -> _Seen:
    pages = [("главная", data.page), *((path, pg) for path, _, pg in data.extra)]
    base = data.final_url or ""
    urls = {"главная": base, **{path: join_url(base, path) or base for path, _, _ in data.extra}}
    nearby = {path for path, pg in pages if _CONSENT_NEARBY.search(pg.text)}
    located = _unique_forms([(path, f) for path, pg in pages for f in pd_forms(pg)], urls, nearby)
    forms = [f for _, f in located]
    pages_checked = 1 + len(data.extra)
    foreign_visitor = [d for d in data.deps if d.foreign and d.category.info.visitor_data]
    tracking = [d for d in data.deps if d.category in _TRACKING]
    return _Seen(located, forms, pages_checked, foreign_visitor, tracking, nearby)


def evaluate(data: ComplianceInput, html: str) -> list[Check]:
    """The 152-ФЗ checks, section by section, in the order the report shows them."""
    seen = _seen(data)
    checks = _policy_checks(data, seen)
    checks += _form_consent_checks(data, seen)

    # 2a. Consent drawn up separately from other documents.
    separate = _consent_check(data, seen.located)
    if separate:
        checks.append(separate)

    checks += _cookie_checks(data, html, seen)
    checks += _transfer_checks(seen)
    checks += _storage_checks(data, seen)
    checks += _encryption_checks(data, seen)

    # 7. Register of personal-data operators.
    checks.append(_operator_check(data))
    if data.page_problem:
        _mark_unverifiable(checks, data.page_problem)
    for check in checks:
        check.law = check.law or LAW_BY_ID.get(check.id)
        if check.status is not Status.UNKNOWN and not check.evidence:
            check.evidence = evidence(data, seen.located, check.id)
    return checks


def _requisites_text(data: ComplianceInput) -> list[str]:
    return [
        page.text
        for path, _, page in data.extra
        if is_requisites_path(path) and not _DOCUMENT_PATH.search(path)
    ]


def _site_inn(data: ComplianceInput) -> str | None:
    # Independent evidence: the document cannot establish its own relevance.
    if data.inn_from_ad:
        return None
    own = {url_host(data.final_url or "")}
    home = data.page.text if not data.page_problem else ""
    return next(
        iter(drop_third_party(find_inns(" ".join([home, *_requisites_text(data)])), own)), None
    )


def _external_policy_host(data: ComplianceInput) -> str:
    url = data.policy.document_url or data.policy.url or ""
    if not url or same_page_site(data.final_url or "", url):
        return ""
    return url_host(url)


def _trusted_policy_text(data: ComplianceInput) -> str:
    policy = data.policy
    if not policy.fetched or policy.error or policy.unreadable or policy.is_pdf:
        return ""
    if not _external_policy_host(data):
        return policy.text
    host = url_host(data.final_url or "")
    if host and policy_identifies_site(policy.text, {host}, _site_inn(data)):
        return policy.text
    return ""


def _policy_checks(data: ComplianceInput, seen: _Seen) -> list[Check]:
    """The policy: published, readable, what it says and whether the site matches it."""
    checks: list[Check] = []
    page, forms, tracking = data.page, seen.forms, seen.tracking
    foreign_visitor = seen.foreign_visitor

    # 1. Policy published.
    policy = data.policy
    own_host = url_host(data.final_url or "")
    own = {registrable_domain(own_host)} if own_host else set()
    actual_host = _external_policy_host(data)
    site_inn = _site_inn(data)
    if policy.fetched and actual_host and not _trusted_policy_text(data):
        why = (
            f"Документ доступен на внешнем домене {actual_host}, но не подтверждено, "
            "что он описывает проверяемый сайт или его оператора."
        )
        return [
            Check(
                GROUP_152,
                title,
                Status.UNKNOWN,
                why,
                "Сверьте домен и реквизиты оператора в документе.",
                link=policy.url,
            )
            for title in (
                "Политика обработки персональных данных",
                "Содержание политики",
                REALITY_TITLE,
            )
        ]
    if policy.url is None:
        checks.append(
            Check(
                GROUP_152,
                "Политика обработки персональных данных",
                # A bounded sample, even in a browser, does not prove that the document
                # was not published. Do not treat it as an established violation.
                Status.WARN,
                "На проверенных страницах нет ссылки на политику обработки персональных данных."
                + (
                    ""
                    if forms or tracking
                    else " Форм и счётчиков, собирающих данные, на них тоже нет: если сайт "
                    "совсем не собирает данные посетителей, публиковать политику на нём не "
                    "обязательно."
                )
                + (
                    ""
                    if data.rendered
                    else " Без браузера не виден подвал, который подгружается скриптами: "
                    "перепроверьте в режиме --browser."
                )
                + (
                    f" Страница входа ({data.login_blocked[0]}) не открылась: "
                    f"{data.login_blocked[1]}, а ссылка бывает только там."
                    if data.login_blocked
                    else ""
                ),
                "Опубликуйте политику и поставьте ссылку на неё в подвале сайта и рядом с каждой "
                "формой (152-ФЗ, ст. 18.1 ч. 2).",
            )
        )
    elif policy.indirect_label:
        checks.append(
            Check(
                GROUP_152,
                "Политика обработки персональных данных",
                Status.WARN,
                "Отдельной ссылки на политику на главной нет, о персональных данных говорится "
                f"в документе «{policy.indirect_label}».",
                "Поставьте отдельную ссылку на политику обработки персональных данных в подвале "
                "сайта и рядом с формами (152-ФЗ, ст. 18.1 ч. 2).",
                link=policy.url,
            )
        )
    elif policy.error:
        gone = policy.error.startswith("такой страницы нет")
        checks.append(
            Check(
                GROUP_152,
                "Политика обработки персональных данных",
                # A 404 is the site's fault; a timeout is the network's, not a finding
                # (kp.ru's policy timed out in one of two runs on 2026-10-23).
                Status.WARN if gone else Status.UNKNOWN,
                f"Ссылка на политику есть, но страница не открылась: {policy.error}."
                + ("" if gone else " Содержание политики не проверено."),
                "Опубликуйте политику по этому адресу или исправьте ссылку (152-ФЗ, ст. 18.1 ч. 2)."
                if gone
                else "Проверьте, что ссылка открывается, и повторите проверку.",
                link=policy.url,
            )
        )
    else:
        content = None
        if policy.fetched and not policy.is_pdf and not policy.unreadable:
            content = policy_content(policy.text, bool(foreign_visitor), policy.scripted)
        subject = bool(
            re.search(r"персональн\w*\s+данн|конфиденциальност|privacy policy", policy.text, re.I)
        )
        verified = policy.fetched and (
            policy.is_pdf or bool(subject and content and content.status is not Status.UNKNOWN)
        )
        if policy.is_pdf and policy.fetched:
            details = "По ссылке доступен PDF. Его содержание не проверялось."
        elif verified:
            details = "Ссылка открылась и содержит текст о конфиденциальности или обработке данных."
        elif policy.unreadable:
            details = f"Ссылка найдена, но документ не удалось прочитать: {policy.unreadable}."
        else:
            details = "Ссылка найдена, но публикацию текста политики подтвердить не удалось."
        checks.append(
            Check(
                GROUP_152,
                "Политика обработки персональных данных",
                Status.OK if verified else Status.UNKNOWN,
                details,
                link=policy.url,
                evidence=evidence(data, seen.located, "SUV-PD-001"),
            )
        )
        if content is None or (not subject and content.status is not Status.UNKNOWN):
            checks.append(
                Check(
                    GROUP_152,
                    "Содержание политики",
                    Status.UNKNOWN,
                    "Содержание документа по найденной ссылке не проверено.",
                    link=policy.url,
                )
            )
            checks.append(
                Check(
                    GROUP_152,
                    REALITY_TITLE,
                    Status.UNKNOWN,
                    "Текст политики не подтверждён: сравнить её с наблюдениями не удалось.",
                )
            )
        else:
            checks.append(content)
            checks.append(
                # A text that was not read (drawn by a script, or a page that only links
                # to the policy) says nothing about cookies, and proves nothing by that.
                Check(
                    GROUP_152,
                    REALITY_TITLE,
                    Status.UNKNOWN,
                    "Не проверено: текст политики прочитать не удалось (см. «Содержание "
                    "политики»), сравнивать с сайтом нечего.",
                    "Проверьте страницу политики вручную или запустите проверку с "
                    "параметром --browser.",
                )
                if content.status is Status.UNKNOWN
                else policy_reality(
                    policy.text,
                    _names(d for d in data.deps if d.category in _THIRD_PARTIES),
                    _names(foreign_visitor),
                    _names(d for d in data.deps if d.category in _COOKIE_SETTERS),
                    collected=collected(forms),
                    site_inn=site_inn,
                    own=own,
                    cookie_doc=any(
                        cookie_doc_link(pg.links, data.final_url or "", policy.url)
                        for pg in [page, *(p for _, _, p in data.extra)]
                    ),
                )
            )
    return checks


def _form_consent_checks(data: ComplianceInput, seen: _Seen) -> list[Check]:
    """Consent to processing in the forms that collect personal data."""
    checks: list[Check] = []
    located, forms = seen.located, seen.forms
    pages_checked = seen.pages_checked

    # 2. Consent in forms.
    if not forms:
        checks.append(
            Check(
                GROUP_152,
                "Согласие на обработку в формах",
                Status.UNKNOWN,
                (
                    "На главной странице нет форм с персональными данными."
                    if pages_checked == 1
                    else f"На проверенных страницах ({pages_checked}) нет форм с "
                    "персональными данными."
                )
                + " Проверьте формы на остальных страницах вручную.",
            )
        )
    else:
        # Consent text often sits right under the form rather than inside <form>; when the
        # page mentions it, the form is "probably fine" rather than a clear failure.
        missing = [(p, f) for p, f in located if not _form_has_consent(f)]
        unseen = [(p, f) for p, f in missing if p not in seen.consent_nearby]
        # The first step of a multi-step form ("Отправим СМС… Продолжить") often shows the
        # consent on a later step that plain HTML does not have: not a proven failure.
        steps = [(p, f) for p, f in unseen if _FIRST_STEP.search(f.text)]
        hard = [x for x in unseen if x not in steps]
        soft = [(p, f) for p, f in missing if (p, f) not in unseen]
        prechecked = [f for f in forms if _consent_prechecked(f)]
        if steps and not hard:
            where = ", ".join(dict.fromkeys(p for p, _ in steps))
            checks.append(
                Check(
                    GROUP_152,
                    "Согласие на обработку в формах",
                    Status.WARN,
                    f"Форм с персональными данными: {len(forms)}. Согласия не видно в "
                    f"первом шаге формы ({where}). Если оно появляется на следующем шаге, "
                    "всё в порядке: проверьте, пройдя форму до конца.",
                    "Согласие должно быть дано до того, как данные отправлены. Если на "
                    "первом шаге уже собирается телефон или имя, покажите согласие там же.",
                )
            )
        elif hard:
            where = ", ".join(dict.fromkeys(p for p, _ in hard))
            # Not FAIL: whether consent is needed depends on what the form is for, which
            # can't be seen from outside. A request to sign a contract (ст. 6 ч. 1 п. 5)
            # or an appeal to a state body (59-ФЗ, п. 2) needs none: kremlin.ru, pochta.ru.
            checks.append(
                Check(
                    GROUP_152,
                    "Согласие на обработку в формах",
                    Status.WARN,
                    f"Форм с персональными данными: {len(forms)}. Рядом с {len(hard)} из них "
                    f"не найдено согласия на обработку данных ({where}). Нужно ли оно, "
                    "зависит от цели формы: снаружи её не видно.",
                    "Согласие не нужно, если данные нужны только для заключения или "
                    "исполнения договора по просьбе посетителя (152-ФЗ, ст. 6 ч. 1 п. 5); в "
                    "остальных случаях получите его до отправки формы, например отдельным "
                    "чекбоксом со ссылкой на текст согласия. С 1 сентября 2025 года согласие "
                    "оформляется отдельно от других документов (ст. 9 ч. 1).",
                )
            )
        elif soft:
            where = ", ".join(dict.fromkeys(p for p, _ in soft))
            checks.append(
                Check(
                    GROUP_152,
                    "Согласие на обработку в формах",
                    Status.WARN,
                    f"Форм с персональными данными: {len(forms)}. Согласие упоминается на "
                    f"странице, но не внутри формы ({where}): проверьте, что посетитель "
                    "подтверждает его сам.",
                    "Сделайте согласие отдельным чекбоксом внутри формы, без заранее "
                    "поставленной галочки (152-ФЗ, ст. 9).",
                )
            )
        elif prechecked:
            checks.append(
                Check(
                    GROUP_152,
                    "Согласие на обработку в формах",
                    Status.WARN,
                    "Чекбокс согласия отмечен заранее. Такое согласие трудно считать "
                    "конкретным и сознательным.",
                    "Уберите предустановленную галочку: посетитель должен поставить её сам.",
                )
            )
        else:
            checks.append(
                Check(
                    GROUP_152,
                    "Согласие на обработку в формах",
                    Status.OK,
                    f"Форм с полями для персональных данных: {len(forms)}. В каждой найдены "
                    "признаки запроса согласия; факт и действительность согласия не проверялись.",
                )
            )
    return checks


def _cookie_checks(data: ComplianceInput, html: str, seen: _Seen) -> list[Check]:
    """A cookie notice where counters that set cookies are on the pages."""
    checks: list[Check] = []
    tracking = seen.tracking

    # 3. Cookie notice.
    if tracking:
        names = ", ".join(dict.fromkeys(d.service for d in tracking))
        if any(has_cookie_notice(h) for h in notice_pages(data, html)):
            checks.append(
                Check(
                    GROUP_152,
                    "Уведомление о cookies",
                    Status.UNKNOWN,
                    f"В коде найдены признаки {names} и уведомления о cookies. "
                    "Показ баннера посетителю и установку cookies не проверяли.",
                    "Откройте сайт в новом профиле браузера и проверьте, виден ли баннер.",
                    evidence=_dep_evidence(tracking),
                )
            )
        else:
            checks.append(
                Check(
                    GROUP_152,
                    "Уведомление о cookies",
                    Status.WARN,
                    f"Найдены признаки {names}, но в проверенных страницах уведомление "
                    "о cookies не найдено. По позиции "
                    "Роскомнадзора данные метрических сервисов могут быть персональными данными."
                    + (
                        ""
                        if data.rendered
                        else " Без браузера не виден баннер, который показывает скрипт: "
                        "перепроверьте в режиме --browser."
                    ),
                    "Проверьте первый визит в чистом профиле. Если уведомления нет, "
                    "добавьте его со ссылкой на политику.",
                )
            )
    return checks


def _transfer_checks(seen: _Seen) -> list[Check]:
    """Visitors' data going to foreign services."""
    checks: list[Check] = []
    foreign_visitor = seen.foreign_visitor

    # 4. Cross-border transfer.
    if foreign_visitor:
        names = ", ".join(f"{d.service} ({d.country_ru})" for d in foreign_visitor)
        checks.append(
            Check(
                GROUP_152,
                "Трансграничная передача данных",
                Status.WARN,
                f"Найдены признаки подключения иностранных сервисов: {names}. "
                "Сам факт передачи персональных данных не установлен.",
                "Сверьте реальные запросы и получателей данных. Если подтвердится "
                "трансграничная передача, проверьте применимые требования к уведомлению.",
            )
        )
    else:
        checks.append(
            Check(
                GROUP_152,
                "Трансграничная передача данных",
                Status.OK,
                "На просмотренных страницах признаки известных иностранных сервисов "
                "не найдены. Сам факт передачи данных не проверялся.",
            )
        )
    return checks


def _storage_checks(data: ComplianceInput, seen: _Seen) -> list[Check]:
    """The visible endpoint is not evidence of where a database is located."""
    hosting = [d for d in data.deps if d.category is Category.HOSTING]
    placed = [d for d in hosting if d.located]
    abroad = [d for d in placed if d.stored_abroad]
    unplaced = [d for d in hosting if not d.located]
    places = [
        source(origin) for origin in dict.fromkeys(d.located_by for d in placed if d.located_by)
    ]
    places.extend(_dep_evidence(hosting))
    notes = []
    if placed:
        notes.append(f"Геолокация видимых адресов: {', '.join(_place(d) for d in placed)}.")
    elif hosting:
        notes.append("Физическое расположение по владельцу сети определить нельзя.")
    elif any(d.category is Category.CDN for d in data.deps):
        notes.append("За CDN расположение исходного сервера не видно.")
    else:
        notes.append("Адреса серверов сайта для геолокации не получены.")
    if unplaced and placed:
        notes.append("Для части адресов геолокация не получена.")
    if abroad:
        notes.append(
            "Геобаза указывает на зарубежный адрес; это не подтверждает, где хранится база."
        )
    if seen.forms:
        notes.append("Найдены формы с полями для персональных данных.")
    notes.append("Хранение базы персональных данных снаружи не проверялось.")

    return [
        Check(
            GROUP_152,
            "Хранение данных в России",
            Status.WARN if abroad else Status.UNKNOWN,
            " ".join(notes),
            "Сверьте реальное место хранения базы и путь заявок с администратором сайта.",
            evidence=places,
        )
    ]


def _encryption_checks(data: ComplianceInput, seen: _Seen) -> list[Check]:
    """HTTPS for the site and for the forms."""
    checks: list[Check] = []
    forms = seen.forms

    # 6. Encryption.
    insecure_forms = [f for f in forms if f.action.lower().startswith("http://")]
    plain = bool(data.final_url) and not (data.final_url or "").startswith("https://")
    if plain and data.https_unanswered:
        checks.append(
            Check(
                GROUP_152,
                "Защищённое соединение",
                Status.UNKNOWN,
                f"По HTTPS сайт не ответил ({data.https_unanswered}), по HTTP открылся. Есть "
                "ли у сайта HTTPS, не видно: так бывает при блокировке по стране или "
                "медленном ответе.",
                "Откройте сайт по https:// сами; если не открывается, включите HTTPS и "
                "перенаправление с HTTP.",
            )
        )
    elif plain:
        checks.append(
            Check(
                GROUP_152,
                "Защищённое соединение",
                Status.FAIL if forms else Status.WARN,
                "Проверенная страница с формой открылась по HTTP: страница не защищена "
                "при передаче. Данные не вводили и формы не отправляли."
                if forms
                else "Проверенная страница открылась по HTTP, без шифрования. На проверенных "
                "страницах форм с персональными данными не найдено.",
                "Проверьте HTTPS и настройте перенаправление с HTTP.",
            )
        )
    elif insecure_forms:
        checks.append(
            Check(
                GROUP_152,
                "Защищённое соединение",
                Status.FAIL,
                "Форма отправляет данные по незащищённому адресу http://.",
                "Отправляйте формы только по HTTPS.",
            )
        )
    elif data.final_url:
        checks.append(
            Check(GROUP_152, "Защищённое соединение", Status.OK, "Сайт работает по HTTPS.")
        )
    return checks


_SHOWN_EVIDENCE = 10
_PAGE_CATEGORIES = frozenset(c for c in Category if c.info.visitor_data)


def _dep_evidence(deps: list[Dependency]) -> list[Evidence]:
    """Where each service was seen: a script or request address on the page, or a DNS
    answer for infrastructure (hosting, CDN)."""
    return [
        Evidence("url" if d.category in _PAGE_CATEGORIES else "dns", d.service, d.evidence)
        for d in deps[:_SHOWN_EVIDENCE]
    ]


def evidence(
    data: ComplianceInput, located: list[tuple[str, Form]], check_id: str
) -> list[Evidence]:
    """What a 152-ФЗ check rests on: the policy address, the forms as found (their fields
    and whether a consent statement is next to them), the services and their addresses."""
    policy = data.policy
    if check_id in ("SUV-PD-001", "SUV-PD-002", "SUV-PD-011"):
        pages = ["главная", *(path for path, _, _ in data.extra)]
        found = [Evidence("url", "Ссылка на политику", policy.url or "")]
        if check_id == "SUV-PD-001":
            found.append(Evidence("url", "Проверенные страницы", ", ".join(pages)))
        return found
    if check_id == "SUV-PD-003":
        return [
            Evidence(
                "html",
                f"Форма на странице {where}",
                f"поля: {_fields(form)}; согласие рядом: "
                + ("есть" if _form_has_consent(form) else "нет")
                + ("; галочка уже стоит" if _consent_prechecked(form) else ""),
            )
            for where, form in located[:_SHOWN_EVIDENCE]
        ]
    if check_id == "SUV-PD-005":
        return _dep_evidence([d for d in data.deps if d.category in _TRACKING])
    if check_id == "SUV-PD-006":
        return _dep_evidence([d for d in data.deps if d.foreign and d.category.info.visitor_data])
    if check_id == "SUV-PD-007":
        return _dep_evidence([d for d in data.deps if d.category is Category.HOSTING])
    if check_id == "SUV-PD-008":
        insecure = [f.action for _, f in located if f.action.lower().startswith("http://")]
        return [Evidence("url", "Адрес сайта", data.final_url or "")] + [
            Evidence("html", "Форма отправляется на", a) for a in insecure[:_SHOWN_EVIDENCE]
        ]
    return []


def _place(dep: Dependency) -> str:
    """ "Hetzner (Германия)" or, when the server stands elsewhere than its network's
    owner, "Selectel (сеть: Россия, сервер: Германия)"."""
    if dep.located and dep.located != dep.country:
        return f"{dep.service} ({dep.country_text})"
    return f"{dep.service} ({dep.located_ru or dep.country_ru})"


def _fields(form: Form) -> str:
    shown = [i for i in form.inputs if i.type not in ("hidden", "submit", "button", "image")]
    return ", ".join(f"{i.name or i.hint or '?'} ({i.type})" for i in shown[:8]) or "нет"


# Where each conclusion comes from in the law, shown next to it in the report.
LAW_BY_ID = {
    "SUV-PD-001": "152-ФЗ, ст. 18.1",
    "SUV-PD-002": "152-ФЗ, ст. 18.1",
    "SUV-PD-011": "152-ФЗ, ст. 18.1",
    "SUV-PD-003": "152-ФЗ, ст. 9",
    "SUV-PD-004": "152-ФЗ, ст. 9 ч. 1",
    "SUV-PD-005": "152-ФЗ, ст. 9",
    "SUV-PD-006": "152-ФЗ, ст. 12",
    "SUV-PD-007": "152-ФЗ, ст. 18 ч. 5",
    "SUV-PD-008": "152-ФЗ, ст. 19",
    "SUV-PD-009": "152-ФЗ, ст. 22",
}


# What a form field asks for, by its type and name: the words of pdpolicy.DATA_WORDS.
_ASKS = (
    ("phone", re.compile(r"phone|tel|телефон|mobile", re.IGNORECASE)),
    ("email", re.compile(r"e-?mail|почт", re.IGNORECASE)),
    (
        "name",
        re.compile(
            r"(?<![a-z])(?:name|fio|first_?name|last_?name)(?![a-z])|фио|имя|фамили", re.IGNORECASE
        ),
    ),
)


def collected(forms: list[Form]) -> list[str]:
    """What the forms ask a visitor for: phone, email, name."""
    found = set()
    for form in forms:
        for i in form.inputs:
            if _irrelevant_field(i):
                continue
            if i.type in ("tel", "email"):
                found.add("phone" if i.type == "tel" else "email")
                continue
            if i.type not in ("text", ""):
                continue
            hint = f"{i.name} {i.hint}"
            found |= {kind for kind, rx in _ASKS if rx.search(hint)}
    return [k for k in ("phone", "email", "name") if k in found]


def _consent_checkbox(field: FormInput) -> bool:
    return field.type == "checkbox" and bool(
        field.label
        and _CONSENT_TEXT.search(field.label)
        and not _MARKETING_BOX.search(f"{field.name} {field.hint} {field.label}")
    )


def _consent_statement(form: Form) -> bool:
    # Link titles and unrelated checkboxes are not an affirmative statement.
    return any(
        _CONSENT_NEARBY.search(sentence)
        and _CONSENT_TEXT.search(sentence)
        and not _MARKETING_BOX.search(sentence)
        for sentence in form.statements or [form.text]
    )


def _form_has_consent(form: Form) -> bool:
    return any(_consent_checkbox(i) for i in form.inputs) or _consent_statement(form)


def _consent_prechecked(form: Form) -> bool:
    fields = [i for i in form.inputs if i.type == "checkbox"]
    return any(i.checked and _consent_checkbox(i) for i in fields) or (
        len(fields) == 1
        and fields[0].checked
        and not fields[0].label
        and not _MARKETING_BOX.search(f"{fields[0].name} {fields[0].hint}")
        and _consent_statement(form)
    )


def _consent_check(data: ComplianceInput, located: list[tuple[str, Form]]) -> Check | None:
    findings = []
    for where, form in located:
        quote = bundled_in_form(form)
        if quote:
            findings.append(ConsentFinding(where, quote, "form"))
    if data.login:
        quote = bundled_in_text(data.login[1].text)
        if quote:
            findings.append(ConsentFinding(data.login[0], quote, "page"))
    policy = data.policy
    if policy_text := _trusted_policy_text(data):
        quote = implied_in_document(policy_text)
        if quote:
            label = f"«{policy.indirect_label}»" if policy.indirect_label else "политика"
            findings.append(ConsentFinding(label, quote, "doc"))
    base = data.final_url or ""
    separate = None
    pages = [(base, data.page)]
    pages += [(join_url(base, p) or base, pg) for p, _, pg in data.extra]
    for url, page in pages:
        link = consent_doc_link(page.links)
        if link:
            joined = join_url(url, link.href.strip())
            if joined is not None:
                separate = joined
                break
    check = consent_check(findings, separate, len(located))
    if check is not None:
        # The statements as quoted, and the separate consent document if there is one.
        check.evidence = [
            Evidence("html", f"Текст ({f.where})", f.quote) for f in findings[:_SHOWN_EVIDENCE]
        ]
        if separate:
            check.evidence.append(
                Evidence("url", "Ссылка на возможный документ согласия", separate)
            )
    return check


def _operator_check(data: ComplianceInput) -> Check:
    title = "Реестр операторов персональных данных"
    if not data.inns and individual_operator(_trusted_policy_text(data)):
        return Check(
            GROUP_152,
            title,
            Status.UNKNOWN,
            "По политике оператор — физическое лицо: реквизитов компании у него нет, поэтому "
            "ИНН на сайте не ищется и реестр операторов не проверялся.",
        )
    if not data.inns:
        return Check(
            GROUP_152,
            title,
            Status.UNKNOWN,
            "ИНН компании на сайте не найден, поэтому реестр не проверялся.",
            "Укажите реквизиты компании на сайте. Проверить реестр можно командой "
            "suveren company <ИНН>.",
        )
    inn = data.inns[0]
    from_ad = (
        f" ИНН взят из маркировки рекламы на сайте: рекламодатель «{data.inn_from_ad}» носит "
        "имя сайта, других реквизитов на проверенных страницах нет."
        if data.inn_from_ad
        else ""
    )
    if data.operator_error:
        return Check(
            GROUP_152, title, Status.UNKNOWN, f"ИНН {inn}: {data.operator_error}.{from_ad}"
        )
    if data.operator is None:
        return Check(
            GROUP_152,
            title,
            Status.WARN,
            f"Организация с ИНН {inn} не найдена в реестре операторов персональных данных."
            + from_ad,
            "Подайте уведомление в Роскомнадзор: это обязательно почти для всех операторов "
            "до начала обработки данных (152-ФЗ, ст. 22).",
            evidence=[
                Evidence("html", "ИНН на сайте", inn),
                Evidence("registry", "Реестр операторов Роскомнадзора, поиск по ИНН", ""),
                source(asked(RKN_SOURCE)),
            ],
        )
    op = data.operator
    since = op.registered.strftime("%d.%m.%Y") if op.registered else "?"
    # The register keeps names as typed: "ОТВЕТСТВЕННОСТЬЮ  "НЕВОСОФТ"" had two spaces.
    name = " ".join(op.name.split())
    return Check(
        GROUP_152,
        title,
        Status.OK,
        f"{name} (ИНН {inn}) в реестре: № {op.reg_number} от {since}.{from_ad}",
        link=op.url,
        evidence=[source(asked(RKN_SOURCE))],
    )


def policy_target(
    page: Page, extras: list[tuple[str, Page]], base: str
) -> tuple[str, str | None] | None:
    """(URL, None) for a policy link, or (URL, link text) for a user agreement to fall
    back on. The link may only be in an inner page's footer, so those are searched too."""
    if not base:
        return None
    external = None
    own = registrable_domain(url_host(base))
    for url, candidate in [(base, page), *extras]:
        found = find_policy_link(candidate.links, url)
        if found and registrable_domain(url_host(found)) == own:
            return found, None
        external = external or found
    if external:
        return external, None
    legal = find_legal_link(page.links, base)
    return (legal[0], legal[1]) if legal else None


async def fetch_policy(
    client: httpx.AsyncClient, url: str, prefetched: FetchedPage | None = None
) -> PolicyInfo:
    info = PolicyInfo(url=url)
    parts = split_url(url)
    if parts is None or parts.scheme not in ("http", "https") or not parts.hostname:
        info.error = "некорректный адрес ссылки"
        return info
    is_pdf = False
    if (
        prefetched is not None
        and prefetched.status is not None
        and 200 <= prefetched.status < 300
        and parts.path.casefold().endswith(".pdf")
    ):
        # A browser can return its own HTML viewer rather than the bytes of a PDF.
        prefetched = None
    if prefetched is not None:
        status, html = prefetched.status, prefetched.html
        info.document_url = prefetched.url
    else:
        try:
            resp = await get_once_more(client, url)
        except httpx.TimeoutException:
            info.error = "сайт не ответил вовремя"
            return info
        except httpx.HTTPError as exc:
            info.error = describe(exc)
            return info
        if resp.status_code in (404, 410):
            # One stale edge may answer 404 before the page becomes available.
            with contextlib.suppress(httpx.HTTPError):
                resp = await client.get(url)
        status = resp.status_code
        info.document_url = str(resp.url)
        if resp.extensions.get(BODY_LIMIT_REACHED) or PACKED_HEADER in resp.headers:
            info.unreadable = "получен неполный или нераспакованный ответ"
        content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        is_pdf = resp.content[:1024].lstrip().startswith(b"%PDF-")
        if not is_pdf and content_type == "application/pdf":
            html = ""
        else:
            html = "" if is_pdf else resp.text

    if status in (404, 410):
        info.error = f"такой страницы нет (код {status})"
        return info
    if status is None or not 200 <= status < 300:
        info.error = f"ответ с кодом {status}" if status is not None else "нет статуса ответа"
        return info
    info.fetched = True
    if status == 206 or (not is_pdf and len(html) > MAX_HTML_CHARS):
        info.unreadable = "получен неполный ответ или достигнут лимит размера"
    if info.unreadable:
        return info
    if is_pdf:
        info.is_pdf = True
        return info
    problem = detect_page_problem(status, html, rendered=prefetched is not None)
    if problem or not html.strip():
        info.unreadable = problem or "ответ без читаемого документа"
    else:
        info.text = parse_page(html).text
        info.scripted = "<script" in html.lower()
    return info


async def run_compliance(
    client: httpx.AsyncClient,
    final_url: str | None,
    html: str,
    deps: list[Dependency],
    page_problem: str | None = None,
    extra_pages: list[FetchedPage] | None = None,
    prefetched: dict[str, FetchedPage] | None = None,
    loaded_urls: list[str] | None = None,
    rendered: bool = False,
    https_unanswered: str | None = None,
) -> list[Check]:
    """``prefetched`` holds pages already opened in the browser (the policy, the sign-in
    page), keyed by URL; ``loaded_urls`` are the home page's requests in the browser."""
    page = parse_page(html)
    data = ComplianceInput(
        final_url=final_url, page=page, deps=deps, page_problem=page_problem, rendered=rendered
    )
    data.https_unanswered = https_unanswered
    data.extra = [(p.path, p.html, parse_page(p.html)) for p in extra_pages or []]
    base = final_url or ""
    prefetched = prefetched or {}
    # The sign-in page: foreign sign-in buttons, and sometimes the only policy link
    # (drom.ru links its policy from "При входе вы принимаете...").
    login = await _login_page(client, data, prefetched)
    extras = []
    for p, _, pg in data.extra:
        joined = join_url(base, p)
        extras.append((joined if joined is not None else base, pg))
    if login:
        login_page = parse_page(login.html)
        extras.append((login.url, login_page))
        data.login = (_where(login.url, base), login_page)
    target = policy_target(page, extras, base)
    if target is None or target[1] is not None:
        # No direct link: the policy is often one page away, in a list of documents
        # (beget.com: "Правила и лицензии"). Check that before falling back on an offer.
        via_hub = await _policy_via_hub(client, [(base, page), *extras], base)
        if via_hub:
            target = (via_hub, None)
    if target and target[1] is None:
        data.policy = await fetch_policy(client, target[0], prefetched.get(target[0]))
    elif target and target[1] is not None:
        doc = await fetch_policy(client, target[0], prefetched.get(target[0]))
        if doc.fetched and "персональн" in doc.text.lower():
            doc.indirect_label = target[1][:60]
            data.policy = doc
    if base:
        # A foreign widget cannot provide details for the audited operator. Prefer
        # independent requisites when the operator named by the policy disagrees.
        if site_inn := _site_inn(data):
            data.inns = [site_inn]
        else:
            extra_text = " ".join([*_requisites_text(data), _trusted_policy_text(data)])
            data.inns, _ = await discover_inns(client, base, html, extra_text)
        if not data.inns:
            pages = " ".join([html, *(h for _, h, _ in data.extra)])
            own_ads = own_ad_inns(pages, url_host(base))
            if own_ads:
                data.inns, data.inn_from_ad = [own_ads[0][0]], own_ads[0][1]
    if data.inns:
        try:
            data.operator = await rkn_operator(client, data.inns[0])
        except ModuleError as exc:
            data.operator_error = str(exc)
    checks = evaluate(data, html)
    loaded = {p.path: p.loaded_urls for p in extra_pages or []}
    checks.append(_foreign_login(data, html, loaded_urls or [], loaded, login))
    recommendations = recommendation_check([html, *(h for _, h, _ in data.extra)])
    if recommendations:
        checks.append(recommendations)
    ads = ad_marking_check([("главная", html), *((str(p), h) for p, h, _ in data.extra)])
    if ads:
        checks.append(ads)
    meta = meta_note_check([("главная", html), *((str(p), h) for p, h, _ in data.extra)])
    if meta:
        checks.append(meta)
    return checks


_HUB_TEXT = re.compile(
    r"^(?:документ\w*|правовая информация|правовые документы|юридическая информация|"
    r"правила(?: и лицензии| и документы| сервиса| сайта)?|договор\w*|"
    r"документы и (?:правила|лицензии)|legal|documents)$",
    re.IGNORECASE,
)
MAX_HUBS = 3


def hub_links(pages: list[tuple[str, Page]], base: str) -> list[str]:
    """The site's own pages that list its legal documents, from link text alone."""
    site = registrable_domain(url_host(base))
    found: list[str] = []
    for url, page in pages:
        for link in page.links:
            href = link.href.strip()
            if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            if not _HUB_TEXT.match(" ".join(link.text.split())):
                continue
            absolute = join_url(url, href)
            if absolute is None:
                continue
            if registrable_domain(url_host(absolute)) != site:
                continue
            if absolute not in found:
                found.append(absolute)
    return found[:MAX_HUBS]


async def _policy_via_hub(
    client: httpx.AsyncClient, pages: list[tuple[str, Page]], base: str
) -> str | None:
    for url in hub_links(pages, base):
        doc = await _fetch_html(client, url)
        if (
            doc is None
            or not same_page_site(url, doc.url)
            or detect_page_problem(doc.status, doc.html, rendered=False)
        ):
            continue
        # The hub's table of contents links to its own sections (#politika...); the
        # document itself is the link inside that section (beget.com: a PDF).
        here = defrag_url(doc.url)
        if here is None:
            continue
        links = []
        for link in parse_page(doc.html).links:
            joined = join_url(doc.url, link.href.strip())
            target = defrag_url(joined) if joined is not None else None
            if target is not None and target != here:
                links.append(link)
        found = find_policy_link(links, doc.url)
        if found:
            return found
    return None


async def _login_page(
    client: httpx.AsyncClient, data: ComplianceInput, prefetched: dict[str, FetchedPage]
) -> FetchedPage | None:
    base = data.final_url or ""
    if not base or data.page_problem:
        return None
    url = find_login_page(data.page, base)
    if not url:
        return None
    parts = split_url(url)
    if parts is None or parts.path in {p for p, _, _ in data.extra}:
        return None
    doc = prefetched.get(url) or await _fetch_html(client, url)
    if doc is None:
        data.login_blocked = (_where(url, base), "не получена читаемая HTML-страница")
        return None
    # A redirect to another company's sign-in (Yandex ID, a corporate SSO): its buttons
    # and its policy link are not this site's.
    host = url_host(doc.url)
    if host and not same_page_site(url, doc.url):
        data.login_external = host
        return None
    # A sign-in page is short by nature and often has a captcha, so a bot wall is
    # told apart by having no field to type a login into (drom.ru redirects to /verify).
    wall = bot_wall(doc.status, doc.html)
    fields = {i.type for f in parse_page(doc.html).forms for i in f.inputs}
    if (
        doc.status is None
        or not 200 <= doc.status < 300
        or doc.status == 206
        or not doc.html.strip()
        or len(doc.html) > MAX_HTML_CHARS
        or (wall and not fields & _LOGIN_FIELDS)
    ):
        data.login_blocked = (_where(url, base), wall or f"ответ {doc.status}")
        return None
    return doc


_LOGIN_FIELDS = frozenset({"text", "email", "tel", "password"})


def _foreign_login(
    data: ComplianceInput,
    html: str,
    loaded_urls: list[str],
    extra_loaded: dict[str, list[str]],
    doc: FetchedPage | None,
) -> Check:
    """Look for foreign sign-in on the pages already fetched and on the sign-in page."""
    base = data.final_url or ""
    evidence: list[LoginEvidence] = []
    pages: list[str] = []
    external, interactive = unresolved_login(data.page, html, base)
    shell: str | None = "главная" if interactive else None
    login_target = find_login_page(data.page, base)
    if not data.page_problem:
        evidence += find_evidence(html, data.page, base, "главная", loaded_urls)
        pages.append("главная")
    for path, extra_html, extra in data.extra:
        where = short_path(unquote(path))
        evidence += find_evidence(
            extra_html, extra, join_url(base, path) or base, where, extra_loaded.get(path, [])
        )
        extra_url = join_url(base, path) or base
        ext, modal = unresolved_login(extra, extra_html, extra_url)
        external = external or ext
        if modal or (
            login_target == extra_url
            and _login_shell(extra, extra_html, extra_loaded.get(path, []))
        ):
            shell = where
        if where not in pages:
            pages.append(where)
    if doc and data.login:
        where, login_page = data.login
        evidence += find_evidence(doc.html, login_page, doc.url, where, doc.loaded_urls)
        pages.insert(1 if pages[:1] == ["главная"] else 0, where)  # shown first
        ext, modal = unresolved_login(login_page, doc.html, doc.url)
        external = external or ext
        if modal or _login_shell(login_page, doc.html, doc.loaded_urls):
            shell = where
    return login_check(
        evidence,
        pages,
        data.page_problem,
        shell,
        data.login_blocked,
        data.login_external or external,
    )


def _login_shell(page: Page, html: str, loaded: list[str]) -> bool:
    # A real, short password form isn't a JS shell. A logged request by itself
    # also doesn't prove the application produced any sign-in controls.
    fields = {i.type for form in page.forms for i in form.inputs}
    return bool(
        "<script" in html.lower()
        and not fields & _LOGIN_FIELDS
        and (len(page.text) < 300 or not loaded)
    )


def _where(url: str, base: str) -> str:
    """Path for people; the host too if it is another subdomain (my.drom.ru/sign)."""
    parts = split_url(url)
    if parts is None:
        return short_path(unquote(url))
    path = parts.path or "/"
    base_parts = split_url(base)
    same = parts.hostname == (base_parts.hostname if base_parts is not None else None)
    return short_path(path if same else f"{parts.hostname}{path}")


async def _fetch_html(client: httpx.AsyncClient, url: str) -> FetchedPage | None:
    try:
        resp = await client.get(url)
    except (httpx.HTTPError, httpx.InvalidURL):
        return None
    if (
        "html" not in resp.headers.get("content-type", "html").lower()
        or PACKED_HEADER in resp.headers
        or resp.extensions.get(BODY_LIMIT_REACHED)
        or len(resp.text) > MAX_HTML_CHARS
    ):
        return None
    return FetchedPage(str(resp.url), resp.status_code, resp.text)
