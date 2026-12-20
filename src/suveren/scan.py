"""One full scan: collect facts, analyse dependencies, run the extra checks."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypeVar

import httpx

from suveren import localsoft, net, trace, unknown
from suveren.analyze import TLS_UNTRUSTED_NOTE, analyze
from suveren.blocklist import run_blocklist
from suveren.catalog import BY_ID
from suveren.checks import GROUP_152, Check, Status
from suveren.collect import Collector, Facts, collect, make_client, page_problem
from suveren.compliance import policy_target, run_compliance
from suveren.consent import ConsentProbe, consent_check
from suveren.crawl import (
    DEFAULT_PAGES,
    MAX_HTML_CHARS,
    SITEMAP_PAGES,
    FetchedPage,
    fetch_pages,
    pick_from_sitemap,
    pick_links,
    same_page_site,
    sitemap_urls,
)
from suveren.cutoff import GROUP_CUT, PAGE_TITLE, infra_check, run_cutoff
from suveren.dataflow import run_dataflow
from suveren.dnsutil import ResolverMode, create_resolver
from suveren.dnszone import run_zone_checks
from suveren.errors import InvalidTargetError, ModuleError
from suveren.formleaks import TITLE as FORM_TITLE
from suveren.formleaks import pages_with_fields, run_form_leaks
from suveren.logins import find_login_page
from suveren.mailsec import run_mail_checks
from suveren.models import Report
from suveren.ownership import authorized_https
from suveren.ownsite import run_own_site_checks
from suveren.page import parse_page
from suveren.plugins import Plugin, PluginContext, run_plugins
from suveren.render import EXTRA_SETTLE_MS, BrowserSession
from suveren.scenarios import build as build_scenarios
from suveren.subdomains import run_subdomain_checks
from suveren.utils import join_url, parse_target, split_url, url_host
from suveren.websec import GROUP_WEB, run_web_checks

# progress(stage, seconds): seconds is None when the stage starts, then its duration.
Progress = Callable[[str, float | None], None]
T = TypeVar("T")


def _quiet(stage: str, seconds: float | None) -> None:
    pass


@asynccontextmanager
async def _stage(progress: Progress, name: str) -> AsyncIterator[None]:
    progress(name, None)
    started = time.perf_counter()
    with trace.step(f"этап: {name}"):
        yield
    # Only a stage that finished gets its tick; a failed one is told by the error.
    progress(name, time.perf_counter() - started)


async def run_scan(
    host: str,
    *,
    timeout: float = 10.0,
    dns_mode: ResolverMode = "auto",
    compliance: bool = True,
    blocklist: bool = True,
    mail: bool = True,
    subdomains: bool = True,
    security: bool = True,
    refresh: bool = False,
    browser: bool = False,
    pages: int = DEFAULT_PAGES,
    progress: Progress | None = None,
    only: frozenset[str] | set[str] | None = None,
    required: frozenset[str] | set[str] | None = None,
    cutoff: bool = False,
    formleaks: bool = False,
    ownsite: bool = False,
    authorized_host: str | None = None,
    form_phone: str | None = None,
    plugins: list[Plugin] | None = None,
    dkim_selectors: list[str] | None = None,
    start_path: str = "/",
    start_scheme: str | None = None,
) -> Report:
    """``start_path``: the page the user named, opened instead of the root.
    ``only``: IDs of the checks to report (from ``--checks``); None reports all.
    ``required``: IDs in that selection that must have a result; None requires all of them.
    ``authorized_host``: exact hostname confirmed by the caller's ownership check;
    no authorization is inferred from HTML, DNS parent names, or redirects.
    ``form_phone``: the owner's own number for the form experiment (ten digits).
    ``dkim_selectors``: the owner's DKIM selectors, tried on top of the common ones."""
    if (ownsite or formleaks) and (not ownsite or not authorized_host or authorized_host != host):
        raise ModuleError("активные проверки требуют подтверждения именно указанного сайта")
    # Library callers must obey the same addressing contract as the CLI. Never
    # reinterpret an invalid host, scheme or path as another site.
    host = parse_target(host, domain_only=True).host
    if start_scheme not in (None, "http", "https") or not start_path.startswith("/"):
        raise InvalidTargetError("недопустимая схема или путь начальной страницы")
    parsed_start = parse_target(f"{start_scheme or 'https'}://{host}{start_path}")
    start_path = parsed_start.path
    net.reset_offline()  # one site's dead route must not silence the next site's scan
    run = _Run(host, timeout, dns_mode, refresh, progress or _quiet)
    started = datetime.now(UTC)
    async with _stage(run.progress, "DNS, почта, хостинг, сертификат, страница"):
        facts = await collect(
            host,
            timeout=timeout,
            dns_mode=dns_mode,
            start_path=start_path,
            start_scheme=start_scheme,
        )
    # Subdomains need only the domain and mostly wait on DNS and the certificate logs (up
    # to two minutes on sberbank.ru): they run alongside the other stages, not after them.
    sub_started = time.perf_counter()
    sub_task = (
        asyncio.create_task(_subdomains(facts.domain, dns_mode, timeout, refresh))
        if subdomains
        else None
    )
    try:
        browser_complete = await _load_pages(
            run, facts, browser=browser, pages=pages, consent=compliance
        )
        report = analyze(facts, started_at=started)
        report.requested_path = start_path
        report.requested_scheme = start_scheme
        if browser:
            report.facts["browser_complete"] = bool(browser_complete)
        report.facts["scan_scope"] = {
            # Effective settings, not raw user URLs or query strings.
            "modules": [
                name
                for name, enabled in (
                    ("compliance", compliance), ("blocklist", blocklist), ("mail", mail),
                    ("security", security), ("subdomains", subdomains), ("cutoff", cutoff),
                    ("formleaks", formleaks), ("ownsite", ownsite),
                )
                if enabled
            ],
            "browser": browser,
            "pages": pages,
            "dns_mode": dns_mode,
            "selected_checks": sorted(only) if only is not None else None,
            "required_checks": (
                sorted(only if required is None else required & only)
                if only is not None
                else None
            ),
        }  # fmt: skip
        unseen = _unknown_domains(facts, host)
        report.facts["unknown_domains"] = sorted(unseen)
        unknown.record(unseen, host)

        await _laws_and_blocks(run, facts, report, compliance=compliance, blocklist=blocklist)
        if mail:
            await _mail_stage(run, facts, report, dkim_selectors or ())
        if security:
            await _security_stage(run, facts, report)
        if sub_task is not None:
            # Started next to the other stages; waited for here so the report keeps its order.
            if not sub_task.done():
                run.progress(SUBDOMAIN_STAGE, None)
            checks, data = await sub_task
            run.progress(SUBDOMAIN_STAGE, time.perf_counter() - sub_started)
            report.checks += checks
            report.facts["subdomains"] = data
        await _experiments(
            run,
            facts,
            report,
            cutoff=cutoff,
            ownsite=ownsite,
            formleaks=formleaks,
            authorized_host=authorized_host,
            form_phone=form_phone,
            only=only,
        )
        if plugins:
            await _plugins_stage(run, facts, report, plugins)

        # Scenarios join what the modules found; they open the report.
        report.checks = build_scenarios(report.checks, report.dependencies, facts.domain) + (
            report.checks
        )
        if only is not None:
            report.checks = narrow(report.checks, only, required=required)
        report.finished_at = datetime.now(UTC)
        return report
    finally:
        if sub_task is not None and not sub_task.done():
            sub_task.cancel()


@dataclass(frozen=True)
class _Run:
    """What every stage of one scan shares."""

    host: str
    timeout: float
    dns_mode: ResolverMode
    refresh: bool
    progress: Progress


async def _load_pages(run: _Run, facts: Facts, *, browser: bool, pages: int, consent: bool) -> bool:
    """The home page in a browser (``--browser``), then the inner pages over plain HTTP
    when the browser did not already read them."""
    browser_complete = False
    if browser:
        async with _stage(
            run.progress, "Сайт в браузере" + (f" (до {pages + 1} стр.)" if pages else "")
        ):
            try:
                await _render_site(
                    facts, run.host, timeout=max(run.timeout, 25.0), pages=pages, consent=consent
                )
                browser_complete = facts.rendered and not facts.page_problem
            except ModuleError as exc:
                fallback = (
                    "Использован обычный HTML." if not facts.rendered else "Получены не все данные."
                )
                facts.notes.append(f"Режим --browser не завершён: {exc}. {fallback}")
            localsoft.clean(facts)
    if pages and not facts.rendered and facts.html and not facts.page_problem:
        async with (
            _stage(run.progress, f"Внутренние страницы (до {pages})"),
            make_client(run.timeout) as client,
        ):
            links = pick_links(parse_page(facts.html), facts.final_url or "", pages)
            # Form pages the home page doesn't link to (a contacts page only in the
            # footer menu drawn by a script) are often in the sitemap.
            if remaining := max(0, pages - len(links)):
                links += pick_from_sitemap(
                    await sitemap_urls(client, facts.final_url or ""),
                    facts.final_url or "",
                    set(links),
                    limit=min(remaining, SITEMAP_PAGES),
                )
            skipped: Counter[str] = Counter()
            fetched = await fetch_pages(client, links, skipped=skipped)
            _record_inner(facts, links, fetched, skipped=skipped)

    return browser_complete


async def _laws_and_blocks(
    run: _Run, facts: Facts, report: Report, *, compliance: bool, blocklist: bool
) -> None:
    if not (compliance or blocklist):
        return
    async with make_client(run.timeout) as client:
        if compliance:
            async with _stage(run.progress, "Персональные данные (152-ФЗ)"):
                report.checks += await _compliance(client, facts, report)
                report.checks.append(
                    await _dataflow(client, facts, report, run.host, run.dns_mode, run.timeout)
                )
        if blocklist:
            async with _stage(run.progress, "Реестр блокировок"):
                readable = bool(facts.html) and not facts.page_problem
                ip_incomplete = "web" in facts.dns_unanswered
                ips = [n.ip for n in facts.web]
                checks, notes = await run_blocklist(
                    client,
                    run.host,
                    ips if ips or not ip_incomplete else None,
                    refresh=run.refresh,
                    ip_incomplete=ip_incomplete,
                    third_party=unknown.third_party_hosts(_page_urls(facts, run.host), run.host)
                    if readable
                    else None,
                )
            report.checks += checks
            report.notes += notes


async def _mail_stage(
    run: _Run, facts: Facts, report: Report, dkim_selectors: list[str] | tuple[str, ...]
) -> None:
    async with (
        _stage(run.progress, "Защита почты от подделки"),
        make_client(run.timeout) as client,
    ):
        resolver, _ = await create_resolver(run.dns_mode, run.timeout, client)
        report.checks += await run_mail_checks(
            resolver, client, facts.domain, dkim_selectors, refresh=run.refresh
        )


async def _security_stage(run: _Run, facts: Facts, report: Report) -> None:
    if facts.html or facts.headers:
        async with (
            _stage(run.progress, "Безопасность сайта"),
            make_client(run.timeout) as client,
        ):
            resolver, _ = await create_resolver(run.dns_mode, run.timeout, client)
            checks, data = await run_web_checks(facts, resolver, client, run.timeout)
            report.checks += checks
            if any(c.id == "SUV-WEB-008" for c in checks):  # TLS: says it better
                report.notes = [n for n in report.notes if n != TLS_UNTRUSTED_NOTE]
            svg = data.pop("script_graph_svg", "")
            if svg:
                report.media["script_graph_svg"] = svg.encode("utf-8")
            report.facts["web_security"] = data
    else:
        # No page and no headers: say so, or the section silently vanishes (gosuslugi.ru).
        report.checks.append(
            Check(
                GROUP_WEB,
                "Заголовки безопасности (CSP, HSTS и другие)",
                Status.UNKNOWN,
                "Не проверено: главная страница не загрузилась.",
            )
        )
    # DNS only, so it runs even when the page did not load.
    async with _stage(run.progress, "CAA и DNSSEC"), make_client(run.timeout) as client:
        resolver, _ = await create_resolver(run.dns_mode, run.timeout, client)
        https = not facts.final_url or facts.final_url.startswith("https://")
        report.checks += await run_zone_checks(resolver, facts.host, https=https)


async def _experiments(
    run: _Run,
    facts: Facts,
    report: Report,
    *,
    cutoff: bool,
    ownsite: bool,
    formleaks: bool,
    authorized_host: str | None,
    form_phone: str | None,
    only: frozenset[str] | set[str] | None = None,
) -> None:
    """The opt-in stages, in this order: cutting the foreign services off, the owner's own
    site, the form experiment."""
    if cutoff:
        async with (
            _stage(run.progress, "Отключение иностранных сервисов (3 загрузки)"),
            make_client(run.timeout) as client,
        ):
            report.checks += await _cutoff(
                client, facts, report, run.host, run.dns_mode, run.timeout
            )
    if ownsite:
        async with (
            _stage(run.progress, "Свой сайт: служебные файлы и TLS"),
            make_client(run.timeout) as client,
        ):
            report.checks += await run_own_site_checks(
                client, run.host, run.timeout, authorized_host=authorized_host, only=only
            )
    if formleaks and (only is None or "SUV-PD-012" in only):
        async with (
            _stage(run.progress, "Данные из форм до отправки (браузер)"),
            make_client(run.timeout) as client,
        ):
            report.checks.append(
                await _form_leaks(
                    client,
                    facts,
                    report,
                    run.host,
                    run.dns_mode,
                    run.timeout,
                    form_phone,
                    authorized_host=authorized_host,
                )
            )


async def _plugins_stage(run: _Run, facts: Facts, report: Report, plugins: list[Plugin]) -> None:
    async with _stage(run.progress, "Плагины"):
        ctx = PluginContext(
            run.host,
            facts.domain,
            facts.final_url,
            "" if facts.page_problem else facts.html,
            dict(facts.headers),
            [d.to_dict() for d in report.dependencies],
        )
        report.checks += await run_plugins(plugins, ctx, metadata=report.plugins)


SUBDOMAIN_STAGE = "Поддомены и их захват"


async def _subdomains(
    domain: str, dns_mode: ResolverMode, timeout: float, refresh: bool
) -> tuple[list[Check], dict[str, Any]]:
    async with (
        make_client(timeout) as client,
        make_client(timeout, verify=False) as page_client,
    ):
        # Forgotten subdomains often have broken certificates; the page is only read.
        resolver, _ = await create_resolver(dns_mode, timeout, client)
        return await run_subdomain_checks(resolver, client, page_client, domain, refresh=refresh)


async def _cutoff(
    client: httpx.AsyncClient,
    facts: Facts,
    report: Report,
    host: str,
    dns_mode: ResolverMode,
    timeout: float,
) -> list[Check]:
    checks = [infra_check(report.dependencies)]
    if not facts.html or facts.page_problem:
        checks.append(
            Check(
                GROUP_CUT,
                PAGE_TITLE,
                Status.UNKNOWN,
                f"Не проверено: {facts.page_problem or 'главная не загрузилась'}.",
            )
        )
        return checks
    resolver, _ = await create_resolver(dns_mode, timeout, client)
    try:
        check, result, shots = await run_cutoff(
            facts.final_url or f"https://{host}/",
            host,
            Collector(resolver, client, timeout),
            timeout=max(timeout, 25.0),
            # The HTML as the server sent it; in --browser mode it is already rendered.
            raw_html=None if facts.rendered else facts.html,
        )
    except Exception as exc:  # the experiment must never take the whole scan down
        reason = str(exc) if isinstance(exc, ModuleError) else f"ошибка браузера ({exc!r:.120})"
        checks.append(Check(GROUP_CUT, PAGE_TITLE, Status.UNKNOWN, f"Не проверено: {reason}."))
        return checks
    report.facts["cutoff"] = result.to_dict()
    report.media.update({f"cutoff_{k}": v for k, v in shots.items() if v})
    return [*checks, check]


async def _form_leaks(
    client: httpx.AsyncClient,
    facts: Facts,
    report: Report,
    host: str,
    dns_mode: ResolverMode,
    timeout: float,
    phone: str | None = None,
    *,
    authorized_host: str | None = None,
) -> Check:
    # A bot wall over plain HTTP is no reason to skip: the experiment runs in a browser,
    # which often gets through. Only a site that did not answer at all is skipped.
    if not facts.html and not facts.final_url:
        reason = facts.page_problem or "главная не загрузилась"
        return Check(GROUP_152, FORM_TITLE, Status.UNKNOWN, f"Не проверено: {reason}.")
    home = facts.final_url or f"https://{host}/"
    if authorized_host != host or not authorized_https(home, authorized_host):
        return Check(
            GROUP_152,
            FORM_TITLE,
            Status.UNKNOWN,
            "Не проверено: конечная страница вне подтверждённого HTTPS-сайта.",
        )
    login = find_login_page(parse_page(facts.html), home)
    urls = pages_with_fields(home, [(p.url, p.html) for p in facts.extra_pages], login)
    resolver, _ = await create_resolver(dns_mode, timeout, client)
    try:
        check, _result, data = await run_form_leaks(
            urls,
            host,
            Collector(resolver, client, timeout),
            timeout=max(timeout, 25.0),
            phone=phone,
            authorized_host=authorized_host,
        )
    except Exception as exc:  # the experiment must never take the whole scan down
        reason = str(exc) if isinstance(exc, ModuleError) else f"ошибка браузера ({exc!r:.120})"
        return Check(GROUP_152, FORM_TITLE, Status.UNKNOWN, f"Не проверено: {reason}.")
    report.facts["form_leaks"] = data
    return check


def narrow(
    checks: list[Check],
    only: frozenset[str] | set[str],
    *,
    required: frozenset[str] | set[str] | None = None,
) -> list[Check]:
    """Keep the selected results and show every missing required result as UNKNOWN."""
    answered = {c.id for c in checks if c.id in only}
    missing = (only if required is None else required & only) - answered
    wanted = {BY_ID[i].module for i in missing if i in BY_ID}
    # Keep module diagnostics even when another check from the module did answer.
    selected = []
    for check in checks:
        spec = BY_ID.get(check.id)
        if check.id in only or (
            check.status is Status.UNKNOWN
            and spec is not None
            and spec.module in wanted
            and (spec.diagnostic or check.id == "SUV-MAIL-001")
        ):
            selected.append(check)
    for i in sorted(missing):
        if (spec := BY_ID.get(i)) is None or spec.diagnostic:
            continue
        selected.append(
            Check(
                group=spec.group,
                title=spec.summary if spec.pattern else spec.title,
                status=Status.UNKNOWN,
                details="Не проверено: в выбранном режиме проверка не дала отдельного результата.",
                id=i,
            )
        )
    return selected


async def _compliance(client: httpx.AsyncClient, facts: Facts, report: Report) -> list[Check]:
    if not facts.html or facts.page_unseen:
        return [
            Check(
                GROUP_152,
                "Проверка 152-ФЗ",
                Status.UNKNOWN,
                f"Не проверено: {facts.page_unseen or facts.page_problem}.",
            )
        ]
    checks = await run_compliance(
        client,
        facts.final_url,
        facts.html,
        report.dependencies,
        page_problem=facts.page_problem,
        extra_pages=facts.extra_pages,
        prefetched=facts.prefetched,
        loaded_urls=facts.loaded_urls,
        rendered=facts.rendered,
        https_unanswered=facts.https_unanswered,
    )
    if facts.consent is not None:
        checks.append(consent_check(facts.consent, facts.host))
        report.facts["consent"] = facts.consent.to_dict()
    return checks


async def _dataflow(
    client: httpx.AsyncClient,
    facts: Facts,
    report: Report,
    host: str,
    dns_mode: ResolverMode,
    timeout: float,
) -> Check:
    """SUV-PD-010: the countries the visitor's data goes to (report.facts["dataflow"])."""
    # Use browser request events as distinct observations, not proof of delivery.
    # An unreadable page may still have browser observations.
    urls = _page_urls(facts, host)
    if facts.rendered and facts.page_problem and not facts.page_unseen:
        base = facts.final_url or f"https://{host}/"
        urls += unknown.resource_urls(facts.html, base) + facts.loaded_urls
    if facts.page_unseen or (facts.page_problem and (not facts.rendered or not urls)):
        why = facts.page_unseen or facts.page_problem or "главная страница не загрузилась"
        return Check(
            GROUP_152,
            "Куда уходят данные посетителя",
            Status.UNKNOWN,
            f"Не проверено: {why}.",
        )
    resolver, _ = await create_resolver(dns_mode, timeout, client)
    landed = url_host(facts.final_url or "") or None
    check, rows = await run_dataflow(
        urls,
        host,
        Collector(resolver, client, timeout),
        landed,
        report.dependencies,
        observed_urls=[
            *facts.loaded_urls,
            *(url for p in facts.extra_pages for url in p.loaded_urls),
        ],
    )
    report.facts["dataflow"] = rows
    return check


def _unknown_domains(facts: Facts, host: str) -> set[str]:
    return unknown.unknown_domains(_page_urls(facts, host), host)


def _page_urls(facts: Facts, host: str) -> list[str]:
    """Everything the pages embed or (in the browser) requested."""
    urls: list[str] = []
    if facts.html and not facts.page_problem and not facts.page_unseen:
        urls += unknown.resource_urls(facts.html, facts.final_url or f"https://{host}/")
        urls += facts.loaded_urls
    for page in facts.extra_pages:
        urls += unknown.resource_urls(page.html, page.url) + page.loaded_urls
    return urls


def _record_inner(
    facts: Facts,
    attempted: list[str],
    pages: list[FetchedPage],
    *,
    rendered: bool = False,
    skipped: Counter[str] | None = None,
) -> None:
    """One coverage decision for HTTP and Chromium. Never count the same final page twice."""
    base = facts.final_url or f"https://{facts.host}{facts.start_path}"
    seen = {base.split("#", 1)[0]}
    reasons = Counter(skipped or {})
    kept: list[FetchedPage] = []
    for p in pages:
        key = p.url.split("#", 1)[0]
        if not same_page_site(base, p.url):
            reasons["external"] += 1
        elif p.status == 206 or len(p.html) > MAX_HTML_CHARS:
            reasons["truncated"] += 1
        elif (
            p.status is None
            or not 200 <= p.status < 300
            or page_problem(p.status, p.html, rendered=rendered)
        ):
            reasons["unreadable"] += 1
        elif key in seen:
            reasons["duplicate"] += 1
        else:
            seen.add(key)
            kept.append(p)
    # open_many omits navigations that failed. Do not lose them or invent URLs for them.
    missing = len(attempted) - len(kept) - reasons.total()
    if missing > 0:
        reasons["unreadable"] += missing
    facts.extra_pages = kept
    facts.inner_attempted = len(attempted)
    facts.inner_skipped = dict(reasons)


async def _render_site(
    facts: Facts, host: str, *, timeout: float, pages: int, consent: bool = False
) -> None:
    async with BrowserSession(timeout=timeout) as session:
        start = facts.final_url or f"{facts.start_scheme or 'https'}://{host}{facts.start_path}"
        # A redirect seen over HTTP is evidence, not the URL to audit in the browser.
        if facts.external_landing:
            start = f"{facts.start_scheme or 'https'}://{host}{facts.start_path}"
        home = await session.open(start, initiators=True)
        facts.final_url, facts.page_status, facts.html = home.final_url, home.status, home.html
        facts.loaded_urls, facts.rendered = home.requests, True
        facts.initiators = home.initiators
        facts.resource_loaders = home.resource_loaders
        facts.browser_headers = home.headers
        if not facts.external_landing:
            facts.home_error = ""
        facts.drop_external_page()
        if not facts.external_landing:
            if home.status == 206 or len(facts.html) > MAX_HTML_CHARS:
                facts.html = ""
                facts.home_error = "получен неполный ответ или достигнут лимит размера"
            elif home.status is None or home.status < 200 or 300 <= home.status < 400:
                facts.html = ""
                facts.home_error = "браузер не подтвердил загрузку HTML-страницы"
            elif "html" not in home.headers.get("content-type", "html").lower():
                facts.html = ""
                facts.home_error = "ответ не содержит HTML-страницу"
        if facts.page_unseen or facts.page_problem:
            return
        home_page = parse_page(home.html)
        if pages:
            links = pick_links(home_page, home.final_url, pages)
            rendered = await session.open_many(links)
            _record_inner(
                facts,
                links,
                [
                    FetchedPage(r.final_url, r.status, r.html, r.requests, r.resource_loaders)
                    for r in rendered
                    if "html" in r.headers.get("content-type", "html").lower()
                ],
                rendered=True,
            )
        # Open the privacy policy here too: over plain HTTP it is often a bot wall.
        extras = [
            (join_url(home.final_url, p.path) or home.final_url, parse_page(p.html))
            for p in facts.extra_pages
        ]
        target = policy_target(home_page, extras, home.final_url)
        parts = split_url(target[0]) if target else None
        urls = (
            [target[0]] if target and parts and not parts.path.casefold().endswith(".pdf") else []
        )
        # And the sign-in page: its buttons are usually drawn by a script.
        login = find_login_page(home_page, home.final_url)
        if login and login not in urls:
            urls.append(login)
        for url in urls:
            with contextlib.suppress(ModuleError):
                doc = await session.open(url, settle_ms=EXTRA_SETTLE_MS)
                facts.prefetched[url] = FetchedPage(
                    doc.final_url, doc.status, doc.html, doc.requests, doc.resource_loaders
                )
        if consent:
            # A fresh visit with no cookies; do not interact with the page's controls.
            facts.consent = consent_walls(await session.consent(home.final_url))


def consent_walls(probe: ConsentProbe) -> ConsentProbe:
    """A bot wall or an error page in place of the page leaves the experiment unanswered:
    no counters there says nothing about the site."""
    for status, html in probe.loads:
        # A 403 from an anti-bot wall can look like a page (ozon.ru, 2026-11-19).
        wall = page_problem(status, html, rendered=True) or (
            f"ответ {status}" if status and status >= 400 else None
        )
        if wall and not probe.problem:
            probe.problem = f"страница в браузере не открылась как обычно ({wall})"
    return probe


async def gather_limited(jobs: list[Callable[[], Awaitable[T]]], limit: int) -> list[T]:
    """Run coroutine factories with at most ``limit`` in flight, keeping order."""
    semaphore = asyncio.Semaphore(limit)

    async def run(job: Callable[[], Awaitable[T]]) -> T:
        async with semaphore:
            return await job()

    return list(await asyncio.gather(*(run(j) for j in jobs)))
