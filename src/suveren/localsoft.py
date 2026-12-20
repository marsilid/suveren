"""Code that programs on the operator's own computer put into every page.

An antivirus that checks web traffic (Kaspersky) or a system-wide ad blocker
(AdGuard for Windows and macOS) adds its own script to each page the browser opens.
In --browser mode that script came out as code the site loads: "Кто подключает
сторонний код" showed kaspersky-labs.com (DVORYAN, 2.2.2). It says something about
the machine the check ran on, not about the site, so it is taken out of what the
browser saw, and the report says in one line that such a program is at work.

Only hosts known for certain to be injected locally are listed. ESET and Dr.Web filter
traffic too, but no address of a script they add to pages is confirmed; one goes here
when a report shows it.
"""

from __future__ import annotations

import html as markup
import re
from collections import defaultdict, deque
from dataclasses import replace
from typing import TYPE_CHECKING

from suveren.crawl import FetchedPage
from suveren.page import document_base
from suveren.utils import join_url, url_host

if TYPE_CHECKING:
    from suveren.collect import Facts

# host suffix -> program
HOSTS: dict[str, str] = {
    # gc.kis.v2.scr.kaspersky-labs.com/<id>/main.js and the like: Kaspersky Internet
    # Security, Total Security, Standard/Plus/Premium.
    "kaspersky-labs.com": "Kaspersky",
    # https://local.adguard.org/?ts=…&type=content-script: AdGuard's own local address.
    "local.adguard.org": "AdGuard",
}

# <script src=…>, <link href=…> (the injected styles), with the closing tag if any.
_TAG = re.compile(
    r"<(script|link|img|source|iframe|embed|video|audio|object)\b[^>]*?\b(?:src|href|data)\s*=\s*[\"']?([^\"'\s>]+)[^>]*>(?:\s*</\1\s*>)?",
    re.IGNORECASE,
)


def program_of(url: str) -> str | None:
    """The local program that injected ``url``, or None for anything else."""
    host = url_host(url).rstrip(".")
    for suffix, name in HOSTS.items():
        if host == suffix or host.endswith("." + suffix):
            return name
    return None


def scrub_html(
    html: str, found: set[str], *, base: str = "", excluded: set[str] | None = None
) -> str:
    """``html`` without the tags that load a local program's code; names go to ``found``."""

    def drop(m: re.Match[str]) -> str:
        raw = markup.unescape(m.group(2))
        url = join_url(base, raw) or raw
        name = program_of(url)
        if name:
            found.add(name)
            return ""
        if excluded and url in excluded:
            return ""
        return m.group(0)

    return _TAG.sub(drop, html)


def scrub_urls(urls: list[str], found: set[str]) -> list[str]:
    kept = []
    for url in urls:
        name = program_of(url)
        if name:
            found.add(name)
        else:
            kept.append(url)
    return kept


def _local_only(parents: dict[str, set[str]], found: set[str]) -> set[str]:
    """Descendants of local software minus those also reachable from a non-local root.

    Work on exact URLs per page, not domains. A missing parent (including a DevTools
    gap) is an independent possible cause: do not discard that resource as local.
    """
    children: dict[str, set[str]] = defaultdict(set)
    nodes = set(parents)
    for url, origins in parents.items():
        for origin in origins:
            children[origin].add(url)
            nodes.add(origin)
    local: set[str] = set()
    for url in nodes:
        if name := program_of(url):
            local.add(url)
            found.add(name)
    if not local:
        return set()

    def reachable(roots: set[str], stop: set[str]) -> set[str]:
        seen = roots - stop
        pending = deque(seen)
        while pending:
            for child in children.get(pending.popleft(), ()):
                if child not in seen and child not in stop:
                    seen.add(child)
                    pending.append(child)
        return seen

    external_roots = {u for u in nodes if not parents.get(u)}
    return reachable(local, set()) - reachable(external_roots, local)


def _scrub_page(page: FetchedPage, found: set[str]) -> FetchedPage:
    excluded = _local_only(page.resource_loaders, found)
    return replace(
        page,
        html=scrub_html(
            page.html, found, base=document_base(page.url, page.html), excluded=excluded
        ),
        loaded_urls=[u for u in scrub_urls(page.loaded_urls, found) if u not in excluded],
        resource_loaders={
            u: origins - excluded
            for u, origins in page.resource_loaders.items()
            if u not in excluded
        },
    )


def clean(facts: Facts) -> None:
    """Take the local programs' code out of what the browser saw, and say so once."""
    found: set[str] = set()
    parents = {url: set(origins) for url, origins in facts.resource_loaders.items()}
    for url, loader in facts.initiators.items():
        parents.setdefault(url, set()).add(loader)
    excluded = _local_only(parents, found)
    base = facts.final_url or f"https://{facts.host}{facts.start_path}"
    facts.html = scrub_html(
        facts.html, found, base=document_base(base, facts.html), excluded=excluded
    )
    facts.loaded_urls = [u for u in scrub_urls(facts.loaded_urls, found) if u not in excluded]
    facts.resource_loaders = {
        u: origins - excluded for u, origins in parents.items() if u not in excluded
    }
    # Keep a legitimate alternate cause when the first graph edge pointed at local code.
    facts.initiators = {
        u: (old if old not in excluded else min(facts.resource_loaders[u]))
        for u, old in facts.initiators.items()
        if facts.resource_loaders.get(u)
    }
    facts.extra_pages = [_scrub_page(p, found) for p in facts.extra_pages]
    facts.prefetched = {u: _scrub_page(p, found) for u, p in facts.prefetched.items()}
    if found:
        facts.notes.append(
            f"На компьютере, с которого шла проверка, работает программа, которая вставляет "
            f"свой код в страницы ({', '.join(sorted(found))}). Этот код не учтён как код сайта."
        )
