"""Find the company's ИНН on its website: home page, then contacts/requisites pages."""

from __future__ import annotations

import re

import httpx

from suveren.crawl import MAX_HTML_CHARS, same_page_site
from suveren.inn import drop_third_party, find_inns
from suveren.net import BODY_LIMIT_REACHED, PACKED_HEADER
from suveren.page import Page, parse_page
from suveren.utils import join_url, split_url, url_host

_CONTACT_TEXT = re.compile(
    r"реквизит|контакт|о компании|о нас|юридическ|правов|requisites|contacts?|about", re.IGNORECASE
)
# The site's own details live on these pages; an ИНН in an article, a company blog
# (/companies/haulmont/news/...), a product card or a review belongs to someone else.
_REQUISITES_PATH = re.compile(
    r"/(?:rekvizit\w*|requisites?|contacts?|kontakt\w*|about(?:-us)?|o-nas|o-kompanii|company"
    r"|oferta|offer|legal|privacy(?:-policy)?|policy|politika\w*)(?:\.\w{2,4})?/?$",
    re.IGNORECASE,
)
MAX_EXTRA_PAGES = 3


def contact_links(page: Page, base: str) -> list[str]:
    """Same-site links that usually carry company details, best first."""
    scored: dict[str, int] = {}
    for link in page.links:
        href = link.href.strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        joined = join_url(base, href)
        if joined is None:
            continue
        url = joined.split("#", 1)[0]
        parts = split_url(url)
        if parts is None:
            continue
        if not same_page_site(base, url) or url.rstrip("/") == base.rstrip("/"):
            continue
        score = 0
        if "реквизит" in link.text.lower() or "rekvizit" in href or "requisites" in href:
            score += 3
        if _CONTACT_TEXT.search(link.text):
            score += 2
        if is_requisites_path(parts.path):
            score += 1
        if score:
            scored[url] = max(score, scored.get(url, 0))
    return [url for url, _ in sorted(scored.items(), key=lambda item: -item[1])]


def is_requisites_path(path: str) -> bool:
    """Whether the page at ``path`` is where a site states its own company details."""
    return bool(_REQUISITES_PATH.search(path))


async def discover_inns(
    client: httpx.AsyncClient, base: str, html: str, extra_text: str = ""
) -> tuple[list[str], str | None]:
    """Return (ИНН list, URL where they were found). ``extra_text`` must come only from
    the site's own documents (policy, contacts, requisites), not from any inner page."""
    # A document names its operator first and the third parties after it: kp.ru's policy
    # opens with the publisher's ИНН and lists ООО «ВК» twice, for two of its counters.
    # So the documents go by order, the page by how often an ИНН recurs (its footer).
    # ИНН of a service whose widget is on the page (VK's in its block) is not the owner's.
    own = {url_host(base)}
    inns = list(dict.fromkeys(find_inns(extra_text, first=True) + find_inns(html)))
    inns = drop_third_party(inns, own)
    if inns:
        return inns, base
    for url in contact_links(parse_page(html), base)[:MAX_EXTRA_PAGES]:
        try:
            resp = await client.get(url)
        except (httpx.HTTPError, httpx.InvalidURL):
            continue
        if (
            resp.status_code != 200
            or not same_page_site(base, str(resp.url))
            or resp.extensions.get(BODY_LIMIT_REACHED)
            or PACKED_HEADER in resp.headers
            or "html" not in resp.headers.get("content-type", "html").lower()
            or len(resp.text) > MAX_HTML_CHARS
        ):
            continue
        inns = drop_third_party(find_inns(parse_page(resp.text).text), own)
        if inns:
            return inns, str(resp.url)
    return [], None
