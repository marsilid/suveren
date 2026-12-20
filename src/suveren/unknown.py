"""External domains that pages load but the service database doesn't know yet.

Every scan records them locally (nothing is sent anywhere); `suveren unknown`
lists the most frequent ones, which is the quickest way to grow the database.
"""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from typing import Any

from suveren.cache import cache_dir
from suveren.page import active_markup, document_base
from suveren.services import request_services
from suveren.utils import join_url, registrable_domain, split_url

_RESOURCE = re.compile(
    r"<(?:script|iframe|link|img|source|embed|video|audio)\b[^>]*?\s(?:src|href)\s*=\s*[\"']([^\"']+)",
    re.IGNORECASE,
)
MAX_EXAMPLES = 5
# The tally names the sites that were checked, so it is kept small: the domains seen
# most recently, then most often, stay.
MAX_DOMAINS = 2000


# A commented-out tag loads nothing: pk.altstu.ru keeps an old YouTube player in a
# comment next to its RUTUBE ones, and "data goes to YouTube (USA)" came of it (redfox0).
_COMMENT = re.compile(r"<!--.*?(?:-->|$)", re.DOTALL)


def resource_urls(html: str, base: str) -> list[str]:
    """Absolute URLs of resources a page embeds (scripts, styles, frames, media)."""
    html = active_markup(_COMMENT.sub("", html))
    base = document_base(base, html)
    urls = []
    for raw in _RESOURCE.findall(html):
        if raw.startswith(("data:", "javascript:", "#", "mailto:")):
            continue
        url = join_url(base, raw)
        if url is not None:
            urls.append(url)
    return urls


def _known(url: str) -> bool:
    return bool(request_services(url))


def third_party_hosts(urls: Iterable[str], site: str) -> set[str]:
    """Host names of URLs outside the site's own registrable domain."""
    own = registrable_domain(site)
    hosts = set()
    for url in urls:
        parts = split_url(url)
        if parts is None:
            continue
        host = (parts.hostname or "").lower().rstrip(".")
        if (
            host
            and "." in host
            and not host.replace(".", "").isdigit()
            and registrable_domain(host) != own
        ):
            hosts.add(host)
    return hosts


def unknown_domains(urls: Iterable[str], site: str) -> set[str]:
    """Registrable domains of third-party URLs no service pattern recognises."""
    own = registrable_domain(site)
    found: set[str] = set()
    for url in urls:
        parts = split_url(url)
        if parts is None:
            continue
        host = (parts.hostname or "").lower()
        if not host or "." not in host or host.replace(".", "").isdigit():
            continue
        domain = registrable_domain(host)
        if domain == own or _known(url):
            continue
        found.add(domain)
    return found


def _store() -> Path:
    return cache_dir() / "unknown-hosts.json"


def load() -> dict[str, dict[str, Any]]:
    try:
        return json.loads(_store().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def record(domains: Iterable[str], site: str) -> None:
    """Add one scan's unknown domains to the local tally (best effort)."""
    domains = sorted(set(domains))
    if not domains:
        return
    data = load()
    today = date.today().isoformat()
    for domain in domains:
        entry = data.setdefault(domain, {"count": 0, "sites": [], "last": today})
        if site not in entry["sites"]:
            entry["count"] += 1
            if len(entry["sites"]) < MAX_EXAMPLES:
                entry["sites"].append(site)
        entry["last"] = today
    if len(data) > MAX_DOMAINS:
        keep = sorted(data, key=lambda d: (data[d].get("last", ""), data[d].get("count", 0)))
        for domain in keep[: len(data) - MAX_DOMAINS]:
            del data[domain]
    with contextlib.suppress(OSError):
        _store().parent.mkdir(parents=True, exist_ok=True)
        _store().write_text(json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8")


def clear() -> None:
    with contextlib.suppress(OSError):
        _store().unlink()
