"""Presentation helpers for the offline technical report; never perform a lookup."""

from __future__ import annotations

import ipaddress
import re

from suveren.checks import Check, Status
from suveren.utils import split_url, url_host

_IP_EVIDENCE = re.compile(r"IP ([0-9A-Fa-f:.]+)(?: \((AS[0-9]+)\))?")


def network_evidence(value: str) -> tuple[list[str], list[str], int] | None:
    """Collapse only complete, unambiguous IP lists. Keep all distinct records."""
    records = list(dict.fromkeys(item.strip() for item in value.split(",")))
    if len(records) < 3:
        return None
    networks: list[str] = []
    addresses: set[str] = set()
    for item in records:
        match = _IP_EVIDENCE.fullmatch(item)
        if match is None:
            return None
        try:
            addresses.add(str(ipaddress.ip_address(match[1])))
        except ValueError:
            return None
        if match[2] and match[2] not in networks:
            networks.append(match[2])
    return records, networks, len(addresses)


def hidden_source_path(url: str) -> bool:
    """A privacy placeholder is not a link to the original document."""
    parts = split_url(url)
    return bool(parts and "redacted" in parts.path.split("/"))


def source_label(check: Check, url: str) -> str:
    """Describe the actual destination, not a document inferred from the check title."""
    host = url_host(url).removeprefix("www.")
    if check.id == "SUV-PD-001":
        kind = "Проверить ссылку-кандидат" if check.status is Status.UNKNOWN else "Ссылка на сайте"
    elif check.id.startswith("SUV-BLK-"):
        kind = "Источник списка"
    else:
        kind = "Источник"
    return f"{kind}: {host}"


def check_rows(items: list[Check]) -> tuple[list[Check], list[Check]]:
    """Show actual findings before unknowns. Keep every anchor in the detailed view."""
    findings = [c for c in items if c.status in (Status.FAIL, Status.WARN)]
    unknown = [c for c in items if c.status is Status.UNKNOWN]
    policy_ids = {"SUV-PD-001", "SUV-PD-002", "SUV-PD-011"}
    related = [c for c in unknown if c.id in policy_ids]
    # Group only when the presence of the policy itself is unresolved. A verified
    # PDF whose contents are unknown is a different result, not a missing policy.
    if len(related) >= 2 and any(c.id == "SUV-PD-001" for c in related):
        return findings + [c for c in unknown if c.id not in policy_ids] + related, related
    return findings + unknown, []
