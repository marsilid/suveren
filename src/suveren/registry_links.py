"""Validated public card references built by the register adapter, never by URL detection."""

from __future__ import annotations

import re

RKN_URL = "https://pd.rkn.gov.ru/operators-registry/operators-list/"
_RKN_NUMBER = re.compile(r"[0-9]{2}-(?:[0-9]{2}-)?[0-9]{1,9}")


class _RknCard(str):
    """Provenance marker retained across redaction; JSON inputs are ordinary strings."""

    __slots__ = ()


def rkn_card_number(value: str) -> bool:
    return _RKN_NUMBER.fullmatch(value) is not None


def rkn_card(number: str) -> str:
    return _RknCard(f"{RKN_URL}?id={number}") if rkn_card_number(number) else RKN_URL


def is_public_rkn_card(value: str) -> bool:
    prefix = RKN_URL + "?id="
    return (
        isinstance(value, _RknCard)
        and value.startswith(prefix)
        and rkn_card_number(value[len(prefix) :])
    )
