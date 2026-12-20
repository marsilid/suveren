"""Minimise URL data when it crosses into a shareable report, never before analysis."""

from __future__ import annotations

import re
from dataclasses import replace
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlunsplit

from suveren.registry_links import is_public_rkn_card
from suveren.utils import clean_text, split_url

if TYPE_CHECKING:
    from suveren.checks import Check

HIDDEN = "[скрыто]"
_URL_CHARS = r"[^\s<>\"'`«»]"
_REFERENCE = re.compile(
    rf"(?:https?://|(?<![\w:/])//){_URL_CHARS}+"
    rf"|(?<![\w:./@-])(?:\.\.?/|/)(?!/){_URL_CHARS}*"
    rf"|(?<![\w:./@-])(?:[\w.%~+-]+/)*[\w.%~+-]+[?#]{_URL_CHARS}+"
    rf"|(?<![\w/])\?[\w.%~-]+={_URL_CHARS}*",
    re.IGNORECASE,
)
_PRIVATE_SEGMENTS = frozenset(
    {"access-token", "api-key", "auth-token", "confirm", "invite", "otp", "password-reset",
     "recovery", "reset", "secret", "session", "session-id", "token", "verify"}
)  # fmt: skip
_OPAQUE = re.compile(
    r"(?:[+()\d. -]{10,}|[0-9a-f]{24,}|[a-zA-Z0-9_-]{32,}|"
    r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\Z",
    re.IGNORECASE,
)
_REFERENCE_FIELDS = frozenset({"url", "final_url", "uri", "link", "page_url", "script_url"})


def _public_path(path: str) -> str:
    previous_private = False
    out = []
    for raw in path.split("/"):
        segment = raw.partition(";")[0]  # matrix parameters can carry session identifiers too
        decoded = unquote(segment)
        hidden = (
            (previous_private and bool(segment))
            or "@" in decoded
            or bool(_OPAQUE.fullmatch(decoded))
            or any(c in decoded for c in "/\\;?#")
        )
        out.append("redacted" if hidden else segment)
        previous_private = decoded.lower().replace("_", "-") in _PRIVATE_SEGMENTS
    return "/".join(out)


def redact_reference(value: str, *, origin_only: bool = False) -> str:
    """Strip URL credentials, query, and fragment, including in relative references.

    Requests that can include visitor data should export only the origin, not guess
    which parts of an arbitrary path encode an identifier. No request body is needed.
    """
    if not value or (not origin_only and is_public_rkn_card(value)):
        return value
    cleaned = clean_text(value).strip()
    parts = split_url(cleaned)
    if parts is None or parts.scheme not in ("", "http", "https"):
        return HIDDEN
    if (parts.scheme or cleaned.startswith("//")) and not parts.hostname:
        return HIDDEN
    authority = parts.netloc.rsplit("@", 1)[-1]
    path = "/" if origin_only else _public_path(parts.path)
    scheme = cleaned.partition(":")[0] if parts.scheme else ""
    return urlunsplit((scheme, authority, path, "", "")) or "/"


def public_page_identity(path: str | None, scheme: str | None) -> dict[str, str | None]:
    """A comparable start page when safe to save, never a guess from a redirect.

    Different sensitive paths can redact to the same display string. Do not retain
    those values (or a guessable fingerprint), and never compare their placeholders.
    """
    shown: str | None = None
    if isinstance(path, str) and path.startswith("/") and not path.startswith("//"):
        raw = path.partition("?")[0].partition("#")[0]
        if redact_reference(raw) == raw and "redacted" not in raw.split("/"):
            shown = raw
    return {"scheme": scheme or "auto", "path": shown}


def redact_text(value: str, *, origin_only: bool = False) -> str:
    """Clean references embedded in details, notes and evidence without losing prose."""

    def replace_match(match: re.Match[str]) -> str:
        token = match.group()
        # Preserve sentence punctuation, but do not output any of the query string.
        core = token.rstrip(".,;:!?")
        for opener, closer in (("(", ")"), ("[", "]"), ("{", "}")):
            while core.endswith(closer) and core.count(closer) > core.count(opener):
                core = core[:-1]
        if not core or core.lower() in ("http://", "https://"):
            return token
        return redact_reference(core, origin_only=origin_only) + token[len(core) :]

    return _REFERENCE.sub(replace_match, clean_text(value))


def redact_data(value: Any) -> Any:
    """Copy JSON-shaped export data; do not mutate the collector's original facts."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {
            redact_text(k) if isinstance(k, str) else k: (
                redact_reference(v)
                if k in _REFERENCE_FIELDS and isinstance(v, str)
                else redact_data(v)
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact_data(v) for v in value]
    return value


def redact_check(check: Check) -> Check:
    return replace(
        check,
        title=redact_text(check.title),
        details=redact_text(check.details),
        recommendation=redact_text(check.recommendation),
        link=redact_reference(check.link) if check.link else check.link,
        evidence=[
            replace(
                e,
                what=redact_text(e.what),
                value=redact_text(e.value, origin_only=e.kind == "request"),
            )
            for e in check.evidence
        ],
        accepted=redact_data(check.accepted),
    )
