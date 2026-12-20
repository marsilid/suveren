"""Minimal HTML structure extraction: links, forms and visible text."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from suveren.utils import join_url

_SKIP_TEXT = frozenset({"script", "style", "noscript", "template", "svg"})
_FORM_BREAKS = frozenset(
    {"input", "button", "select", "textarea", "label", "p", "div", "li", "br", "fieldset"}
)
_BREAK = "\x00"


class _Templates(HTMLParser):
    """Mark complete inert subtrees, without rewriting active markup or script text."""

    def __init__(self, html: str) -> None:
        super().__init__(convert_charrefs=False)
        self.html = html
        self.lines = [0, *(m.end() for m in re.finditer(r"\n", html))]
        self.depth = 0
        self.start = 0
        self.spans: list[tuple[int, int]] = []

    def _source_pos(self) -> int:
        line, col = self.getpos()
        return self.lines[line - 1] + col

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "template":
            if not self.depth:
                self.start = self._source_pos()
            self.depth += 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # In text/html a slash does not close a non-void template element.
        if tag == "template":
            self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag == "template" and self.depth:
            self.depth -= 1
            if not self.depth:
                end = self.html.find(">", self._source_pos())
                self.spans.append((self.start, len(self.html) if end < 0 else end + 1))


def active_markup(html: str) -> str:
    """HTML excluding <template> contents, which do not themselves render or load."""
    if "<template" not in html.lower():
        return html
    parser = _Templates(html)
    try:
        parser.feed(html)
        parser.close()
    except (ValueError, AssertionError):
        # If parsing stopped, don't turn the unparsed remainder into evidence.
        parser.spans.append((parser.start if parser.depth else parser._source_pos(), len(html)))
    else:
        if parser.depth:
            parser.spans.append((parser.start, len(html)))
    if not parser.spans:
        return html
    out: list[str] = []
    end = 0
    for start, close in parser.spans:
        out.append(html[end:start])
        end = close
    out.append(html[end:])
    return " ".join(out)


@dataclass(slots=True)
class Link:
    href: str
    text: str


@dataclass(slots=True)
class FormInput:
    type: str
    name: str
    hint: str  # id, placeholder and aria-label joined, for heuristics
    checked: bool = False
    autocomplete: str = ""
    label: str = ""
    required: bool = False


@dataclass(slots=True)
class Form:
    action: str
    inputs: list[FormInput] = field(default_factory=list)
    text: str = ""
    # The text cut at fields, buttons, labels and blocks: one statement per checkbox
    # label or note, so two separate consents don't read as one sentence.
    statements: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Page:
    links: list[Link] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)
    text: str = ""
    # The first <base href>, as written. Links and form actions are already resolved
    # against it, so callers join them with the page address as before.
    base: str = ""


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.page = Page()
        self._text: list[str] = []
        self._skip = 0
        self._link: Link | None = None
        self._form: Form | None = None
        self._form_text: list[str] = []
        self._form_ids: dict[str, FormInput] = {}
        self._form_labels: dict[str, str] = {}
        self._label: tuple[str, int, list[str]] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if tag == "base" and not self.page.base and a.get("href", "").strip():
            self.page.base = a["href"].strip()
        if tag in _SKIP_TEXT:
            self._skip += 1
        elif tag == "a":
            self._link = Link(a.get("href", ""), "")
        elif tag == "form":
            if self._form is not None:
                self._finish_form()
            self._form = Form(a.get("action", ""))
            self._form_text = []
            self._form_ids = {}
            self._form_labels = {}
        if tag == "label" and self._form is not None:
            self._finish_label()
            self._label = (a.get("for", ""), len(self._form.inputs), [])
        if self._form is not None and tag in _FORM_BREAKS:
            self._form_text.append(_BREAK)
        if tag in ("input", "textarea", "select") and self._form is not None:
            hint = " ".join(a.get(k, "") for k in ("id", "placeholder", "aria-label", "class"))
            field = FormInput(
                type=(a.get("type") or ("text" if tag != "select" else "select")).lower(),
                name=a.get("name", ""),
                hint=hint,
                checked="checked" in a,
                autocomplete=a.get("autocomplete", "").casefold(),
                label=a.get("aria-label", ""),
                required="required" in a,
            )
            self._form.inputs.append(field)
            if a.get("id"):
                self._form_ids.setdefault(a["id"], field)

    def handle_endtag(self, tag: str) -> None:
        if tag in _SKIP_TEXT and self._skip:
            self._skip -= 1
        elif tag == "a" and self._link is not None:
            self._link.text = " ".join(self._link.text.split())
            self.page.links.append(self._link)
            self._link = None
        elif tag == "form" and self._form is not None:
            self._finish_form()
        elif self._form is not None and tag in _FORM_BREAKS:
            if tag == "label":
                self._finish_label()
            self._form_text.append(_BREAK)

    def _finish_label(self) -> None:
        if self._label is None or self._form is None:
            return
        target, index, text = self._label
        label = " ".join(" ".join(text).split())
        if target:
            self._form_labels[target] = label
        elif index < len(self._form.inputs):
            self._form.inputs[index].label = label or self._form.inputs[index].label
        self._label = None

    def _finish_form(self) -> None:
        assert self._form is not None
        self._finish_label()
        for target, label in self._form_labels.items():
            field = self._form_ids.get(target)
            if field is not None and label:
                field.label = label
        joined = " ".join(self._form_text)
        self._form.text = " ".join(joined.replace(_BREAK, " ").split())
        self._form.statements = [
            s for s in (" ".join(p.split()) for p in joined.split(_BREAK)) if s
        ]
        self.page.forms.append(self._form)
        self._form = None

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        self._text.append(data)
        if self._link is not None:
            self._link.text += " " + data
        if self._form is not None:
            self._form_text.append(data)
        if self._label is not None:
            self._label[2].append(data)

    def close(self) -> None:
        super().close()
        if self._form is not None:  # unclosed <form>
            self._finish_form()
        self.page.text = re.sub(r"\s+", " ", " ".join(self._text)).strip()
        if self.page.base:
            for link in self.page.links:
                link.href = with_base(self.page.base, link.href)
            for form in self.page.forms:
                form.action = with_base(self.page.base, form.action)


# What a <base href> does not touch: a jump within the page, a script, mail and phone.
_NOT_RESOLVED = ("#", "javascript:", "mailto:", "tel:", "data:")
_BASE_TAG = re.compile(r"""(?is)<base\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")


def with_base(base_href: str, href: str) -> str:
    """``href`` resolved against the page's <base href> (redfox0: ``<base href="/ru/">``
    and relative links gave 404). The result is still joined with the page address, which
    resolves a relative base itself: urljoin(page, urljoin(base, href)) is the RFC 3986
    result for every kind of href."""
    href = href.strip()
    if not href or not base_href or href.lower().startswith(_NOT_RESOLVED):
        return href
    joined = join_url(base_href, href)
    return joined if joined is not None else href


def document_base(url: str, html: str) -> str:
    """The address that relative URLs in ``html`` resolve against: ``url``, or its first
    <base href> when there is one. For code that reads src= and href= from raw HTML."""
    m = _BASE_TAG.search(active_markup(html))
    href = next((g for g in m.groups() if g is not None), "").strip() if m else ""
    if not href:
        return url
    joined = join_url(url, href)
    return joined if joined and joined.startswith(("http://", "https://")) else url


_LINKED_FORM = re.compile(
    r"docs\.google\.com/forms|forms\.gle/|forms\.office\.com|forms\.yandex\.|typeform\.com|"
    r"jotform\.com|surveymonkey\.com|tally\.so|airtable\.com/shr",
    re.IGNORECASE,
)


# A player address with no video in it, inside a script: a template a video library
# fills in ("youtube.com/embed/" + id, "{{videoId}}") for whichever service a block
# uses. redfox0's site played RUTUBE and was reported as embedding YouTube. A real
# embed has the video's id right after the slash, and a frame's src is a tag, not this.
_EMBED_TEMPLATE = re.compile(
    r"(?i)youtube(?:-nocookie)?\.com/embed(?:/(?![A-Za-z0-9_-])|(?![/A-Za-z0-9_-]))",
)


_DATA_SCRIPTS = frozenset({"application/ld+json", "application/json"})

# A bare host name in quotes inside a script: a name in a list ("hold back
# googleadservices.com until the visitor agrees"), not an address anything is loaded
# from: that needs a scheme, // or a path. A consent script's list read as Google Ads.
_BARE_HOST = re.compile(r"""(["'])(?:[a-z0-9-]+\.)+[a-z]{2,63}\1""", re.IGNORECASE)


class _CodeParser(HTMLParser):
    """Keeps tags, attributes and script/style bodies; drops visible text and comments."""

    def __init__(self, *, links: bool = True) -> None:
        super().__init__(convert_charrefs=False)
        self.parts: list[str] = []
        self._raw = 0
        self._links = links
        self._data = False  # inside a script that holds data, not code

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if (
            tag == "a"
            and not self._links
            and not _LINKED_FORM.search(dict(attrs).get("href") or "")
        ):
            # A link loads nothing: "we are on YouTube" is not a YouTube player. A link to
            # a form on another service is kept: visitors' data goes there.
            return
        self.parts.append(self.get_starttag_text() or "")
        if tag in ("script", "style"):
            self._raw += 1
            # Data, not code: JSON-LD for search engines, the page's content as JSON
            # (Next.js keeps the article's text in __NEXT_DATA__). It loads nothing, and
            # an article about Google Analytics there is not Google Analytics on the site.
            kind = (dict(attrs).get("type") or "").lower()
            self._data = not self._links and tag == "script" and kind in _DATA_SCRIPTS

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.parts.append(self.get_starttag_text() or "")

    def handle_endtag(self, tag: str) -> None:
        if tag in ("script", "style") and self._raw:
            self._raw -= 1
            self._data = False

    def handle_data(self, data: str) -> None:
        if self._raw and not self._data:
            code = _EMBED_TEMPLATE.sub("", data)
            if not self._links:
                code = _BARE_HOST.sub(r"\1\1", code)
            self.parts.append(code)


def page_code(html: str, *, links: bool = True) -> str:
    """The part of a page that can load something: tags and scripts, not the text.

    An article that merely mentions "googletagmanager.com" must not count as the site
    using Google Tag Manager, and a commented-out tag loads nothing either. Without
    ``links`` plain links and scripts that hold JSON data are dropped too, for finding
    the services a page uses.
    """
    parser = _CodeParser(links=links)
    try:
        parser.feed(active_markup(html))
        parser.close()
    except Exception:  # report only the markup actually parsed
        pass
    return "\n".join(parser.parts)


def parse_page(html: str) -> Page:
    parser = _Parser()
    try:
        parser.feed(active_markup(html))
        parser.close()
    except Exception:  # malformed markup: keep whatever was parsed
        pass
    return parser.page
