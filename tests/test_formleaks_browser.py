"""Safety checks of the browser boundary with a no-op context, not a live site."""

import asyncio
from types import SimpleNamespace

import pytest

from suveren.errors import ModuleError
from suveren.render import BrowserSession

HOST = "site.example"
HOME = f"https://{HOST}/"


@pytest.mark.parametrize(
    ("url", "authorized_host"),
    [
        (HOME, None),
        (HOME, "other.example"),
        ("http://site.example/", HOST),
        ("https://site.example:8443/", HOST),
    ],
)
def test_unconfirmed_form_does_not_create_a_browser_context(monkeypatch, url, authorized_host):
    session = BrowserSession()

    async def no_context(**kwargs):
        pytest.fail("unconfirmed form should never open a browser context")

    monkeypatch.setattr(session, "_new_context", no_context)
    with pytest.raises(ModuleError, match="вне подтверждённого HTTPS-сайта"):
        asyncio.run(session.fill_forms(url, {}, authorized_host=authorized_host))


def test_current_document_is_checked_before_reading_any_form(monkeypatch):
    session = BrowserSession()
    opened = []
    closed = []

    class Page:
        def on(self, *_):
            pass

        async def expose_binding(self, *_):
            pass

        async def add_init_script(self, *_):
            pass

        async def goto(self, url, **kwargs):
            opened.append(url)
            self.url = "https://other.example/"
            return SimpleNamespace(status=200)

        async def wait_for_load_state(self, *args, **kwargs):
            pass

        async def evaluate(self, *_):
            pytest.fail("form discovery must not touch the new origin")

    class Context:
        async def new_page(self):
            return Page()

        async def close(self):
            closed.append(True)

    async def new_context(*, form_host):
        assert form_host == HOST
        return Context()

    monkeypatch.setattr(session, "_new_context", new_context)
    with pytest.raises(ModuleError, match="вне подтверждённого HTTPS-сайта"):
        asyncio.run(session.fill_forms(HOME, {}, authorized_host=HOST))
    assert opened == [HOME] and closed == [True]


def test_form_context_requires_valid_https_and_rejects_other_document_origins(monkeypatch):
    session = BrowserSession()
    options = {}
    handler = []
    actions = []

    class Context:
        async def route(self, pattern, callback):
            assert pattern == "**/*"
            handler.append(callback)

    class Browser:
        async def new_context(self, **kwargs):
            options.update(kwargs)
            return Context()

    class Route:
        def __init__(self, url):
            self.request = SimpleNamespace(url=url, is_navigation_request=lambda: True)

        async def abort(self, _reason):
            actions.append(("denied", self.request.url))

    async def only_public(route):
        actions.append(("checked", route.request.url))

    monkeypatch.setattr(session, "_browser", Browser())
    monkeypatch.setattr(session, "_only_public", only_public)

    async def go():
        await session._new_context(form_host=HOST)
        await handler[0](Route(HOME))
        await handler[0](Route("https://other.example/"))

    asyncio.run(go())
    assert options["ignore_https_errors"] is False
    assert options["service_workers"] == "block"
    assert actions == [("checked", HOME), ("denied", "https://other.example/")]
