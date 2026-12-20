"""Russian lists: Росфинмониторинг's list by the text of its page (synthetic pages: the
real one answers only Russian addresses, so these are not recordings)."""

import asyncio

import httpx
import pytest

from suveren.checks import Status
from suveren.ruregistries import (
    FEDSFM_URL,
    RuScreening,
    find,
    list_check,
    normalize,
    not_connected_note,
    screen,
)

PAGE = """<h1>Перечень террористов и экстремистов</h1>
<p>Организации</p><ol><li>1. ООО «ПРИМЕР», ИНН: 7707083893, ОГРН: 1027700132195</li></ol>
<p>Физические лица</p><ol><li>12. ИВАНОВ ИВАН ИВАНОВИЧ*, 02.03.1980 г.р., г. МОСКВА</li>
<li>13. СЁМИН ПЁТР АЛЕКСЕЕВИЧ, 04.05.1990 г.р.</li></ol>"""


def test_normalize():
    assert normalize("<b>Сёмин</b>  &laquo;x&raquo;*") == "СЕМИН «X»"


def test_find_by_ids_and_full_name():
    text = PAGE
    hits = find(text, {"ИНН": "7707083893", "ОГРН": ""}, None)
    assert [(h.by, h.value) for h in hits] == [("ИНН", "7707083893")] and hits[0].strong
    # The ИНН as part of a longer number is not a match.
    assert find(normalize("12377070838934"), {"ИНН": "7707083893"}, None) == []
    person = find(text, {}, "Сёмин Пётр Алексеевич")
    assert person[0].by == "ФИО" and not person[0].strong
    # A surname and a first name only match too many people.
    assert find(text, {}, "Иванов Иван") == []


def test_list_check_statuses():
    text = PAGE
    fail = list_check(RuScreening(find(text, {"ИНН": "7707083893"}, None), "s"), asked=True)
    assert (
        fail.id == "SUV-CO-008" and fail.status is Status.FAIL and "115-ФЗ" in (fail.recommendation)
    )
    warn = list_check(RuScreening(find(text, {}, "Иванов Иван Иванович"), "s"), asked=True)
    assert warn.status is Status.WARN and "тёзка" in warn.details
    assert list_check(RuScreening([], "s"), asked=True).status is Status.UNKNOWN
    down = list_check(RuScreening(error="нет связи"), asked=True)
    assert down.status is Status.UNKNOWN and "российского IP" in down.recommendation
    assert list_check(RuScreening(), asked=False).status is Status.UNKNOWN
    assert "Минюст" in not_connected_note() and "ЕФРСБ" in not_connected_note()


def _screen(handler, tmp_path, monkeypatch, *, refresh=False):
    monkeypatch.setenv("SUVEREN_CACHE", str(tmp_path))

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await screen(c, {"ИНН": "7707083893"}, None, refresh=refresh)

    return asyncio.run(go())


def test_screen_downloads_the_list_and_dates_it(tmp_path, monkeypatch):
    def handler(request):
        assert str(request.url) == FEDSFM_URL
        return httpx.Response(200, text=PAGE)

    result = _screen(handler, tmp_path, monkeypatch)
    assert result.error is None and result.matches[0].by == "ИНН"
    assert result.source and "fedsfm.ru" in result.source and "локальная копия от" in result.source


def test_a_page_that_is_not_the_list_is_not_checked(tmp_path, monkeypatch):
    stub = _screen(lambda r: httpx.Response(200, text="Доступ ограничен"), tmp_path, monkeypatch)
    assert stub.error and not stub.matches
    down = _screen(lambda r: httpx.Response(403), tmp_path / "2", monkeypatch)
    assert down.error


def test_footer_and_untyped_numbers_are_not_registry_records(tmp_path, monkeypatch):
    id_ = "7707083893"
    other = "7810962785"
    page = PAGE.replace(id_, other).replace("ОГРН: 1027700132195", f"телефон: {id_}")
    page += f"<footer><ol><li>ООО Издатель, ИНН: {id_}</li></ol></footer>"
    page += f"<nav><ol><li>ООО Навигация, ИНН: {id_}</li></ol></nav>"
    result = _screen(lambda request: httpx.Response(200, text=page), tmp_path, monkeypatch)
    assert not result.matches and not result.error
    assert list_check(result, asked=True).status is Status.OK


def test_loss_of_row_boundaries_or_field_type_is_not_a_clean_search(tmp_path, monkeypatch):
    wrong = "<h1>Перечень террористов и экстремистов</h1><p>Организация, ИНН: 7707083893</p>"
    result = _screen(lambda request: httpx.Response(200, text=wrong), tmp_path, monkeypatch)
    assert list_check(result, asked=True).status is Status.UNKNOWN
    wrong = PAGE.replace("ИНН: 7707083893", "ОГРН: 7707083893")
    result = _screen(lambda request: httpx.Response(200, text=wrong), tmp_path / "2", monkeypatch)
    assert not result.matches and list_check(result, asked=True).status is Status.UNKNOWN


def test_table_fields_and_person_use_exact_identity():
    table = (
        "<h1>Перечень террористов и экстремистов</h1><table>"
        "<tr><th>Наименование</th><th>ИНН</th><th>Телефон</th></tr>"
        "<tr><td>ООО Пример</td><td>7707083893</td><td>7810962785</td></tr></table>"
    )
    assert [m.by for m in find(table, {"ИНН": "7707083893"}, None)] == ["ИНН"]
    assert find(table, {"ИНН": "7810962785"}, None) == []
    assert find(PAGE, {}, "Ванов Иван Иванович") == []
    assert find(PAGE, {}, "Иванов Иван Иванов") == []


@pytest.mark.parametrize(
    "heading",
    [
        "<p>Результаты поиска</p>",
        "<h2>Контакты организации</h2>",
        "<div>Справка для посетителей</div>",
    ],
)
def test_search_and_contact_lists_do_not_become_registry_records(tmp_path, monkeypatch, heading):
    html = (
        "<h1>Перечень террористов и экстремистов</h1>"
        + heading
        + "<ol><li>ООО Справочная, ИНН: 7707083893</li></ol>"
    )
    result = _screen(lambda request: httpx.Response(200, text=html), tmp_path, monkeypatch)
    assert not result.matches and list_check(result, asked=True).status is Status.UNKNOWN


def test_a_nested_row_is_not_attributed_to_the_outer_record():
    html = (
        "<h1>Перечень террористов и экстремистов</h1><ol>"
        "<li>ООО Пример, ИНН: 7810962785<ul><li>ИИ, ИНН: 7707083893</li></ul></li>"
        "</ol>"
    )
    assert find(html, {"ИНН": "7707083893"}, None) == []


def test_failed_requested_refresh_does_not_confirm_a_current_match(tmp_path, monkeypatch):
    ok = _screen(lambda request: httpx.Response(200, text=PAGE), tmp_path, monkeypatch)
    assert list_check(ok, asked=True).status is Status.FAIL
    fallback = _screen(lambda request: httpx.Response(503), tmp_path, monkeypatch, refresh=True)
    assert (
        fallback.stale
        and fallback.matches
        and list_check(fallback, asked=True).status is Status.WARN
    )
