import asyncio

import httpx
import pytest

from suveren.doctor import Probe, _ct_logs, _reachable, _timed
from suveren.errors import ModuleError


def test_doctor_does_not_count_an_empty_response_as_available():
    async def probe():
        transport = httpx.MockTransport(lambda _request: httpx.Response(200, content=b""))
        async with httpx.AsyncClient(transport=transport) as client:
            await _reachable(client, "https://example.invalid/list")

    with pytest.raises(ModuleError, match="пустой ответ"):
        asyncio.run(probe())


def test_doctor_says_when_a_source_was_not_checked(monkeypatch):
    from typer.testing import CliRunner

    from suveren.cli import app

    async def probe(*args, **kwargs):
        return [Probe("DNS", True, "ответил"), Probe("Внешний источник", None, "нет доступа")]

    monkeypatch.setattr("suveren.cli.run_doctor", probe)
    result = CliRunner().invoke(app, ["doctor", "--abroad"])
    assert result.exit_code == 0 and "Не проверено компонентов: 1" in result.output
    assert "Все компоненты ответили" not in result.output


RKN = "Реестр операторов ПДн (РКН)"
CT = "Журналы сертификатов (crt.sh)"


def _fails_with(exc: BaseException, cause: BaseException | None = None):
    async def probe() -> str:
        if cause is not None:
            raise exc from cause
        raise exc

    return probe


def _run(name: str, probe, *, abroad: bool):
    return asyncio.run(_timed(name, probe, abroad=abroad))


def test_timeout_of_russian_source_is_broken_at_home():
    error = ModuleError("реестр Роскомнадзора недоступен (ConnectTimeout)")
    probe = _fails_with(error, httpx.ConnectTimeout("timed out"))
    assert _run(RKN, probe, abroad=False).ok is False


def test_timeout_of_russian_source_is_not_checked_abroad():
    error = ModuleError("реестр Роскомнадзора недоступен (ConnectTimeout)")
    result = _run(RKN, _fails_with(error, httpx.ConnectTimeout("timed out")), abroad=True)
    assert result.ok is None
    assert "из-за границы" in result.details


def test_wrong_answer_is_broken_even_abroad():
    error = ModuleError("Сбербанк не найден в реестре: изменилась вёрстка?")
    assert _run(RKN, _fails_with(error), abroad=True).ok is False


def test_other_sources_still_fail_abroad():
    probe = _fails_with(httpx.ConnectTimeout("timed out"))
    assert _run("Санкции: США (OFAC SDN)", probe, abroad=True).ok is False


def _ct_client(crtsh_status: int, spotter_rows: list | None, spotter_status: int = 200):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "crt.sh":
            if crtsh_status != 200:
                return httpx.Response(crtsh_status)
            return httpx.Response(200, json=[{"name_value": "www.example.com", "id": 1}])
        if spotter_status != 200:
            return httpx.Response(spotter_status)
        return httpx.Response(200, json=spotter_rows or [])

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _ct(client):
    async def go():
        async with client:
            return await _timed(CT, lambda: _ct_logs(client, 5.0), abroad=True)

    return asyncio.run(go())


def test_overloaded_crtsh_is_fine_while_cert_spotter_answers():
    rows = [{"id": "1", "dns_names": ["www.example.com"]}]
    result = _ct(_ct_client(502, rows))
    assert result.ok is True
    assert "502" in result.details


def test_both_ct_logs_down_is_broken():
    result = _ct(_ct_client(502, None, spotter_status=503))
    assert result.ok is False
    assert "crt.sh" in result.details and "Cert Spotter" in result.details


def test_working_crtsh_needs_no_fallback():
    assert _ct(_ct_client(200, None, spotter_status=500)).ok is True


def test_doctor_reports_failures_and_unchecked_components_together(monkeypatch):
    from typer.testing import CliRunner

    from suveren.cli import app

    async def probe(*args, **kwargs):
        return [
            Probe("DNS", False, "нет ответа"),
            Probe("Реестр", None, "нет доступа из-за границы"),
        ]

    monkeypatch.setattr("suveren.cli.run_doctor", probe)
    result = CliRunner().invoke(app, ["doctor", "--abroad"])
    assert result.exit_code == 1
    assert "Не проверено компонентов: 1" in result.output
    assert "Не работает источников: 1" in result.output


def test_doctor_labels_http_only_probe_as_reachability():
    async def probe():
        transport = httpx.MockTransport(
            lambda _request: httpx.Response(200, content=b"unexpected format")
        )
        async with httpx.AsyncClient(transport=transport) as client:
            return await _reachable(client, "https://example.invalid/list")

    assert "формат здесь не проверяется" in asyncio.run(probe())
