"""Network limits for every HTTP client: public addresses only, bounded bodies.

A scanned site is hostile input. Without these limits a redirect to
``http://127.0.0.1:8080/`` or a name that resolves to ``10.0.0.1`` makes the
operator's machine query its own network (SSRF), and a 10 MB gzip that unpacks to
10 GB eats its memory.

The address check sits in the connection itself: the name is resolved once, every
address is checked, and the socket goes to a checked address. So each redirect hop
is covered, and a DNS answer that changes between the check and the connection
(DNS rebinding) cannot slip through. ``SUVEREN_ALLOW_PRIVATE=1`` lifts it for an
operator who audits a site in their own network on purpose.
"""

from __future__ import annotations

import asyncio
import errno
import ipaddress
import os
import socket
import ssl
import time
import zlib
from collections.abc import AsyncIterator, Iterable
from pathlib import Path
from typing import Any

import brotli
import certifi
import httpcore
import httpx

from suveren import proxy, trace

# Bytes read from the wire and bytes after unpacking, per response. A page or a
# script bundle is far smaller; a bigger answer is cut, not read to the end.
MAX_BODY = 10 * 1024 * 1024
# Request extension that raises the limit for one request (cached datasets).
MAX_BODY_KEY = "suveren_max_body"
# Response extension: the transport stopped reading at its budget, not at a known EOF.
BODY_LIMIT_REACHED = "suveren_body_limit_reached"

# Only what bound_body can unpack within its limit.
ACCEPT_ENCODING = "gzip, deflate, br"
BLOCKED = "внутренний адрес"
ALLOW_PRIVATE_ENV = "SUVEREN_ALLOW_PRIVATE"


def is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def _allow_private() -> bool:
    return os.environ.get(ALLOW_PRIVATE_ENV) == "1"


async def public_addresses(host: str, port: int, timeout: float | None = None) -> list[str]:
    """Addresses of ``host``; refuses the whole name if any of them is not public,
    so a name cannot mix a public address with an internal one."""
    try:
        addrs = [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), timeout
            )
        except TimeoutError as exc:
            raise httpcore.ConnectTimeout(f"{host}: DNS не ответил вовремя") from exc
        except OSError as exc:
            raise httpcore.ConnectError(f"{host}: getaddrinfo failed ({exc})") from exc
        # An IPv6 link-local answer carries a zone ("fe80::1%3").
        addrs = list(dict.fromkeys(ipaddress.ip_address(str(i[4][0]).split("%")[0]) for i in infos))
    if not _allow_private():
        for ip in addrs:
            if not is_public(ip):
                raise httpcore.ConnectError(f"{host} ведёт на {BLOCKED} {ip}, запрос не отправлен")
    return [str(ip) for ip in addrs]


# "Network is unreachable": the operator's machine has no route out at all (a closed
# network that reaches the web only through a proxy it was not told about). Once seen,
# later downloads of public data do not wait for their timeouts one after another
# (redfox0, 2.2.2: WHOIS failed at once, then the DB-IP download hung for a minute).
_UNREACHABLE = {errno.ENETUNREACH, 10051}  # 10051: WSAENETUNREACH on Windows
OFFLINE_TTL = 60.0
_OFFLINE: list[tuple[str, float]] = []


def _unreachable_reason(exc: BaseException) -> str | None:
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if (isinstance(cur, OSError) and cur.errno in _UNREACHABLE) or (
            isinstance(cur, (httpx.ConnectError, httpcore.ConnectError))
            and "network is unreachable" in str(cur).lower()
        ):
            return str(cur) or "Network is unreachable"
        cur = cur.__cause__ or cur.__context__
    return None


def note_unreachable(exc: BaseException) -> None:
    """Temporarily remember a route error; later work must not stay offline forever."""
    reason = _unreachable_reason(exc)
    if reason is not None and offline() is None:
        _OFFLINE.append((reason, time.monotonic() + OFFLINE_TTL))


def reset_offline() -> None:
    """Forget that the network was down: the next scan or round asks again.

    ``_OFFLINE`` is kept for one process and would otherwise turn every later site of
    a long ``watch --every`` into "сеть недоступна" after one unreachable moment."""
    _OFFLINE.clear()


def offline() -> str | None:
    """A recent route failure, expired without making any network request."""
    if _OFFLINE:
        reason, expires = _OFFLINE[0]
        if time.monotonic() < expires:
            return reason
        reset_offline()
    return None


async def open_public(
    host: str, port: int, timeout: float, **kwargs: Any
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """``asyncio.open_connection`` to a checked address of ``host`` (raw sockets:
    TLS handshakes, WHOIS, the browser's proxy). TLS passes ``server_hostname``, so
    the certificate is still checked against the name. Refusals are ``OSError``."""
    try:
        addrs = await public_addresses(host, port, timeout)
    except httpcore.ConnectTimeout as exc:
        raise TimeoutError(str(exc)) from exc
    except httpcore.ConnectError as exc:
        raise ConnectionRefusedError(str(exc)) from exc
    last: OSError | None = None
    other: OSError | None = None
    upstream = proxy.current()
    for ip in addrs:
        try:
            if upstream is not None:
                connected = await proxy.open_tunnel(upstream, ip, port, timeout, **kwargs)
            else:
                connected = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, **kwargs), timeout
                )
        except OSError as exc:
            last = exc
            if _unreachable_reason(exc) is None:
                other = exc
        else:
            reset_offline()
            return connected
    if last is not None and other is None:
        note_unreachable(last)
    raise other or last or ConnectionRefusedError(f"{host}: нет адресов")


class _PublicOnlyBackend(httpcore.AsyncNetworkBackend):
    """Resolves the name itself and connects only to checked addresses."""

    def __init__(self, inner: httpcore.AsyncNetworkBackend) -> None:
        self._inner = inner

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        last: httpcore.ConnectError | httpcore.ConnectTimeout | None = None
        other: httpcore.ConnectError | httpcore.ConnectTimeout | None = None
        upstream = proxy.current()
        for ip in await public_addresses(host, port, timeout):
            try:
                # TLS still checks the certificate against the name: httpcore
                # passes the request's host as server_hostname, not this address.
                if upstream is not None:
                    connected = await proxy.httpcore_tunnel(
                        self._inner, upstream, ip, port, timeout, local_address, socket_options
                    )
                else:
                    connected = await self._inner.connect_tcp(
                        ip, port, timeout, local_address, socket_options
                    )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last = exc
                if _unreachable_reason(exc) is None:
                    other = exc
            else:
                reset_offline()
                return connected
        if last is not None and other is None:
            note_unreachable(last)
        raise other or last or httpcore.ConnectError(f"{host}: нет адресов")

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("unix sockets are not used")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


# Russian state sites with certificates from the Ministry of Digital Development's
# root, which neither Windows nor certifi trusts. That root is trusted for these
# hosts only: for any other site it would let one more authority vouch for it.
RU_ROOT_HOSTS = frozenset({"fedsfm.ru", "www.fedsfm.ru"})
RU_ROOT = Path(__file__).parent / "data" / "russian-trusted-ca.pem"


def _public_transport(verify: bool | ssl.SSLContext) -> httpx.AsyncHTTPTransport:
    transport = httpx.AsyncHTTPTransport(verify=verify, limits=httpx.Limits(max_connections=20))
    # httpx has no public way to pass a network backend; the pool keeps it here.
    pool = transport._pool
    pool._network_backend = _PublicOnlyBackend(pool._network_backend)
    return transport


class _ByHost(httpx.AsyncBaseTransport):
    """The usual transport, and one that also trusts the Russian root for RU_ROOT_HOSTS."""

    def __init__(self, usual: httpx.AsyncBaseTransport, ru: httpx.AsyncBaseTransport) -> None:
        self._usual, self._ru = usual, ru

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        transport = self._ru if request.url.host in RU_ROOT_HOSTS else self._usual
        return await transport.handle_async_request(request)

    async def aclose(self) -> None:
        await self._usual.aclose()
        await self._ru.aclose()


def guarded_transport(*, verify: bool = True) -> httpx.AsyncBaseTransport:
    usual = _public_transport(verify)
    if not verify:
        return Traced(usual)
    ru = ssl.create_default_context(cafile=certifi.where())
    ru.load_verify_locations(cafile=str(RU_ROOT))
    return Traced(_ByHost(usual, _public_transport(ru)))


class Traced(httpx.AsyncBaseTransport):
    """--verbose: every request as it starts and its answer (or error) with the time,
    so a hang shows which host it waits for. Host and path only: no query, no headers."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not trace.enabled():
            return await self._inner.handle_async_request(request)
        name = f"HTTP {request.method} {trace.safe_url(str(request.url))}"
        trace.say(f"→ {name}")
        started = time.perf_counter()
        try:
            response = await self._inner.handle_async_request(request)
        except BaseException as exc:
            trace.failed(name, exc, started)
            raise
        trace.ended(name, f"код {response.status_code}", started)
        return response

    async def aclose(self) -> None:
        await self._inner.aclose()


class _Inflate:
    """gzip or deflate (zlib-wrapped, or raw as some servers send it), unpacked
    no further than asked."""

    def __init__(self, encoding: str) -> None:
        self._raw_fallback = encoding == "deflate"
        wbits = zlib.MAX_WBITS | 16 if encoding in ("gzip", "x-gzip") else zlib.MAX_WBITS
        self._obj = zlib.decompressobj(wbits)

    def __call__(self, data: bytes, limit: int) -> bytes:
        try:
            out = self._obj.decompress(data, limit)
        except zlib.error as exc:
            if not self._raw_fallback:
                raise httpx.DecodingError(f"сжатие повреждено ({exc})") from exc
            self._obj = zlib.decompressobj(-zlib.MAX_WBITS)
            out = self._obj.decompress(data, limit)
        self._raw_fallback = False
        return out

    @property
    def has_more(self) -> bool:
        return bool(self._obj.unconsumed_tail)


class _Unbrotli:
    """brotli, unpacked no further than asked: brotli 1.2 stops its output at a limit,
    so a small packed answer cannot grow into gigabytes (a brotli bomb)."""

    def __init__(self) -> None:
        self._obj = brotli.Decompressor()

    def __call__(self, data: bytes, limit: int) -> bytes:
        try:
            return self._obj.process(data, output_buffer_limit=max(limit, 1))[:limit]
        except brotli.error as exc:
            raise httpx.DecodingError(f"сжатие повреждено ({exc})") from exc

    @property
    def has_more(self) -> bool:
        # The output stopped at the limit with input still waiting: the body is cut here.
        return not self._obj.is_finished() and not self._obj.can_accept_more_data()


class _BoundedStream(httpx.AsyncByteStream):
    def __init__(
        self,
        inner: httpx.AsyncByteStream,
        inflate: _Inflate | _Unbrotli | None,
        limit: int,
        extensions: dict[str, Any] | None = None,
    ):
        self._inner = inner
        self._inflate = inflate
        self._limit = limit
        self._extensions = extensions

    async def __aiter__(self) -> AsyncIterator[bytes]:
        left_raw = left = self._limit
        async for chunk in self._inner:
            chunk = chunk[:left_raw]
            left_raw -= len(chunk)
            data = self._inflate(chunk, left) if self._inflate else chunk
            left -= len(data)
            limit_reached = (
                left_raw <= 0 or left <= 0 or (self._inflate is not None and self._inflate.has_more)
            )
            if limit_reached and self._extensions is not None:
                self._extensions[BODY_LIMIT_REACHED] = True
            if data:
                yield data
            if limit_reached:
                break

    async def aclose(self) -> None:
        await self._inner.aclose()


async def bound_body(response: httpx.Response) -> None:
    """Response hook: cut the body at the limit, before and after unpacking.

    Unpacking moves here from httpx so it can stop early. A body in an encoding other
    than gzip, deflate or brotli (not asked for) is dropped, with the encoding named in
    PACKED_HEADER: packed bytes are not the page.
    """
    if hasattr(response, "_content"):  # already read (a test transport)
        return
    limit = response.request.extensions.get(MAX_BODY_KEY, MAX_BODY)
    encodings = [
        e.strip()
        for e in response.headers.get("content-encoding", "").lower().split(",")
        if e.strip() not in ("", "identity")
    ]
    inflate: _Inflate | _Unbrotli | None = None
    if len(encodings) == 1 and encodings[0] in ("gzip", "x-gzip", "deflate"):
        inflate = _Inflate(encodings[0])
    elif encodings == ["br"]:
        inflate = _Unbrotli()
    if isinstance(response.stream, httpx.AsyncByteStream):
        response.headers.pop("content-encoding", None)
        if encodings and inflate is None:
            # Packed in a way we did not ask for (pk.altstu.ru sends brotli to everyone):
            # its bytes are not the page, and read as text they were "the page" with no
            # policy and no forms. The body is dropped and the reason kept in a header.
            response.headers[PACKED_HEADER] = ", ".join(encodings)
            response.stream = _BoundedStream(response.stream, None, 0)
            return
        response.stream = _BoundedStream(response.stream, inflate, limit, response.extensions)


# Set on a response whose body came packed in an encoding we cannot unpack; the body is
# then empty. Its value is the encoding ("br").
PACKED_HEADER = "x-suveren-packed"


def packed_reason(encoding: str) -> str:
    return (
        f"сайт прислал страницу, сжатую методом {encoding}, которого Suveren не просил и не "
        "распаковывает (умеет gzip, deflate и brotli), поэтому содержимое страницы не "
        "проверено"
    )


PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY")


def proxy_note() -> str | None:
    """One line for a run started behind a proxy set in the environment.

    The proxy is not used on purpose: it would resolve names itself, past the check that
    keeps requests off internal addresses. Said up front, so a run that cannot get out
    doesn't look like a silent hang.
    """
    if proxy.current() is None and any(
        os.environ.get(v) or os.environ.get(v.lower()) for v in PROXY_VARS
    ):
        return (
            "Прокси из окружения не используется: Suveren работает с прямым доступом в "
            "интернет, а прокси задаётся явно: --proxy http://узел:порт."
        )
    return None
