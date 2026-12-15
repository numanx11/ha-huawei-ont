"""Send actual HTTP/1.1 bytes through anonymous Unix socket pairs, with no DNS or IP."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
import socket
from typing import Any

import aiohttp
from aiohttp import web
import pytest

from homeassistant.core import HomeAssistant

from . import adapter
from .hn8010ts import HN8010Ts

ORIGIN = "http://ont.invalid"


class ManualClock:
    """Advance the ONT's monotonic clock independently of the aiohttp/HA loop."""

    def __init__(self) -> None:
        """Start with enough elapsed time for the captured LinkTime."""
        self.now = 200000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def device_clock() -> ManualClock:
    return ManualClock()


@pytest.fixture
def ont(device_clock: ManualClock) -> HN8010Ts:
    return HN8010Ts(clock=device_clock)


@pytest.fixture
async def wire(
    ont: HN8010Ts, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[list[str]]:
    """Replace only the dial operation. An off-origin dial fails before any I/O."""
    runner = web.AppRunner(ont.app, access_log=None, shutdown_timeout=0.1)
    await runner.setup()
    server = runner.server
    assert server is not None
    loop = asyncio.get_running_loop()
    outside: list[str] = []

    async def dial(
        connector: aiohttp.TCPConnector, req: aiohttp.ClientRequest, *args: Any
    ) -> Any:
        origin = str(req.url.origin())
        if origin != ORIGIN:
            outside.append(origin)
            raise AssertionError(f"Unexpected connection to {origin}")
        local, peer = socket.socketpair()
        client_loop = asyncio.get_running_loop()
        accept = loop.connect_accepted_socket(server, peer)
        if loop is client_loop:
            await accept
        else:  # cli.main runs asyncio.run in a worker thread.
            await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(accept, loop))
        _, protocol = await client_loop.create_connection(
            connector._factory, sock=local
        )
        return protocol

    monkeypatch.setattr(aiohttp.TCPConnector, "_create_connection", dial)
    try:
        yield outside
    finally:
        await runner.cleanup()
    assert not outside


@pytest.fixture
async def client() -> AsyncIterator[adapter.Client]:
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        yield adapter.Client(ORIGIN, session)


@pytest.fixture
async def owner(hass: HomeAssistant) -> AsyncIterator[adapter.Owner]:
    owner = adapter.Owner(hass, ORIGIN)
    with owner.fast_transport():
        await owner.enroll()
        yield owner


@pytest.fixture
async def pinned_owner(hass: HomeAssistant) -> AsyncIterator[adapter.Owner]:
    """An owner whose entry's client states a pinned endpoint (see the adapter)."""
    owner = adapter.Owner(hass, ORIGIN, pinned=True)
    with owner.fast_transport():
        await owner.enroll()
        yield owner


@pytest.fixture
async def pinned_client() -> AsyncIterator[adapter.Client]:
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        yield adapter.Client(ORIGIN, session, pinned=True)
