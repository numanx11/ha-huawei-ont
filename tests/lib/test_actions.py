"""Tests for the client's write actions and the line, LAN and system readings (fake ONT)."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import aiohttp
from aiohttp import web
import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    ActionOutcome,
    HuaweiOntActionUnavailableError,
    HuaweiOntClient,
    HuaweiOntLoginBlockedError,
    HuaweiOntRestartPendingError,
    HuaweiOntUnreachableError,
    HuaweiOntWrongDeviceError,
    LogoutOutcome,
    PonState,
    RestartOutcome,
)

from .conftest import ClientFactory
from .fake_ont import (
    APM,
    DEVICE,
    LED,
    LINE,
    MANAGE,
    SET_APM,
    SET_LED,
    SET_RESET,
    FakeOnt,
    fixture,
    set_var,
)
from .test_client import LOGOUT, SESSION_TOKEN, RecordingGuard

SERIAL = "48575443DEADBEEF"


def _writes(ont: FakeOnt, path: str) -> list[str]:
    return [body for target, body in ont.writes if target.split("?", 1)[0] == path]


@pytest.fixture
def guard(ont: FakeOnt) -> RecordingGuard:
    return RecordingGuard(ont)


@pytest.fixture
async def guarded(make_client: ClientFactory, guard: RecordingGuard) -> HuaweiOntClient:
    return await make_client(login_guard=guard, expected_model="hn8010ts_common5")


# -- Switches -------------------------------------------------------------------


async def test_led_switch_posts_the_gui_form(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """One login, the page, a fresh session token, one form, the read-back, logout."""
    result = await guarded.perform("status_leds", False, expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.CONFIRMED
    assert result.state is False
    assert ont.led_switch == "1"
    (body,) = _writes(ont, SET_LED)
    assert body.startswith("x.X_HW_LedSwitch=1&x.X_HW_Token=")
    (target, _) = ont.writes[0]
    assert target == (
        "/html/ssmp/ledcfg/set.cgi?x=InternetGatewayDevice.X_HW_SSMPPDT.Deviceinfo"
        "&RequestFile=html/ssmp/ledcfg/ledcfg.asp"
    )
    paths = [path for _, path in ont.requests]
    write = paths.index(target)
    assert paths[write - 2 : write + 2] == [LED, SESSION_TOKEN, target, LED]
    assert paths[-3:] == [SESSION_TOKEN, LOGOUT, DEVICE]
    assert ont.login_arrivals == 1
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0), ("settled", 1)]


async def test_power_saving_posts_no_token(
    guarded: HuaweiOntClient, ont: FakeOnt
) -> None:
    result = await guarded.perform("power_saving", True, expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.CONFIRMED
    assert ont.apm_mode == "1"
    assert _writes(ont, SET_APM) == ["mode=1"]
    paths = [path for _, path in ont.requests]
    write = next(i for i, path in enumerate(paths) if path.startswith(SET_APM))
    assert SESSION_TOKEN not in paths[:write]


async def test_switch_already_set_posts_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    result = await guarded.perform("status_leds", True, expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.ALREADY_SET
    assert result.state is True
    assert not ont.writes
    assert guard.events[-1][0] == "settled"


async def test_switch_not_applied_is_settled(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    ont.hooks[SET_APM] = lambda _: web.Response(text="", content_type="text/html")
    result = await guarded.perform("power_saving", True, expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.NOT_APPLIED
    assert result.state is False
    assert guard.events[-1][0] == "settled"


@pytest.mark.parametrize("change", ["unreadable", "lost"])
async def test_switch_unconfirmed_stays_unsettled(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard, change: str
) -> None:
    """The write went out but its effect is unknown: the logout alone settles nothing."""
    reads = 0

    def _page(_: web.Request) -> web.Response | None:
        nonlocal reads
        reads += 1
        if reads == 2:
            if change == "lost":
                return web.Response(status=404)
            return web.Response(text="<html></html>", content_type="text/html")
        return None

    ont.hooks[LED] = _page
    result = await guarded.perform("status_leds", False, expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.UNCONFIRMED
    assert result.state is None
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0)]


async def test_switch_page_without_state_posts_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    page = set_var(fixture("hn8010ts_synthetic/ledcfg.html"), "EnableLedSwitch", "2")
    ont.hooks[LED] = lambda _: web.Response(text=page, content_type="text/html")
    with pytest.raises(HuaweiOntActionUnavailableError, match="nothing was posted"):
        await guarded.perform("status_leds", False, expected_serial=SERIAL)
    assert not ont.writes
    assert guard.events[-1][0] == "settled"


async def test_switch_token_of_another_format_posts_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    calls = 0

    def _token(_: web.Request) -> web.Response | None:
        nonlocal calls
        calls += 1
        if calls == 1:
            return web.Response(
                body=b"\xef\xbb\xbf" + b"A" * 48, content_type="text/html"
            )
        return None

    ont.hooks[SESSION_TOKEN] = _token
    with pytest.raises(HuaweiOntActionUnavailableError, match="token"):
        await guarded.perform("status_leds", False, expected_serial=SERIAL)
    assert not ont.writes
    assert guard.events[-1][0] == "settled"


async def test_unsent_write_is_not_pending(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A write that could not even be sent leaves the attempt to the logout."""
    original = guarded._exchange

    async def _exchange(method: str, path: str, **kwargs: Any) -> object:
        if path.startswith(SET_APM):
            raise HuaweiOntUnreachableError("no connection")
        return await original(method, path, **kwargs)

    monkeypatch.setattr(guarded, "_exchange", _exchange)
    with pytest.raises(HuaweiOntUnreachableError):
        await guarded.perform("power_saving", True, expected_serial=SERIAL)
    assert guard.events[-1][0] == "settled"


# -- Restart --------------------------------------------------------------------


async def test_restart_dropped_unanswered_stays_unsettled(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """An unanswered restart is no proof: no logout, no settlement, no login."""
    result = await guarded.perform("restart", expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.RESTARTING
    assert ont.restarts == 1
    (body,) = _writes(ont, SET_RESET)
    assert body.startswith("x.X_HW_Token=")
    paths = [path for _, path in ont.requests]
    assert MANAGE in paths
    assert LOGOUT not in paths
    assert paths[-1].startswith(SET_RESET)
    assert guarded.last_logout is LogoutOutcome.RESTARTED
    assert guarded.last_logout_confirmed is False
    assert guarded.logged_in is False
    assert guarded.restart_pending
    assert guard.writes == ["restart"]
    assert guard.events == [("before", 0)]
    # Until the restart is verified the client sends nothing at all.
    sent = len(ont.requests)
    for call in (
        guarded.fetch_data(),
        guarded.perform("power_saving", True, expected_serial=SERIAL),
        guarded.fetch_pages([DEVICE]),
    ):
        with pytest.raises(HuaweiOntRestartPendingError):
            await call
    assert len(ont.requests) == sent
    # Nor during the quiet time.
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.WAITING
    assert len(ont.requests) == sent
    assert guarded.restart_pending


def _session_id(ont: FakeOnt) -> str | None:
    """The fake ONT's session (a call, so type checkers do not narrow it)."""
    return ont.session_id


def _age_restart(client: HuaweiOntClient, seconds: float) -> None:
    """Pretend the restart was sent ``seconds`` ago (no waiting in tests)."""
    pending = client._pending_restart
    assert pending is not None
    pending.sent_at -= seconds
    pending.quiet_until -= seconds
    pending.deadline -= seconds


def _link_time(ont: FakeOnt, seconds: int) -> None:
    ont.pages[LINE] = set_var(ont.pages[LINE], "LinkTime", str(seconds))


async def test_restart_confirmed_on_the_device(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """The old session gets the logged-out page, the PON came up after the restart."""
    await guarded.perform("restart", expected_serial=SERIAL)
    _age_restart(guarded, 300)
    _link_time(ont, 60)
    mark = len(ont.requests)
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.CONFIRMED
    assert check.session_ended
    assert check.pon_reregistered is True
    assert not check.seen_unreachable
    assert check.data is not None
    assert check.data.device.serial_number == SERIAL
    # The probe with the old session, then one verification login (no new
    # record: the restart's covers it), settled by its confirmed logout.
    paths = [path for _, path in ont.requests[mark:]]
    assert paths[0] == DEVICE
    assert ont.request_cookies[mark][1].startswith("Cookie=sid=")
    assert ont.login_arrivals == 2
    assert guard.events == [("before", 0), ("settled", 2)]
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert not guarded.restart_pending
    with pytest.raises(HuaweiOntActionUnavailableError):
        await guarded.verify_restart()


async def test_restart_registration_just_before_is_not_credited(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """No tolerance: a link up since before the restart is not a restart."""
    await guarded.perform("restart", expected_serial=SERIAL)
    _age_restart(guarded, 300)
    _link_time(ont, 301)
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.NOT_RESTARTED
    assert check.session_ended
    assert check.pon_reregistered is False
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0)]
    assert not guarded.restart_pending


async def test_restart_whose_session_stays_open_did_not_happen(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """The connection dropped, but the ONT kept running (and the session)."""

    def _drop(request: web.Request) -> web.Response:
        transport = request.transport
        assert transport is not None
        transport.abort()
        return web.Response()

    ont.hooks[SET_RESET] = _drop
    result = await guarded.perform("restart", expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.RESTARTING
    assert ont.session_id is not None
    _age_restart(guarded, 300)
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.NOT_RESTARTED
    assert not check.session_ended
    assert check.data is None
    # That session is logged out (one login in all), the record stays.
    assert ont.login_arrivals == 1
    assert _session_id(ont) is None
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0)]


async def test_restart_seen_down_then_back_without_link_time(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """No link time: the outage after the restart and the ended session prove it."""
    await guarded.perform("restart", expected_serial=SERIAL)
    _age_restart(guarded, 300)
    down = True

    def _maybe_down(request: web.Request) -> web.Response | None:
        if not down:
            return None
        transport = request.transport
        assert transport is not None
        transport.abort()
        return web.Response()

    ont.hooks[DEVICE] = _maybe_down
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.WAITING
    assert check.seen_unreachable
    assert ont.login_arrivals == 1
    down = False
    del ont.pages[LINE]
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.CONFIRMED
    assert check.seen_unreachable
    assert check.pon_reregistered is None
    assert guard.events == [("before", 0), ("settled", 2)]


async def test_restart_without_any_evidence_is_unverified(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    await guarded.perform("restart", expected_serial=SERIAL)
    _age_restart(guarded, 300)
    del ont.pages[LINE]
    check = await guarded.verify_restart()
    assert check.outcome is RestartOutcome.UNVERIFIED
    assert check.session_ended
    assert check.pon_reregistered is None
    assert guard.events == [("before", 0)]
    assert not guarded.restart_pending


async def test_restart_verification_times_out(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    client = await make_client(login_guard=guard, restart_timeout=0)
    await client.perform("restart", expected_serial=SERIAL)
    sent = len(ont.requests)
    check = await client.verify_restart()
    assert check.outcome is RestartOutcome.UNVERIFIED
    assert not check.session_ended
    assert len(ont.requests) == sent
    assert guard.events == [("before", 0)]
    # Final: the client logs in again (the caller's record decides).
    assert not client.restart_pending


async def test_restart_verified_on_another_device_settles_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    await guarded.perform("restart", expected_serial=SERIAL)
    _age_restart(guarded, 300)
    _link_time(ont, 60)
    ont.pages[DEVICE] = ont.pages[DEVICE].replace(SERIAL, "48575443C0FFEE42")
    with pytest.raises(HuaweiOntWrongDeviceError):
        await guarded.verify_restart()
    assert guard.events == [("before", 0)]
    assert guarded.last_logout is LogoutOutcome.CONFIRMED


async def test_restart_cancelled_after_dispatch_still_records_it(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """The caller goes away while the restart's (missing) answer is awaited."""
    arrived = asyncio.Event()
    release = asyncio.Event()

    async def _slow_drop(request: web.Request) -> web.Response:
        arrived.set()
        await release.wait()
        ont.restarts += 1
        ont.session_id = None
        transport = request.transport
        assert transport is not None
        transport.abort()
        return web.Response()

    ont.hooks[SET_RESET] = _slow_drop
    task = asyncio.ensure_future(guarded.perform("restart", expected_serial=SERIAL))
    await arrived.wait()
    task.cancel()
    await asyncio.sleep(0.05)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await task
    # Not the ordinary logout path: the restart awaits its verification.
    assert LOGOUT not in [path for _, path in ont.requests]
    assert guarded.restart_pending
    assert guarded.last_logout is LogoutOutcome.RESTARTED
    assert guard.events == [("before", 0)]


async def test_cancelled_before_dispatch_posts_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """Cancelled while the write is being recorded: nothing left, nothing pending."""
    guard.write_gate = asyncio.Event()
    task = asyncio.ensure_future(guarded.perform("restart", expected_serial=SERIAL))
    for _ in range(100):
        await asyncio.sleep(0.01)
        if guard.writes:
            break
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not ont.writes
    assert not guarded.restart_pending
    assert not guarded.action_pending
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0), ("settled", 1)]


async def test_write_refused_by_the_guard_posts_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    guard.write_fail = HuaweiOntLoginBlockedError("not recorded")
    with pytest.raises(HuaweiOntLoginBlockedError):
        await guarded.perform("restart", expected_serial=SERIAL)
    assert not ont.writes
    assert guard.events == [("before", 0), ("settled", 1)]


@pytest.mark.parametrize("serial", [None, ""])
async def test_write_without_expected_serial_sends_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, serial: str | None
) -> None:
    """The public write API needs the enrolled serial number."""
    for key, value in (("restart", None), ("status_leds", False)):
        with pytest.raises(HuaweiOntActionUnavailableError, match="serial"):
            await guarded.perform(key, value, expected_serial=serial)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        await guarded.perform("restart")  # type: ignore[call-arg]
    assert not ont.requests


async def test_verify_without_a_restart(guarded: HuaweiOntClient, ont: FakeOnt) -> None:
    with pytest.raises(HuaweiOntActionUnavailableError):
        await guarded.verify_restart()
    assert not ont.requests


async def test_restart_answered_stays_unsettled(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    ont.hooks[SET_RESET] = lambda _: web.Response(text="ok", content_type="text/html")
    result = await guarded.perform("restart", expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.UNCONFIRMED
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    "page",
    [
        "<html></html>",
        '<input type="text" id="onttoken" value="0123456789abcdef0123">',
        '<input type="hidden" id="onttoken" value="short">',
        '<input type="hidden" id="onttoken" value="0123456789abcdef0123" value="x">',
        (
            '<input type="hidden" id="onttoken" value="0123456789abcdef0123">'
            '<input type="hidden" name="onttoken" value="0123456789abcdef0123">'
        ),
    ],
)
async def test_restart_without_a_clean_token_posts_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard, page: str
) -> None:
    ont.hooks[MANAGE] = lambda _: web.Response(text=page, content_type="text/html")
    with pytest.raises(HuaweiOntActionUnavailableError, match="restart token"):
        await guarded.perform("restart", expected_serial=SERIAL)
    assert not ont.writes
    assert guard.events[-1][0] == "settled"


# -- Refusals ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("restore_defaults", None),
        ("restart", True),
        ("status_leds", None),
        ("power_saving", None),
    ],
)
async def test_undeclared_or_misfitting_action_sends_nothing(
    make_client: ClientFactory, ont: FakeOnt, key: str, value: bool | None
) -> None:
    for expected in (None, "hn8010ts_common5"):
        client = await make_client(expected_model=expected)
        with pytest.raises(HuaweiOntActionUnavailableError, match="nothing was sent"):
            await client.perform(key, value, expected_serial=SERIAL)
    assert not ont.requests


async def test_entry_without_the_action_refuses_after_login(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """A registry where only another entry declares it: checked again after login."""
    import dataclasses

    from tests.registry import TEST_ENTRY

    bare = dataclasses.replace(TEST_ENTRY, actions=())
    other = dataclasses.replace(TEST_ENTRY, key="other", product="Other")
    client = await make_client(registry=(bare, other))
    with pytest.raises(HuaweiOntActionUnavailableError, match="nothing was posted"):
        await client.perform("restart", expected_serial=SERIAL)
    assert ont.login_arrivals == 1
    assert not ont.writes
    assert client.last_logout is LogoutOutcome.CONFIRMED


@pytest.mark.parametrize(
    ("serial", "reported"), [("0000000000000000", False), ("48575443C0FFEE42", True)]
)
async def test_other_device_gets_no_write(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    serial: str,
    reported: bool,
) -> None:
    ont.pages[DEVICE] = ont.pages[DEVICE].replace(SERIAL, serial)
    with pytest.raises(HuaweiOntWrongDeviceError) as raised:
        await guarded.perform("restart", expected_serial=SERIAL)
    assert raised.value.reported is reported
    assert not ont.writes
    assert MANAGE not in [path for _, path in ont.requests]
    assert guard.events[-1][0] == "settled"


# -- Readings ---------------------------------------------------------------------


async def test_reading_without_the_extra_pages(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """Pages the ONT does not serve only leave their values unknown."""
    del ont.pages[LINE]
    for path in (LED, APM):
        ont.hooks[path] = lambda _: web.Response(status=404)
    data = await client.fetch_data()
    assert data.optical.rx_power is not None
    assert data.line is None
    assert data.lan_port is None
    assert data.pon_link_since is None
    assert dict(data.settings) == {"status_leds": None, "power_saving": None}
    assert data.unexpected == frozenset()


async def test_reading_flags_contradictions_and_odd_values(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    line = fixture("hn8010ts_synthetic/smatontinfo.html")
    line = set_var(line, "gponStatus", "O1")
    line = line.replace('"1","4","1"', '"1","5","1"')
    ont.pages[LINE] = line
    page = set_var(fixture("hn8010ts_synthetic/apmcfgcut.html"), "EnableMode", "x")
    ont.hooks[APM] = lambda _: web.Response(text=page, content_type="text/html")
    data = await client.fetch_data()
    assert data.pon_state is None
    assert data.link_up is None
    assert data.line is not None
    assert data.line.pon_state is PonState.INITIAL
    assert data.pon_link_since is None
    assert data.lan_port is not None
    assert data.lan_port.speed is None
    assert data.unexpected == {"pon_state", "lan_speed", "power_saving"}
    assert data.lan_port.link_up is True
    assert data.settings["power_saving"] is None


async def test_reading_of_a_port_record_of_another_layout(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    ont.pages[LINE] = ont.pages[LINE].replace('"1","4","1")', '"1","4")')
    data = await client.fetch_data()
    assert data.lan_port is None
    assert "lan_port" in data.unexpected


def _hang_connect(monkeypatch: pytest.MonkeyPatch, path: str | None = None) -> None:
    """Make opening a connection hang (for ``path`` only, if given)."""
    original = aiohttp.TCPConnector._create_connection

    async def _create_connection(
        self: aiohttp.TCPConnector, req: aiohttp.ClientRequest, *args: Any
    ) -> Any:
        if path is None or req.url.path == path:
            await asyncio.sleep(30)
        return await original(self, req, *args)

    monkeypatch.setattr(aiohttp.TCPConnector, "_create_connection", _create_connection)


async def test_connect_that_hangs_is_unreachable(
    make_client: ClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the total timeout used to fire: it reported a lost answer instead."""
    client = await make_client(request_timeout=0.4)
    _hang_connect(monkeypatch)
    with pytest.raises(HuaweiOntUnreachableError):
        await client.inspect_login_page()


async def test_restart_whose_connection_never_opens_is_not_a_restart(
    make_client: ClientFactory,
    ont: FakeOnt,
    guard: RecordingGuard,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Nothing was sent: no restart, the session is logged out as usual."""
    # A fresh connection per request, as the integration and the tool use.
    async with aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(force_close=True),
        cookie_jar=aiohttp.DummyCookieJar(),
    ) as session:
        client = await make_client(
            login_guard=guard, request_timeout=0.4, session=session
        )
        _hang_connect(monkeypatch, SET_RESET)
        with pytest.raises(HuaweiOntUnreachableError):
            await client.perform("restart", expected_serial=SERIAL)
    assert ont.restarts == 0
    assert not ont.writes
    assert client.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0), ("settled", 1)]


async def _partial_answer(request: web.Request) -> web.StreamResponse:
    response = web.StreamResponse(headers={"Content-Length": "100"})
    await response.prepare(request)
    await response.write(b"<html>")
    transport = request.transport
    assert transport is not None
    transport.close()
    return response


async def _garbled_answer(request: web.Request) -> web.StreamResponse:
    transport = request.transport
    assert transport is not None
    transport.write(b"HTTP/1.1 OK-ish\r\nnot a header\r\n\r\n")
    transport.close()
    return web.StreamResponse()


@pytest.mark.parametrize("answer", [_partial_answer, _garbled_answer])
async def test_restart_answered_in_part_stays_unsettled(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    answer: Callable[[web.Request], Awaitable[web.StreamResponse]],
) -> None:
    """Headers (even unreadable ones) are an answer: not the captured restart."""
    ont.hooks[SET_RESET] = answer
    result = await guarded.perform("restart", expected_serial=SERIAL)
    assert result.outcome is ActionOutcome.UNCONFIRMED
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0)]


async def test_late_logout_does_not_settle_a_pending_write(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A logout that outlives its cancelled caller keeps that session's flag."""
    reads = 0

    def _page(_: web.Request) -> web.Response | None:
        nonlocal reads
        reads += 1
        return web.Response(status=404) if reads == 2 else None

    release = asyncio.Event()
    logout_started = asyncio.Event()

    async def _slow_logout(_: web.Request) -> None:
        logout_started.set()
        await release.wait()

    ont.hooks[LED] = _page
    ont.hooks["/logout.cgi"] = _slow_logout
    task = asyncio.ensure_future(
        guarded.perform("status_leds", False, expected_serial=SERIAL)
    )
    await logout_started.wait()
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    # Meanwhile a new login starts (it resets the flag for its own session).
    guarded._action_pending = False
    release.set()
    for _ in range(50):
        await asyncio.sleep(0.01)
        if guarded.last_logout is not None:
            break
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0)]


async def test_action_requests_name_their_page(
    guarded: HuaweiOntClient, ont: FakeOnt
) -> None:
    """The token request and the form carry the action page as Referer (the GUI's)."""
    referers: dict[str, str] = {}

    def _record(request: web.Request) -> None:
        referers[request.path] = request.headers.get("Referer", "")

    def _first_token(request: web.Request) -> None:
        referers.setdefault(SESSION_TOKEN, request.headers.get("Referer", ""))

    ont.hooks[SET_LED] = _record
    ont.hooks[SESSION_TOKEN] = _first_token
    await guarded.perform("status_leds", False, expected_serial=SERIAL)
    base = guarded.base_url
    assert referers[SET_LED] == f"{base}{LED}"
    assert referers[SESSION_TOKEN] == f"{base}{LED}"
