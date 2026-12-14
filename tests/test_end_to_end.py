"""End-to-end tests: Home Assistant, the real client and the fake ONT.

Login counts are taken on the wire (requests that reached ``/login.cgi``).
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable, Generator
import functools
from typing import Any
from unittest.mock import patch

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from homeassistant.config_entries import SOURCE_USER, ConfigEntry, ConfigEntryState
from homeassistant.const import (
    CONF_PASSWORD,
    CONF_URL,
    CONF_USERNAME,
    STATE_UNAVAILABLE,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant.common import MockConfigEntry

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    CONF_HALTED,
    DOMAIN,
    HALT_CREDENTIALS_REJECTED,
    STORAGE_KEY,
)
from custom_components.huawei_ont_monitor.coordinator import halt_issue_id
from custom_components.huawei_ont_monitor.huawei_ont import HuaweiOntClient
from custom_components.huawei_ont_monitor.runtime import (
    DATA_RUNTIME,
    HuaweiOntRuntime,
    issue_id,
)

from .conftest import ENTRY_DATA, PASSWORD, SERIAL, USERNAME, entry_state, state_of
from .lib.fake_ont import FakeOnt, fixture

HOST = "127.0.0.1"
RX_POWER = "sensor.huawei_hn8010ts_rx_optical_power"
DEVICE = "/html/ssmp/deviceinfo/deviceinfocut.asp"
OPTICAL = "/html/amp/opticinfo/opticinfo.asp"

_fast = functools.partial(
    HuaweiOntClient, login_delay=0, request_interval=0, request_timeout=0.3
)


@pytest.fixture(autouse=True)
def _fast_client() -> Generator[None]:
    """Use the real client without pacing delays."""
    with patch("custom_components.huawei_ont_monitor.runtime.HuaweiOntClient", _fast):
        yield


@pytest.fixture
def ont() -> FakeOnt:
    """Return the fake ONT."""
    return FakeOnt()


@pytest.fixture
async def server(
    socket_enabled: None,
    ont: FakeOnt,
    aiohttp_server: Callable[..., Awaitable[TestServer]],
) -> TestServer:
    """Start the fake ONT."""
    return await aiohttp_server(ont.app())


@pytest.fixture
def entry(server: TestServer) -> MockConfigEntry:
    """Return an entry for the fake ONT (as if added earlier)."""
    return MockConfigEntry(
        domain=DOMAIN,
        title="Huawei HN8010Ts",
        unique_id=SERIAL,
        data={**ENTRY_DATA, CONF_URL: str(server.make_url("")).rstrip("/")},
    )


def _user_input(server: TestServer) -> dict[str, Any]:
    return {
        CONF_URL: str(server.make_url("/")),
        CONF_USERNAME: USERNAME,
        CONF_PASSWORD: PASSWORD,
        CONF_ALLOW_HTTP: True,
    }


async def _add(hass: HomeAssistant, server: TestServer) -> ConfigEntry:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], _user_input(server)
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    created = result["result"]
    assert isinstance(created, MockConfigEntry | ConfigEntry)
    return created


async def _restart(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Unload, forget everything in memory, set up again."""
    await hass.config_entries.async_unload(entry.entry_id)
    hass.data.pop(DATA_RUNTIME)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()


def _runtime(hass: HomeAssistant) -> HuaweiOntRuntime:
    return hass.data[DATA_RUNTIME]


def _hang(_: web.Request) -> Awaitable[web.Response]:
    async def _late() -> web.Response:
        await asyncio.sleep(2)
        return web.Response(text=fixture("common/waiting_failure.html"))

    return _late()


# -- One login per owner action ------------------------------------------------


async def test_add_logs_in_once_and_setup_never(
    hass: HomeAssistant, server: TestServer, ont: FakeOnt
) -> None:
    """Adding validates with one login; setup, restarts and reloads add none."""
    entry = await _add(hass, server)
    assert entry.state is ConfigEntryState.LOADED
    assert state_of(hass, RX_POWER) == "-21.73"
    assert (ont.login_arrivals, ont.logouts, ont.overlaps) == (1, 1, 0)
    assert _runtime(hass).hold.current is None

    for _ in range(3):
        await _restart(hass, entry)
        assert entry_state(entry) is ConfigEntryState.LOADED
        assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert ont.login_arrivals == 1

    # The next permitted poll is the next login.
    await entry.runtime_data.async_refresh()
    assert state_of(hass, RX_POWER) == "-21.73"
    assert (ont.login_arrivals, ont.logouts) == (2, 2)


async def test_delayed_setup_does_not_log_in_again(
    hass: HomeAssistant, server: TestServer, ont: FakeOnt
) -> None:
    """A handoff that went stale before setup costs no login: unavailable instead."""
    with patch("custom_components.huawei_ont_monitor.runtime.HANDOFF_MAX_AGE", -1.0):
        entry = await _add(hass, server)
    assert entry.state is ConfigEntryState.LOADED
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert ont.login_arrivals == 1


async def test_unverified_model_sends_nothing(
    hass: HomeAssistant, server: TestServer, ont: FakeOnt
) -> None:
    """The procedure on a model it is not verified on: only the login page is read."""
    ont.product = "HG8245H"
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], _user_input(server)
    )
    assert result["errors"] == {"base": "login_unverified"}
    assert [path for _, path in ont.requests] == ["/"]


async def test_changed_login_page_halts_without_login(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    ont: FakeOnt,
    issue_registry: ir.IssueRegistry,
) -> None:
    """A login page that no longer shows the procedure: no login, a repair issue."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    def _changed(_: web.Request) -> web.Response:
        page = ont.login_page().replace("'PassWord'", "'Pwd'")
        return web.Response(text=page, content_type="text/html")

    ont.hooks["/"] = _changed
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 0
    assert entry.data[CONF_HALTED] == "login_page_changed"
    assert issue_registry.async_get_issue(DOMAIN, halt_issue_id(entry.entry_id))
    await _restart(hass, entry)
    assert entry_state(entry) is ConfigEntryState.SETUP_ERROR
    assert ont.login_arrivals == 0


async def test_last_attempt_is_not_spent(
    hass: HomeAssistant, server: TestServer, ont: FakeOnt
) -> None:
    """One failure below the lockout: the form refuses to send the password."""
    ont.failed_attempts = 2
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], _user_input(server)
    )
    assert result["errors"] == {"base": "last_attempt"}
    assert ont.login_arrivals == 0


async def test_rejected_credentials_stay_rejected_across_restarts(
    hass: HomeAssistant, entry: MockConfigEntry, ont: FakeOnt
) -> None:
    """After a proven rejection no login uses the old password until reauth."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    ont.password = "changed"
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 1
    assert ont.failed_attempts == 1
    assert entry.data[CONF_HALTED] == HALT_CREDENTIALS_REJECTED
    assert _runtime(hass).hold.current is None
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert [flow["context"]["source"] for flow in flows] == ["reauth"]

    # Restarts, reloads and manual updates send nothing.
    await _restart(hass, entry)
    assert entry_state(entry) is ConfigEntryState.SETUP_ERROR
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert ont.login_arrivals == 1

    # New, correct credentials resume polling.
    ont.password = PASSWORD
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: PASSWORD}
    )
    await hass.async_block_till_done()
    assert result["reason"] == "reauth_successful"
    assert CONF_HALTED not in entry.data
    assert entry_state(entry) is ConfigEntryState.LOADED
    assert ont.login_arrivals == 2
    assert state_of(hass, RX_POWER) == "-21.73"
    assert not _runtime(hass).hold.is_rejected(entry.entry_id, entry.data)


async def test_rejection_is_on_disk_before_the_hold_clears(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    ont: FakeOnt,
    hass_storage: dict[str, Any],
) -> None:
    """The rejection is written with the clearing of the hold (one write).

    Even if the entry's own record of it never reaches the disk (a crash
    right after), the next start sends nothing with those credentials.
    """
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    ont.password = "changed"
    await entry.runtime_data.async_refresh()
    stored = hass_storage[STORAGE_KEY]["data"]
    assert stored["hold"] is None
    assert [item["entry"] for item in stored["rejected"]] == [entry.entry_id]
    # Lose the entry's record of the rejection, then start again.
    await hass.config_entries.async_unload(entry.entry_id)
    hass.config_entries.async_update_entry(
        entry, data={k: v for k, v in entry.data.items() if k != CONF_HALTED}
    )
    hass.data.pop(DATA_RUNTIME)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry_state(entry) is ConfigEntryState.SETUP_ERROR
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert "reauth" in [flow["context"]["source"] for flow in flows]
    assert ont.login_arrivals == 1


async def test_reauth_crash_before_the_entry_is_saved_keeps_the_rejection(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    ont: FakeOnt,
    hass_storage: dict[str, Any],
) -> None:
    """New credentials work, but neither they nor the halt reach the disk.

    The rejection of the old credentials was not forgotten before the entry
    was saved: after the crash, the entry (as on disk: the old credentials,
    no halt) still sends nothing.
    """
    entry.add_to_hass(hass)
    # The stored password became wrong (changed on the ONT).
    hass.config_entries.async_update_entry(
        entry, data={**entry.data, CONF_PASSWORD: "old-pass"}
    )
    old = dict(entry.data)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 1
    assert ont.failed_attempts == 1
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: PASSWORD}
    )
    await hass.async_block_till_done()
    assert result.get("reason") == "reauth_successful", result.get("errors")
    assert ont.login_arrivals == 2
    # The rejection of the old password is still on disk.
    assert [
        item["entry"] for item in hass_storage[STORAGE_KEY]["data"]["rejected"]
    ] == [entry.entry_id]
    # The crash: the entry as it was on disk before (old password, no halt).
    await hass.config_entries.async_unload(entry.entry_id)
    hass.config_entries.async_update_entry(entry, data=old)
    assert CONF_HALTED not in entry.data
    hass.data.pop(DATA_RUNTIME)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry_state(entry) is ConfigEntryState.SETUP_ERROR
    assert ont.login_arrivals == 2
    assert ont.failed_attempts == 0


@pytest.mark.parametrize("username", [USERNAME, "root"])
async def test_reconfigure_first_then_a_queued_poll_sends_nothing(
    hass: HomeAssistant, entry: MockConfigEntry, ont: FakeOnt, username: str
) -> None:
    """A poll queued behind a reconfiguration never uses the old client.

    Whether the reconfiguration changed the credentials or only reloads the
    entry, the queued poll checks again under the lock and sends nothing.
    """
    ont.username = username
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    old = entry.runtime_data
    in_login = asyncio.Event()
    release = asyncio.Event()

    async def _slow_login(request: web.Request) -> web.Response:
        in_login.set()
        await release.wait()
        return await ont.handle_login(request)

    ont.hooks["/login.cgi"] = _slow_login
    result = await entry.start_reconfigure_flow(hass)
    flow = hass.async_create_task(
        hass.config_entries.flow.async_configure(
            result["flow_id"],
            {
                CONF_URL: entry.data[CONF_URL],
                CONF_USERNAME: username,
                CONF_PASSWORD: PASSWORD,
                CONF_ALLOW_HTTP: True,
            },
        )
    )
    await in_login.wait()
    # The flow holds the lock; this poll waits for it.
    poll = hass.async_create_task(old.async_refresh())
    await asyncio.sleep(0)
    release.set()
    result = await flow
    await poll
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"
    assert ont.login_arrivals == 1
    assert ont.overlaps == 0
    assert old.last_exception is not None
    assert old.last_exception.translation_key == "entry_changed"


# -- Unsettled logins ----------------------------------------------------------


async def test_lost_response_holds_until_confirmed(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    ont: FakeOnt,
    hass_storage: dict[str, Any],
    issue_registry: ir.IssueRegistry,
) -> None:
    """A login whose answer is lost is never sent again, across restarts."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert ont.login_arrivals == 0

    ont.hooks["/login.cgi"] = _hang
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 1
    hold = _runtime(hass).hold.current
    assert hold is not None
    assert hass_storage[STORAGE_KEY]["data"]["hold"]["id"] == hold.hold_id
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))

    # The ONT answers normally now, but nothing may log in until confirmed.
    del ont.hooks["/login.cgi"]
    for _ in range(3):
        await _restart(hass, entry)
        await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 1
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))

    assert await _runtime(hass).async_acknowledge(hold.hold_id)
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 2
    assert state_of(hass, RX_POWER) == "-21.73"
    assert not issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))


async def test_lost_response_in_config_flow(
    hass: HomeAssistant, server: TestServer, ont: FakeOnt
) -> None:
    """A lost answer during setup blocks resubmitting the form."""
    ont.hooks["/login.cgi"] = _hang
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], _user_input(server)
    )
    assert result["errors"] == {"base": "login_outcome_unknown"}
    del ont.hooks["/login.cgi"]
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], _user_input(server)
    )
    assert result["errors"] == {"base": "login_paused"}
    assert ont.login_arrivals == 1


async def test_alias_cannot_bypass_a_hold(
    hass: HomeAssistant, entry: MockConfigEntry, server: TestServer, ont: FakeOnt
) -> None:
    """Another address of the same ONT is held too (one hold for every ONT)."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    ont.hooks["/login.cgi"] = _hang
    await entry.runtime_data.async_refresh()
    del ont.hooks["/login.cgi"]

    alias = {**_user_input(server), CONF_URL: f"http://localhost:{server.port}/"}
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(result["flow_id"], alias)
    assert result["errors"] == {"base": "login_paused"}
    assert ont.login_arrivals == 1


@pytest.mark.parametrize(
    "logout",
    [
        lambda _: web.Response(status=500),
        lambda _: web.Response(text="<html>?</html>"),
        _hang,
    ],
)
async def test_unconfirmed_logout_holds_until_confirmed(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    ont: FakeOnt,
    issue_registry: ir.IssueRegistry,
    logout: Callable[[web.Request], Any],
) -> None:
    """The reading is shown, but a session that may be open pauses logins."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    ont.hooks["/logout.cgi"] = logout
    await entry.runtime_data.async_refresh()
    assert state_of(hass, RX_POWER) == "-21.73"
    hold = _runtime(hass).hold.current
    assert hold is not None
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))

    del ont.hooks["/logout.cgi"]
    ont.session_id = None
    await _restart(hass, entry)
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 1

    assert await _runtime(hass).async_acknowledge(hold.hold_id)
    await entry.runtime_data.async_refresh()
    assert (ont.login_arrivals, ont.logouts) == (2, 1)
    assert _runtime(hass).hold.current is None


@pytest.mark.parametrize(("page", "settled"), [(OPTICAL, True), (DEVICE, False)])
async def test_cancelled_after_acceptance_still_logs_out(
    hass: HomeAssistant, entry: MockConfigEntry, ont: FakeOnt, page: str, settled: bool
) -> None:
    """Cancelled after the ONT accepted the login: the logout still runs.

    It only settles the attempt if the login had been proven (the device page
    served) before the cancellation.
    """
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    reading = asyncio.Event()

    async def _slow(request: web.Request) -> None:
        if not request.headers.get("Cookie"):
            return  # the answer without a session, before the login
        reading.set()
        await asyncio.sleep(0.1)

    ont.hooks[page] = _slow
    task = asyncio.create_task(entry.runtime_data.client.fetch_data())
    await reading.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert (ont.login_arrivals, ont.logouts) == (1, 1)
    assert (_runtime(hass).hold.current is None) is settled


async def test_cancelled_during_the_login_holds(
    hass: HomeAssistant, entry: MockConfigEntry, ont: FakeOnt
) -> None:
    """Cancelled while the ONT handles the login: held, and no second login."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    arrived = asyncio.Event()

    async def _slow(_: web.Request) -> web.Response:
        arrived.set()
        await asyncio.sleep(1)
        return web.Response(text=fixture("common/waiting_success.html"))

    ont.hooks["/login.cgi"] = _slow
    task = asyncio.create_task(entry.runtime_data.client.fetch_data())
    await arrived.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert _runtime(hass).hold.current is not None
    del ont.hooks["/login.cgi"]
    await _restart(hass, entry)
    await entry.runtime_data.async_refresh()
    assert ont.login_arrivals == 1


# -- Serialization ---------------------------------------------------------------


async def test_reconfigure_during_poll_is_serialized(
    hass: HomeAssistant, entry: MockConfigEntry, ont: FakeOnt
) -> None:
    """A reconfigure probe and a poll never hold two sessions at once."""
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert ont.login_arrivals == 0

    reading = asyncio.Event()

    async def _slow_optical(_: web.Request) -> None:
        reading.set()
        await asyncio.sleep(0.1)

    ont.hooks[OPTICAL] = _slow_optical
    poll = hass.async_create_task(entry.runtime_data.async_refresh())
    await reading.wait()
    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_URL: entry.data[CONF_URL],
            CONF_USERNAME: USERNAME,
            CONF_ALLOW_HTTP: True,
        },
    )
    await poll
    await hass.async_block_till_done()
    assert result["reason"] == "reconfigure_successful"
    assert ont.overlaps == 0
    # poll, reconfigure; the reload after reconfigure never logs in
    assert ont.login_arrivals == 2
    assert ont.logouts == 2
