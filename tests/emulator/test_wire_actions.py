"""Owner write actions and the line, LAN port and system readings, at the HTTP peer."""

from __future__ import annotations

from datetime import timedelta

from freezegun.api import FrozenDateTimeFactory
import pytest

from homeassistant.const import STATE_UNAVAILABLE, Platform
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util
from pytest_homeassistant.common import async_fire_time_changed

from . import adapter
from .conftest import ManualClock
from .hn8010ts import (
    APM,
    DEVICE,
    FIELD,
    LED,
    LOGIN,
    LOGOUT,
    MAINTENANCE,
    MANAGE,
    RESET,
    SET_APM,
    SET_LED,
    SMART,
    TOKEN,
    Arrival,
    Fault,
    HN8010Ts,
    device_page,
)

pytestmark = pytest.mark.usefixtures("wire")

RESTART_PAUSE = timedelta(minutes=3)

assert RESTART_PAUSE.total_seconds() == adapter.RESTART_QUIET


def posted(rows: list[Arrival], path: str) -> list[Arrival]:
    return [row for row in rows if row.method == "POST" and row.path == path]


def read(rows: list[Arrival], path: str) -> int:
    return sum(row.method == "GET" and row.path == path for row in rows)


def assert_one_settled_session(rows: list[Arrival]) -> None:
    """One login, its logout, and the logged-out probe that confirms it."""
    assert len(posted(rows, LOGIN)) == 1
    assert len(posted(rows, LOGOUT)) == 1
    assert rows[-1].path == DEVICE
    assert rows[-1].has_cookie
    assert not rows[-1].valid_sid


async def test_poll_reads_each_new_page_once(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    mark = len(ont.log)
    assert await owner.poll()
    rows = ont.log[mark:]
    assert (read(rows, SMART), read(rows, LED), read(rows, APM)) == (1, 1, 1)
    assert read(rows, MANAGE) == 0
    assert_one_settled_session(rows)
    assert owner.state(Platform.SENSOR, "line_protocol") == "symmetric_10g_gpon"
    assert owner.state(Platform.SENSOR, "lan_speed") == "10000"
    assert owner.state(Platform.SENSOR, "cpu_temperature") == "65.0"
    assert owner.state(Platform.BINARY_SENSOR, "lan_link") == "on"
    assert owner.state(Platform.SWITCH, "status_leds") == "on"
    assert owner.state(Platform.SWITCH, "power_saving") == "off"
    since = owner.state(Platform.SENSOR, "pon_link_since")
    assert since is not None
    assert since not in ("unknown", STATE_UNAVAILABLE)


async def test_pon_link_since_is_stable_between_polls(
    owner: adapter.Owner,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    assert await owner.poll()
    first = owner.state(Platform.SENSOR, "pon_link_since")
    # Five minutes later on both clocks (plus some latency): LinkTime grew by
    # as much, the computed instant moves by a second at most.
    device_clock.advance(300)
    freezer.tick(timedelta(seconds=300.7))
    assert await owner.poll()
    assert owner.state(Platform.SENSOR, "pon_link_since") == first
    # The PON re-registers: the time it came up changes.
    ont.link_since = device_clock() - 5
    freezer.tick(timedelta(seconds=1))
    assert await owner.poll()
    assert owner.state(Platform.SENSOR, "pon_link_since") != first


@pytest.mark.parametrize("on", [True, False])
@pytest.mark.parametrize(
    ("key", "write", "page", "attribute", "on_literal", "fields"),
    [
        ("status_leds", SET_LED, LED, "led", "0", ("x.X_HW_LedSwitch", FIELD)),
        ("power_saving", SET_APM, APM, "apm", "1", ("mode",)),
    ],
)
async def test_switch_is_one_owner_action(
    owner: adapter.Owner,
    ont: HN8010Ts,
    key: str,
    write: str,
    page: str,
    attribute: str,
    on_literal: str,
    fields: tuple[str, ...],
    on: bool,
) -> None:
    off_literal = "1" if on_literal == "0" else "0"
    setattr(ont, attribute, off_literal if on else on_literal)
    assert await owner.poll()
    assert owner.state(Platform.SWITCH, key) == ("off" if on else "on")
    mark = len(ont.log)
    await owner.switch(key, on)
    rows = ont.log[mark:]
    (form,) = posted(rows, write)
    assert form.fields == fields
    assert form.valid_sid
    assert getattr(ont, attribute) == (on_literal if on else off_literal)
    # The state page before and after the one POST, in the same session.
    assert read(rows, page) == 2
    if key == "status_leds":
        # The LED form's token comes fresh from GetRandToken, right before it.
        index = rows.index(form)
        assert rows[index - 1].path == TOKEN
    else:
        assert TOKEN not in [row.path for row in rows[: rows.index(form)]]
    assert_one_settled_session(rows)
    assert ont.cookie is None
    assert not owner.held
    assert owner.state(Platform.SWITCH, key) == ("on" if on else "off")
    assert owner.last_action == (key, "confirmed")


async def test_switch_already_set_posts_nothing(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    assert await owner.poll()
    mark = len(ont.log)
    await owner.switch("power_saving", False)
    rows = ont.log[mark:]
    assert not posted(rows, SET_APM)
    assert read(rows, APM) == 1
    assert_one_settled_session(rows)
    assert not owner.held
    assert owner.last_action == ("power_saving", "already_set")


async def test_lost_write_answer_is_settled_by_the_read_back(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    ont.inject(SET_LED, Fault(drop="before_headers"))
    await owner.switch("status_leds", False)
    assert ont.led == "1"
    assert not owner.held
    assert owner.last_action == ("status_leds", "confirmed")


async def test_unreadable_read_back_holds(owner: adapter.Owner, ont: HN8010Ts) -> None:
    # The first LED page read (before the write) is answered normally; the
    # read-back after the write gets the maintenance page.
    ont.inject(LED, Fault())
    ont.inject(LED, Fault(body=MAINTENANCE))
    mark = len(ont.log)
    with pytest.raises(adapter.ActionFailed) as raised:
        await owner.switch("status_leds", False)
    assert getattr(raised.value, "translation_key", None) == "action_unconfirmed"
    rows = ont.log[mark:]
    assert len(posted(rows, SET_LED)) == 1
    # The logout is still sent and confirmed, yet the attempt stays held:
    # the owner checks the setting first.
    assert_one_settled_session(rows)
    assert owner.held
    assert owner.last_action == ("status_leds", "unconfirmed")
    before = len(ont.log)
    assert not await owner.poll()
    assert len(ont.log) == before


async def test_not_applied_write_is_reported_and_settled(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    ont.inject(SET_APM, Fault(bypass=b""))
    with pytest.raises(adapter.ActionFailed) as raised:
        await owner.switch("power_saving", True)
    assert getattr(raised.value, "translation_key", None) == "action_not_applied"
    assert ont.apm == "0"
    assert not owner.held
    assert owner.state(Platform.SWITCH, "power_saving") == "off"


def _cookie(ont: HN8010Ts) -> str | None:
    """The peer's active session (a call, so type checkers do not narrow it)."""
    return ont.cookie


def _advance(
    hass: HomeAssistant,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
    elapsed: timedelta,
) -> None:
    """Move both clocks together and fire Home Assistant's timers."""
    device_clock.advance(elapsed.total_seconds())
    freezer.tick(elapsed)
    async_fire_time_changed(hass, dt_util.utcnow())


async def test_restart_is_verified_on_the_device(
    hass: HomeAssistant,
    owner: adapter.Owner,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    assert await owner.poll()
    before_restart = owner.state(Platform.SENSOR, "pon_link_since")
    mark = len(ont.log)
    await owner.press_restart()
    rows = ont.log[mark:]
    assert len(posted(rows, LOGIN)) == 1
    (reset,) = posted(rows, RESET)
    assert reset.fields == (FIELD,)
    assert read(rows, MANAGE) == 1
    # Dropped unanswered: no logout, and no proof yet. The hold stays (it
    # blocks every login) without a repair issue while the restart is checked.
    assert not posted(rows, LOGOUT)
    assert rows[-1] == reset
    assert ont.cookie is None
    assert owner.is_held()
    assert owner.issues() == []
    assert owner.restart_pending()
    assert owner.last_action == ("restart", "restarting")
    assert owner.state(Platform.SENSOR, "rx_power") == STATE_UNAVAILABLE
    assert owner.state(Platform.BUTTON, "restart") == STATE_UNAVAILABLE

    # While the ONT restarts, polls and actions send nothing at all (the
    # entities are unavailable, so a service call does not even reach them).
    paused = len(ont.log)
    assert not await owner.poll()
    await owner.switch("status_leds", False)
    with pytest.raises(adapter.ActionFailed) as raised:
        await owner.perform("status_leds", False)
    assert getattr(raised.value, "translation_key", None) == "restarting"
    _advance(hass, device_clock, freezer, timedelta(seconds=150))
    await hass.async_block_till_done()
    assert len(ont.log) == paused

    # The ONT is back after two minutes; the restart is checked after three:
    # the old session gets exactly the logged-out page, then one login reads
    # a link time that started after the restart, and its logout settles.
    _advance(hass, device_clock, freezer, timedelta(seconds=31))
    await hass.async_block_till_done()
    rows = ont.log[paused:]
    probe = rows[0]
    assert (probe.method, probe.path) == ("GET", DEVICE)
    assert probe.has_cookie
    assert probe.last_issued_sid
    assert not probe.valid_sid
    assert len(posted(rows, LOGIN)) == 1
    assert_one_settled_session(rows[1:])
    assert not owner.restart_pending()
    assert not owner.is_held()
    assert owner.issues() == []
    assert owner.last_action == ("restart", "confirmed")
    assert owner.restart_check == ("confirmed", False, True, True)
    after_restart = owner.state(Platform.SENSOR, "pon_link_since")
    assert after_restart not in (before_restart, STATE_UNAVAILABLE)
    assert owner.state(Platform.SENSOR, "rx_power") not in (STATE_UNAVAILABLE, None)
    # Polling goes on as usual.
    mark = len(ont.log)
    assert await owner.poll()
    assert_one_settled_session(ont.log[mark:])


async def test_slow_restart_is_seen_down_then_verified(
    hass: HomeAssistant,
    owner: adapter.Owner,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Still down after three minutes: checked again until it is back."""
    ont.reboot_seconds = 200
    await owner.press_restart()
    paused = len(ont.log)
    _advance(hass, device_clock, freezer, RESTART_PAUSE + timedelta(seconds=1))
    await hass.async_block_till_done()
    # Only the probe of the old session, refused (aiohttp retries an
    # idempotent GET once on a dropped connection): nothing else, still paused.
    probes = {(row.method, row.path) for row in ont.log[paused:]}
    assert probes == {("GET", DEVICE)}
    assert owner.restart_pending()
    assert owner.is_held()
    _advance(hass, device_clock, freezer, timedelta(seconds=31))
    await hass.async_block_till_done()
    assert len(posted(ont.log[paused:], LOGIN)) == 1
    assert not owner.is_held()
    assert owner.last_action == ("restart", "confirmed")
    assert owner.restart_check == ("confirmed", True, True, True)


async def test_restart_lost_on_the_way_is_not_taken_for_one(
    hass: HomeAssistant,
    owner: adapter.Owner,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """The connection drops, but the ONT never got the form and keeps running."""
    ont.inject(RESET, Fault(lost=True))
    await owner.press_restart()
    assert ont.cookie is not None
    assert owner.restart_pending()
    assert owner.is_held()
    paused = len(ont.log)
    _advance(hass, device_clock, freezer, RESTART_PAUSE + timedelta(seconds=1))
    await hass.async_block_till_done()
    rows = ont.log[paused:]
    # The old session still gets the device page: no restart. That session
    # is logged out; no new login; the hold stays with its repair issue.
    assert rows[0].path == DEVICE
    assert rows[0].valid_sid
    assert not posted(rows, LOGIN)
    assert len(posted(rows, LOGOUT)) == 1
    assert _cookie(ont) is None
    assert not owner.restart_pending()
    assert owner.is_held()
    assert owner.issues() == ["login_paused_restart"]
    assert owner.last_action == ("restart", "not_applied")
    assert owner.restart_check == ("not_restarted", False, False, None)
    # Nothing is sent until the owner confirms the issue; the form is never
    # sent again by itself.
    before = len(ont.log)
    assert not await owner.poll()
    _advance(hass, device_clock, freezer, timedelta(minutes=30))
    await hass.async_block_till_done()
    assert len(ont.log) == before
    assert not posted(ont.log, RESET)[1:]


async def test_restart_of_home_assistant_during_the_pause(
    hass: HomeAssistant,
    owner: adapter.Owner,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """The deadline and the old session are lost: the durable hold says so."""
    await owner.press_restart()
    await owner.restart()
    assert owner.is_held()
    assert not owner.restart_pending()
    assert owner.issues() == ["login_paused_restart"]
    mark = len(ont.log)
    _advance(hass, device_clock, freezer, RESTART_PAUSE + timedelta(seconds=1))
    await hass.async_block_till_done()
    assert not await owner.poll()
    assert len(ont.log) == mark


async def test_reload_during_the_pause_ends_it_without_proof(
    hass: HomeAssistant,
    owner: adapter.Owner,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    await owner.press_restart()
    await owner.reload()
    assert owner.restart_pending()
    mark = len(ont.log)
    _advance(hass, device_clock, freezer, RESTART_PAUSE + timedelta(seconds=1))
    await hass.async_block_till_done()
    # The new client does not hold the restart's session: nothing is sent.
    assert len(ont.log) == mark
    assert not owner.restart_pending()
    assert owner.is_held()
    assert owner.issues() == ["login_paused_restart"]


async def test_restart_answered_instead_holds(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    ont.inject(RESET, Fault(bypass=b"<html><body>done</body></html>"))
    mark = len(ont.log)
    with pytest.raises(adapter.ActionFailed) as raised:
        await owner.press_restart()
    assert getattr(raised.value, "translation_key", None) == "action_unconfirmed"
    rows = ont.log[mark:]
    assert len(posted(rows, RESET)) == 1
    assert_one_settled_session(rows)
    assert owner.held
    assert not owner.restart_pending()
    assert owner.issues() == ["login_paused_restart"]


async def test_action_on_another_device_posts_nothing(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    # The session's device page (its proof read) shows another serial number.
    ont.inject(
        DEVICE, Fault(body=device_page("48575443C0FFEE42")), phase="session_proof"
    )
    mark = len(ont.log)
    with pytest.raises(adapter.ActionFailed):
        await owner.switch("status_leds", False)
    rows = ont.log[mark:]
    assert not posted(rows, SET_LED)
    assert read(rows, LED) == 0
    assert_one_settled_session(rows)
    assert ont.led == "0"
    assert not owner.held
    assert owner.halted == "wrong_device"


async def test_action_while_held_sends_nothing(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    ont.inject(LOGIN, Fault(drop="before_headers"))
    assert not await owner.poll()
    assert owner.held
    mark = len(ont.log)
    # The restart button is unavailable while logins are paused; the
    # switches, without a current reading, do not even reach the coordinator.
    assert owner.state(Platform.BUTTON, "restart") == STATE_UNAVAILABLE
    await owner.press_restart()
    with pytest.raises(adapter.ActionFailed) as raised:
        await owner.perform("restart")
    assert getattr(raised.value, "translation_key", None) == "login_paused"
    await owner.switch("status_leds", False)
    with pytest.raises(adapter.ActionFailed) as raised:
        await owner.perform("status_leds", False)
    assert getattr(raised.value, "translation_key", None) == "login_paused"
    assert len(ont.log) == mark


async def test_library_restart_is_verified(
    client: adapter.Client,
    ont: HN8010Ts,
    device_clock: ManualClock,
    freezer: FrozenDateTimeFactory,
) -> None:
    assert await client.perform("restart") == "restarting"
    assert not posted(ont.log, LOGOUT)
    assert len(posted(ont.log, RESET)) == 1
    assert not client.logout_confirmed()
    assert client.restart_pending()
    # No login until verified, and nothing at all during the quiet time.
    mark = len(ont.log)
    with pytest.raises(adapter.ClientError):
        await client.read()
    assert await client.verify_restart() == ("waiting", False, False, None)
    assert len(ont.log) == mark
    device_clock.advance(RESTART_PAUSE.total_seconds() + 1)
    freezer.tick(RESTART_PAUSE + timedelta(seconds=1))
    assert await client.verify_restart() == ("confirmed", False, True, True)
    assert len(posted(ont.log[mark:], LOGIN)) == 1
    assert not client.restart_pending()
    assert client.logout_confirmed()


@pytest.mark.parametrize(
    ("key", "value"),
    [("restart", True), ("status_leds", None), ("restore_defaults", None)],
)
async def test_library_refuses_undeclared_actions_before_sending(
    client: adapter.Client, ont: HN8010Ts, key: str, value: bool | None
) -> None:
    with pytest.raises(adapter.ClientError):
        await client.perform(key, value)
    assert not ont.log


async def test_library_switch_and_readings(
    client: adapter.Client, ont: HN8010Ts
) -> None:
    assert await client.perform("status_leds", False) == "confirmed"
    assert ont.led == "1"
    assert await client.settings() == {"status_leds": False, "power_saving": False}
    assert await client.link_extras() == ("symmetric_10g_gpon", 10000, True)
    assert client.confirmed is True
