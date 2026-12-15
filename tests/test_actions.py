"""Tests for the write actions: switches, the restart button and the coordinator."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from datetime import timedelta
import logging
from types import MappingProxyType
from typing import Any
from unittest.mock import MagicMock, patch

from freezegun.api import FrozenDateTimeFactory
import pytest
from syrupy.assertion import SnapshotAssertion

from homeassistant.config_entries import SOURCE_REAUTH
from homeassistant.const import (
    ATTR_ENTITY_ID,
    STATE_OFF,
    STATE_ON,
    STATE_UNAVAILABLE,
    STATE_UNKNOWN,
    Platform,
)
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er, issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant.common import (
    MockConfigEntry,
    async_fire_time_changed,
    snapshot_platform,
)

from custom_components.huawei_ont_monitor.const import (
    CONF_HALTED,
    DOMAIN,
    RESTART_PAUSE,
    RESTART_RETRY,
    RESTART_TIMEOUT,
    SCAN_INTERVAL,
)
from custom_components.huawei_ont_monitor.huawei_ont import (
    ActionOutcome,
    ActionResult,
    HuaweiOntActionUnavailableError,
    HuaweiOntAuthenticationError,
    HuaweiOntConnectionError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntWrongDeviceError,
    LogoutOutcome,
    OntData,
    RestartCheck,
    RestartOutcome,
    registry,
)
from custom_components.huawei_ont_monitor.runtime import (
    Hold,
    async_get_runtime,
    issue_id,
)

from .conftest import ENTRY_DATA, HOST, SERIAL, enrolled, state_of
from .registry import TEST_ENTRY

LEDS = "switch.huawei_hn8010ts_status_leds"
POWER_SAVING = "switch.huawei_hn8010ts_power_saving"
RESTART = "button.huawei_hn8010ts_restart"
RX_POWER = "sensor.huawei_hn8010ts_rx_optical_power"
LINK_SINCE = "sensor.huawei_hn8010ts_pon_link_up_since"
HOLD_ID = "0123456789abcdef"

# The restart button is disabled by default; tests that press it enable it.
enabled = pytest.mark.usefixtures("entity_registry_enabled_by_default")


async def _switch(hass: HomeAssistant, entity_id: str, on: bool) -> None:
    await hass.services.async_call(
        Platform.SWITCH,
        "turn_on" if on else "turn_off",
        {ATTR_ENTITY_ID: entity_id},
        blocking=True,
    )


async def _press(hass: HomeAssistant) -> None:
    """Press Restart; its verification's first step (it sends nothing) runs too."""
    await hass.services.async_call(
        Platform.BUTTON, "press", {ATTR_ENTITY_ID: RESTART}, blocking=True
    )
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


async def _poll(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, delta: timedelta
) -> None:
    freezer.tick(delta)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


def _dropped_restart(
    hass: HomeAssistant, entry: MockConfigEntry, mock_client: MagicMock
) -> None:
    """Make the mocked client restart as the library does with a guard.

    The guard marks the login's hold as this entry's restart before the form
    leaves; the restart is dropped unanswered and awaits verification.
    """
    runtime = hass.data[DOMAIN]

    async def _perform(*_: Any, **__: Any) -> ActionResult:
        runtime.hold.current = Hold(HOLD_ID, HOST, entry.entry_id)
        mock_client.restart_pending = True
        return ActionResult(key="restart", outcome=ActionOutcome.RESTARTING)

    mock_client.perform.side_effect = _perform


def _verified(
    hass: HomeAssistant, mock_client: MagicMock, *checks: RestartCheck
) -> None:
    """Make each further verification step return the next check.

    A final one ends the client's restart; a settled one clears the hold.
    """
    runtime = hass.data[DOMAIN]
    pending = list(checks)

    async def _verify() -> RestartCheck:
        check = pending.pop(0)
        if check.outcome is not RestartOutcome.WAITING:
            mock_client.restart_pending = False
        if check.settled:
            runtime.hold.current = None
        return check

    mock_client.verify_restart.side_effect = _verify


def _restart_issue(hass: HomeAssistant) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, issue_id(HOLD_ID))


@enabled
@pytest.mark.parametrize("platforms", [[Platform.SWITCH], [Platform.BUTTON]])
async def test_action_entities(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    entity_registry: er.EntityRegistry,
    snapshot: SnapshotAssertion,
) -> None:
    """Two configuration switches and the restart button."""
    await snapshot_platform(hass, entity_registry, snapshot, init_integration.entry_id)


@pytest.mark.usefixtures("init_integration")
@pytest.mark.parametrize(
    ("entity_id", "key", "on"),
    [(LEDS, "status_leds", False), (POWER_SAVING, "power_saving", True)],
)
async def test_switch_runs_the_action(
    hass: HomeAssistant, mock_client: MagicMock, entity_id: str, key: str, on: bool
) -> None:
    """One call to the client, with the entry's serial; the new state shows."""
    mock_client.perform.return_value = ActionResult(
        key=key, outcome=ActionOutcome.CONFIRMED, state=on
    )
    await _switch(hass, entity_id, on)
    mock_client.perform.assert_awaited_once_with(key, on, expected_serial=SERIAL)
    assert state_of(hass, entity_id) == (STATE_ON if on else STATE_OFF)
    assert state_of(hass, RX_POWER) == "-21.73"


@pytest.mark.usefixtures("init_integration")
@pytest.mark.parametrize(
    ("outcome", "state", "key", "shown"),
    [
        (ActionOutcome.NOT_APPLIED, True, "action_not_applied", STATE_ON),
        # Sent, but not read back: the LEDs may be off, so not "on" any more.
        (ActionOutcome.UNCONFIRMED, None, "action_unconfirmed", STATE_UNKNOWN),
    ],
)
async def test_switch_failures(
    hass: HomeAssistant,
    mock_client: MagicMock,
    outcome: ActionOutcome,
    state: bool | None,
    key: str,
    shown: str,
) -> None:
    mock_client.perform.return_value = ActionResult(
        key="status_leds", outcome=outcome, state=state
    )
    with pytest.raises(HomeAssistantError) as raised:
        await _switch(hass, LEDS, False)
    assert raised.value.translation_key == key
    assert state_of(hass, LEDS) == shown


@enabled
@pytest.mark.parametrize(
    ("error", "key", "halted"),
    [
        (HuaweiOntActionUnavailableError("x"), "action_unavailable", None),
        (HuaweiOntLoginOutcomeUnknownError(), "login_outcome_unknown", None),
        (HuaweiOntWrongDeviceError(), "wrong_device", "wrong_device"),
        (
            HuaweiOntWrongDeviceError(reported=False),
            "identity_unverified",
            "identity_unverified",
        ),
    ],
)
async def test_action_errors_are_translated(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    error: Exception,
    key: str,
    halted: str | None,
) -> None:
    mock_client.perform.side_effect = error
    with pytest.raises(HomeAssistantError) as raised:
        await _press(hass)
    assert raised.value.translation_key == key
    assert init_integration.data.get(CONF_HALTED) == halted


async def test_rejected_credentials_start_reauth(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_client: MagicMock
) -> None:
    mock_client.perform.side_effect = HuaweiOntAuthenticationError()
    with pytest.raises(HomeAssistantError) as raised:
        await _switch(hass, LEDS, False)
    assert raised.value.translation_key == "invalid_auth"
    await hass.async_block_till_done()
    flows = hass.config_entries.flow.async_progress()
    assert [flow["context"]["source"] for flow in flows] == [SOURCE_REAUTH]
    assert init_integration.data[CONF_HALTED] == "credentials_rejected"


async def test_action_refused_while_held(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_client: MagicMock
) -> None:
    """A login hold refuses actions before anything is sent."""
    runtime = await async_get_runtime(hass)
    runtime.hold.current = Hold("0123456789abcdef", HOST)
    with pytest.raises(HomeAssistantError) as raised:
        await init_integration.runtime_data.async_perform("restart")
    assert raised.value.translation_key == "login_paused"
    mock_client.perform.assert_not_awaited()


async def test_failed_reading_does_not_take_the_new_state(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """A switch state only joins a reading that is current."""
    coordinator = init_integration.runtime_data
    coordinator.last_update_success = False
    mock_client.perform.return_value = ActionResult(
        key="status_leds", outcome=ActionOutcome.CONFIRMED, state=False
    )
    await coordinator.async_perform("status_leds", False)
    assert coordinator.data.settings["status_leds"] is True


@enabled
async def test_restart_pauses_then_is_verified(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
) -> None:
    coordinator = init_integration.runtime_data
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    mock_client.perform.assert_awaited_once_with(
        "restart", None, expected_serial=SERIAL
    )
    assert coordinator.restart_pending
    assert coordinator.owns_restart
    assert coordinator.last_action == ("restart", ActionOutcome.RESTARTING)
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE
    # The restart's hold blocks logins, but shows no repair issue while the
    # restart is being verified.
    assert coordinator.login_hold_active()
    assert _restart_issue(hass) is None

    # A poll while it restarts sends nothing; so does another action.
    await coordinator.async_refresh()
    mock_client.fetch_data.assert_not_awaited()
    with pytest.raises(HomeAssistantError) as raised:
        await coordinator.async_perform("status_leds", False)
    assert raised.value.translation_key == "restarting"
    assert mock_client.perform.await_count == 1
    # The first step ran at once: the library sent nothing and said when.
    assert mock_client.verify_restart.await_count == 1

    # Then one more step: confirmed, with the verification login's reading
    # (no extra poll).
    restarted = replace(ont_data, pon_link_since=dt_util.utcnow())
    _verified(
        hass,
        mock_client,
        RestartCheck(
            outcome=RestartOutcome.CONFIRMED,
            seen_unreachable=True,
            session_ended=True,
            pon_reregistered=True,
            verification_login=True,
            logout=LogoutOutcome.CONFIRMED,
            settled=True,
            data=restarted,
        ),
    )
    await _poll(hass, freezer, RESTART_PAUSE - timedelta(seconds=1))
    assert mock_client.verify_restart.await_count == 1
    await _poll(hass, freezer, timedelta(seconds=2))
    assert mock_client.verify_restart.await_count == 2
    mock_client.fetch_data.assert_not_awaited()
    assert not coordinator.restart_pending
    assert not coordinator.login_hold_active()
    assert state_of(hass, RX_POWER) == "-21.73"
    assert state_of(hass, RESTART) != STATE_UNAVAILABLE
    assert coordinator.last_action == ("restart", ActionOutcome.CONFIRMED)
    assert coordinator.last_restart_check is not None
    assert coordinator.last_restart_check.pon_reregistered is True
    assert _restart_issue(hass) is None


@enabled
@pytest.mark.parametrize(
    ("final", "outcome"),
    [
        (RestartOutcome.UNVERIFIED, ActionOutcome.UNCONFIRMED),
        (RestartOutcome.NOT_RESTARTED, ActionOutcome.NOT_APPLIED),
    ],
)
async def test_restart_without_proof_keeps_the_hold(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
    final: RestartOutcome,
    outcome: ActionOutcome,
) -> None:
    """Retries while the ONT is down, then a repair issue: never a silent clear."""
    coordinator = init_integration.runtime_data
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    waiting = RestartCheck(outcome=RestartOutcome.WAITING, seen_unreachable=True)
    _verified(hass, mock_client, waiting, waiting, RestartCheck(outcome=final))
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    assert mock_client.verify_restart.await_count == 2
    assert coordinator.restart_pending
    await _poll(hass, freezer, RESTART_RETRY + timedelta(seconds=1))
    assert mock_client.verify_restart.await_count == 3
    with caplog.at_level(logging.WARNING):
        await _poll(hass, freezer, RESTART_RETRY + timedelta(seconds=1))
    assert mock_client.verify_restart.await_count == 4
    assert "restart of the ONT was not verified" in caplog.text
    assert "Logins stay paused" in caplog.text
    assert not coordinator.restart_pending
    assert coordinator.login_hold_active()
    issue = _restart_issue(hass)
    assert issue is not None
    assert issue.translation_key == "login_paused_restart"
    assert coordinator.last_action == ("restart", outcome)
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE
    # No login, also at the next polls.
    await _poll(hass, freezer, SCAN_INTERVAL)
    mock_client.fetch_data.assert_not_awaited()
    assert mock_client.verify_restart.await_count == 4


@enabled
async def test_restart_check_never_overwrites_a_newer_action(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Diagnostics keep the restart's evidence apart from the last action."""
    from custom_components.huawei_ont_monitor.diagnostics import (
        async_get_config_entry_diagnostics,
    )

    coordinator = init_integration.runtime_data
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    coordinator.last_action = ("status_leds", ActionOutcome.CONFIRMED)
    _verified(
        hass,
        mock_client,
        RestartCheck(
            outcome=RestartOutcome.CONFIRMED,
            seen_unreachable=True,
            session_ended=True,
            pon_reregistered=True,
            verification_login=True,
            logout=LogoutOutcome.CONFIRMED,
            settled=True,
            data=ont_data,
        ),
    )
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    assert coordinator.last_action == ("status_leds", ActionOutcome.CONFIRMED)
    diagnostics = await async_get_config_entry_diagnostics(hass, init_integration)
    assert diagnostics["actions"]["last_restart_check"] == {
        "outcome": "confirmed",
        "seen_unreachable": True,
        "session_ended": True,
        "pon_reregistered": True,
        "verification_login": True,
        "logout": "confirmed",
        "settled": True,
    }
    assert diagnostics["coordinator"]["restart_owner"] is False


@enabled
async def test_restart_verification_error_keeps_the_hold(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    coordinator = init_integration.runtime_data
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    mock_client.verify_restart.side_effect = HuaweiOntLoginOutcomeUnknownError()
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    assert not coordinator.restart_pending
    assert _restart_issue(hass) is not None
    assert coordinator.last_action == ("restart", ActionOutcome.UNCONFIRMED)
    assert coordinator.last_restart_check is not None
    assert coordinator.last_restart_check.outcome is RestartOutcome.UNVERIFIED


@enabled
async def test_restart_pause_ends_at_its_deadline_without_the_owner(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """The owner is gone (unloaded): the pause still ends, with the repair issue."""
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    runtime = hass.data[DOMAIN]
    await hass.config_entries.async_unload(init_integration.entry_id)
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    # Only the first step (at once, nothing sent): none after the unload.
    assert mock_client.verify_restart.await_count == 1
    assert runtime.restart is not None
    assert _restart_issue(hass) is None
    await _poll(hass, freezer, RESTART_TIMEOUT)
    assert runtime.restart is None
    assert runtime.hold.current is not None
    assert _restart_issue(hass) is not None
    mock_client.fetch_data.assert_not_awaited()


@enabled
async def test_restart_cancelled_after_dispatch_still_pauses(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """The caller went away after the form may have left: the restart still counts."""
    coordinator = init_integration.runtime_data
    runtime = hass.data[DOMAIN]

    async def _perform(*_: Any, **__: Any) -> ActionResult:
        runtime.hold.current = Hold(HOLD_ID, HOST, init_integration.entry_id)
        mock_client.restart_pending = True
        raise asyncio.CancelledError

    mock_client.perform.side_effect = _perform
    with pytest.raises(asyncio.CancelledError):
        await coordinator.async_perform("restart")
    assert coordinator.owns_restart
    assert coordinator.last_action == ("restart", ActionOutcome.RESTARTING)
    assert _restart_issue(hass) is None
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE


async def test_switch_cancelled_after_dispatch_shows_unknown(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    coordinator = init_integration.runtime_data

    async def _perform(*_: Any, **__: Any) -> ActionResult:
        mock_client.action_pending = True
        raise asyncio.CancelledError

    mock_client.perform.side_effect = _perform
    with pytest.raises(asyncio.CancelledError):
        await coordinator.async_perform("status_leds", False)
    assert state_of(hass, LEDS) == STATE_UNKNOWN
    assert coordinator.last_action == ("status_leds", ActionOutcome.UNCONFIRMED)


async def test_switch_failure_after_dispatch_shows_unknown(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """An error after the form may have left (no result) still counts."""
    coordinator = init_integration.runtime_data

    async def _perform(*_: Any, **__: Any) -> ActionResult:
        mock_client.action_pending = True
        raise HuaweiOntConnectionError("lost")

    mock_client.perform.side_effect = _perform
    with pytest.raises(HomeAssistantError):
        await coordinator.async_perform("status_leds", False)
    assert state_of(hass, LEDS) == STATE_UNKNOWN
    assert coordinator.last_action == ("status_leds", ActionOutcome.UNCONFIRMED)


async def test_switch_cancelled_during_the_logout_shows_the_read_back(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """The read-back established the state before the logout was cut short."""
    coordinator = init_integration.runtime_data

    async def _perform(*_: Any, **__: Any) -> ActionResult:
        mock_client.last_result = ActionResult(
            key="status_leds", outcome=ActionOutcome.CONFIRMED, state=False
        )
        raise asyncio.CancelledError

    mock_client.perform.side_effect = _perform
    with pytest.raises(asyncio.CancelledError):
        await coordinator.async_perform("status_leds", False)
    assert state_of(hass, LEDS) == STATE_OFF
    assert coordinator.last_action == ("status_leds", ActionOutcome.CONFIRMED)


@enabled
async def test_overdue_pause_stops_the_owner_verification(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Home Assistant stalls past the deadline: one ending, and logins resume later."""
    coordinator = init_integration.runtime_data
    runtime = hass.data[DOMAIN]
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    assert mock_client.restart_pending
    # The deadline passes while no timer runs.
    freezer.tick(RESTART_TIMEOUT + timedelta(seconds=1))
    await coordinator.async_refresh()
    # The next sync ended it: the client gave the restart up (nothing sent)
    # and the repair issue shows at once.
    assert not mock_client.restart_pending
    assert not coordinator.restart_pending
    assert _restart_issue(hass) is not None
    assert coordinator.last_action == ("restart", ActionOutcome.UNCONFIRMED)
    assert coordinator.last_restart_check is not None
    assert coordinator.last_restart_check.outcome is RestartOutcome.UNVERIFIED
    mock_client.fetch_data.assert_not_awaited()
    # The overdue verification step and the expiry timer do nothing more.
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert mock_client.verify_restart.await_count == 1
    # Confirming the repair issue resumes logins.
    assert await runtime.async_acknowledge(HOLD_ID)
    await coordinator.async_refresh()
    mock_client.fetch_data.assert_awaited_once()
    assert coordinator.last_update_success


@enabled
async def test_confirmed_restart_without_a_clean_logout_keeps_the_pause(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The restart is proven, the record is not settled: both are reported."""
    from custom_components.huawei_ont_monitor.diagnostics import (
        async_get_config_entry_diagnostics,
    )

    coordinator = init_integration.runtime_data
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    _verified(
        hass,
        mock_client,
        RestartCheck(
            outcome=RestartOutcome.CONFIRMED,
            seen_unreachable=True,
            session_ended=True,
            pon_reregistered=True,
            verification_login=True,
            logout=LogoutOutcome.UNCONFIRMED,
            data=ont_data,
        ),
    )
    with caplog.at_level(logging.INFO):
        await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    assert "The ONT restarted" in caplog.text
    assert "Logins stay paused" in caplog.text
    assert coordinator.login_hold_active()
    assert _restart_issue(hass) is not None
    assert coordinator.last_action == ("restart", ActionOutcome.CONFIRMED)
    diagnostics = await async_get_config_entry_diagnostics(hass, init_integration)
    check = diagnostics["actions"]["last_restart_check"]
    assert (check["outcome"], check["logout"], check["settled"]) == (
        "confirmed",
        "unconfirmed",
        False,
    )


async def test_switch_cancelled_before_dispatch_changes_nothing(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    coordinator = init_integration.runtime_data
    mock_client.perform.side_effect = asyncio.CancelledError
    with pytest.raises(asyncio.CancelledError):
        await coordinator.async_perform("status_leds", False)
    assert state_of(hass, LEDS) == STATE_ON
    assert coordinator.last_action is None


@enabled
async def test_unload_cancels_the_verification(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    await hass.config_entries.async_unload(init_integration.entry_id)
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    assert mock_client.verify_restart.await_count == 1
    mock_client.fetch_data.assert_not_awaited()


async def test_link_since_changes_only_on_re_registration(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
) -> None:
    first = state_of(hass, LINK_SINCE)
    since = ont_data.pon_link_since
    assert since is not None
    # Each poll computes a slightly different instant: the shown one stays.
    for drift in (1, 2, 3, 4):
        mock_client.fetch_data.return_value = replace(
            ont_data, pon_link_since=since + timedelta(seconds=drift)
        )
        await _poll(hass, freezer, SCAN_INTERVAL)
        assert state_of(hass, LINK_SINCE) == first
    # The PON re-registered: a new instant.
    mock_client.fetch_data.return_value = replace(
        ont_data, pon_link_since=since + timedelta(hours=1)
    )
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, LINK_SINCE) != first
    second = state_of(hass, LINK_SINCE)
    # One sample without the value (unreadable, or outside O5): unknown for
    # that poll only; the baseline stays, so the same link keeps its instant.
    mock_client.fetch_data.return_value = replace(ont_data, pon_link_since=None)
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, LINK_SINCE) == STATE_UNKNOWN
    mock_client.fetch_data.return_value = replace(
        ont_data, pon_link_since=since + timedelta(hours=1, seconds=6)
    )
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, LINK_SINCE) == second


async def test_switch_without_a_state_is_unknown(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
) -> None:
    reading = replace(ont_data, settings=MappingProxyType({"status_leds": None}))
    (await async_get_runtime(hass)).stash(HOST, enrolled(reading))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert state_of(hass, LEDS) == STATE_UNKNOWN
    assert state_of(hass, POWER_SAVING) == STATE_UNKNOWN


async def test_entry_without_actions_or_extra_pages(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    entity_registry: er.EntityRegistry,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Only what the model's registry entry declares exists."""
    bare = replace(
        TEST_ENTRY,
        actions=(),
        layout=replace(TEST_ENTRY.layout, system=None, line=None, lan=None),
    )
    monkeypatch.setattr(registry, "REGISTRY", (bare,))
    (await async_get_runtime(hass)).stash(HOST, enrolled(ont_data))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    keys = {
        entry.unique_id.removeprefix(f"{SERIAL}_")
        for entry in er.async_entries_for_config_entry(
            entity_registry, mock_config_entry.entry_id
        )
    }
    assert keys == {
        "rx_power",
        "tx_power",
        "temperature",
        "supply_voltage",
        "bias_current",
        "pon_state",
        "pon_link",
    }


async def test_diagnostics_report_the_last_action(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_client: MagicMock
) -> None:
    from custom_components.huawei_ont_monitor.diagnostics import (
        async_get_config_entry_diagnostics,
    )

    mock_client.perform.return_value = ActionResult(
        key="power_saving", outcome=ActionOutcome.ALREADY_SET, state=False
    )
    await _switch(hass, POWER_SAVING, False)
    diagnostics: dict[str, Any] = await async_get_config_entry_diagnostics(
        hass, init_integration
    )
    assert diagnostics["actions"]["last"] == {
        "key": "power_saving",
        "outcome": "already_set",
    }
    init_integration.runtime_data.last_action = ("other", ActionOutcome.CONFIRMED)
    with patch.object(init_integration.runtime_data, "data", None):
        diagnostics = await async_get_config_entry_diagnostics(hass, init_integration)
    assert diagnostics["actions"]["last"] == {"key": "other", "outcome": "confirmed"}


async def test_restart_button_is_disabled_by_default(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    entity_registry: er.EntityRegistry,
) -> None:
    """A press drops the internet link: the owner enables the button first."""
    entry = entity_registry.async_get(RESTART)
    assert entry is not None
    assert entry.disabled_by is er.RegistryEntryDisabler.INTEGRATION
    assert hass.states.get(RESTART) is None


@enabled
async def test_restart_button_availability(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Available after a failed poll, not while paused or stopped.

    A restart is most wanted when the ONT misbehaves; while logins are paused
    or once the entry stopped a press would be refused.
    """
    coordinator = init_integration.runtime_data
    mock_client.fetch_data.side_effect = HuaweiOntActionUnavailableError("x")
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert state_of(hass, LEDS) == STATE_UNAVAILABLE
    assert state_of(hass, RESTART) != STATE_UNAVAILABLE

    runtime = hass.data[DOMAIN]
    runtime.hold.current = Hold(HOLD_ID, HOST)
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE
    # Confirming the repair issue makes it available again at once.
    assert await runtime.async_acknowledge(HOLD_ID)
    await hass.async_block_till_done()
    assert state_of(hass, RESTART) != STATE_UNAVAILABLE

    hass.config_entries.async_update_entry(
        init_integration, data={**init_integration.data, CONF_HALTED: "wrong_device"}
    )
    coordinator.async_update_listeners()
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE
    mock_client.perform.assert_not_awaited()


@enabled
async def test_restart_after_a_failed_poll(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    mock_client.fetch_data.side_effect = HuaweiOntActionUnavailableError("x")
    await _poll(hass, freezer, SCAN_INTERVAL)
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    mock_client.perform.assert_awaited_once()
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE


@enabled
async def test_reload_of_the_owner_during_the_pause(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """The pause survives the reload; the new client cannot verify: repair issue."""
    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    assert await hass.config_entries.async_reload(init_integration.entry_id)
    await hass.async_block_till_done()
    coordinator = init_integration.runtime_data
    assert coordinator.restart_pending
    assert coordinator.owns_restart
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert state_of(hass, RESTART) == STATE_UNAVAILABLE
    await coordinator.async_refresh()
    mock_client.fetch_data.assert_not_awaited()
    # The new client holds no restart (its session was the old client's).
    mock_client.verify_restart.side_effect = HuaweiOntActionUnavailableError("x")
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    assert mock_client.verify_restart.await_count == 2
    assert not coordinator.restart_pending
    assert _restart_issue(hass) is not None
    mock_client.fetch_data.assert_not_awaited()


@enabled
async def test_other_entry_does_not_take_over_the_restart(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
) -> None:
    """An entry set up during another entry's pause schedules nothing of its own."""
    from custom_components.huawei_ont_monitor.diagnostics import (
        async_get_config_entry_diagnostics,
    )

    _dropped_restart(hass, init_integration, mock_client)
    await _press(hass)
    other = MockConfigEntry(
        domain=DOMAIN,
        title="Huawei HN8010Ts",
        unique_id="48575443C0FFEE42",
        data={**init_integration.data, "url": "http://192.168.100.2"},
    )
    other.add_to_hass(hass)
    await hass.config_entries.async_setup(other.entry_id)
    await hass.async_block_till_done()
    assert other.runtime_data.restart_pending
    assert not other.runtime_data.owns_restart
    _verified(
        hass,
        mock_client,
        RestartCheck(
            outcome=RestartOutcome.CONFIRMED,
            seen_unreachable=True,
            session_ended=True,
            pon_reregistered=True,
            verification_login=True,
            logout=LogoutOutcome.CONFIRMED,
            settled=True,
            data=ont_data,
        ),
    )
    await _poll(hass, freezer, RESTART_PAUSE + timedelta(seconds=1))
    # The owner's two steps and no extra login for the other entry.
    assert mock_client.verify_restart.await_count == 2
    mock_client.fetch_data.assert_not_awaited()
    assert init_integration.runtime_data.last_action == (
        "restart",
        ActionOutcome.CONFIRMED,
    )
    assert other.runtime_data.last_action is None
    assert other.runtime_data.last_restart_check is None
    diagnostics = await async_get_config_entry_diagnostics(hass, other)
    assert diagnostics["actions"]["last_restart_check"] is None
    assert diagnostics["coordinator"]["restart_owner"] is False


async def test_no_actions_without_a_serial_number(
    hass: HomeAssistant,
    mock_client: MagicMock,
    ont_data: OntData,
    entity_registry: er.EntityRegistry,
) -> None:
    """An ONT not identified by its serial number is never written to."""
    entry = MockConfigEntry(
        domain="huawei_ont_monitor", title="Huawei HN8010Ts", data=ENTRY_DATA
    )
    (await async_get_runtime(hass)).stash(HOST, enrolled(ont_data))
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    platforms = {
        registered.domain
        for registered in er.async_entries_for_config_entry(
            entity_registry, entry.entry_id
        )
    }
    assert platforms == {"sensor", "binary_sensor"}
    with pytest.raises(HomeAssistantError) as raised:
        await entry.runtime_data.async_perform("restart")
    assert raised.value.translation_key == "action_unavailable"
    mock_client.perform.assert_not_awaited()
