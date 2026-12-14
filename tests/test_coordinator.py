"""Tests for polling the ONT and its error handling."""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import logging
from unittest.mock import MagicMock

from freezegun.api import FrozenDateTimeFactory
import pytest

from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.const import STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed

from custom_components.huawei_ont_monitor.const import (
    CONF_HALTED,
    DOMAIN,
    LOCKOUT_MARGIN,
    SCAN_INTERVAL,
)
from custom_components.huawei_ont_monitor.coordinator import halt_issue_id
from custom_components.huawei_ont_monitor.huawei_ont import (
    HuaweiOntAccountLockedError,
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntConnectionError,
    HuaweiOntError,
    HuaweiOntIdentityMismatchError,
    HuaweiOntLastAttemptError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntLoginPageChangedError,
    HuaweiOntParseError,
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    OntData,
)
from custom_components.huawei_ont_monitor.runtime import (
    Hold,
    LoginHoldActiveError,
    LoginHoldNotSavedError,
    async_get_runtime,
    issue_id,
)

from .conftest import ENTRY_DATA, HOST, entry_state, state_of

RX_POWER = "sensor.huawei_hn8010ts_rx_optical_power"
PON_LINK = "binary_sensor.huawei_hn8010ts_pon_link"

pytestmark = pytest.mark.usefixtures("init_integration")


async def _poll(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory, delta: timedelta
) -> None:
    freezer.tick(delta)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (HuaweiOntConnectionError("Timed out talking to the ONT"), "is unavailable"),
        (HuaweiOntAccountLockedError(), "blocked after failed attempts"),
        (HuaweiOntSessionLostError(), "ended the web session"),
        (HuaweiOntCertificateError(), "does not match the pinned"),
        (LoginHoldNotSavedError(), "could not be recorded"),
        (LoginHoldActiveError(), "Logins are paused"),
        (HuaweiOntUnverifiedLoginError(), "no verified entry"),
        (HuaweiOntLastAttemptError(), "would lock the ONT's account"),
        (
            HuaweiOntParseError("The optical information page has no known fields"),
            "could not be read",
        ),
        (
            HuaweiOntUnsupportedError("None of the known optical pages"),
            "does not match its verified entry",
        ),
        (HuaweiOntError("boom"), "Unexpected error"),
    ],
)
async def test_poll_errors_make_entities_unavailable(
    hass: HomeAssistant,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
    error: Exception,
    message: str,
) -> None:
    """Errors while polling mark entities unavailable until the ONT answers."""
    assert state_of(hass, RX_POWER) == "-21.73"

    mock_client.fetch_data.side_effect = error
    with caplog.at_level(logging.INFO):
        await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert state_of(hass, PON_LINK) == STATE_UNAVAILABLE
    assert message in caplog.text

    mock_client.fetch_data.side_effect = None
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RX_POWER) == "-21.73"
    assert state_of(hass, PON_LINK) == "on"


@pytest.mark.parametrize("error", [HuaweiOntAuthenticationError()])
async def test_auth_failure_stops_polling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    error: Exception,
) -> None:
    """Rejected credentials start reauth and stop polling (no lockout).

    The rejection is stored in the entry: a manual update sends nothing either.
    """
    mock_client.fetch_data.side_effect = error
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    flows = hass.config_entries.flow.async_progress()
    assert [flow["context"]["source"] for flow in flows] == [SOURCE_REAUTH]
    assert init_integration.data[CONF_HALTED] == "credentials_rejected"
    calls = mock_client.fetch_data.await_count

    await _poll(hass, freezer, SCAN_INTERVAL * 3)
    await init_integration.runtime_data.async_refresh()
    assert mock_client.fetch_data.await_count == calls


async def test_lockout_waits_for_the_lock(
    hass: HomeAssistant,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """A long lockout postpones the next attempt until the lock expires."""
    mock_client.fetch_data.side_effect = HuaweiOntAccountLockedError(retry_after=900)
    await _poll(hass, freezer, SCAN_INTERVAL)
    calls = mock_client.fetch_data.await_count

    mock_client.fetch_data.side_effect = None
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert mock_client.fetch_data.await_count == calls

    await _poll(hass, freezer, timedelta(seconds=900 + LOCKOUT_MARGIN) - SCAN_INTERVAL)
    assert mock_client.fetch_data.await_count == calls + 1
    assert state_of(hass, RX_POWER) == "-21.73"


async def test_unknown_outcome_pauses_logins_until_confirmed(
    hass: HomeAssistant,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    issue_registry: ir.IssueRegistry,
) -> None:
    """A lost login answer pauses every login until the owner confirms; no timer."""
    runtime = await async_get_runtime(hass)

    async def _lost() -> OntData:
        # What the client's guard does before sending the credentials.
        await runtime.guard(HOST).before_submit()
        raise HuaweiOntLoginOutcomeUnknownError

    mock_client.fetch_data.side_effect = _lost
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    hold = runtime.hold.current
    assert hold is not None
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))
    calls = mock_client.fetch_data.await_count

    mock_client.fetch_data.side_effect = None
    for _ in range(5):
        await _poll(hass, freezer, SCAN_INTERVAL)
    await _poll(hass, freezer, timedelta(days=7))
    assert mock_client.fetch_data.await_count == calls

    assert await runtime.async_acknowledge(hold.hold_id)
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert mock_client.fetch_data.await_count == calls + 1
    assert state_of(hass, RX_POWER) == "-21.73"
    assert not issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))


async def test_unconfirmed_logout_publishes_then_pauses(
    hass: HomeAssistant,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
    issue_registry: ir.IssueRegistry,
) -> None:
    """A reading whose logout was not confirmed is shown; logins then pause."""
    runtime = await async_get_runtime(hass)
    changed = replace(ont_data, optical=replace(ont_data.optical, rx_power=-22.5))

    async def _read_without_settling() -> OntData:
        await runtime.guard(HOST).before_submit()
        return changed

    mock_client.fetch_data.side_effect = _read_without_settling
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert state_of(hass, RX_POWER) == "-22.5"
    hold = runtime.hold.current
    assert hold is not None
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))

    await _poll(hass, freezer, SCAN_INTERVAL)
    assert mock_client.fetch_data.await_count == 1
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE


async def test_active_hold_skips_the_poll(
    hass: HomeAssistant,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    issue_registry: ir.IssueRegistry,
) -> None:
    """While a hold is active (e.g. after a restart) nothing is sent."""
    runtime = await async_get_runtime(hass)
    runtime.hold.current = Hold("0123456789abcdef", "other.example")
    await _poll(hass, freezer, SCAN_INTERVAL)
    mock_client.fetch_data.assert_not_awaited()
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    issue = issue_registry.async_get_issue(DOMAIN, issue_id("0123456789abcdef"))
    assert issue is not None
    # Logins to every ONT pause: two addresses may reach the same one.
    assert issue.translation_placeholders == {"host": "other.example"}


async def _assert_halted(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    issue_registry: ir.IssueRegistry,
    reason: str,
) -> None:
    """Nothing published, no further login, and the halt survives a reload."""
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE
    assert entry.data[CONF_HALTED] == reason
    assert entry.runtime_data.halted == reason
    issue = issue_registry.async_get_issue(DOMAIN, halt_issue_id(entry.entry_id))
    assert issue is not None
    assert issue.translation_key == reason
    calls = mock_client.fetch_data.await_count
    await _poll(hass, freezer, SCAN_INTERVAL * 3)
    assert mock_client.fetch_data.await_count == calls

    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry_state(entry) is ConfigEntryState.SETUP_ERROR
    await _poll(hass, freezer, SCAN_INTERVAL * 3)
    assert mock_client.fetch_data.await_count == calls


@pytest.mark.parametrize(
    ("serial", "reason"),
    [
        ("4857544300000000", "wrong_device"),
        # A device that no longer proves its identity gets no more passwords.
        (None, "identity_unverified"),
    ],
)
async def test_identity_halts_polling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
    issue_registry: ir.IssueRegistry,
    serial: str | None,
    reason: str,
) -> None:
    """Another or an unidentified ONT at the address stops polling for good."""
    mock_client.fetch_data.return_value = replace(
        ont_data,
        device=replace(ont_data.device, serial_number=serial),
        optical=replace(ont_data.optical, rx_power=-5.0),
    )
    await _poll(hass, freezer, SCAN_INTERVAL)
    await _assert_halted(
        hass, init_integration, mock_client, freezer, issue_registry, reason
    )


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (HuaweiOntSessionNotOwnedError(), "session_not_owned"),
        (HuaweiOntIdentityMismatchError(), "login_page_changed"),
        (HuaweiOntLoginPageChangedError(), "login_page_changed"),
    ],
)
async def test_terminal_errors_halt_polling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    issue_registry: ir.IssueRegistry,
    error: Exception,
    reason: str,
) -> None:
    """Sessions that cannot be owned, or a changed login page, stop for good."""
    mock_client.fetch_data.side_effect = error
    await _poll(hass, freezer, SCAN_INTERVAL)
    await _assert_halted(
        hass, init_integration, mock_client, freezer, issue_registry, reason
    )


async def test_entry_without_serial_is_not_checked(
    hass: HomeAssistant,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
) -> None:
    """An entry enrolled without a serial number (the only entry) keeps polling.

    Its continuity rests on the login page check before every login (model and
    procedure); a serial reported later is not adopted.
    """
    entry = MockConfigEntry(domain=DOMAIN, title="Huawei HN8010Ts", data=ENTRY_DATA)
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert entry.unique_id is None
    assert entry.runtime_data.last_update_success
    assert CONF_HALTED not in entry.data


async def test_log_lines_name_no_device_text(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The coordinator logs under a fixed name, whatever the entry title."""
    hass.config_entries.async_update_entry(init_integration, title="Jane's ONT")
    mock_client.fetch_data.side_effect = HuaweiOntSessionLostError
    await _poll(hass, freezer, SCAN_INTERVAL)
    assert "Error fetching huawei_ont_monitor data" in caplog.text
    assert "Jane" not in caplog.text
