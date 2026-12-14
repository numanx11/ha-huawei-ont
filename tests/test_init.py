"""Tests for setting up and unloading the Huawei ONT integration."""

from __future__ import annotations

import asyncio
from dataclasses import replace
from typing import Any
from unittest.mock import MagicMock, patch

import aiohttp
from freezegun.api import FrozenDateTimeFactory
import pytest

from homeassistant.config_entries import SOURCE_REAUTH, ConfigEntryState
from homeassistant.const import CONF_URL, EVENT_HOMEASSISTANT_CLOSE, STATE_UNAVAILABLE
from homeassistant.core import HomeAssistant
from homeassistant.helpers import (
    device_registry as dr,
    entity_registry as er,
    issue_registry as ir,
)
from homeassistant.setup import async_setup_component
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_HALTED,
    CONF_MODEL,
    CONF_PRODUCT,
    DOMAIN,
    SCAN_INTERVAL,
    STORAGE_KEY,
)
from custom_components.huawei_ont_monitor.coordinator import halt_issue_id
from custom_components.huawei_ont_monitor.huawei_ont import (
    CredentialIssue,
    HuaweiOntAuthenticationError,
    HuaweiOntCredentialFormatError,
    OntData,
)
from custom_components.huawei_ont_monitor.runtime import async_get_runtime, issue_id

from .conftest import (
    ENTRY_DATA,
    HOST,
    PASSWORD,
    SERIAL,
    URL,
    USERNAME,
    enrolled,
    entry_state,
    state_of,
)

RX_POWER = "sensor.huawei_hn8010ts_rx_optical_power"


def _session(mock_client_class: MagicMock) -> aiohttp.ClientSession:
    session = mock_client_class.call_args.kwargs["session"]
    assert isinstance(session, aiohttp.ClientSession)
    return session


async def _poll(hass: HomeAssistant, freezer: FrozenDateTimeFactory) -> None:
    freezer.tick(SCAN_INTERVAL)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()


async def test_setup_and_unload(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client_class: MagicMock,
) -> None:
    """The entry loads with a dedicated, checked client, closed on unload."""
    assert init_integration.state is ConfigEntryState.LOADED
    args = mock_client_class.call_args
    assert args.args == (URL, USERNAME, PASSWORD)
    assert args.kwargs["login_guard"] is not None
    # The login page must show what it showed at enrollment.
    assert args.kwargs["expected_product"] == "HN8010Ts"
    assert args.kwargs["expected_model"] == "hn8010ts_common5"
    session = _session(mock_client_class)
    assert isinstance(session.cookie_jar, aiohttp.DummyCookieJar)
    assert isinstance(session.connector, aiohttp.TCPConnector)
    assert session.connector.force_close
    assert session.connector.limit == 1

    assert await hass.config_entries.async_unload(init_integration.entry_id)
    await hass.async_block_till_done()
    assert entry_state(init_integration) is ConfigEntryState.NOT_LOADED
    assert session.closed


async def test_session_closed_when_home_assistant_closes(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client_class: MagicMock,
) -> None:
    """The session is closed on shutdown even without an unload."""
    hass.bus.async_fire(EVENT_HOMEASSISTANT_CLOSE)
    await hass.async_block_till_done()
    assert _session(mock_client_class).closed


async def test_setup_uses_the_flow_reading(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
) -> None:
    """The reading a config flow just validated is shown: one login in all."""
    runtime = await async_get_runtime(hass)
    runtime.stash(HOST, enrolled(ont_data))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert mock_config_entry.state is ConfigEntryState.LOADED
    mock_client.fetch_data.assert_not_awaited()
    assert not runtime.handoff_pending()
    assert state_of(hass, RX_POWER) == "-21.73"


@pytest.mark.parametrize("stale", [False, True])
async def test_setup_without_a_fresh_reading_never_logs_in(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
    stale: bool,
) -> None:
    """After a restart or a delayed setup, the first login is the first poll."""
    if stale:
        runtime = await async_get_runtime(hass)
        with patch(
            "custom_components.huawei_ont_monitor.runtime.time.monotonic",
            return_value=0.0,
        ):
            runtime.stash(HOST, enrolled(ont_data))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert mock_config_entry.state is ConfigEntryState.LOADED
    mock_client.fetch_data.assert_not_awaited()
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE

    await _poll(hass, freezer)
    mock_client.fetch_data.assert_awaited_once()
    assert state_of(hass, RX_POWER) == "-21.73"


async def test_polling_disabled_never_logs_in(
    hass: HomeAssistant,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """With polling disabled, only an explicit update logs in."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Huawei HN8010Ts",
        unique_id=SERIAL,
        data=ENTRY_DATA,
        pref_disable_polling=True,
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    for _ in range(5):
        await _poll(hass, freezer)
    mock_client.fetch_data.assert_not_awaited()

    await entry.runtime_data.async_refresh()
    mock_client.fetch_data.assert_awaited_once()


@pytest.mark.parametrize(
    "data",
    [
        {**ENTRY_DATA, CONF_ALLOW_HTTP: False},
        {**ENTRY_DATA, CONF_FINGERPRINT: "ab" * 32},
        {**ENTRY_DATA, CONF_URL: "https://192.168.100.1", CONF_ALLOW_HTTP: False},
        # Verification by certificate authorities alone is not a mode.
        {
            **ENTRY_DATA,
            CONF_URL: "https://192.168.100.1",
            CONF_ALLOW_HTTP: False,
            "verify_ssl": True,
        },
    ],
)
async def test_setup_refuses_unaccepted_transport(
    hass: HomeAssistant, mock_client_class: MagicMock, data: dict[str, object]
) -> None:
    """Plain HTTP without consent or unpinned HTTPS never logs in."""
    entry = MockConfigEntry(domain=DOMAIN, unique_id=SERIAL, data=data)
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    mock_client_class.assert_not_called()


@pytest.mark.parametrize(
    "reason", ["wrong_device", "identity_unverified", "session_not_owned", "other"]
)
async def test_halted_entry_fails_without_login(
    hass: HomeAssistant,
    mock_client_class: MagicMock,
    issue_registry: ir.IssueRegistry,
    reason: str,
) -> None:
    """A terminal condition survives restarts: no client, no retry, an issue."""
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id=SERIAL, data={**ENTRY_DATA, CONF_HALTED: reason}
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    mock_client_class.assert_not_called()
    issue = issue_registry.async_get_issue(DOMAIN, halt_issue_id(entry.entry_id))
    assert issue is not None
    assert issue.translation_key == (reason if reason != "other" else "halted")

    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert not issue_registry.async_get_issue(DOMAIN, halt_issue_id(entry.entry_id))


async def test_halted_entry_still_shows_the_login_hold(
    hass: HomeAssistant,
    mock_client_class: MagicMock,
    hass_storage: dict[str, Any],
    issue_registry: ir.IssueRegistry,
) -> None:
    """The hold is loaded (and its issue shown) before a halted entry stops."""
    hold_id = "0123456789abcdef"
    hass_storage[STORAGE_KEY] = {
        "version": 1,
        "key": STORAGE_KEY,
        "data": {"hold": {"id": hold_id, "host": HOST}},
    }
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=SERIAL,
        data={**ENTRY_DATA, CONF_HALTED: "wrong_device"},
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold_id))
    mock_client_class.assert_not_called()


async def test_rejected_credentials_ask_for_new_ones_without_login(
    hass: HomeAssistant,
    mock_client_class: MagicMock,
    issue_registry: ir.IssueRegistry,
) -> None:
    """An entry whose credentials the ONT rejected starts reauth, sends nothing."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=SERIAL,
        data={**ENTRY_DATA, CONF_HALTED: "credentials_rejected"},
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    mock_client_class.assert_not_called()
    flows = hass.config_entries.flow.async_progress()
    assert [flow["context"]["source"] for flow in flows] == [SOURCE_REAUTH]
    assert not issue_registry.async_get_issue(DOMAIN, halt_issue_id(entry.entry_id))


async def test_setup_clears_halt_issue(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    issue_registry: ir.IssueRegistry,
) -> None:
    """Once the halt is gone (reconfigured), setup removes its issue."""
    mock_config_entry.add_to_hass(hass)
    ir.async_create_issue(
        hass,
        DOMAIN,
        halt_issue_id(mock_config_entry.entry_id),
        is_fixable=False,
        severity=ir.IssueSeverity.ERROR,
        translation_key="wrong_device",
    )
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert not issue_registry.async_get_issue(
        DOMAIN, halt_issue_id(mock_config_entry.entry_id)
    )


async def test_device_registered(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    device_registry: dr.DeviceRegistry,
) -> None:
    """The ONT is registered with its identity and web interface."""
    device = device_registry.async_get_device_by_identifier(
        (DOMAIN, SERIAL), init_integration.entry_id
    )
    assert device is not None
    assert device.manufacturer == "Huawei"
    assert device.model == "HN8010Ts"
    assert device.name == "Huawei HN8010Ts"
    assert device.serial_number == SERIAL
    assert device.hw_version == "20D2.A"
    assert device.sw_version == "V5R020C10S120"
    assert device.configuration_url == URL


async def test_device_registered_before_the_first_reading(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    device_registry: dr.DeviceRegistry,
) -> None:
    """Without a reading the device exists, named after the entry."""
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    device = device_registry.async_get_device_by_identifier(
        (DOMAIN, SERIAL), mock_config_entry.entry_id
    )
    assert device is not None
    assert device.name == "Huawei HN8010Ts"
    assert device.serial_number is None


async def test_firmware_update_updates_device(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    device_registry: dr.DeviceRegistry,
    freezer: FrozenDateTimeFactory,
) -> None:
    """A new firmware version is reflected in the device registry."""
    mock_client.fetch_data.return_value = replace(
        ont_data, device=replace(ont_data.device, software_version="V5R020C10S130")
    )
    await _poll(hass, freezer)

    device = device_registry.async_get_device_by_identifier(
        (DOMAIN, SERIAL), init_integration.entry_id
    )
    assert device is not None
    assert device.sw_version == "V5R020C10S130"


async def test_entry_without_unique_id(
    hass: HomeAssistant,
    mock_client: MagicMock,
    entity_registry: er.EntityRegistry,
    device_registry: dr.DeviceRegistry,
) -> None:
    """Entries without a serial number use the entry ID for the device."""
    entry = MockConfigEntry(domain=DOMAIN, title="Huawei ONT", data=ENTRY_DATA)
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert device_registry.async_get_device_by_identifier(
        (DOMAIN, entry.entry_id), entry.entry_id
    )
    entity_id = entity_registry.async_get_entity_id(
        "sensor", DOMAIN, f"{entry.entry_id}_rx_power"
    )
    assert entity_id is not None


@pytest.mark.parametrize("error", [HuaweiOntAuthenticationError()])
async def test_first_poll_auth_failed(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
    error: Exception,
) -> None:
    """Rejected credentials at the first poll start reauthentication once."""
    mock_client.fetch_data.side_effect = error
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    for _ in range(3):
        await _poll(hass, freezer)

    flows = hass.config_entries.flow.async_progress()
    assert len(flows) == 1
    assert flows[0]["context"]["source"] == SOURCE_REAUTH
    assert flows[0]["context"]["entry_id"] == mock_config_entry.entry_id
    mock_client.fetch_data.assert_awaited_once()


async def test_update_entity_action_with_polling_disabled(
    hass: HomeAssistant,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """The documented custom schedule: polling disabled, homeassistant.update_entity."""
    assert await async_setup_component(hass, "homeassistant", {})
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Huawei HN8010Ts",
        unique_id=SERIAL,
        data=ENTRY_DATA,
        pref_disable_polling=True,
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    for _ in range(3):
        await _poll(hass, freezer)
    mock_client.fetch_data.assert_not_awaited()

    await hass.services.async_call(
        "homeassistant",
        "update_entity",
        {"entity_id": RX_POWER},
        blocking=True,
    )
    await hass.async_block_till_done()
    mock_client.fetch_data.assert_awaited_once()
    assert state_of(hass, RX_POWER) == "-21.73"


@pytest.mark.parametrize(
    "missing",
    [
        {CONF_MODEL: None},
        {CONF_PRODUCT: None},
        {CONF_MODEL: "retired_entry"},
        {CONF_PRODUCT: "HG8245H"},
    ],
)
async def test_incomplete_enrollment_halts_without_login(
    hass: HomeAssistant,
    mock_client_class: MagicMock,
    issue_registry: ir.IssueRegistry,
    missing: dict[str, object],
) -> None:
    """Without complete enrollment evidence nothing is sent until reconfigured."""
    entry = MockConfigEntry(
        domain=DOMAIN, unique_id=SERIAL, data={**ENTRY_DATA, **missing}
    )
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_ERROR
    mock_client_class.assert_not_called()
    issue = issue_registry.async_get_issue(DOMAIN, halt_issue_id(entry.entry_id))
    assert issue is not None
    assert issue.translation_key == "enrollment_incomplete"


async def test_queued_poll_rechecks_a_recorded_rejection(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_client: MagicMock
) -> None:
    """A rejection recorded while a poll waited for the lock stops that poll."""
    runtime = await async_get_runtime(hass)
    coordinator = init_integration.runtime_data
    async with runtime.lock:
        task = hass.async_create_task(coordinator.async_refresh())
        await asyncio.sleep(0)
        guard = runtime.guard(HOST, init_integration.entry_id, (USERNAME, PASSWORD))
        await guard.before_submit()
        await guard.rejected()
    await task
    mock_client.fetch_data.assert_not_awaited()
    assert coordinator.halted == "credentials_rejected"
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert [flow["context"]["source"] for flow in flows] == ["reauth"]


async def test_queued_poll_rechecks_the_entry(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_client: MagicMock
) -> None:
    """New credentials stored while a poll waited: that poll sends nothing."""
    runtime = await async_get_runtime(hass)
    coordinator = init_integration.runtime_data
    async with runtime.lock:
        task = hass.async_create_task(coordinator.async_refresh())
        await asyncio.sleep(0)
        hass.config_entries.async_update_entry(
            init_integration, data={**init_integration.data, "password": "new"}
        )
    await task
    mock_client.fetch_data.assert_not_awaited()
    assert coordinator.last_exception is not None
    assert getattr(coordinator.last_exception, "translation_key", None) == (
        "entry_changed"
    )


async def test_credentials_the_page_refuses_ask_for_new_ones(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Stored credentials the login page would not send: reauth, no halt stored."""
    mock_client.fetch_data.side_effect = HuaweiOntCredentialFormatError(
        CredentialIssue.PASSWORD_EMPTY
    )
    await _poll(hass, freezer)
    assert CONF_HALTED not in init_integration.data
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert [flow["context"]["source"] for flow in flows] == ["reauth"]


async def test_removing_the_entry_forgets_its_rejection(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, init_integration.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    data = dict(init_integration.data)
    assert runtime.hold.is_rejected(init_integration.entry_id, data)
    await hass.config_entries.async_remove(init_integration.entry_id)
    await hass.async_block_till_done()
    assert not runtime.hold.is_rejected(init_integration.entry_id, data)
    assert runtime.hold.rejected == frozenset()


async def test_removing_the_entry_waits_for_the_lock(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    """The record is only written under the lock (a login may be settling)."""
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, init_integration.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    async with runtime.lock:
        task = hass.async_create_task(
            hass.config_entries.async_remove(init_integration.entry_id)
        )
        for _ in range(5):
            await asyncio.sleep(0)
        assert runtime.hold.rejected != frozenset()
    await task
    await hass.async_block_till_done()
    assert runtime.hold.rejected == frozenset()


async def test_setup_refuses_a_recorded_rejection(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client_class: MagicMock,
) -> None:
    """A rejection kept with the login hold counts even without the entry's record."""
    mock_config_entry.add_to_hass(hass)
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, mock_config_entry.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert mock_config_entry.state is ConfigEntryState.SETUP_ERROR
    mock_client_class.assert_not_called()
