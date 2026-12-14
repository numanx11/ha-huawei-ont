"""Tests for the Huawei ONT binary sensor."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import MagicMock

import pytest
from syrupy.assertion import SnapshotAssertion

from homeassistant.const import STATE_OFF, STATE_ON, STATE_UNKNOWN, Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant.common import MockConfigEntry, snapshot_platform

from custom_components.huawei_ont_monitor.huawei_ont import (
    OntData,
    OpticalInfo,
    PonState,
)
from custom_components.huawei_ont_monitor.huawei_ont.parsers import (
    parse_device_page,
    parse_optical_page,
    parse_pon_state,
)
from custom_components.huawei_ont_monitor.runtime import async_get_runtime

from .conftest import ACQUIRED_AT, HOST, LAYOUT, enrolled, state_of
from .lib.fake_ont import fixture

PON_LINK = "binary_sensor.huawei_hn8010ts_pon_link"


@pytest.fixture
def platforms() -> list[Platform]:
    """Only set up the binary sensor platform."""
    return [Platform.BINARY_SENSOR]


async def test_binary_sensors(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    entity_registry: er.EntityRegistry,
    snapshot: SnapshotAssertion,
) -> None:
    """The PON link connectivity sensor."""
    await snapshot_platform(hass, entity_registry, snapshot, init_integration.entry_id)


@pytest.mark.parametrize(
    ("pon_state", "optical", "expected"),
    [
        (PonState.RANGING, OpticalInfo(), STATE_OFF),
        (PonState.EMERGENCY_STOP, OpticalInfo(rx_power=-20.0), STATE_OFF),
        # Readings are no proof of registration: unknown without a state.
        (None, OpticalInfo(rx_power=-20.0), STATE_UNKNOWN),
        (None, OpticalInfo(), STATE_UNKNOWN),
    ],
)
async def test_pon_link_states(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    pon_state: PonState | None,
    optical: OpticalInfo,
    expected: str,
) -> None:
    """The link is up in O5 only, unknown without a state."""
    reading = replace(ont_data, optical=optical, pon_state=pon_state)
    (await async_get_runtime(hass)).stash(HOST, enrolled(reading))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert state_of(hass, PON_LINK) == expected


async def test_no_signal_fixture_keeps_the_state(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry, mock_client: MagicMock
) -> None:
    """Placeholders on the optical page do not change the device page's state."""
    device_page = fixture("hn8010ts_synthetic/deviceinfocut.html")
    optical = parse_optical_page(
        fixture("hn8010ts_synthetic/opticinfo_no_signal.html"), LAYOUT
    )
    reading = OntData(
        device=parse_device_page(device_page, LAYOUT),
        optical=optical,
        pon_state=parse_pon_state(device_page, LAYOUT),
        acquired_at=ACQUIRED_AT,
    )
    assert reading.pon_state is PonState.OPERATION
    assert reading.optical.rx_power is None
    (await async_get_runtime(hass)).stash(HOST, enrolled(reading))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert state_of(hass, PON_LINK) == STATE_ON
