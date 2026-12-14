"""Tests for the Huawei ONT sensors."""

from __future__ import annotations

from dataclasses import replace
from unittest.mock import MagicMock

from freezegun.api import FrozenDateTimeFactory
import pytest
from syrupy.assertion import SnapshotAssertion

from homeassistant.const import STATE_UNKNOWN, EntityCategory, Platform
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant.common import MockConfigEntry, snapshot_platform

from custom_components.huawei_ont_monitor.const import DOMAIN
from custom_components.huawei_ont_monitor.huawei_ont import (
    DeviceInfo,
    OntData,
    OpticalInfo,
)
from custom_components.huawei_ont_monitor.runtime import async_get_runtime

from .conftest import ENTRY_DATA, HOST, enrolled


@pytest.fixture
def platforms() -> list[Platform]:
    """Only set up the sensor platform."""
    return [Platform.SENSOR]


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_sensors(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    entity_registry: er.EntityRegistry,
    snapshot: SnapshotAssertion,
) -> None:
    """All sensors, with device classes, units and categories."""
    await snapshot_platform(hass, entity_registry, snapshot, init_integration.entry_id)


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_missing_values_are_unknown(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
) -> None:
    """Values the ONT does not report are unknown, never zero."""
    reading = replace(ont_data, optical=OpticalInfo(), pon_state=None)
    (await async_get_runtime(hass)).stash(HOST, enrolled(reading))
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    for key in (
        "rx_optical_power",
        "tx_optical_power",
        "optical_module_temperature",
        "optical_module_supply_voltage",
        "laser_bias_current",
        "pon_registration_state",
    ):
        state = hass.states.get(f"sensor.huawei_hn8010ts_{key}")
        assert state is not None, key
        assert state.state == STATE_UNKNOWN, key


@pytest.mark.usefixtures("entity_registry_enabled_by_default")
async def test_device_without_model(
    hass: HomeAssistant,
    mock_client: MagicMock,
    ont_data: OntData,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Without device information, the device is still named sensibly."""
    (await async_get_runtime(hass)).stash(
        HOST, enrolled(replace(ont_data, device=DeviceInfo()))
    )
    entry = MockConfigEntry(domain=DOMAIN, title="Huawei ONT", data=ENTRY_DATA)
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert hass.states.get("sensor.huawei_ont_rx_optical_power") is not None


async def test_every_sensor_is_enabled_by_default(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    entity_registry: er.EntityRegistry,
) -> None:
    """CPU and memory usage too (the owner saw them greyed out on the live install).

    They stay diagnostic. Without the fixture that enables every entity.
    """
    entries = er.async_entries_for_config_entry(
        entity_registry, init_integration.entry_id
    )
    sensors = [entry for entry in entries if entry.domain == "sensor"]
    assert sensors
    assert [entry.entity_id for entry in sensors if entry.disabled_by] == []
    for key in ("cpu_usage", "memory_usage"):
        state = hass.states.get(f"sensor.huawei_hn8010ts_{key}")
        assert state is not None, key
        assert state.state != STATE_UNKNOWN, key
        entry = entity_registry.async_get(f"sensor.huawei_hn8010ts_{key}")
        assert entry is not None
        assert entry.entity_category is EntityCategory.DIAGNOSTIC
