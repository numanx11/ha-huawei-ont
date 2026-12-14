"""Sensors for the Huawei ONT integration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    PERCENTAGE,
    SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
    EntityCategory,
    UnitOfDataRate,
    UnitOfElectricCurrent,
    UnitOfElectricPotential,
    UnitOfTemperature,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback
from homeassistant.helpers.typing import StateType

from .coordinator import HuaweiOntConfigEntry
from .entity import HuaweiOntEntity
from .huawei_ont import Duplex, ModelEntry, OntData, PonMode, PonState

# Coordinator based, read-only: no limit needed.
PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class HuaweiOntSensorEntityDescription(SensorEntityDescription):
    """Describes a Huawei ONT sensor."""

    value_fn: Callable[[OntData], StateType | datetime]
    supported_fn: Callable[[ModelEntry], bool] = lambda _: True
    """Whether the ONT's registry entry reads this value at all."""


def _enum(value: PonMode | PonState | Duplex | None) -> str | None:
    return value.value if value is not None else None


SENSORS: tuple[HuaweiOntSensorEntityDescription, ...] = (
    HuaweiOntSensorEntityDescription(
        key="rx_power",
        translation_key="rx_power",
        device_class=SensorDeviceClass.SIGNAL_STRENGTH,
        native_unit_of_measurement=SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        value_fn=lambda data: data.optical.rx_power,
    ),
    HuaweiOntSensorEntityDescription(
        key="tx_power",
        translation_key="tx_power",
        device_class=SensorDeviceClass.SIGNAL_STRENGTH,
        native_unit_of_measurement=SIGNAL_STRENGTH_DECIBELS_MILLIWATT,
        state_class=SensorStateClass.MEASUREMENT,
        suggested_display_precision=2,
        value_fn=lambda data: data.optical.tx_power,
    ),
    HuaweiOntSensorEntityDescription(
        key="temperature",
        translation_key="temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        suggested_display_precision=0,
        value_fn=lambda data: data.optical.temperature,
    ),
    HuaweiOntSensorEntityDescription(
        key="supply_voltage",
        translation_key="supply_voltage",
        device_class=SensorDeviceClass.VOLTAGE,
        native_unit_of_measurement=UnitOfElectricPotential.VOLT,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        suggested_display_precision=2,
        value_fn=lambda data: data.optical.supply_voltage,
    ),
    HuaweiOntSensorEntityDescription(
        key="bias_current",
        translation_key="bias_current",
        device_class=SensorDeviceClass.CURRENT,
        native_unit_of_measurement=UnitOfElectricCurrent.MILLIAMPERE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        suggested_display_precision=1,
        value_fn=lambda data: data.optical.bias_current,
    ),
    HuaweiOntSensorEntityDescription(
        key="pon_state",
        translation_key="pon_state",
        device_class=SensorDeviceClass.ENUM,
        options=[state.value for state in PonState],
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda data: _enum(data.pon_state),
    ),
    HuaweiOntSensorEntityDescription(
        key="pon_link_since",
        translation_key="pon_link_since",
        device_class=SensorDeviceClass.TIMESTAMP,
        value_fn=lambda data: data.pon_link_since,
        supported_fn=lambda model: model.layout.line is not None,
    ),
    HuaweiOntSensorEntityDescription(
        key="line_protocol",
        translation_key="line_protocol",
        device_class=SensorDeviceClass.ENUM,
        options=[mode.value for mode in PonMode],
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda data: _enum(data.line.pon_mode) if data.line else None,
        supported_fn=lambda model: model.layout.line is not None,
    ),
    HuaweiOntSensorEntityDescription(
        key="lan_speed",
        translation_key="lan_speed",
        device_class=SensorDeviceClass.DATA_RATE,
        native_unit_of_measurement=UnitOfDataRate.MEGABITS_PER_SECOND,
        suggested_display_precision=0,
        value_fn=lambda data: data.lan_port.speed if data.lan_port else None,
        supported_fn=lambda model: model.layout.lan is not None,
    ),
    HuaweiOntSensorEntityDescription(
        key="lan_duplex",
        translation_key="lan_duplex",
        device_class=SensorDeviceClass.ENUM,
        options=[duplex.value for duplex in Duplex],
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda data: _enum(data.lan_port.duplex) if data.lan_port else None,
        supported_fn=lambda model: model.layout.lan is not None,
    ),
    HuaweiOntSensorEntityDescription(
        key="cpu_temperature",
        translation_key="cpu_temperature",
        device_class=SensorDeviceClass.TEMPERATURE,
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        suggested_display_precision=0,
        value_fn=lambda data: data.system.cpu_temperature,
        supported_fn=lambda model: model.layout.system is not None,
    ),
    HuaweiOntSensorEntityDescription(
        key="cpu_usage",
        translation_key="cpu_usage",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        suggested_display_precision=0,
        value_fn=lambda data: data.system.cpu_usage,
        supported_fn=lambda model: model.layout.system is not None,
    ),
    HuaweiOntSensorEntityDescription(
        key="memory_usage",
        translation_key="memory_usage",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        suggested_display_precision=0,
        value_fn=lambda data: data.system.memory_usage,
        supported_fn=lambda model: model.layout.system is not None,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HuaweiOntConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up Huawei ONT sensors from a config entry."""
    coordinator = entry.runtime_data
    async_add_entities(
        HuaweiOntSensor(coordinator, description)
        for description in SENSORS
        if description.supported_fn(coordinator.model)
    )


class HuaweiOntSensor(HuaweiOntEntity, SensorEntity):
    """A Huawei ONT sensor."""

    entity_description: HuaweiOntSensorEntityDescription

    @property
    def native_value(self) -> StateType | datetime:
        """Return the sensor value, or None when the ONT does not report it."""
        data = self.coordinator.data_or_none
        return None if data is None else self.entity_description.value_fn(data)
