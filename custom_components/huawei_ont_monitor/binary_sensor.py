"""Binary sensors for the Huawei ONT integration."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from homeassistant.components.binary_sensor import (
    BinarySensorDeviceClass,
    BinarySensorEntity,
    BinarySensorEntityDescription,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import HuaweiOntConfigEntry
from .entity import HuaweiOntEntity
from .huawei_ont import ModelEntry, OntData

# Coordinator based, read-only: no limit needed.
PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class HuaweiOntBinarySensorEntityDescription(BinarySensorEntityDescription):
    """Describes a Huawei ONT binary sensor."""

    value_fn: Callable[[OntData], bool | None]
    supported_fn: Callable[[ModelEntry], bool] = lambda _: True


BINARY_SENSORS: tuple[HuaweiOntBinarySensorEntityDescription, ...] = (
    # On in O5 (registered, carrying traffic), off in any other state.
    HuaweiOntBinarySensorEntityDescription(
        key="pon_link",
        translation_key="pon_link",
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
        value_fn=lambda data: data.link_up,
    ),
    HuaweiOntBinarySensorEntityDescription(
        key="lan_link",
        translation_key="lan_link",
        device_class=BinarySensorDeviceClass.CONNECTIVITY,
        value_fn=lambda data: data.lan_port.link_up if data.lan_port else None,
        supported_fn=lambda model: model.layout.lan is not None,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HuaweiOntConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up Huawei ONT binary sensors from a config entry."""
    coordinator = entry.runtime_data
    async_add_entities(
        HuaweiOntBinarySensor(coordinator, description)
        for description in BINARY_SENSORS
        if description.supported_fn(coordinator.model)
    )


class HuaweiOntBinarySensor(HuaweiOntEntity, BinarySensorEntity):
    """A Huawei ONT binary sensor."""

    entity_description: HuaweiOntBinarySensorEntityDescription

    @property
    def is_on(self) -> bool | None:
        """Return the state, None when it cannot be told."""
        data = self.coordinator.data_or_none
        return None if data is None else self.entity_description.value_fn(data)
