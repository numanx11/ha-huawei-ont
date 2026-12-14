"""Switches for the Huawei ONT integration (declared write actions)."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity, SwitchEntityDescription
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import HuaweiOntConfigEntry
from .entity import HuaweiOntEntity

# Every change is a login to the ONT under the integration-wide lock: one at a
# time.
PARALLEL_UPDATES = 1

SWITCHES: tuple[SwitchEntityDescription, ...] = (
    SwitchEntityDescription(
        key="status_leds",
        translation_key="status_leds",
        entity_category=EntityCategory.CONFIG,
    ),
    SwitchEntityDescription(
        key="power_saving",
        translation_key="power_saving",
        entity_category=EntityCategory.CONFIG,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HuaweiOntConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the switches the ONT's registry entry declares."""
    coordinator = entry.runtime_data
    if not coordinator.actions_allowed:
        # Not identified by a serial number: no write is offered.
        return
    declared = {action.key for action in coordinator.model.switches}
    async_add_entities(
        HuaweiOntSwitch(coordinator, description)
        for description in SWITCHES
        if description.key in declared
    )


class HuaweiOntSwitch(HuaweiOntEntity, SwitchEntity):
    """A setting of the ONT, changed by one login, one form and a read-back."""

    @property
    def is_on(self) -> bool | None:
        """Return the state the ONT's page showed last (None if not read)."""
        data = self.coordinator.data_or_none
        return None if data is None else data.settings.get(self.entity_description.key)

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Turn the setting on (logs in once)."""
        await self.coordinator.async_perform(self.entity_description.key, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Turn the setting off (logs in once)."""
        await self.coordinator.async_perform(self.entity_description.key, False)
