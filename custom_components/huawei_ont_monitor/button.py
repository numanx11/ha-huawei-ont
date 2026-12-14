"""Buttons for the Huawei ONT integration (declared write actions)."""

from __future__ import annotations

from homeassistant.components.button import (
    ButtonDeviceClass,
    ButtonEntity,
    ButtonEntityDescription,
)
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from .coordinator import HuaweiOntConfigEntry
from .entity import HuaweiOntEntity

# A press is a login to the ONT under the integration-wide lock: one at a time.
PARALLEL_UPDATES = 1

# Disabled until the owner enables it: a press drops the internet link, and
# Home Assistant asks for no confirmation (a dashboard button can, see the
# README).
RESTART = ButtonEntityDescription(
    key="restart",
    device_class=ButtonDeviceClass.RESTART,
    entity_category=EntityCategory.CONFIG,
    entity_registry_enabled_default=False,
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: HuaweiOntConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    """Set up the restart button if the ONT's registry entry declares it."""
    coordinator = entry.runtime_data
    if coordinator.actions_allowed and coordinator.model.action(RESTART.key):
        async_add_entities([HuaweiOntRestartButton(coordinator, RESTART)])


class HuaweiOntRestartButton(HuaweiOntEntity, ButtonEntity):
    """Restart the ONT: the internet link drops for about two minutes.

    Available also when the last reading failed (a restart is wanted most
    then), but not while an ONT restarts, while logins are paused (a login
    hold) or once the entry stopped: a press would be refused then. The
    coordinator checks all of it again, without sending anything.
    """

    @property
    def available(self) -> bool:
        """Return whether a restart can be requested now."""
        coordinator = self.coordinator
        return not (
            coordinator.restart_pending
            or coordinator.login_hold_active()
            or coordinator.halted is not None
        )

    async def async_press(self) -> None:
        """Restart the ONT (logs in once; polling pauses while it restarts)."""
        await self.coordinator.async_perform(self.entity_description.key)
