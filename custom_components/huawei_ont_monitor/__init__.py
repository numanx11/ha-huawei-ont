"""The Huawei ONT integration: optical monitoring of Huawei fiber ONTs."""

from __future__ import annotations

from homeassistant.const import CONF_URL, Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryError

from .const import (
    CONF_HALTED,
    DOMAIN,
    HALT_CREDENTIALS_REJECTED,
    HALT_ENROLLMENT_INCOMPLETE,
    LOGGER,
)
from .coordinator import (
    HuaweiOntConfigEntry,
    HuaweiOntCoordinator,
    async_create_halt_issue,
    async_delete_halt_issue,
)
from .runtime import (
    LoginHoldNotClearedError,
    async_close_on_stop,
    async_get_runtime,
    create_client,
    create_session,
    enrolled_entry,
    host_key,
)

PLATFORMS: list[Platform] = [
    Platform.BINARY_SENSOR,
    Platform.BUTTON,
    Platform.SENSOR,
    Platform.SWITCH,
]


async def async_setup_entry(hass: HomeAssistant, entry: HuaweiOntConfigEntry) -> None:
    """Set up a Huawei ONT from a config entry.

    Setting up never logs in. The reading the config flow just validated, if
    any, is shown; otherwise the entities stay unavailable until the first
    poll (or an update_entity call while polling is disabled). An entry halted
    by a terminal condition, or without the enrollment evidence (the product
    and registry entry its login page showed), fails without contacting the
    ONT until it is reconfigured; one whose credentials the ONT rejected asks
    for new ones. The login hold is loaded first in any case, so its repair
    issue shows.
    """
    runtime = await async_get_runtime(hass)
    halted = entry.data.get(CONF_HALTED)
    if halted == HALT_CREDENTIALS_REJECTED or runtime.hold.is_rejected(
        entry.entry_id, entry.data
    ):
        raise ConfigEntryAuthFailed(
            translation_domain=DOMAIN, translation_key=HALT_CREDENTIALS_REJECTED
        )
    enrolled = enrolled_entry(entry.data)
    if halted is None and enrolled is None:
        halted = HALT_ENROLLMENT_INCOMPLETE
    if halted is not None or enrolled is None:
        async_create_halt_issue(hass, entry, halted or HALT_ENROLLMENT_INCOMPLETE)
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key="halted")
    async_delete_halt_issue(hass, entry)
    try:
        session = create_session(hass, entry.data)
    except ValueError as err:
        raise ConfigEntryError(
            translation_domain=DOMAIN, translation_key="insecure_transport"
        ) from err
    entry.async_on_unload(session.close)
    entry.async_on_unload(async_close_on_stop(hass, session))
    client = create_client(
        runtime,
        entry.data,
        session,
        expected_product=enrolled.product,
        expected_model=enrolled.key,
        entry_id=entry.entry_id,
    )
    coordinator = HuaweiOntCoordinator(hass, entry, client, runtime, enrolled)
    coordinator.async_start(runtime.take(host_key(entry.data[CONF_URL])))
    entry.runtime_data = coordinator
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)


async def async_unload_entry(hass: HomeAssistant, entry: HuaweiOntConfigEntry) -> None:
    """Unload a config entry (its web session is closed by the unload callbacks)."""
    await hass.config_entries.async_unload_platforms_or_raise(entry, PLATFORMS)


async def async_remove_entry(hass: HomeAssistant, entry: HuaweiOntConfigEntry) -> None:
    """Remove the entry's halt issue and its recorded rejections, if any.

    The record is written under the integration's lock, like every other
    write of it (a flow or a poll may be settling a login meanwhile).
    """
    async_delete_halt_issue(hass, entry)
    runtime = await async_get_runtime(hass)
    async with runtime.lock:
        try:
            await runtime.hold.async_forget_rejection(entry.entry_id)
        except LoginHoldNotClearedError:
            LOGGER.warning("The rejection of a removed entry could not be removed")
