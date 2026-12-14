"""Tests for the Huawei ONT diagnostics."""

from __future__ import annotations

from dataclasses import replace
import json
from types import MappingProxyType
from typing import Any, cast
from unittest.mock import MagicMock

from freezegun.api import FrozenDateTimeFactory
from syrupy.assertion import SnapshotAssertion

from homeassistant.const import CONF_URL
from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed
from pytest_homeassistant.components.diagnostics import get_diagnostics_for_config_entry
from pytest_homeassistant.typing import ClientSessionGenerator

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_HALTED,
    CONF_LOGIN_PROFILE,
    DOMAIN,
    SCAN_INTERVAL,
)
from custom_components.huawei_ont_monitor.huawei_ont import (
    DeviceInfo,
    HuaweiOntSessionLostError,
    LogoutOutcome,
    OntData,
)
from custom_components.huawei_ont_monitor.runtime import Enrollment, async_get_runtime

from .conftest import ENTRY_DATA, PASSWORD, SERIAL, USERNAME, enrolled

TOP_LEVEL_KEYS = {
    "library_version",
    "entry",
    "enrollment",
    "client",
    "coordinator",
    "device",
    "optical",
    "pon_state",
    "link_up",
    "actions",
    "system",
    "line",
    "lan_port",
    "settings",
    "unexpected_representation",
}
CANARIES = (
    "Jane-Q-Living-Room",
    "CANARY-ISP-ACCOUNT-7731",
    "sid=feedface",
    "48575443C0FFEE42",
    "198.51.100.40",
    "future-secret-value",
    "20D2.A",
    "V5R020C10S120",
    "cd" * 32,
)


async def _diagnostics(
    hass: HomeAssistant, hass_client: ClientSessionGenerator, entry: MockConfigEntry
) -> dict[str, Any]:
    return cast(
        "dict[str, Any]",
        await get_diagnostics_for_config_entry(hass, hass_client, entry),
    )


async def test_diagnostics(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    init_integration: MockConfigEntry,
    snapshot: SnapshotAssertion,
) -> None:
    """Diagnostics are a closed set of typed values."""
    diagnostics = await _diagnostics(hass, hass_client, init_integration)
    assert diagnostics == snapshot
    assert set(diagnostics) == TOP_LEVEL_KEYS
    text = json.dumps(diagnostics)
    for secret in (SERIAL, PASSWORD, USERNAME, "00:00:5e:00:53:01", "192.168.100.1"):
        assert secret not in text


async def test_diagnostics_never_copy_device_or_entry_data(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    mock_client: MagicMock,
    ont_data: OntData,
) -> None:
    """Unknown fields, free text and future entry data never reach diagnostics."""
    reading = replace(
        ont_data,
        device=DeviceInfo(
            model=f"HN8010Ts {CANARIES[0]}",
            serial_number=SERIAL,
            hardware_version=CANARIES[3],
            software_version=CANARIES[7],
        ),
        optical=replace(
            ont_data.optical, unexpected=frozenset({"rx_power", CANARIES[1]})
        ),
        settings=MappingProxyType({"status_leds": False, CANARIES[0]: True}),
        unexpected=frozenset({"cpu_usage", CANARIES[1]}),
    )
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=SERIAL,
        data={
            **ENTRY_DATA,
            CONF_URL: "https://198.51.100.40",
            CONF_ALLOW_HTTP: False,
            CONF_FINGERPRINT: CANARIES[8],
            CONF_LOGIN_PROFILE: CANARIES[0],
            "future_field": CANARIES[5],
        },
    )
    (await async_get_runtime(hass)).stash("198.51.100.40", enrolled(reading))
    entry.add_to_hass(hass)
    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    diagnostics = await _diagnostics(hass, hass_client, entry)
    text = json.dumps(diagnostics)
    for canary in CANARIES:
        assert canary not in text, canary
    assert diagnostics["device"]["model"] == "other"
    assert diagnostics["device"]["hardware_version_reported"] is True
    assert diagnostics["device"]["software_version_reported"] is True
    assert diagnostics["entry"]["default_address"] is False
    # The real trust mode, never the fingerprint itself.
    assert diagnostics["entry"]["transport"] == "https_pinned"
    assert diagnostics["entry"]["enrolled_model"] == "HN8010Ts"
    assert diagnostics["entry"]["enrolled_registry_entry"] == "hn8010ts_common5"
    assert diagnostics["entry"]["enrolled_login_profile"] == "form_base64"
    assert diagnostics["optical"]["unexpected_representation"] == ["rx_power"]
    assert diagnostics["settings"] == {"status_leds": False}
    assert diagnostics["unexpected_representation"] == ["cpu_usage"]


async def test_diagnostics_before_the_first_reading(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    mock_client: MagicMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """Without a reading (setup never logs in), diagnostics still work."""
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    diagnostics = await _diagnostics(hass, hass_client, mock_config_entry)
    assert set(diagnostics) == TOP_LEVEL_KEYS
    assert diagnostics["device"] is None
    assert diagnostics["optical"] is None
    assert diagnostics["coordinator"]["last_error"] == "waiting_for_first_update"
    assert diagnostics["entry"]["transport"] == "http_acknowledged"
    assert diagnostics["entry"]["halted"] is None
    # No enrollment reading was handed over (for example after a restart).
    assert diagnostics["enrollment"] == {"logout": None, "logout_token_shape": None}
    assert diagnostics["client"]["scope"] == "coordinator"


async def test_diagnostics_carry_the_enrollment_logout(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    mock_client: MagicMock,
    mock_config_entry: MockConfigEntry,
    ont_data: OntData,
) -> None:
    """The flow's logout outcome is reported, not only the coordinator's."""
    (await async_get_runtime(hass)).stash(
        "192.168.100.1",
        Enrollment(ont_data, LogoutOutcome.TOKEN_UNRECOGNIZED, "hex48_no_bom"),
    )
    mock_client.last_logout = None
    mock_client.last_logout_confirmed = None
    mock_client.last_logout_token_shape = "a token-like 0123456789abcdef value"
    mock_config_entry.add_to_hass(hass)
    await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    diagnostics = await _diagnostics(hass, hass_client, mock_config_entry)
    assert diagnostics["enrollment"] == {
        "logout": "token_unrecognized",
        "logout_token_shape": "hex48_no_bom",
    }
    assert diagnostics["client"]["last_logout"] is None
    assert diagnostics["client"]["last_logout_confirmed"] is None
    assert diagnostics["client"]["last_logout_token_shape"] == "other"


async def test_diagnostics_after_error(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """The last error appears as a fixed category, never as text."""
    mock_client.fetch_data.side_effect = HuaweiOntSessionLostError("details")
    freezer.tick(SCAN_INTERVAL)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()

    diagnostics = await _diagnostics(hass, hass_client, init_integration)
    assert diagnostics["coordinator"]["last_update_success"] is False
    assert diagnostics["coordinator"]["last_error"] == "session_lost"
    assert diagnostics["optical"]["rx_power_dbm"] == -21.73


async def test_diagnostics_unknown_error_category(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    init_integration: MockConfigEntry,
) -> None:
    """An error outside the fixed categories is reported as "other"."""
    coordinator = init_integration.runtime_data
    coordinator.last_exception = RuntimeError("anything 198.51.100.40")
    coordinator.update_interval = None
    diagnostics = await _diagnostics(hass, hass_client, init_integration)
    assert diagnostics["coordinator"]["last_error"] == "other"
    assert diagnostics["coordinator"]["update_interval_seconds"] is None
    assert "198.51.100.40" not in json.dumps(diagnostics)


async def test_diagnostics_halted_category(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    init_integration: MockConfigEntry,
) -> None:
    """A halt is reported by its fixed category only."""
    hass.config_entries.async_update_entry(
        init_integration, data={**init_integration.data, CONF_HALTED: "wrong_device"}
    )
    diagnostics = await _diagnostics(hass, hass_client, init_integration)
    assert diagnostics["entry"]["halted"] == "wrong_device"
    hass.config_entries.async_update_entry(
        init_integration, data={**init_integration.data, CONF_HALTED: "Jane's ONT"}
    )
    diagnostics = await _diagnostics(hass, hass_client, init_integration)
    assert diagnostics["entry"]["halted"] == "other"
    hass.config_entries.async_update_entry(
        init_integration,
        data={**init_integration.data, CONF_HALTED: "credentials_rejected"},
    )
    diagnostics = await _diagnostics(hass, hass_client, init_integration)
    assert diagnostics["entry"]["halted"] == "credentials_rejected"
