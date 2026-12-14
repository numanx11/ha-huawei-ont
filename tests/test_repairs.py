"""Tests for the repair flow that resumes logins after the owner checked the ONT."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from freezegun.api import FrozenDateTimeFactory
import pytest

from homeassistant.components.repairs import DOMAIN as REPAIRS_DOMAIN
from homeassistant.config_entries import SOURCE_USER
from homeassistant.const import (
    CONF_PASSWORD,
    CONF_URL,
    CONF_USERNAME,
    STATE_UNAVAILABLE,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component
from homeassistant.util.file import WriteError
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed
from pytest_homeassistant.components.repairs import (
    process_repair_fix_flow,
    start_repair_fix_flow,
)
from pytest_homeassistant.typing import ClientSessionGenerator

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    DOMAIN,
    SCAN_INTERVAL,
)
from custom_components.huawei_ont_monitor.huawei_ont import (
    HuaweiOntLoginOutcomeUnknownError,
)
from custom_components.huawei_ont_monitor.runtime import (
    Hold,
    async_get_runtime,
    issue_id,
)

from .conftest import HOST, PASSWORD, USERNAME, state_of

RX_POWER = "sensor.huawei_hn8010ts_rx_optical_power"


@pytest.fixture
async def repairs(
    hass: HomeAssistant, hass_client: ClientSessionGenerator
) -> ClientSessionGenerator:
    """Set up the repairs integration, and this one (as every path to a hold does)."""
    assert await async_setup_component(hass, REPAIRS_DOMAIN, {})
    assert await async_setup_component(hass, DOMAIN, {})
    return hass_client


async def _hold(hass: HomeAssistant, hold_id: str = "0123456789abcdef") -> Hold:
    runtime = await async_get_runtime(hass)
    runtime.hold.current = Hold(hold_id, HOST)
    runtime.async_sync_issue()
    return runtime.hold.current


async def test_confirmation_clears_the_hold(
    hass: HomeAssistant,
    repairs: ClientSessionGenerator,
    issue_registry: ir.IssueRegistry,
) -> None:
    """Confirming the issue clears exactly its hold (no entry needed)."""
    hold = await _hold(hass)
    client = await repairs()
    flow = await start_repair_fix_flow(client, DOMAIN, issue_id(hold.hold_id))
    assert flow["step_id"] == "confirm"
    assert flow["description_placeholders"] == {"host": HOST}
    result = await process_repair_fix_flow(client, flow["flow_id"], json={})
    assert result["type"] == "create_entry"
    await hass.async_block_till_done()
    assert (await async_get_runtime(hass)).hold.current is None
    assert not issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))


async def test_confirmation_not_saved_keeps_the_hold(
    hass: HomeAssistant, repairs: ClientSessionGenerator
) -> None:
    """Success is only reported once the removal is read back from disk."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    runtime.async_sync_issue()
    client = await repairs()
    result = await start_repair_fix_flow(client, DOMAIN, issue_id(hold.hold_id))
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        result = await process_repair_fix_flow(client, result["flow_id"], {})
    assert result["type"] == "abort"
    assert result["reason"] == "hold_not_cleared"
    assert runtime.hold.current == hold


async def test_confirmation_of_an_old_hold_clears_nothing(
    hass: HomeAssistant, repairs: ClientSessionGenerator
) -> None:
    """A flow opened for one hold cannot clear the next one."""
    old = await _hold(hass, "aaaaaaaaaaaaaaaa")
    client = await repairs()
    flow = await start_repair_fix_flow(client, DOMAIN, issue_id(old.hold_id))
    # Meanwhile the old hold went away and a new login left a new one.
    new = await _hold(hass, "bbbbbbbbbbbbbbbb")
    result = await process_repair_fix_flow(client, flow["flow_id"], json={})
    assert result["type"] == "abort"
    assert result["reason"] == "hold_changed"
    assert (await async_get_runtime(hass)).hold.current == new


async def test_ignoring_or_deleting_the_issue_clears_nothing(
    hass: HomeAssistant, issue_registry: ir.IssueRegistry
) -> None:
    """Only the confirmation step has authority over a hold."""
    hold = await _hold(hass)
    ir.async_ignore_issue(hass, DOMAIN, issue_id(hold.hold_id), True)
    ir.async_delete_issue(hass, DOMAIN, issue_id(hold.hold_id))
    await hass.async_block_till_done()
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current == hold
    # The next check shows the issue again.
    assert runtime.async_sync_issue()


async def test_unreadable_record_flow(
    hass: HomeAssistant, repairs: ClientSessionGenerator
) -> None:
    """An unreadable record is cleared the same way (no address to show)."""
    runtime = await async_get_runtime(hass)
    runtime.hold.current = Hold("cccccccccccccccc", None)
    runtime.async_sync_issue()
    client = await repairs()
    flow = await start_repair_fix_flow(client, DOMAIN, issue_id("cccccccccccccccc"))
    assert flow["description_placeholders"] is None
    result = await process_repair_fix_flow(client, flow["flow_id"], json={})
    assert result["type"] == "create_entry"
    assert runtime.hold.current is None


async def test_issue_without_hold_id(
    hass: HomeAssistant, repairs: ClientSessionGenerator
) -> None:
    """A login-pause issue without a hold ID (tampered) cannot clear anything."""
    hold = await _hold(hass)
    ir.async_create_issue(
        hass,
        DOMAIN,
        "login_paused_x",
        is_fixable=True,
        severity=ir.IssueSeverity.ERROR,
        translation_key="login_paused",
        translation_placeholders={"host": HOST},
    )
    client = await repairs()
    flow = await start_repair_fix_flow(client, DOMAIN, "login_paused_x")
    result = await process_repair_fix_flow(client, flow["flow_id"], json={})
    assert result["reason"] == "hold_changed"
    assert (await async_get_runtime(hass)).hold.current == hold


async def test_confirmation_resumes_polling(
    hass: HomeAssistant,
    repairs: ClientSessionGenerator,
    init_integration: MockConfigEntry,
    mock_client: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Polls send nothing while held; after the confirmation the next one reads."""
    hold = await _hold(hass)
    for _ in range(3):
        freezer.tick(SCAN_INTERVAL)
        async_fire_time_changed(hass)
        await hass.async_block_till_done()
    mock_client.fetch_data.assert_not_awaited()
    assert state_of(hass, RX_POWER) == STATE_UNAVAILABLE

    client = await repairs()
    flow = await start_repair_fix_flow(client, DOMAIN, issue_id(hold.hold_id))
    await process_repair_fix_flow(client, flow["flow_id"], json={})
    # Nothing is sent by the confirmation itself.
    mock_client.fetch_data.assert_not_awaited()

    freezer.tick(SCAN_INTERVAL)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    mock_client.fetch_data.assert_awaited_once()
    assert state_of(hass, RX_POWER) == "-21.73"


async def test_hold_from_the_add_flow_can_be_cleared(
    hass: HomeAssistant,
    hass_client: ClientSessionGenerator,
    mock_client: MagicMock,
) -> None:
    """With no entry at all, the integration's own repair flow clears the hold.

    Home Assistant only uses an integration's repair flow while the
    integration is loaded; the config flow loads it before any login.
    """
    assert await async_setup_component(hass, REPAIRS_DOMAIN, {})
    runtime = await async_get_runtime(hass)

    async def _lost() -> None:
        await runtime.guard(HOST).before_submit()
        raise HuaweiOntLoginOutcomeUnknownError

    mock_client.fetch_data.side_effect = _lost
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_URL: HOST,
            CONF_USERNAME: USERNAME,
            CONF_PASSWORD: PASSWORD,
            CONF_ALLOW_HTTP: True,
        },
    )
    assert result["errors"] == {"base": "login_outcome_unknown"}
    hold = runtime.hold.current
    assert hold is not None

    client = await hass_client()
    flow = await start_repair_fix_flow(client, DOMAIN, issue_id(hold.hold_id))
    fixed = await process_repair_fix_flow(client, flow["flow_id"], json={})
    assert fixed["type"] == "create_entry"
    assert runtime.hold.current is None
