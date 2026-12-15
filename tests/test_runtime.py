"""Tests for the shared runtime: the durable login hold, the lock, handoffs, sessions."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
import time
from typing import Any
from unittest.mock import patch

import aiohttp
from freezegun.api import FrozenDateTimeFactory
import pytest

from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.helpers import issue_registry as ir, storage
from homeassistant.util.file import WriteError
from pytest_homeassistant.common import MockConfigEntry, async_fire_time_changed

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_MODEL,
    CONF_PRODUCT,
    DOMAIN,
    HANDOFF_MAX_AGE,
    LEGACY_STORAGE_KEY,
    RESTART_TIMEOUT,
    STORAGE_KEY,
)
from custom_components.huawei_ont_monitor.huawei_ont import LogoutOutcome, OntData
from custom_components.huawei_ont_monitor.runtime import (
    DATA_RUNTIME,
    TRANSPORT_HTTP,
    TRANSPORT_HTTPS,
    Enrollment,
    Hold,
    HuaweiOntRuntime,
    LoginHoldActiveError,
    LoginHoldNotClearedError,
    LoginHoldNotSavedError,
    RestartPause,
    async_get_runtime,
    create_session,
    enrolled_entry,
    host_key,
    issue_id,
    transport_mode,
)

from .conftest import ENTRY_DATA, HOST, PASSWORD, USERNAME
from .registry import TEST_ENTRY

HTTPS_DATA = {
    **ENTRY_DATA,
    CONF_URL: "https://192.168.100.1",
    CONF_ALLOW_HTTP: False,
    CONF_FINGERPRINT: "ab" * 32,
}


def _current(runtime: HuaweiOntRuntime) -> Hold | None:
    """Return the current hold (a call, so type checkers do not narrow it)."""
    return runtime.hold.current


def _pause(runtime: HuaweiOntRuntime) -> RestartPause | None:
    """Return the restart pause (a call, so type checkers do not narrow it)."""
    return runtime.restart


def test_host_key() -> None:
    """The host of the URL, whatever the scheme or port."""
    assert host_key("http://192.168.100.1") == HOST
    assert host_key("https://ONT.example:8443") == "ont.example"


async def test_hold_is_on_disk_before_returning(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Beginning a hold writes it to storage; clearing it writes that too."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    assert hass_storage[STORAGE_KEY]["data"] == {
        "hold": {"id": hold.hold_id, "host": HOST},
        "rejected": [],
        "legacy_migrated": True,
    }
    assert runtime.hold.current == hold

    assert await runtime.hold.async_clear(hold.hold_id)
    assert hass_storage[STORAGE_KEY]["data"] == {
        "hold": None,
        "rejected": [],
        "legacy_migrated": True,
    }
    assert _current(runtime) is None
    # Clearing again (or another ID) changes nothing.
    hass_storage.pop(STORAGE_KEY)
    assert not await runtime.hold.async_clear(hold.hold_id)
    assert STORAGE_KEY not in hass_storage


async def test_hold_survives_restart(
    hass: HomeAssistant, issue_registry: ir.IssueRegistry
) -> None:
    """A new runtime (after a restart) loads the hold and shows its issue."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    hass.data.pop(DATA_RUNTIME)
    restarted = await async_get_runtime(hass)
    assert restarted is not runtime
    assert restarted.hold.current == hold
    issue = issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))
    assert issue is not None
    assert issue.is_fixable
    assert issue.translation_key == "login_paused"
    assert issue.translation_placeholders == {"host": HOST}
    assert issue.data == {"hold_id": hold.hold_id}


async def test_hold_never_expires(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory
) -> None:
    """Only the owner's confirmation ends a hold, however long it takes."""
    runtime = await async_get_runtime(hass)
    await runtime.hold.async_begin(HOST)
    freezer.tick(timedelta(days=30))
    assert runtime.async_sync_issue()
    assert runtime.hold.current is not None


@pytest.mark.parametrize(
    "stored",
    [
        {"holds": {HOST: "2026-01-01T00:00:00+00:00"}},
        {"hold": {"id": "not-an-id", "host": HOST}},
        {"hold": {"id": "0123456789abcdef"}},
        {"hold": "yes"},
        {},
        ["wrong"],
        {"hold": None, "rejected": "everything"},
        {"hold": None, "rejected": ["not an id!"]},
        {"hold": None, "rejected": [{"entry": "x"}]},
        {"hold": None, "rejected": [{"entry": "x", "salt": "00", "digest": "11"}]},
        {"hold": None, "rejected": [], "legacy_migrated": "yes"},
    ],
)
async def test_unreadable_record_is_a_hold(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    issue_registry: ir.IssueRegistry,
    stored: Any,
) -> None:
    """A record that cannot be read pauses logins until the owner confirms."""
    hass_storage[STORAGE_KEY] = {"version": 1, "key": STORAGE_KEY, "data": stored}
    runtime = await async_get_runtime(hass)
    hold = runtime.hold.current
    assert hold is not None
    assert hold.host is None
    issue = issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))
    assert issue is not None
    assert issue.translation_key == "login_paused_unreadable"
    with pytest.raises(LoginHoldActiveError):
        await runtime.guard(HOST).before_submit()
    # Written back at once: the next restart finds the same hold.
    assert hass_storage[STORAGE_KEY]["data"] == {
        "hold": {"id": hold.hold_id, "host": None},
        "rejected": [],
        "legacy_migrated": True,
    }
    hass.data.pop(DATA_RUNTIME)
    assert (await async_get_runtime(hass)).hold.current == hold


@pytest.mark.parametrize(
    "stored", [None, {"hold": None}, {"hold": None, "rejected": []}]
)
async def test_no_record(
    hass: HomeAssistant, hass_storage: dict[str, Any], stored: Any
) -> None:
    """No file, or a cleared record, means no hold."""
    if stored is not None:
        hass_storage[STORAGE_KEY] = {"version": 1, "key": STORAGE_KEY, "data": stored}
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current is None
    assert not runtime.async_sync_issue()


@pytest.fixture
def corrupt_record(hass: HomeAssistant, tmp_path: Path) -> Path:
    """Write a corrupt hold record into this test's own configuration directory."""
    hass.config.config_dir = str(tmp_path)
    path = Path(hass.config.path(".storage", STORAGE_KEY))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{ not json")
    return path


def _quarantined(path: Path) -> tuple[bool, bool]:
    """Return whether the record exists, and whether a quarantined copy does."""
    return path.exists(), any(path.parent.glob(f"{STORAGE_KEY}.corrupt.*"))


def _real_file_loads(hass: HomeAssistant, key: str = STORAGE_KEY) -> Any:
    """Load the record ``key`` from the real file, as Home Assistant does."""
    mock_io: Any = storage._FileStoreIO
    mock_load = mock_io.async_load
    real_load = mock_io.__mro__[1].async_load
    path = Path(hass.config.path(".storage", key))

    async def _load(io: Any) -> Any:
        exists = await hass.async_add_executor_job(path.exists)
        if io._key == key and exists:
            return await real_load(io)
        return await mock_load(io)

    return patch.object(mock_io, "async_load", _load)


async def test_corrupt_record_survives_restarts(
    hass: HomeAssistant, hass_storage: dict[str, Any], corrupt_record: Path
) -> None:
    """Home Assistant quarantines a corrupt record; the hold survives two restarts."""
    with _real_file_loads(hass):
        runtime = await async_get_runtime(hass)
        hold = runtime.hold.current
        assert hold is not None
        assert hold.host is None
        # Moved aside by Home Assistant, and replaced by the hold.
        assert await hass.async_add_executor_job(_quarantined, corrupt_record) == (
            False,
            True,
        )
        assert hass_storage[STORAGE_KEY]["data"]["hold"] == {
            "id": hold.hold_id,
            "host": None,
        }
        for _ in range(2):
            hass.data.pop(DATA_RUNTIME)
            assert (await async_get_runtime(hass)).hold.current == hold


@pytest.mark.usefixtures("corrupt_record")
async def test_quarantined_record_without_replacement_is_a_hold(
    hass: HomeAssistant, hass_storage: dict[str, Any], caplog: pytest.LogCaptureFixture
) -> None:
    """If the replacement cannot be written, the quarantined copy still pauses."""
    with (
        _real_file_loads(hass),
        patch(
            "homeassistant.helpers.storage.Store._async_write_data",
            side_effect=WriteError("disk full"),
        ),
    ):
        runtime = await async_get_runtime(hass)
    assert runtime.hold.current is not None
    assert STORAGE_KEY not in hass_storage
    assert "could not be replaced" in caplog.text
    hass.data.pop(DATA_RUNTIME)
    restarted = await async_get_runtime(hass)
    assert restarted.hold.current is not None
    assert restarted.hold.current.host is None
    # Once the owner confirms, the record exists again and the copy is history.
    assert await restarted.async_acknowledge(restarted.hold.current.hold_id)
    hass.data.pop(DATA_RUNTIME)
    assert (await async_get_runtime(hass)).hold.current is None


async def test_quarantined_legacy_record_is_migrated_once(
    hass: HomeAssistant, hass_storage: dict[str, Any], tmp_path: Path
) -> None:
    """A corrupt earlier record becomes one hold; once cleared, restarts keep it so.

    Home Assistant moves the corrupt file aside (``.corrupt.*``) and the
    migration removes nothing else: the record says it was migrated, so the
    quarantined copy never makes another hold.
    """
    hass.config.config_dir = str(tmp_path)
    legacy = Path(hass.config.path(".storage", LEGACY_STORAGE_KEY))

    def _corrupt() -> None:
        legacy.parent.mkdir(parents=True, exist_ok=True)
        legacy.write_text("{ not json")

    await hass.async_add_executor_job(_corrupt)
    with _real_file_loads(hass, LEGACY_STORAGE_KEY):
        runtime = await async_get_runtime(hass)
        hold = runtime.hold.current
        assert hold is not None
        assert hold.host is None
        assert any(legacy.parent.glob(f"{LEGACY_STORAGE_KEY}.corrupt.*"))
        assert hass_storage[STORAGE_KEY]["data"]["legacy_migrated"] is True
        # The owner checks the ONT and confirms the repair issue.
        assert await runtime.async_acknowledge(hold.hold_id)
        for _ in range(2):
            hass.data.pop(DATA_RUNTIME)
            assert (await async_get_runtime(hass)).hold.current is None
        # The quarantined copy is still there (history), but not read again.
        assert any(legacy.parent.glob(f"{LEGACY_STORAGE_KEY}.corrupt.*"))


async def test_migration_marker_not_saved_retries(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Without the marker on disk, the next load migrates again (still a hold)."""
    hass_storage[LEGACY_STORAGE_KEY] = _legacy({"holds": {HOST: "x"}})
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        runtime = await async_get_runtime(hass)
    assert runtime.hold.current is not None
    hass.data.pop(DATA_RUNTIME)
    restarted = await async_get_runtime(hass)
    assert restarted.hold.current is not None
    assert restarted.hold.current.host == HOST
    assert LEGACY_STORAGE_KEY not in hass_storage
    assert hass_storage[STORAGE_KEY]["data"]["legacy_migrated"] is True


async def test_newer_record_version_is_a_hold(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """A record of a newer storage version cannot be read: a hold."""
    hass_storage[STORAGE_KEY] = {
        "version": 99,
        "key": STORAGE_KEY,
        "data": {"hold": None},
    }
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current is not None
    assert runtime.hold.current.host is None


def _legacy(data: Any) -> dict[str, Any]:
    return {"version": 1, "key": LEGACY_STORAGE_KEY, "data": data}


@pytest.mark.parametrize(
    ("legacy", "host"),
    [
        # An entry is a hold, whatever its time (also long expired).
        ({"holds": {HOST: "2020-01-01T00:00:00+00:00"}}, HOST),
        ({"holds": {HOST: "not a time"}}, HOST),
        ({"holds": {HOST: "x", "ont.example": "y"}}, None),
        ({"holds": "yes"}, None),
        (["wrong"], None),
    ],
)
async def test_round_two_record_is_migrated_as_a_hold(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    issue_registry: ir.IssueRegistry,
    legacy: Any,
    host: str | None,
) -> None:
    """The earlier per-address record becomes the hold, then disappears."""
    hass_storage[LEGACY_STORAGE_KEY] = _legacy(legacy)
    runtime = await async_get_runtime(hass)
    hold = runtime.hold.current
    assert hold is not None
    assert hold.host == host
    assert hass_storage[STORAGE_KEY]["data"] == {
        "hold": {"id": hold.hold_id, "host": host},
        "rejected": [],
        "legacy_migrated": True,
    }
    assert LEGACY_STORAGE_KEY not in hass_storage
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))
    with pytest.raises(LoginHoldActiveError):
        await runtime.guard(HOST).before_submit()


async def test_empty_round_two_record_is_removed(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """An earlier record without entries pauses nothing and is removed."""
    hass_storage[LEGACY_STORAGE_KEY] = _legacy({"holds": {}})
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current is None
    assert LEGACY_STORAGE_KEY not in hass_storage


@pytest.mark.parametrize(("legacy_host", "merged_host"), [(HOST, HOST), ("x", None)])
async def test_round_two_record_with_a_current_hold(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    legacy_host: str,
    merged_host: str | None,
) -> None:
    """Both records: one hold, for every address they name."""
    current = "0123456789abcdef"
    hass_storage[STORAGE_KEY] = {
        "version": 1,
        "key": STORAGE_KEY,
        "data": {"hold": {"id": current, "host": HOST}},
    }
    hass_storage[LEGACY_STORAGE_KEY] = _legacy({"holds": {legacy_host: "x"}})
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current == Hold(current, merged_host)
    assert hass_storage[STORAGE_KEY]["data"]["hold"]["host"] == merged_host
    assert LEGACY_STORAGE_KEY not in hass_storage


async def test_round_two_record_kept_when_the_hold_is_not_saved(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """The earlier record is only removed once the new one is on disk."""
    hass_storage[LEGACY_STORAGE_KEY] = _legacy({"holds": {HOST: "x"}})
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        runtime = await async_get_runtime(hass)
    assert runtime.hold.current is not None
    assert LEGACY_STORAGE_KEY in hass_storage


async def test_clear_is_read_back(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """A clear that does not reach the disk keeps the hold and says so."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        with pytest.raises(LoginHoldNotClearedError):
            await runtime.async_acknowledge(hold.hold_id)
        assert runtime.hold.current == hold
        # The guard of a settled login keeps the hold too.
        assert runtime.async_sync_issue()
    assert hass_storage[STORAGE_KEY]["data"]["hold"]["id"] == hold.hold_id
    assert await runtime.async_acknowledge(hold.hold_id)


async def test_settled_login_not_cleared_keeps_the_hold(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """A settled login whose clear fails stays held (the owner confirms it)."""
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST)
    await guard.before_submit()
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        await guard.settled()
    assert runtime.hold.current is not None
    assert "could not be cleared" in caplog.text


async def test_hold_not_saved_blocks_the_login(hass: HomeAssistant) -> None:
    """If the hold cannot be written, the submission is refused."""
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST)
    with (
        patch(
            "homeassistant.helpers.storage.Store._async_write_data",
            side_effect=WriteError("disk full"),
        ),
        pytest.raises(LoginHoldNotSavedError),
    ):
        await guard.before_submit()
    assert runtime.hold.current is None


async def test_hold_not_saved_while_stopping(hass: HomeAssistant) -> None:
    """While Home Assistant stops (writes are deferred), nothing is sent."""
    runtime = await async_get_runtime(hass)
    hass.set_state(CoreState.stopping)
    try:
        with pytest.raises(LoginHoldNotSavedError):
            await runtime.hold.async_begin(HOST)
    finally:
        hass.set_state(CoreState.running)


async def test_guard(hass: HomeAssistant) -> None:
    """The guard records, refuses every other login while held, and settles."""
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST)
    await guard.before_submit()
    # Any other address too: aliases of one ONT cannot be told apart.
    with pytest.raises(LoginHoldActiveError):
        await runtime.guard("ont.example").before_submit()
    await guard.settled()
    assert runtime.hold.current is None
    # Settling twice does nothing.
    await guard.settled()


RESTART = TEST_ENTRY.action("restart")
LEDS = TEST_ENTRY.action("status_leds")


async def test_restart_marks_its_hold_on_disk(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Before the restart form may leave, the hold names the entry that sent it."""
    assert RESTART is not None
    assert LEDS is not None
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, "entry1", (USERNAME, PASSWORD))
    await guard.before_submit()
    hold = _current(runtime)
    assert hold is not None
    # A switch writes nothing extra.
    await guard.before_write(LEDS)
    assert hass_storage[STORAGE_KEY]["data"]["hold"] == {
        "id": hold.hold_id,
        "host": HOST,
    }
    await guard.before_write(RESTART)
    assert _current(runtime) == Hold(hold.hold_id, HOST, "entry1")
    assert hass_storage[STORAGE_KEY]["data"]["hold"] == {
        "id": hold.hold_id,
        "host": HOST,
        "restart": "entry1",
    }
    # After a restart of Home Assistant the marked hold is loaded, with its
    # own repair issue.
    hass.data.pop(DATA_RUNTIME)
    restarted = await async_get_runtime(hass)
    assert restarted.hold.current == Hold(hold.hold_id, HOST, "entry1")
    issue = ir.async_get(hass).async_get_issue(DOMAIN, issue_id(hold.hold_id))
    assert issue is not None
    assert issue.translation_key == "login_paused_restart"
    assert issue.translation_placeholders == {"host": HOST}


async def test_restart_mark_not_saved_refuses_the_post(hass: HomeAssistant) -> None:
    assert RESTART is not None
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, "entry1", (USERNAME, PASSWORD))
    with pytest.raises(LoginHoldNotSavedError):
        # No login recorded: nothing to mark.
        await guard.before_write(RESTART)
    await guard.before_submit()
    with (
        patch(
            "homeassistant.helpers.storage.Store._async_write_data",
            side_effect=WriteError("disk full"),
        ),
        pytest.raises(LoginHoldNotSavedError),
    ):
        await guard.before_write(RESTART)
    # The more careful hold stays in memory.
    hold = _current(runtime)
    assert hold is not None
    assert hold.restart == "entry1"


@pytest.mark.parametrize(
    "record",
    [
        {"id": "0123456789abcdef", "host": HOST, "restart": None},
        {"id": "0123456789abcdef", "host": HOST, "restart": "bad id!"},
        {"id": "0123456789abcdef", "host": HOST, "restart": "e", "x": 1},
    ],
)
async def test_marked_hold_of_another_form_is_unreadable(
    hass: HomeAssistant, hass_storage: dict[str, Any], record: dict[str, Any]
) -> None:
    hass_storage[STORAGE_KEY] = {
        "version": 1,
        "minor_version": 1,
        "key": STORAGE_KEY,
        "data": {"hold": record, "rejected": [], "legacy_migrated": True},
    }
    runtime = await async_get_runtime(hass)
    hold = _current(runtime)
    assert hold is not None
    assert hold.host is None


async def test_hold_of_a_restart_being_verified_shows_no_issue(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory
) -> None:
    """It blocks logins; its issue shows when the pause ends, at the latest at its deadline."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    runtime.hold.current = Hold(hold.hold_id, HOST, "entry1")
    pause = runtime.begin_restart("entry1", hold.hold_id)
    issues = ir.async_get(hass)
    assert runtime.async_sync_issue()
    assert issues.async_get_issue(DOMAIN, issue_id(hold.hold_id)) is None
    # Another hold (not the restart's) shows as usual.
    runtime.end_restart(pause)
    assert runtime.async_sync_issue()
    assert issues.async_get_issue(DOMAIN, issue_id(hold.hold_id)) is not None
    runtime.begin_restart("entry1", hold.hold_id)
    assert runtime.async_sync_issue()
    assert issues.async_get_issue(DOMAIN, issue_id(hold.hold_id)) is None
    freezer.tick(RESTART_TIMEOUT + timedelta(seconds=1))
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert runtime.restart is None
    assert issues.async_get_issue(DOMAIN, issue_id(hold.hold_id)) is not None


def _entry(hass: HomeAssistant, **data: Any) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, data={**ENTRY_DATA, **data})
    entry.add_to_hass(hass)
    return entry


async def test_overdue_pause_ends_at_the_next_sync(
    hass: HomeAssistant, freezer: FrozenDateTimeFactory
) -> None:
    """A stall past the deadline: the next sync ends the pause and shows the issue."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    runtime.hold.current = Hold(hold.hold_id, HOST, "entry1")
    runtime.begin_restart("entry1", hold.hold_id)
    issues = ir.async_get(hass)
    assert runtime.async_sync_issue()
    assert issues.async_get_issue(DOMAIN, issue_id(hold.hold_id)) is None
    # The deadline passes while no timer runs.
    freezer.tick(RESTART_TIMEOUT + timedelta(seconds=1))
    assert runtime.restart is None
    assert runtime.async_sync_issue()
    assert issues.async_get_issue(DOMAIN, issue_id(hold.hold_id)) is not None
    # The late timer finds nothing left to end.
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert runtime.restart is None


async def test_confirming_the_restart_hold_ends_its_pause(hass: HomeAssistant) -> None:
    """The owner checked the ONT: the verification stops, logins may resume."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    runtime.hold.current = Hold(hold.hold_id, HOST, "entry1")
    runtime.begin_restart("entry1", hold.hold_id)
    # A confirmation of another hold changes nothing.
    assert not await runtime.async_acknowledge("0" * 16)
    assert _pause(runtime) is not None
    assert await runtime.async_acknowledge(hold.hold_id)
    assert _pause(runtime) is None
    assert not runtime.async_sync_issue()


async def test_rejection_in_a_restart_verification_keeps_the_hold(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """The restart's hold stays; the rejection is on disk for every later flow."""
    assert RESTART is not None
    entry = _entry(hass)
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, entry.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.before_write(RESTART)
    marked = _current(runtime)
    assert marked is not None
    await guard.rejected(settle=False)
    assert _current(runtime) == marked
    assert runtime.hold.is_rejected(entry.entry_id, entry.data)
    stored = hass_storage[STORAGE_KEY]["data"]
    assert stored["hold"]["restart"] == entry.entry_id
    assert [item["entry"] for item in stored["rejected"]] == [entry.entry_id]
    # Not written: the hold stays and so does the warning.
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        await guard.rejected(settle=False)
    assert _current(runtime) == marked


async def test_rejection_is_recorded_with_the_clear(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """A proven rejection: one write clears the hold and records the credentials."""
    entry = _entry(hass)
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, entry.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    assert runtime.hold.current is None
    assert runtime.hold.is_rejected(entry.entry_id, ENTRY_DATA)
    stored = hass_storage[STORAGE_KEY]["data"]
    assert stored["hold"] is None
    [item] = stored["rejected"]
    assert set(item) == {"entry", "salt", "digest"}
    assert item["entry"] == entry.entry_id
    # Never the credentials themselves.
    assert PASSWORD not in str(stored)
    assert USERNAME not in str(stored)
    hass.data.pop(DATA_RUNTIME)
    restarted = await async_get_runtime(hass)
    assert restarted.hold.is_rejected(entry.entry_id, ENTRY_DATA)
    await restarted.hold.async_forget_rejection(entry.entry_id)
    assert not restarted.hold.is_rejected(entry.entry_id, ENTRY_DATA)
    assert hass_storage[STORAGE_KEY]["data"]["rejected"] == []
    # Forgetting an entry without a rejection writes nothing.
    hass_storage.pop(STORAGE_KEY)
    await restarted.hold.async_forget_rejection(entry.entry_id)
    assert STORAGE_KEY not in hass_storage


async def test_rejection_applies_to_those_credentials_only(hass: HomeAssistant) -> None:
    entry = _entry(hass)
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, entry.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    assert runtime.hold.is_rejected(entry.entry_id, ENTRY_DATA)
    assert not runtime.hold.is_rejected(
        entry.entry_id, {**ENTRY_DATA, CONF_PASSWORD: "other"}
    )
    assert not runtime.hold.is_rejected(
        entry.entry_id, {**ENTRY_DATA, CONF_USERNAME: "other"}
    )
    assert not runtime.hold.is_rejected("another", ENTRY_DATA)
    # Forgetting other credentials keeps it; forgetting these removes it.
    await runtime.hold.async_forget_rejection(
        entry.entry_id, {**ENTRY_DATA, CONF_PASSWORD: "other"}
    )
    assert runtime.hold.is_rejected(entry.entry_id, ENTRY_DATA)
    await runtime.hold.async_forget_rejection(entry.entry_id, ENTRY_DATA)
    assert not runtime.hold.is_rejected(entry.entry_id, ENTRY_DATA)


async def test_rejections_of_old_credentials_are_dropped_at_load(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Credentials an entry no longer holds on disk, or a removed entry: dropped."""
    changed = _entry(hass)
    kept = _entry(hass)
    gone = _entry(hass)
    runtime = await async_get_runtime(hass)
    for entry in (changed, kept, gone):
        guard = runtime.guard(HOST, entry.entry_id, (USERNAME, PASSWORD))
        await guard.before_submit()
        await guard.rejected()
    assert len(hass_storage[STORAGE_KEY]["data"]["rejected"]) == 3
    hass.config_entries.async_update_entry(
        changed, data={**ENTRY_DATA, CONF_PASSWORD: "new-pass"}
    )
    await hass.config_entries.async_remove(gone.entry_id)
    # The next load (a restart: the entries as saved).
    hass.data.pop(DATA_RUNTIME)
    restarted = await async_get_runtime(hass)
    assert [item.entry_id for item in restarted.hold.rejected] == [kept.entry_id]
    assert [
        item["entry"] for item in hass_storage[STORAGE_KEY]["data"]["rejected"]
    ] == [kept.entry_id]
    assert not restarted.hold.is_rejected(changed.entry_id, changed.data)
    assert restarted.hold.is_rejected(kept.entry_id, kept.data)


async def test_earlier_form_of_a_rejection_applies_to_the_stored_credentials(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """A rejection recorded as an entry ID: the credentials the entry holds now."""
    entry = _entry(hass)
    hass_storage[STORAGE_KEY] = {
        "version": 1,
        "key": STORAGE_KEY,
        "data": {"hold": None, "rejected": [entry.entry_id, "removed0entry"]},
    }
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current is None
    assert runtime.hold.is_rejected(entry.entry_id, entry.data)
    [item] = hass_storage[STORAGE_KEY]["data"]["rejected"]
    assert item["entry"] == entry.entry_id


async def test_rejection_in_a_new_ont_flow_only_clears(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    """Credentials a flow for a new ONT tried belong to no entry: nothing to record."""
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, None, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    assert runtime.hold.current is None
    assert runtime.hold.rejected == frozenset()
    await guard.rejected()


async def test_rejection_not_written_keeps_the_hold(
    hass: HomeAssistant, caplog: pytest.LogCaptureFixture
) -> None:
    """If the rejection cannot be written, the hold stays (nothing is lost)."""
    entry = _entry(hass)
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, entry.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        await guard.rejected()
    assert runtime.hold.current is not None
    assert not runtime.hold.is_rejected(entry.entry_id, ENTRY_DATA)
    assert "could not be recorded" in caplog.text


async def test_forgetting_a_rejection_is_read_back(hass: HomeAssistant) -> None:
    entry = _entry(hass)
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, entry.entry_id, (USERNAME, PASSWORD))
    await guard.before_submit()
    await guard.rejected()
    with (
        patch(
            "homeassistant.helpers.storage.Store._async_write_data",
            side_effect=WriteError("disk full"),
        ),
        pytest.raises(LoginHoldNotClearedError),
    ):
        await runtime.hold.async_forget_rejection(entry.entry_id)
    assert runtime.hold.is_rejected(entry.entry_id, ENTRY_DATA)


async def test_settling_an_old_attempt_keeps_a_new_hold(hass: HomeAssistant) -> None:
    """A guard only clears the hold it created."""
    runtime = await async_get_runtime(hass)
    old = runtime.guard(HOST)
    await old.before_submit()
    assert runtime.hold.current is not None
    first = runtime.hold.current.hold_id
    assert await runtime.async_acknowledge(first)
    new = runtime.guard(HOST)
    await new.before_submit()
    await old.settled()
    assert runtime.hold.current is not None
    assert runtime.hold.current.hold_id != first


async def test_one_lock_for_every_ont(hass: HomeAssistant) -> None:
    """Every flow and entry shares one lock."""
    runtime = await async_get_runtime(hass)
    assert isinstance(runtime.lock, asyncio.Lock)
    assert (await async_get_runtime(hass)).lock is runtime.lock


async def test_acknowledge_clears_only_that_hold(
    hass: HomeAssistant, issue_registry: ir.IssueRegistry
) -> None:
    """A confirmation names its hold; another ID clears nothing."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    runtime.async_sync_issue()
    assert not await runtime.async_acknowledge("0123456789abcdef")
    assert runtime.hold.current == hold
    assert issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))

    assert await runtime.async_acknowledge(hold.hold_id)
    assert _current(runtime) is None
    assert not issue_registry.async_get_issue(DOMAIN, issue_id(hold.hold_id))


async def test_acknowledge_waits_for_the_lock(hass: HomeAssistant) -> None:
    """A confirmation never lands in the middle of an operation."""
    runtime = await async_get_runtime(hass)
    hold = await runtime.hold.async_begin(HOST)
    async with runtime.lock:
        task = hass.async_create_task(runtime.async_acknowledge(hold.hold_id))
        await asyncio.sleep(0)
        assert not task.done()
        assert runtime.hold.current == hold
    assert await task


async def test_each_hold_has_its_own_issue(
    hass: HomeAssistant, issue_registry: ir.IssueRegistry
) -> None:
    """Issue IDs never collide; the issue of an old hold disappears."""
    runtime = await async_get_runtime(hass)
    first = await runtime.hold.async_begin(HOST)
    runtime.async_sync_issue()
    await runtime.hold.async_clear(first.hold_id)
    second = await runtime.hold.async_begin("ont.example")
    runtime.async_sync_issue()
    assert first.hold_id != second.hold_id
    assert not issue_registry.async_get_issue(DOMAIN, issue_id(first.hold_id))
    issue = issue_registry.async_get_issue(DOMAIN, issue_id(second.hold_id))
    assert issue is not None
    assert issue.translation_placeholders == {"host": "ont.example"}


async def test_handoff(hass: HomeAssistant, ont_data: OntData) -> None:
    """A validated reading is taken once, and only while fresh."""
    runtime = await async_get_runtime(hass)
    enrollment = Enrollment(ont_data, LogoutOutcome.CONFIRMED, "verified")
    runtime.stash(HOST, enrollment)
    assert runtime.handoff_pending()
    assert runtime.take("other.example") is None
    assert runtime.take(HOST) is enrollment
    assert runtime.take(HOST) is None
    assert not runtime.handoff_pending()

    # Stamp the handoff just past its maximum age relative to the real clock (a fresh CI runner's
    # monotonic clock can be smaller than the age limit, so an absolute 0.0 is not "old" there).
    with patch(
        "custom_components.huawei_ont_monitor.runtime.time.monotonic",
        return_value=time.monotonic() - HANDOFF_MAX_AGE - 1,
    ):
        runtime.stash(HOST, enrollment)
    assert not runtime.handoff_pending()
    assert runtime.take(HOST) is None


@pytest.mark.parametrize(
    ("data", "mode", "expected"),
    [
        (ENTRY_DATA, TRANSPORT_HTTP, bool),
        (HTTPS_DATA, TRANSPORT_HTTPS, aiohttp.Fingerprint),
    ],
)
async def test_create_session(
    hass: HomeAssistant, data: dict[str, Any], mode: str, expected: type
) -> None:
    """Sessions use a fresh connection per request and the accepted transport."""
    assert transport_mode(data) == mode
    session = create_session(hass, data)
    try:
        connector = session.connector
        assert isinstance(connector, aiohttp.TCPConnector)
        assert connector.force_close
        assert connector.limit == 1
        assert isinstance(connector._ssl, expected)
        assert isinstance(session.cookie_jar, aiohttp.DummyCookieJar)
    finally:
        await session.close()


@pytest.mark.parametrize(
    "data",
    [
        {**ENTRY_DATA, CONF_ALLOW_HTTP: False},
        {**ENTRY_DATA, CONF_FINGERPRINT: "ab" * 32},
        {**HTTPS_DATA, CONF_FINGERPRINT: None},
        {**HTTPS_DATA, CONF_ALLOW_HTTP: True},
    ],
)
async def test_create_session_refuses_unaccepted_transport(
    hass: HomeAssistant, data: dict[str, Any]
) -> None:
    """Exactly one mode: acknowledged HTTP, or pinned HTTPS."""
    assert transport_mode(data) is None
    with pytest.raises(ValueError, match="pinned HTTPS"):
        create_session(hass, data)


def test_hold_type() -> None:
    """Holds compare by ID and host."""
    assert Hold("0" * 16, HOST) == Hold("0" * 16, HOST)


@pytest.mark.parametrize(
    ("product", "model", "expected"),
    [
        ("HN8010Ts", "hn8010ts_common5", True),
        (None, "hn8010ts_common5", False),
        ("HN8010Ts", None, False),
        ("HG8245H", "hn8010ts_common5", False),
        ("HN8010Ts", "unknown_entry", False),
        ("HN8010Ts", 3, False),
    ],
)
def test_enrolled_entry(product: object, model: object, expected: bool) -> None:
    """Only complete, coherent enrollment evidence names an entry."""
    entry = enrolled_entry({CONF_PRODUCT: product, CONF_MODEL: model})
    assert (entry is TEST_ENTRY) is expected
