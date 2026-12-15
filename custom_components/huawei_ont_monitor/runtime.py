"""State shared by the config flows and config entries of every ONT.

Two addresses (a host name and an IP address) may reach the same ONT, and
nothing tells them apart before a login. So the safety state is kept for the
whole integration, not per address:

* **one lock**: one operation at a time (a login, a read, a logout), shared
  by every flow and every entry;
* **one durable login hold**: a record written to disk, and read back,
  before credentials leave. It is cleared only when the attempt is known to
  have left nothing on the ONT (a rejection the ONT proved, or a confirmed
  logout). Otherwise (answer lost or not recognized, logout not confirmed,
  Home Assistant stopped mid-login, the record unreadable) no login is sent
  to any ONT until the owner checks the ONT and confirms the repair issue of
  that very record (its random ID). An unreadable record is replaced on disk
  by such a hold at once (and a quarantined copy of a corrupt record counts
  as one while no record exists), so it survives any number of restarts;
* **durable rejections**: when the ONT proves credentials of an entry wrong
  (sent by its coordinator, or by a re-authentication or reconfiguration of
  it), the entry and a salted digest of exactly those credentials are
  recorded in the same file, in the same write that clears the attempt's
  hold, so no crash can clear the hold and lose the rejection. A rejection
  applies while the entry holds those credentials: nothing has to be
  forgotten before new credentials are saved, so no crash in between can
  lose it. Rejections of credentials an entry no longer holds are dropped
  when the record is next loaded (the entries are then as saved on disk);
* **one handoff**: the reading a config flow validated (and what its logout
  achieved) is used by the entry setup that follows, which never logs in;
* **restarts**: the hold of a restart is marked on disk (with the entry
  that sent it) before the restart form may leave, and stays until the
  restart is verified on the device (see ``HuaweiOntClient.verify_restart``).
  Meanwhile one **restart pause**, owned by that entry, keeps every request
  away from every ONT (polls, actions, config flows and their certificate
  probe) except the owner's verification; it ends with the verification, at
  its deadline (also when Home Assistant was too busy to notice it in time)
  or when the owner confirms the restart's repair issue, also across an
  entry reload. Every ending takes one path: the owner's verification stops
  (its client sends nothing more for that restart), the repair issue shows
  unless the restart was verified, and the entities update. A restart of
  Home Assistant meanwhile ends the pause the same way: the marked hold is
  loaded and its repair issue shows at once.
"""

from __future__ import annotations

import asyncio
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import secrets
import time
from typing import Any, Protocol

import aiohttp
from yarl import URL

from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import (
    CONF_PASSWORD,
    CONF_URL,
    CONF_USERNAME,
    EVENT_HOMEASSISTANT_CLOSE,
)
from homeassistant.core import CALLBACK_TYPE, Event, HassJob, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.singleton import singleton
from homeassistant.helpers.storage import Store
from homeassistant.util.hass_dict import HassKey

from .const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_MODEL,
    CONF_PRODUCT,
    DOMAIN,
    HANDOFF_MAX_AGE,
    ISSUE_LOGIN_PAUSED,
    LEGACY_STORAGE_KEY,
    LEGACY_STORAGE_VERSION,
    LOGGER,
    RESTART_PAUSE,
    RESTART_TIMEOUT,
    STORAGE_KEY,
    STORAGE_VERSION,
)
from .huawei_ont import (
    ActionSpec,
    HuaweiOntClient,
    HuaweiOntLoginBlockedError,
    LogoutOutcome,
    ModelEntry,
    OntData,
    entry_for,
)

DATA_RUNTIME: HassKey[HuaweiOntRuntime] = HassKey(DOMAIN)
TRANSPORT_HTTP = "http_acknowledged"
TRANSPORT_HTTPS = "https_pinned"
_HOLD_ID_RE = re.compile(r"[0-9a-f]{16}")
_ENTRY_ID_RE = re.compile(r"[0-9A-Za-z]{1,64}")
_SALT_RE = re.compile(r"[0-9a-f]{32}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")


class LoginHoldActiveError(HuaweiOntLoginBlockedError):
    """An earlier login is not settled; no login is sent until the owner checks."""

    def __init__(self) -> None:
        """Initialize the error."""
        super().__init__(
            "An earlier login is not settled; logins are paused until the owner "
            "confirms the repair issue"
        )


class LoginHoldNotSavedError(HuaweiOntLoginBlockedError):
    """The pending login could not be recorded on disk; nothing was sent."""

    def __init__(self) -> None:
        """Initialize the error."""
        super().__init__("The login attempt could not be recorded; nothing was sent")


class LoginHoldNotClearedError(HomeAssistantError):
    """The hold could not be removed from disk; logins stay paused."""


def host_key(url: str) -> str:
    """Return the host of an ONT's URL (lower case)."""
    return (URL(url).host or "").lower()


def issue_id(hold_id: str) -> str:
    """Return the repair issue ID of the hold ``hold_id`` (unique per hold)."""
    return f"{ISSUE_LOGIN_PAUSED}_{hold_id}"


@dataclass(frozen=True, slots=True)
class Hold:
    """A login that is not settled."""

    hold_id: str
    """Random ID: the repair issue of this hold can only clear this hold."""

    host: str | None
    """Where the login went (``None`` if unknown: an unreadable record, or
    records about several addresses)."""

    restart: str | None = None
    """The entry that sent a restart under this login (marked before the
    restart form could leave); ``None`` for any other hold."""


class _Unreadable:
    """A record that exists but cannot be read."""


_UNREADABLE = _Unreadable()


def _new_hold(host: str | None) -> Hold:
    return Hold(secrets.token_hex(8), host)


def _digest(salt: str, username: str, password: str) -> str:
    """Return the salted digest of one pair of credentials."""
    material = json.dumps([username, password], ensure_ascii=True).encode("ascii")
    return hashlib.sha256(bytes.fromhex(salt) + material).hexdigest()


@dataclass(frozen=True, slots=True)
class Rejection:
    """Credentials of an entry that the ONT proved wrong (never stored in clear)."""

    entry_id: str
    salt: str
    digest: str

    @classmethod
    def of(cls, entry_id: str, username: str, password: str) -> Rejection:
        """Return the rejection of these credentials of ``entry_id``."""
        salt = secrets.token_hex(16)
        return cls(entry_id, salt, _digest(salt, username, password))

    def matches(self, entry_id: str, data: Mapping[str, Any]) -> bool:
        """Return whether this rejects the credentials ``data`` holds for ``entry_id``."""
        username, password = data.get(CONF_USERNAME), data.get(CONF_PASSWORD)
        return (
            entry_id == self.entry_id
            and isinstance(username, str)
            and isinstance(password, str)
            and secrets.compare_digest(
                _digest(self.salt, username, password), self.digest
            )
        )


@dataclass(frozen=True, slots=True)
class _Record:
    hold: Hold | None
    rejected: frozenset[Rejection]
    legacy_migrated: bool = False
    legacy_rejected: frozenset[str] = frozenset()
    """Entry IDs rejected in the earlier form (whatever their credentials)."""


class LoginHold:
    """The durable record: the (at most one) unsettled login, and rejections.

    A record that exists but cannot be read (corrupt, an unknown format, a
    newer version) is a hold of unknown origin, written back at once. The
    record of the earlier storage format (one entry per address, with a time
    limit) is migrated once: any entry it still has is a hold, whatever its
    time. The record then says so (``legacy_migrated``), so that a later
    restart never reads the earlier record again (nor a quarantined copy of
    it): a hold the owner has cleared stays cleared.
    """

    def __init__(self, hass: HomeAssistant) -> None:
        """Initialize the hold (call :meth:`async_load` before use)."""
        self._hass = hass
        self._store: Store[dict[str, Any]] = Store(
            hass, STORAGE_VERSION, STORAGE_KEY, private=True, atomic_writes=True
        )
        self._legacy: Store[dict[str, Any]] = Store(
            hass,
            LEGACY_STORAGE_VERSION,
            LEGACY_STORAGE_KEY,
            private=True,
            atomic_writes=True,
        )
        self.current: Hold | None = None
        self.rejected: frozenset[Rejection] = frozenset()
        self._legacy_migrated = False

    async def _async_read(self, store: Store[dict[str, Any]]) -> Any:
        """Return the stored data, ``None`` without a file, else ``_UNREADABLE``.

        Home Assistant moves a corrupt file aside (``<file>.corrupt.<time>``)
        and loads it as nothing: a file that existed and loads as nothing is
        unreadable, and so is a missing file next to such a quarantined copy.
        """

        def _state() -> tuple[bool, bool]:
            path = Path(store.path)
            return path.exists(), any(path.parent.glob(f"{path.name}.corrupt.*"))

        exists, quarantined = await self._hass.async_add_executor_job(_state)
        try:
            data = await store.async_load()
        except HomeAssistantError:
            return _UNREADABLE
        if data is None and (exists or quarantined):
            return _UNREADABLE
        return data

    async def async_load(self) -> None:
        """Load the record of an earlier run, migrating the earlier format.

        An unreadable record becomes a hold of unknown origin, written to disk
        at once so that it survives the next restart too. Rejections of
        credentials that no entry holds any more are dropped.
        """
        record = self._parse(await self._async_read(self._store))
        if record is None:
            self.current = _new_hold(None)
            if not await self._async_write(self.current, self.rejected):
                LOGGER.warning(
                    "The unreadable login record could not be replaced on disk; "
                    "logins stay paused"
                )
        else:
            self.current, self._legacy_migrated = record.hold, record.legacy_migrated
            self.rejected = self._current_rejections(
                record.rejected, record.legacy_rejected
            )
            if self.rejected != record.rejected or record.legacy_rejected:
                # Best effort: the dropped ones reject no current credentials.
                await self._async_write(self.current, self.rejected)
        await self._async_migrate()

    def _current_rejections(
        self, rejected: Iterable[Rejection], legacy: Iterable[str]
    ) -> frozenset[Rejection]:
        """Return the rejections of credentials an entry of this integration holds.

        The entries are as loaded from disk here (the record is loaded before
        any flow or coordinator of this run can change one). A rejection of
        the earlier form (an entry ID) applies to the credentials the entry
        holds now.
        """
        entries = {
            entry.entry_id: entry
            for entry in self._hass.config_entries.async_entries(DOMAIN)
        }
        kept = {
            rejection
            for rejection in rejected
            if (entry := entries.get(rejection.entry_id)) is not None
            and rejection.matches(entry.entry_id, entry.data)
        }
        for entry_id in legacy:
            entry = entries.get(entry_id)
            username = entry.data.get(CONF_USERNAME) if entry else None
            password = entry.data.get(CONF_PASSWORD) if entry else None
            if isinstance(username, str) and isinstance(password, str):
                kept.add(Rejection.of(entry_id, username, password))
        return frozenset(kept)

    @staticmethod
    def _parse(stored: Any) -> _Record | None:
        """Read a stored record; ``None`` if it is unreadable."""
        if stored is None:
            return _Record(None, frozenset())
        if not isinstance(stored, dict) or "hold" not in stored:
            return None
        record = stored["hold"]
        hold: Hold | None = None
        if record is not None:
            if not (
                isinstance(record, dict)
                and isinstance(hold_id := record.get("id"), str)
                and _HOLD_ID_RE.fullmatch(hold_id)
                and set(record) in ({"id", "host"}, {"id", "host", "restart"})
                and isinstance(host := record.get("host"), str | None)
            ):
                return None
            restart = record.get("restart")
            if "restart" in record and not (
                isinstance(restart, str) and _ENTRY_ID_RE.fullmatch(restart)
            ):
                return None
            hold = Hold(hold_id, host, restart)
        items = stored.get("rejected", [])
        migrated = stored.get("legacy_migrated", False)
        if not isinstance(items, list) or not isinstance(migrated, bool):
            return None
        rejected: set[Rejection] = set()
        legacy: set[str] = set()
        for item in items:
            if isinstance(item, str) and _ENTRY_ID_RE.fullmatch(item):
                legacy.add(item)
            elif (
                isinstance(item, dict)
                and set(item) == {"entry", "salt", "digest"}
                and isinstance(entry_id := item["entry"], str)
                and _ENTRY_ID_RE.fullmatch(entry_id)
                and isinstance(salt := item["salt"], str)
                and _SALT_RE.fullmatch(salt)
                and isinstance(digest := item["digest"], str)
                and _DIGEST_RE.fullmatch(digest)
            ):
                rejected.add(Rejection(entry_id, salt, digest))
            else:
                return None
        return _Record(hold, frozenset(rejected), migrated, frozenset(legacy))

    @staticmethod
    def _parse_legacy(stored: Any) -> Hold | None:
        """Read the earlier format ``{"holds": {host: until}}``: any entry is a hold."""
        if stored is None:
            return None
        holds = stored.get("holds") if isinstance(stored, dict) else None
        if isinstance(holds, dict) and not holds:
            return None
        if (
            isinstance(holds, dict)
            and len(holds) == 1
            and isinstance(host := next(iter(holds)), str)
        ):
            return _new_hold(host)
        return _new_hold(None)

    async def _async_migrate(self) -> None:
        """Turn a record of the earlier format into the hold, once, then remove it.

        Once the merged record (marked as migrated) is on disk, the earlier
        record is never read again: neither the file (removed) nor a
        quarantined copy of it, which Home Assistant keeps next to it.
        """
        if self._legacy_migrated:
            return
        stored = await self._async_read(self._legacy)
        legacy = self._parse_legacy(stored)
        merged = self.current
        if legacy is not None:
            current = self.current
            if current is None:
                merged = legacy
            elif current.host == legacy.host:
                merged = current
            else:
                merged = Hold(current.hold_id, None)
            # Paused in memory whatever happens; the old record is only
            # removed once the new one is on disk.
            self.current = merged
        self._legacy_migrated = True
        if not await self._async_write(merged, self.rejected):
            self._legacy_migrated = False
            return
        if stored is not None:
            await self._legacy.async_remove()

    async def _async_write(
        self, hold: Hold | None, rejected: frozenset[Rejection]
    ) -> bool:
        """Write the record and read it back; return whether it is on disk."""
        record: dict[str, str | None] | None = None
        if hold is not None:
            record = {"id": hold.hold_id, "host": hold.host}
            if hold.restart is not None:
                record["restart"] = hold.restart
        items = sorted(
            (
                {"entry": item.entry_id, "salt": item.salt, "digest": item.digest}
                for item in rejected
            ),
            key=lambda item: (item["entry"], item["salt"]),
        )
        await self._store.async_save(
            {
                "hold": record,
                "rejected": items,
                "legacy_migrated": self._legacy_migrated,
            }
        )
        # Store logs write errors instead of raising them: read the file back.
        return self._parse(await self._async_read(self._store)) == _Record(
            hold, rejected, self._legacy_migrated
        )

    def is_rejected(self, entry_id: str, data: Mapping[str, Any]) -> bool:
        """Return whether the ONT proved wrong the credentials ``data`` holds for ``entry_id``."""
        return any(rejection.matches(entry_id, data) for rejection in self.rejected)

    async def async_begin(self, host: str) -> Hold:
        """Record a login to ``host`` on disk, before it is sent.

        Raises :class:`LoginHoldActiveError` while another login is not
        settled, and :class:`LoginHoldNotSavedError` if the record is not on
        disk afterwards (Home Assistant stopping, a write error).
        """
        if self.current is not None:
            raise LoginHoldActiveError
        if self._hass.is_stopping:
            raise LoginHoldNotSavedError
        hold = _new_hold(host)
        self.current = hold
        if not await self._async_write(hold, self.rejected):
            self.current = None
            raise LoginHoldNotSavedError
        return hold

    async def async_mark_restart(self, hold_id: str, entry_id: str) -> None:
        """Mark the hold ``hold_id`` as the hold of a restart sent by ``entry_id``.

        Called before the restart form may leave. Raises
        :class:`LoginHoldNotSavedError` (nothing is then posted) unless the
        mark is read back from disk.
        """
        current = self.current
        if current is None or current.hold_id != hold_id or self._hass.is_stopping:
            raise LoginHoldNotSavedError
        marked = Hold(current.hold_id, current.host, entry_id)
        # In memory at once: a marked hold is the more careful one.
        self.current = marked
        if not await self._async_write(marked, self.rejected):
            raise LoginHoldNotSavedError

    async def async_record_rejection(
        self, entry_id: str, username: str, password: str
    ) -> None:
        """Record the rejection of these credentials of ``entry_id``; the hold stays.

        For a login covered by another attempt's hold (a restart's
        verification). Raises :class:`LoginHoldNotClearedError` if the write
        is not read back.
        """
        rejected = self.rejected | {Rejection.of(entry_id, username, password)}
        if not await self._async_write(self.current, rejected):
            raise LoginHoldNotClearedError(
                translation_domain=DOMAIN, translation_key="hold_not_cleared"
            )
        self.rejected = rejected

    async def async_clear(self, hold_id: str) -> bool:
        """Clear the hold ``hold_id``; return ``False`` if it is not the current one.

        The hold only ends once its removal is read back from disk; otherwise
        it stays and :class:`LoginHoldNotClearedError` is raised.
        """
        return await self._async_settle(hold_id, self.rejected)

    async def async_reject(
        self, hold_id: str, entry_id: str, username: str, password: str
    ) -> bool:
        """Record the rejection of these credentials of ``entry_id`` and clear ``hold_id``.

        One write. Earlier rejections stay: one of credentials the entry
        still holds on disk must survive a crash before its new credentials
        are saved. Raises :class:`LoginHoldNotClearedError` if the write is
        not read back (the hold then stays, and so does any rejection already
        on disk).
        """
        rejection = Rejection.of(entry_id, username, password)
        return await self._async_settle(hold_id, self.rejected | {rejection})

    async def _async_settle(self, hold_id: str, rejected: frozenset[Rejection]) -> bool:
        if self.current is None or self.current.hold_id != hold_id:
            return False
        if not await self._async_write(None, rejected):
            raise LoginHoldNotClearedError(
                translation_domain=DOMAIN, translation_key="hold_not_cleared"
            )
        self.current = None
        self.rejected = rejected
        return True

    async def async_forget_rejection(
        self, entry_id: str, data: Mapping[str, Any] | None = None
    ) -> None:
        """Remove rejections of ``entry_id`` (all, or of the credentials in ``data``).

        All of them when the entry is gone; only those of the credentials
        ``data`` holds when the ONT just accepted them.

        Raises :class:`LoginHoldNotClearedError` if the removal is not read
        back from disk.
        """
        rejected = frozenset(
            rejection
            for rejection in self.rejected
            if rejection.entry_id != entry_id
            or (data is not None and not rejection.matches(entry_id, data))
        )
        if rejected == self.rejected:
            return
        if not await self._async_write(self.current, rejected):
            raise LoginHoldNotClearedError(
                translation_domain=DOMAIN, translation_key="hold_not_cleared"
            )
        self.rejected = rejected


@dataclass(frozen=True, slots=True)
class Enrollment:
    """A reading a config flow validated, and what that login's logout achieved."""

    data: OntData
    logout: LogoutOutcome | None
    logout_token_shape: str | None


@dataclass(slots=True)
class _Handoff:
    enrollment: Enrollment
    created: float


@dataclass(frozen=True, slots=True)
class RestartPause:
    """The pause after a restart action, owned by the entry that sent it.

    Nothing but the owner's verification is sent to any ONT while it runs.
    """

    entry_id: str
    """The entry that sent the restart: the only one that verifies it."""

    hold_id: str | None
    """The (marked) hold of the restart, kept until it is verified."""

    until: float
    """``time.monotonic()`` at which the owner first checks the restart."""

    deadline: float
    """``time.monotonic()`` at which the pause ends at the latest."""


class _Guard:
    """The client's login guard, backed by the durable record.

    ``entry_id`` is the entry the credentials are sent for: by its
    coordinator (its stored credentials), or by a re-authentication or
    reconfiguration of it (stored or newly entered ones). A proven rejection
    of exactly those credentials is recorded for the entry, together with the
    clearing of the hold. A flow that adds a new ONT has no entry yet.
    """

    def __init__(
        self,
        hold: LoginHold,
        host: str,
        entry_id: str | None,
        credentials: tuple[str, str] | None,
    ) -> None:
        self._hold = hold
        self._host = host
        self._entry_id = entry_id
        self._credentials = credentials
        self._pending: Hold | None = None

    async def before_submit(self) -> None:
        self._pending = await self._hold.async_begin(self._host)

    async def before_write(self, action: ActionSpec) -> None:
        if not action.ends_session:
            return
        if self._pending is None or self._entry_id is None:
            raise LoginHoldNotSavedError
        await self._hold.async_mark_restart(self._pending.hold_id, self._entry_id)

    async def rejected(self, *, settle: bool = True) -> None:
        if not settle:
            # A restart's verification: its hold stays, the rejection counts.
            if self._entry_id is None or self._credentials is None:
                return
            try:
                await self._hold.async_record_rejection(
                    self._entry_id, *self._credentials
                )
            except LoginHoldNotClearedError:
                LOGGER.warning("The rejected login could not be recorded on disk")
            return
        if self._pending is None:
            return
        try:
            if self._entry_id is None or self._credentials is None:
                await self._hold.async_clear(self._pending.hold_id)
            else:
                await self._hold.async_reject(
                    self._pending.hold_id, self._entry_id, *self._credentials
                )
        except LoginHoldNotClearedError:
            # The hold stays (in memory and on disk): the owner confirms it.
            LOGGER.warning("The rejected login could not be recorded on disk")
        self._pending = None

    async def settled(self) -> None:
        if self._pending is None:
            return
        try:
            await self._hold.async_clear(self._pending.hold_id)
        except LoginHoldNotClearedError:
            # The hold stays (in memory and on disk): the owner confirms it.
            LOGGER.warning("The settled login could not be cleared from disk")
        self._pending = None


class RestartOwner(Protocol):
    """The loaded entry that sent the restart (its coordinator)."""

    def async_restart_finished(self, pause: RestartPause) -> None:
        """The pause ended: stop verifying it (sends nothing)."""


class HuaweiOntRuntime:
    """The lock, the login hold and the validated reading, for every ONT."""

    def __init__(self, hass: HomeAssistant, hold: LoginHold) -> None:
        """Initialize the runtime."""
        self._hass = hass
        self.hold = hold
        self.lock = asyncio.Lock()
        self._handoffs: dict[str, _Handoff] = {}
        self._issue: str | None = None
        self._synced_hold: str | None = None
        self._restart: RestartPause | None = None
        self._restart_unsub: CALLBACK_TYPE | None = None

    @property
    def restart(self) -> RestartPause | None:
        """Return the running restart pause, if any (none after its deadline).

        Only a view: an overdue pause is ended (see :meth:`end_restart`) by
        its timer or by the next :meth:`async_sync_issue`.
        """
        pause = self._restart
        if pause is not None and time.monotonic() >= pause.deadline:
            return None
        return pause

    @callback
    def begin_restart(self, entry_id: str, hold_id: str | None) -> RestartPause:
        """Pause everything: ``entry_id`` just restarted its ONT and verifies it."""
        now = time.monotonic()
        pause = RestartPause(
            entry_id,
            hold_id,
            now + RESTART_PAUSE.total_seconds(),
            now + RESTART_TIMEOUT.total_seconds(),
        )
        self.end_restart(self._restart)
        self._restart = pause
        self.async_update_entities()

        @callback
        def _expired(_now: datetime) -> None:
            # This pause's own deadline timer: it ends this pause (asyncio may
            # run a timer a clock tick early, so no comparison here).
            self._restart_unsub = None
            if self._restart is pause:
                self._async_overdue(pause)

        self._restart_unsub = async_call_later(
            self._hass,
            RESTART_TIMEOUT,
            HassJob(_expired, cancel_on_shutdown=True),
        )
        return pause

    @callback
    def end_restart(self, pause: RestartPause | None) -> None:
        """End ``pause`` (only that one; a newer restart keeps its own).

        The one path every ending takes (the owner's verification, the
        deadline, the owner's confirmation): the owner's verification stops,
        the repair issue follows the hold, the entities update.
        """
        if pause is None or self._restart is not pause:
            return
        self._restart = None
        if self._restart_unsub is not None:
            self._restart_unsub()
            self._restart_unsub = None
        entry = self._hass.config_entries.async_get_entry(pause.entry_id)
        if entry is not None and entry.state is ConfigEntryState.LOADED:
            owner: RestartOwner | None = getattr(entry, "runtime_data", None)
            finished = getattr(owner, "async_restart_finished", None)
            if callable(finished):
                finished(pause)
        self.async_sync_issue()
        self.async_update_entities()

    @callback
    def _async_expire(self) -> None:
        """End the pause if its deadline passed (its timer may not have run yet)."""
        pause = self._restart
        if pause is not None and time.monotonic() >= pause.deadline:
            self._async_overdue(pause)

    @callback
    def _async_overdue(self, pause: RestartPause) -> None:
        """End ``pause`` at its deadline: the owner did not conclude in time."""
        LOGGER.warning(
            "The restart of an ONT was not verified in time; logins stay paused "
            "until the repair issue is confirmed"
        )
        self.end_restart(pause)

    @callback
    def async_update_entities(self) -> None:
        """Let every loaded entry's entities show what the pause or hold allows now."""
        for entry in self._hass.config_entries.async_loaded_entries(DOMAIN):
            update = getattr(
                getattr(entry, "runtime_data", None), "async_update_listeners", None
            )
            if callable(update):
                update()

    def guard(
        self,
        host: str,
        entry_id: str | None = None,
        credentials: tuple[str, str] | None = None,
    ) -> _Guard:
        """Return a login guard for logins to ``host`` with ``credentials`` of ``entry_id``."""
        return _Guard(self.hold, host, entry_id, credentials)

    def stash(self, host: str, enrollment: Enrollment) -> None:
        """Keep a reading a config flow validated, for the setup that follows."""
        self._handoffs[host] = _Handoff(enrollment, time.monotonic())

    def _drop_stale(self) -> None:
        now = time.monotonic()
        for host, handoff in list(self._handoffs.items()):
            if now - handoff.created > HANDOFF_MAX_AGE:
                del self._handoffs[host]

    def handoff_pending(self) -> bool:
        """Return whether a flow just validated an ONT and its setup is pending."""
        self._drop_stale()
        return bool(self._handoffs)

    def take(self, host: str) -> Enrollment | None:
        """Return (once) a fresh reading a config flow validated for ``host``."""
        self._drop_stale()
        handoff = self._handoffs.pop(host, None)
        return handoff.enrollment if handoff else None

    @callback
    def async_sync_issue(self) -> bool:
        """Show the repair issue of the current hold (only); return if one is active.

        The hold of a restart that is being verified blocks logins too, but
        its issue only shows once the verification ended without proof. An
        overdue restart pause is ended here first.
        """
        self._async_expire()
        hold = self.hold.current
        if (hold.hold_id if hold else None) != self._synced_hold:
            # Entities whose availability follows the hold (the restart
            # button) show the change at once, also between failed polls.
            self._synced_hold = hold.hold_id if hold else None
            self.async_update_entities()
        pause = self.restart
        verifying = (
            hold is not None and pause is not None and pause.hold_id == hold.hold_id
        )
        wanted = issue_id(hold.hold_id) if hold and not verifying else None
        if self._issue is not None and self._issue != wanted:
            ir.async_delete_issue(self._hass, DOMAIN, self._issue)
        self._issue = wanted
        if hold is None:
            return False
        if verifying:
            return True
        if hold.restart is not None:
            key = f"{ISSUE_LOGIN_PAUSED}_restart"
        elif hold.host:
            key = ISSUE_LOGIN_PAUSED
        else:
            key = f"{ISSUE_LOGIN_PAUSED}_unreadable"
        ir.async_create_issue(
            self._hass,
            DOMAIN,
            issue_id(hold.hold_id),
            is_fixable=True,
            is_persistent=False,
            severity=ir.IssueSeverity.ERROR,
            translation_key=key,
            translation_placeholders={"host": hold.host or "?"}
            if key != f"{ISSUE_LOGIN_PAUSED}_unreadable"
            else None,
            data={"hold_id": hold.hold_id},
        )
        return True

    async def async_acknowledge(self, hold_id: str) -> bool:
        """Clear the hold ``hold_id`` on the owner's confirmation.

        Runs under the lock, and only clears that very hold: a confirmation
        of an older or another hold changes nothing. Raises
        :class:`LoginHoldNotClearedError` if the removal is not on disk (the
        hold stays). Logins resume at the next update; nothing is sent from
        here.
        """
        async with self.lock:
            cleared = False
            try:
                cleared = await self.hold.async_clear(hold_id)
            finally:
                pause = self._restart
                if cleared and pause is not None and pause.hold_id == hold_id:
                    # The owner checked that restart: its verification ends.
                    self.end_restart(pause)
                self.async_sync_issue()
                self.async_update_entities()
            return cleared


@singleton(DATA_RUNTIME, async_=True)
async def async_get_runtime(hass: HomeAssistant) -> HuaweiOntRuntime:
    """Return the runtime, loading the stored login hold the first time."""
    hold = LoginHold(hass)
    await hold.async_load()
    runtime = HuaweiOntRuntime(hass, hold)
    runtime.async_sync_issue()
    return runtime


def transport_mode(data: Mapping[str, Any]) -> str | None:
    """Return how the entry reaches the ONT, or ``None`` if not accepted.

    Exactly one of: plain HTTP the owner accepted, or HTTPS pinned to a
    certificate fingerprint the owner confirmed.
    """
    scheme = URL(data[CONF_URL]).scheme
    allow_http = bool(data.get(CONF_ALLOW_HTTP))
    fingerprint = data.get(CONF_FINGERPRINT)
    if scheme == "http" and allow_http and not fingerprint:
        return TRANSPORT_HTTP
    if scheme == "https" and fingerprint and not allow_http:
        return TRANSPORT_HTTPS
    return None


def create_session(
    hass: HomeAssistant, data: Mapping[str, Any]
) -> aiohttp.ClientSession:
    """Create a dedicated web session for one ONT; the caller closes it.

    Every request uses a fresh connection (``force_close``), one at a time,
    so the login travels on a connection nothing else used. HTTPS is pinned
    to the owner-confirmed certificate fingerprint. The cookie jar stores
    nothing: the client sends the ONT's cookie itself. Raises ``ValueError``
    for a transport the owner did not accept.
    """
    mode = transport_mode(data)
    if mode is None:
        raise ValueError("Neither accepted plain HTTP nor pinned HTTPS")
    ssl: aiohttp.Fingerprint | bool = False
    if mode == TRANSPORT_HTTPS:
        ssl = aiohttp.Fingerprint(bytes.fromhex(data[CONF_FINGERPRINT]))
    connector = aiohttp.TCPConnector(ssl=ssl, force_close=True, limit=1)
    return aiohttp.ClientSession(
        connector=connector, cookie_jar=aiohttp.DummyCookieJar()
    )


@callback
def async_close_on_stop(
    hass: HomeAssistant, session: aiohttp.ClientSession
) -> CALLBACK_TYPE:
    """Close ``session`` when Home Assistant closes; return the unsubscriber."""

    async def _close(_event: Event) -> None:
        await session.close()

    return hass.bus.async_listen_once(EVENT_HOMEASSISTANT_CLOSE, _close)


def enrolled_entry(data: Mapping[str, Any]) -> ModelEntry | None:
    """Return the registry entry recorded at enrollment, if complete and coherent.

    Both the product and the registry key must be recorded, the key must be
    a verified entry, and that entry must be for the recorded product.
    """
    product = data.get(CONF_PRODUCT)
    entry = (
        entry_for(data.get(CONF_MODEL))
        if isinstance(data.get(CONF_MODEL), str)
        else None
    )
    if entry is None or not isinstance(product, str) or entry.product != product:
        return None
    return entry


def create_client(
    runtime: HuaweiOntRuntime,
    data: Mapping[str, Any],
    session: aiohttp.ClientSession,
    *,
    expected_product: str | None,
    expected_model: str | None,
    entry_id: str | None = None,
    first_enrollment: bool = False,
) -> HuaweiOntClient:
    """Create a client guarded by the durable record.

    The login page must show ``expected_product`` (and resolve to the
    registry entry ``expected_model``), when given, before any credential is
    sent. ``entry_id`` names the entry the credentials in ``data`` are sent
    for (a proven rejection of exactly them is then recorded for it).
    ``first_enrollment`` refuses a login page away from the captured
    first-run baseline (earlier failed logins, another lockout threshold).
    Only an HTTPS address pinned to the owner-confirmed certificate counts as
    a pinned endpoint (the verification login after a restart).
    """
    username, password = data[CONF_USERNAME], data[CONF_PASSWORD]
    return HuaweiOntClient(
        data[CONF_URL],
        username,
        password,
        session=session,
        login_guard=runtime.guard(
            host_key(data[CONF_URL]), entry_id, (username, password)
        ),
        expected_product=expected_product,
        expected_model=expected_model,
        first_enrollment=first_enrollment,
        endpoint_pinned=transport_mode(data) == TRANSPORT_HTTPS,
    )
