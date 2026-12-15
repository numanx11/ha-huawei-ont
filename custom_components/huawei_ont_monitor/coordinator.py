"""Data update coordinator for the Huawei ONT integration."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
import dataclasses
from datetime import datetime
import time
from types import MappingProxyType
from typing import Any, override

from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME
from homeassistant.core import CALLBACK_TYPE, HassJob, HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers import device_registry as dr, issue_registry as ir
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.update_coordinator import (
    DataUpdateCoordinator,
    UpdateFailed,
    UpdateFailedUnreachable,
)

from .const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_HALTED,
    CONF_MODEL,
    CONF_PRODUCT,
    DOMAIN,
    HALT_CREDENTIALS_REJECTED,
    HALT_REASONS,
    LINK_SINCE_TOLERANCE,
    LOCKOUT_MARGIN,
    LOGGER,
    MANUFACTURER,
    RESTART_RETRY,
    SCAN_INTERVAL,
)
from .huawei_ont import (
    ActionOutcome,
    ActionResult,
    DeviceInfo,
    HuaweiOntAccountLockedError,
    HuaweiOntActionUnavailableError,
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntClient,
    HuaweiOntConnectionError,
    HuaweiOntCredentialFormatError,
    HuaweiOntError,
    HuaweiOntIdentityMismatchError,
    HuaweiOntLastAttemptError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntLoginPageChangedError,
    HuaweiOntParseError,
    HuaweiOntRestartPendingError,
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    HuaweiOntWrongDeviceError,
    LogoutOutcome,
    ModelEntry,
    OntData,
    RestartCheck,
    RestartOutcome,
)
from .huawei_ont.safe import known_model
from .runtime import (
    Enrollment,
    HuaweiOntRuntime,
    LoginHoldActiveError,
    LoginHoldNotSavedError,
    RestartPause,
)

type HuaweiOntConfigEntry = ConfigEntry[HuaweiOntCoordinator]


def device_name(device: DeviceInfo | None) -> str:
    """Return the name for an ONT: the vendor and its model, if a known one.

    Only models from a fixed list are used, so text from the device never
    ends up in titles, entity IDs or the log lines that mention them.
    """
    model = known_model(device.model) if device else None
    if model is None or model == "other":
        return f"{MANUFACTURER} ONT"
    return f"{MANUFACTURER} {model}"


def entry_revision(data: Mapping[str, Any]) -> tuple[Any, ...]:
    """Return what decides where, how and with which credentials a client logs in."""
    return tuple(
        data.get(key)
        for key in (
            CONF_URL,
            CONF_USERNAME,
            CONF_PASSWORD,
            CONF_ALLOW_HTTP,
            CONF_FINGERPRINT,
            CONF_PRODUCT,
            CONF_MODEL,
        )
    )


def halt_issue_id(entry_id: str) -> str:
    """Return the ID of the repair issue of a halted entry."""
    return f"halted_{entry_id}"


@callback
def async_create_halt_issue(
    hass: HomeAssistant, entry: ConfigEntry, reason: str
) -> None:
    """Explain why the entry stopped (it stays stopped until reconfigured)."""
    ir.async_create_issue(
        hass,
        DOMAIN,
        halt_issue_id(entry.entry_id),
        is_fixable=False,
        severity=ir.IssueSeverity.ERROR,
        translation_key=reason if reason in HALT_REASONS else "halted",
        translation_placeholders={"name": entry.title},
    )


@callback
def async_delete_halt_issue(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Remove the entry's halt issue, if any."""
    ir.async_delete_issue(hass, DOMAIN, halt_issue_id(entry.entry_id))


class HuaweiOntCoordinator(DataUpdateCoordinator[OntData]):
    """Poll the ONT: log in, read the status pages, log out.

    Every poll holds the integration-wide lock shared with the config flows,
    and checks again under it that the entry is not halted, that its
    credentials were not proven wrong, that it is the revision this client
    was created for, and that no login hold is set; only then does the client
    log in. The reading must come from the configured ONT (same serial
    number) before anything is published. Terminal conditions are stored in
    the entry.

    Write actions (:meth:`async_perform`) take the same path under the same
    lock: one login, the action, the logout. After the restart action the
    integration-wide restart pause starts, owned by this entry: only this
    coordinator then checks the restart on the device
    (``HuaweiOntClient.verify_restart``), one step at a time when the library
    says (every :data:`RESTART_RETRY` otherwise), until it is concluded or
    the pause ends some other way (:meth:`async_restart_finished`). Only a
    verified restart lets logins resume by themselves.
    """

    config_entry: HuaweiOntConfigEntry

    def __init__(
        self,
        hass: HomeAssistant,
        entry: HuaweiOntConfigEntry,
        client: HuaweiOntClient,
        runtime: HuaweiOntRuntime,
        model: ModelEntry,
    ) -> None:
        """Initialize the coordinator."""
        super().__init__(
            hass,
            LOGGER,
            config_entry=entry,
            # A fixed name: the entry title may come from the device.
            name=DOMAIN,
            update_interval=SCAN_INTERVAL,
        )
        self.client = client
        self.model = model
        """The registry entry recorded at enrollment (its pages and actions)."""
        self._runtime = runtime
        self._revision = entry_revision(entry.data)
        self._registered_device: tuple[str | None, ...] | None = None
        self.enrollment_logout: LogoutOutcome | None = None
        self.enrollment_logout_token_shape: str | None = None
        self.last_action: tuple[str, ActionOutcome] | None = None
        """The last write action and what it achieved (for diagnostics)."""
        self.last_restart_check: RestartCheck | None = None
        """What the verification of this entry's last restart established."""
        self._verify_unsub: CALLBACK_TYPE | None = None
        self._link_since_raw: datetime | None = None
        self._link_since: datetime | None = None

    @property
    def device_id(self) -> str:
        """Return the identifier of the ONT in the device registry.

        The serial number (the config entry's unique ID) when the ONT reports
        one, otherwise the config entry ID.
        """
        return self.config_entry.unique_id or self.config_entry.entry_id

    @property
    def halted(self) -> str | None:
        """Return why polling stopped for good (until reconfigured), if it did.

        A rejection recorded with the login hold counts even if the entry's
        own record of it was not saved yet.
        """
        entry = self.config_entry
        halted: str | None = entry.data.get(CONF_HALTED)
        if halted is None and self._runtime.hold.is_rejected(
            entry.entry_id, entry.data
        ):
            return HALT_CREDENTIALS_REJECTED
        return halted

    def login_hold_active(self) -> bool:
        """Return whether logins are paused until the owner checks the ONT."""
        return self._runtime.hold.current is not None

    @callback
    def async_start(self, enrollment: Enrollment | None) -> None:
        """Show the reading a config flow validated, or wait for the first poll.

        Nothing is sent from here: setting up an entry never logs in.
        """
        reading = enrollment.data if enrollment else None
        if enrollment is not None:
            self.enrollment_logout = enrollment.logout
            self.enrollment_logout_token_shape = enrollment.logout_token_shape
        if reading is not None:
            self.data = self._stable_link_since(reading)
            self.last_update_success = True
        else:
            self.last_update_success = False
            self.last_exception = UpdateFailed(
                translation_domain=DOMAIN, translation_key="waiting_for_first_update"
            )
        self._async_update_device(reading.device if reading else None)
        if (pause := self._runtime.restart) is not None:
            # Set up while an ONT restarts: nothing is sent until the pause
            # ends. Only the entry that sent the restart verifies it (its
            # client after a reload no longer holds the restart's session,
            # so that verification ends without proof).
            self._async_unavailable("restarting")
            if self.owns_restart:
                self._schedule_verify(pause.until - time.monotonic())

    def _check_runnable(self) -> None:
        """Raise unless this client may log in for the entry as it is now."""
        if self.halted == HALT_CREDENTIALS_REJECTED:
            raise ConfigEntryAuthFailed(
                translation_domain=DOMAIN, translation_key=HALT_CREDENTIALS_REJECTED
            )
        if self.halted is not None:
            raise UpdateFailed(translation_domain=DOMAIN, translation_key="halted")
        entry = self.config_entry
        if (
            entry_revision(entry.data) != self._revision
            or entry.state is not ConfigEntryState.LOADED
            or getattr(entry, "runtime_data", None) is not self
        ):
            # A flow changed (or reloads) the entry; the reload creates a new
            # client. This one sends nothing any more.
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="entry_changed"
            )

    @property
    def restart_pending(self) -> bool:
        """Return whether polling pauses because an ONT is restarting."""
        return self._runtime.restart is not None

    @property
    def owns_restart(self) -> bool:
        """Return whether the running restart pause is this entry's restart."""
        pause = self._runtime.restart
        return pause is not None and pause.entry_id == self.config_entry.entry_id

    @property
    def actions_allowed(self) -> bool:
        """Return whether write actions may be offered for this entry.

        Only for an ONT identified by its serial number: nothing is posted
        unless the logged-in ONT reports it.
        """
        return self.config_entry.unique_id is not None

    def _check_not_restarting(self) -> None:
        if self.restart_pending:
            raise UpdateFailed(translation_domain=DOMAIN, translation_key="restarting")

    @override
    async def _async_update_data(self) -> OntData:
        """Fetch one complete reading from the ONT."""
        self._check_not_restarting()
        self._check_runnable()
        async with self._runtime.lock:
            # Again under the lock: a flow that held it may have changed the
            # entry, or a rejection may have been recorded, meanwhile.
            self._check_runnable()
            self._check_not_restarting()
            if self._runtime.async_sync_issue():
                raise UpdateFailed(
                    translation_domain=DOMAIN, translation_key="login_paused"
                )
            try:
                data = await self._async_call(self.client.fetch_data)
            finally:
                # A login left unsettled (lost answer, unconfirmed logout...)
                # shows its repair issue at once.
                self._runtime.async_sync_issue()
            self._verify_identity(data)
        self._async_update_device(data.device)
        return self._stable_link_since(data)

    def _stable_link_since(self, data: OntData) -> OntData:
        """Keep "PON link up since" unless the PON re-registered (see the constant).

        Each poll's value is compared with the last valid poll's own value,
        so the small drift between the clocks never adds up to a change. A
        poll without the value (unreadable, or outside ``O5``) shows it
        unknown but keeps that baseline.
        """
        raw, previous = data.pon_link_since, self._link_since_raw
        if raw is None:
            return data
        self._link_since_raw = raw
        if (
            previous is not None
            and self._link_since is not None
            and abs(raw - previous) <= LINK_SINCE_TOLERANCE
        ):
            return dataclasses.replace(data, pon_link_since=self._link_since)
        self._link_since = raw
        return data

    async def async_perform(self, key: str, value: bool | None = None) -> ActionResult:
        """Run the declared write action ``key`` on the ONT (one login).

        Raises :class:`HomeAssistantError` (translated) when nothing could be
        done, when the ONT did not apply the change, or when its effect could
        not be confirmed (logins then pause until the owner checks the ONT).
        What a write did is recorded even if the caller is cancelled once it
        may have been sent.
        """
        try:
            result = await self._async_perform(key, value)
        except ConfigEntryAuthFailed as err:
            # The ONT proved the credentials wrong (or they cannot be sent):
            # recorded; re-authentication starts now.
            self.config_entry.async_start_reauth(self.hass)
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key=err.translation_key or "invalid_auth",
            ) from err
        except UpdateFailed as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key=err.translation_key or "unknown_error",
                translation_placeholders=err.translation_placeholders,
            ) from err
        if result.outcome is ActionOutcome.NOT_APPLIED:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="action_not_applied"
            )
        if result.outcome is ActionOutcome.UNCONFIRMED:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="action_unconfirmed"
            )
        return result

    async def _async_perform(self, key: str, value: bool | None) -> ActionResult:
        if not self.actions_allowed:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="action_unavailable"
            )
        self._check_not_restarting()
        self._check_runnable()
        async with self._runtime.lock:
            self._check_runnable()
            self._check_not_restarting()
            if self._runtime.async_sync_issue():
                raise UpdateFailed(
                    translation_domain=DOMAIN, translation_key="login_paused"
                )
            try:
                result = await self._async_call(
                    lambda: self.client.perform(
                        key, value, expected_serial=self.config_entry.unique_id or ""
                    )
                )
            except BaseException:
                # The caller went away, or the call failed after the write
                # may have left: what the write did counts.
                self._async_written(key, None)
                raise
            else:
                self._async_written(key, result)
                return result
            finally:
                # Before the issue is shown: the hold of a restart that is
                # being verified shows none yet.
                self._runtime.async_sync_issue()

    @callback
    def _async_written(self, key: str, result: ActionResult | None) -> None:
        """Record what a write did (``None``: its call was cancelled or failed).

        The client resets its write state as the action's login starts,
        before it can be cancelled, and refuses any login while a restart
        awaits verification: a pending restart, write or result is this
        call's. A restart whose form may have left starts the pause and its
        verification (also when the caller went away meanwhile, however
        often). A switch shows what the call established (also when it was
        cancelled during the logout), or unknown when its new state is not
        established.
        """
        if self.client.restart_pending:
            self.last_action = (key, ActionOutcome.RESTARTING)
            self._async_restarting()
            return
        if result is None:
            result = self.client.last_result
            if result is None or result.key != key:
                if not self.client.action_pending:
                    return
                result = ActionResult(key=key, outcome=ActionOutcome.UNCONFIRMED)
        self.last_action = (key, result.outcome)
        action = self.model.action(key)
        if action is None or action.platform != "switch":
            return
        if result.outcome is ActionOutcome.UNCONFIRMED:
            self._async_show_setting(key, None)
        elif result.state is not None:
            self._async_show_setting(key, result.state)

    @callback
    def _async_show_setting(self, key: str, state: bool | None) -> None:
        """Show a switch's state, if the reading it joins is current."""
        if self.data is None or not self.last_update_success:
            return
        settings = {**self.data.settings, key: state}
        self.async_set_updated_data(
            dataclasses.replace(self.data, settings=MappingProxyType(settings))
        )

    @callback
    def _async_restarting(self) -> None:
        """Start the restart pause, owned by this entry, and its verification.

        The first step runs at once: the library sends nothing before its own
        probe delay and says when to come back.
        """
        hold = self._runtime.hold.current
        pause = self._runtime.begin_restart(
            self.config_entry.entry_id, hold.hold_id if hold else None
        )
        LOGGER.info(
            "The ONT is restarting; it is checked in about %d seconds",
            pause.until - time.monotonic(),
        )
        self._async_unavailable("restarting")
        self._schedule_verify(0)

    @callback
    def _async_unavailable(self, key: str) -> None:
        """Show the entities unavailable for the reason ``key`` (not an error)."""
        self.last_exception = UpdateFailed(
            translation_domain=DOMAIN, translation_key=key
        )
        self.last_update_success = False
        self.async_update_listeners()

    @callback
    def _schedule_verify(self, delay: float) -> None:
        self._cancel_verify()
        self._verify_unsub = async_call_later(
            self.hass,
            max(delay, 0.0),
            HassJob(self._async_verify_restart, cancel_on_shutdown=True),
        )

    async def _async_verify_restart(self, _now: datetime) -> None:
        """Take one step of the restart's verification (the owner only)."""
        self._verify_unsub = None
        pause = self._runtime.restart
        if pause is None or pause.entry_id != self.config_entry.entry_id:
            return
        check: RestartCheck | None = None
        try:
            async with self._runtime.lock:
                self._check_runnable()
                check = await self._async_call(self.client.verify_restart)
        except ConfigEntryAuthFailed:
            self.config_entry.async_start_reauth(self.hass)
        except UpdateFailed as err:
            LOGGER.debug("The restart could not be verified: %s", err)
        if check is not None and check.outcome is RestartOutcome.WAITING:
            if self._runtime.restart is pause:
                retry = check.retry_after
                self._schedule_verify(
                    RESTART_RETRY.total_seconds() if retry is None else retry
                )
            return
        # Final (also if the pause lapsed meanwhile: what the client
        # established is still recorded, and the pause still ends here).
        self._async_end_restart(
            pause, check or RestartCheck(outcome=RestartOutcome.UNVERIFIED)
        )

    @callback
    def async_restart_finished(self, pause: RestartPause) -> None:
        """The restart pause ended (any way): the verification stops at once.

        Called by the runtime on every ending. If the client was still
        verifying (the pause's deadline passed first, or the owner confirmed
        the repair issue), it gives the restart up without sending anything,
        and what it had seen is recorded as unverified.
        """
        self._cancel_verify()
        check = self.client.abandon_restart()
        if check is not None:
            self._async_record_restart(check)

    @callback
    def _async_end_restart(self, pause: RestartPause, check: RestartCheck) -> None:
        """Conclude the restart: the pause ends, the hold stays unless verified."""
        self.client.abandon_restart()
        self._runtime.end_restart(pause)
        # Also when the pause had already ended: the check may have settled
        # the hold since.
        self._runtime.async_sync_issue()
        self._async_record_restart(check)

    @callback
    def _async_record_restart(self, check: RestartCheck) -> None:
        """Record what the restart's verification established, and show it."""
        self.last_restart_check = check
        outcome = {
            RestartOutcome.CONFIRMED: ActionOutcome.CONFIRMED,
            RestartOutcome.NOT_RESTARTED: ActionOutcome.NOT_APPLIED,
        }.get(check.outcome, ActionOutcome.UNCONFIRMED)
        if self.last_action == ("restart", ActionOutcome.RESTARTING):
            self.last_action = ("restart", outcome)
        if check.outcome is RestartOutcome.CONFIRMED:
            LOGGER.info("The ONT restarted")
        else:
            LOGGER.warning(
                "The restart of the ONT was not verified (%s)", check.outcome
            )
        if self.login_hold_active():
            LOGGER.warning(
                "Logins stay paused after the restart until the repair issue is "
                "confirmed"
            )
        data = check.data
        if data is None:
            if self.login_hold_active():
                self._async_unavailable("login_paused")
            return
        try:
            # The library checked the serial number already; the entry
            # records a mismatch the same way as a poll.
            self._verify_identity(data)
        except UpdateFailed as err:
            self.last_exception = err
            self.last_update_success = False
            self.async_update_listeners()
            return
        self._async_update_device(data.device)
        self.async_set_updated_data(self._stable_link_since(data))

    def _cancel_verify(self) -> None:
        if self._verify_unsub is not None:
            self._verify_unsub()
            self._verify_unsub = None

    @override
    async def async_shutdown(self) -> None:
        """Cancel a pending verification step, then shut down."""
        self._cancel_verify()
        await super().async_shutdown()

    def _store_halt(self, reason: str) -> None:
        entry = self.config_entry
        self.hass.config_entries.async_update_entry(
            entry, data={**entry.data, CONF_HALTED: reason}
        )

    def _halt(self, reason: str) -> UpdateFailed:
        """Stop logging in to this entry's ONT until the entry is reconfigured."""
        self._store_halt(reason)
        async_create_halt_issue(self.hass, self.config_entry, reason)
        # The restart button is unavailable from now on, also between
        # failed polls (which notify nobody).
        self.async_update_listeners()
        return UpdateFailed(translation_domain=DOMAIN, translation_key=reason)

    def _verify_identity(self, data: OntData) -> None:
        """Refuse a reading that does not prove it comes from the configured ONT."""
        expected = self.config_entry.unique_id
        if expected is None:
            return
        serial = data.device.serial_number
        if serial is None:
            raise self._halt("identity_unverified")
        if serial != expected:
            raise self._halt("wrong_device")

    @callback
    def _async_update_device(self, reported: DeviceInfo | None) -> None:
        """Register the ONT, or update it after a firmware upgrade.

        Before the first reading, the device is named after the entry (whose
        title the config flow derived from the same reading).
        """
        device = reported or DeviceInfo()
        identity = (
            device.model,
            device.serial_number,
            device.hardware_version,
            device.software_version,
        )
        if identity == self._registered_device:
            return
        dr.async_get(self.hass).async_get_or_create(
            config_entry_id=self.config_entry.entry_id,
            identifiers={(DOMAIN, self.device_id)},
            manufacturer=MANUFACTURER,
            model=device.model,
            name=device_name(device) if reported else self.config_entry.title,
            serial_number=device.serial_number,
            hw_version=device.hardware_version,
            sw_version=device.software_version,
            configuration_url=self.client.base_url,
        )
        self._registered_device = identity

    async def _async_call[T](self, call: Callable[[], Awaitable[T]]) -> T:
        """Run a client call, translating library errors for the coordinator."""
        try:
            return await call()
        except HuaweiOntAuthenticationError as err:
            # Never retry: every failed login brings the account closer to the
            # ONT's lockout. The login guard already recorded the rejection on
            # disk, in the write that cleared the hold; the entry records it
            # too. No login is sent with these credentials again (also after a
            # restart) before new ones are entered; this starts reauth.
            self._store_halt(HALT_CREDENTIALS_REJECTED)
            raise ConfigEntryAuthFailed(
                translation_domain=DOMAIN,
                translation_key="invalid_auth",
            ) from err
        except HuaweiOntLastAttemptError as err:
            # Seen on the login page, before anything was sent.
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="last_attempt"
            ) from err
        except HuaweiOntAccountLockedError as err:
            # Seen on the login page, before anything was sent.
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="account_locked",
                retry_after=self._lockout_retry_after(err.retry_after),
            ) from err
        except HuaweiOntLoginOutcomeUnknownError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="login_outcome_unknown"
            ) from err
        except LoginHoldActiveError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="login_paused"
            ) from err
        except LoginHoldNotSavedError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="hold_not_saved"
            ) from err
        except HuaweiOntRestartPendingError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="restarting"
            ) from err
        except (
            HuaweiOntIdentityMismatchError,
            HuaweiOntLoginPageChangedError,
        ) as err:
            raise self._halt("login_page_changed") from err
        except HuaweiOntSessionNotOwnedError as err:
            raise self._halt("session_not_owned") from err
        except HuaweiOntWrongDeviceError as err:
            raise self._halt(
                "wrong_device" if err.reported else "identity_unverified"
            ) from err
        except HuaweiOntActionUnavailableError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="action_unavailable"
            ) from err
        except HuaweiOntCredentialFormatError as err:
            # Checked before anything is sent: new credentials are needed.
            raise ConfigEntryAuthFailed(
                translation_domain=DOMAIN, translation_key="invalid_credentials"
            ) from err
        except HuaweiOntUnverifiedLoginError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN, translation_key="login_unverified"
            ) from err
        except HuaweiOntSessionLostError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="session_lost",
            ) from err
        except HuaweiOntCertificateError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="certificate_mismatch",
            ) from err
        except HuaweiOntConnectionError as err:
            raise UpdateFailedUnreachable(
                translation_domain=DOMAIN,
                translation_key="cannot_connect",
                translation_placeholders={"error": str(err)},
            ) from err
        except HuaweiOntParseError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="parse_error",
                translation_placeholders={"error": str(err)},
            ) from err
        except HuaweiOntUnsupportedError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="unsupported",
                translation_placeholders={"error": str(err)},
            ) from err
        except HuaweiOntError as err:
            raise UpdateFailed(
                translation_domain=DOMAIN,
                translation_key="unknown_error",
                translation_placeholders={"error": str(err)},
            ) from err

    @staticmethod
    def _lockout_retry_after(lock_remaining: int | None) -> float | None:
        """Return when to try again after a lockout, if the ONT said how long.

        The client checks the lock state before posting credentials, so an
        early attempt costs nothing; waiting for the lock to expire just
        avoids pointless requests and recovers as soon as possible.
        """
        if lock_remaining is None:
            return None
        return float(lock_remaining + LOCKOUT_MARGIN)
