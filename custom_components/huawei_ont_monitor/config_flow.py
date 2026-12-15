"""Config flow for the Huawei ONT integration.

Before any credential is sent, the flow checks what can be checked without
one: the URL; the credentials' form (not empty, printable ASCII, as the login
page itself requires); the transport (plain HTTP only with the owner's
acknowledgement, HTTPS only pinned to a certificate fingerprint the owner
confirmed); that the new entry could be told apart from the existing ones;
that no earlier login is unsettled. The client then checks the login page
itself (a verified registry entry; coherent lock evidence; no lockout; for an
existing entry, the product and registry entry recorded at enrollment)
before it sends the credentials once, under the lock the polling uses. Every
step that changes an entry rechecks, under that lock, that the entry did not
change since its form was shown.

Over plain HTTP nothing can tell the configured ONT from another device at
the same address before the password is sent: that guarantee comes from the
network path (a direct, exclusive link to the ONT), which the owner vouches
for with the acknowledgement.
"""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import suppress
from datetime import datetime
from typing import Any, override

import probatio

from homeassistant.config_entries import ConfigEntry, ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME
from homeassistant.data_entry_flow import AbortFlow
from homeassistant.helpers.selector import (
    BooleanSelector,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from homeassistant.setup import async_setup_component
from homeassistant.util import ssl as ssl_util

from .const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_HALTED,
    CONF_LOGIN_PROFILE,
    CONF_MODEL,
    CONF_PRODUCT,
    DEFAULT_URL,
    DOMAIN,
    HALT_CREDENTIALS_REJECTED,
    LOGGER,
)
from .coordinator import device_name
from .huawei_ont import (
    CredentialIssue,
    HuaweiOntAccountLockedError,
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntConnectionError,
    HuaweiOntCredentialFormatError,
    HuaweiOntEarlierFailuresError,
    HuaweiOntIdentityMismatchError,
    HuaweiOntLastAttemptError,
    HuaweiOntLockPolicyError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntParseError,
    HuaweiOntSessionLostError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    LoginPageInfo,
    OntData,
    certificate_fingerprint,
    format_fingerprint,
    normalize_fingerprint,
    normalize_url,
)
from .huawei_ont.auth import credential_issue
from .runtime import (
    Enrollment,
    HuaweiOntRuntime,
    LoginHoldActiveError,
    LoginHoldNotClearedError,
    LoginHoldNotSavedError,
    async_get_runtime,
    create_client,
    create_session,
    host_key,
)

_URL_SELECTOR = TextSelector(TextSelectorConfig(type=TextSelectorType.URL))
_USERNAME_SELECTOR = TextSelector(TextSelectorConfig(autocomplete="username"))
_PASSWORD_SELECTOR = TextSelector(
    TextSelectorConfig(type=TextSelectorType.PASSWORD, autocomplete="current-password")
)
_TEXT_SELECTOR = TextSelector()

type Errors = dict[str, str]
type Reading = tuple[Enrollment, LoginPageInfo | None]

_USERNAME_ISSUES = frozenset(
    {
        CredentialIssue.USERNAME_EMPTY,
        CredentialIssue.USERNAME_CHARACTERS,
        CredentialIssue.USERNAME_TOO_LONG,
    }
)


def _credential_errors(username: str, password: str) -> Errors:
    """Return form errors for credentials the login page would not send."""
    issue = credential_issue(username, password)
    if issue is None:
        return {}
    if issue in _USERNAME_ISSUES:
        return {CONF_USERNAME: "invalid_username"}
    return {CONF_PASSWORD: "invalid_password"}


def _endpoint(data: Mapping[str, Any]) -> tuple[Any, ...]:
    """Return what decides where the password is sent."""
    return (
        data[CONF_URL],
        data.get(CONF_FINGERPRINT),
        bool(data.get(CONF_ALLOW_HTTP)),
    )


def _enrollment(info: LoginPageInfo | None) -> dict[str, Any]:
    """Return what the login page showed, to check before every later login."""
    return {
        CONF_PRODUCT: info.product_name if info else None,
        CONF_MODEL: info.model if info else None,
        CONF_LOGIN_PROFILE: info.profile.value if info and info.profile else None,
    }


class HuaweiOntConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Huawei ONTs."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the flow."""
        self._placeholders: dict[str, str] = {}
        self._revision: datetime | None = None

    # -- Checks without credentials ------------------------------------------

    @staticmethod
    def _parse_input(
        user_input: Mapping[str, Any], password: str
    ) -> tuple[dict[str, Any] | None, Errors]:
        """Return normalized entry data, or form errors.

        The transport is one of two modes, by scheme: ``http://`` with the
        acknowledgement, or ``https://`` with a pinned fingerprint.
        """
        try:
            url = normalize_url(user_input[CONF_URL])
        except ValueError:
            return None, {CONF_URL: "invalid_url"}
        if errors := _credential_errors(user_input[CONF_USERNAME], password):
            return None, errors
        https = url.startswith("https://")
        fingerprint: str | None = None
        if https:
            if raw := str(user_input.get(CONF_FINGERPRINT) or "").strip():
                try:
                    fingerprint = normalize_fingerprint(raw)
                except ValueError:
                    return None, {CONF_FINGERPRINT: "invalid_fingerprint"}
        elif not user_input.get(CONF_ALLOW_HTTP):
            return None, {CONF_ALLOW_HTTP: "http_not_allowed"}
        return {
            CONF_URL: url,
            CONF_USERNAME: user_input[CONF_USERNAME],
            CONF_PASSWORD: password,
            CONF_ALLOW_HTTP: not https,
            CONF_FINGERPRINT: fingerprint,
        }, {}

    async def _async_check_certificate(self, data: Mapping[str, Any]) -> Errors:
        """For HTTPS without a pin, show the presented fingerprint to confirm.

        Sends nothing while an ONT restarts (the probe is credential-free,
        but the restart pause keeps every request away from every ONT). The
        probe holds the integration-wide lock, so it cannot overlap a restart
        action either: the pause starts before that action releases the lock.
        """
        if not data[CONF_URL].startswith("https://") or data[CONF_FINGERPRINT]:
            return {}
        runtime = await self._async_runtime()
        async with runtime.lock:
            if runtime.restart is not None:
                return {"base": "restarting"}
            try:
                presented = await certificate_fingerprint(
                    data[CONF_URL],
                    ssl_context=ssl_util.get_default_no_verify_context(),
                )
            except HuaweiOntConnectionError:
                return {CONF_URL: "cannot_connect"}
        self._placeholders["fingerprint"] = format_fingerprint(presented)
        return {CONF_FINGERPRINT: "certificate_unconfirmed"}

    def _abort_if_indistinguishable(
        self, runtime: HuaweiOntRuntime, host: str, exclude: str | None = None
    ) -> None:
        """Abort if the ONT could be one that is configured or being set up.

        Another entry with the same host is the same ONT. An entry without a
        serial number cannot be told apart from any other ONT, so it must stay
        the only one.
        """
        for entry in self._async_current_entries(include_ignore=False):
            if entry.entry_id == exclude:
                continue
            if host_key(entry.data[CONF_URL]) == host:
                raise AbortFlow("already_configured")
            if exclude is None and entry.unique_id is None:
                raise AbortFlow("cannot_identify")
        if exclude is None and runtime.handoff_pending():
            raise AbortFlow("already_in_progress")

    def _abort_if_other_device(self, entry: ConfigEntry, reading: OntData) -> None:
        """Abort unless the reading positively comes from the entry's ONT."""
        serial = reading.device.serial_number
        if entry.unique_id is not None:
            if serial is None:
                raise AbortFlow("identity_unverified")
            if serial != entry.unique_id:
                raise AbortFlow("wrong_device")
            return
        if serial is not None and any(
            other.unique_id == serial
            for other in self._async_current_entries(include_ignore=False)
            if other.entry_id != entry.entry_id
        ):
            raise AbortFlow("already_configured")

    def _abort_if_entry_changed(self, entry: ConfigEntry) -> None:
        """Abort if the entry changed since this flow showed its form."""
        if entry.modified_at != self._revision:
            raise AbortFlow("entry_changed")

    @staticmethod
    async def _async_forget_rejection(
        runtime: HuaweiOntRuntime, entry: ConfigEntry, data: Mapping[str, Any]
    ) -> None:
        """Forget a recorded rejection of the credentials the ONT just accepted.

        Only those credentials: a rejection of the credentials the entry
        holds on disk stays until the new ones are saved (it no longer
        applies then, and is dropped at the next load), so no crash before
        the entry is saved can lose it. Aborts (the entry stays as it was) if
        the removal cannot be written.
        """
        try:
            await runtime.hold.async_forget_rejection(entry.entry_id, data)
        except LoginHoldNotClearedError as err:
            raise AbortFlow("hold_not_cleared") from err

    # -- The one login --------------------------------------------------------

    async def _async_runtime(self) -> HuaweiOntRuntime:
        """Return the runtime, with the integration loaded.

        Home Assistant only uses this integration's repair flow (the one way
        to clear a login hold) while the integration is loaded, which a
        config flow alone does not do.
        """
        await async_setup_component(self.hass, DOMAIN, {})
        return await async_get_runtime(self.hass)

    async def _async_read(
        self,
        runtime: HuaweiOntRuntime,
        data: Mapping[str, Any],
        *,
        expected_product: str | None = None,
        expected_model: str | None = None,
        entry_id: str | None = None,
        first_enrollment: bool = False,
    ) -> tuple[Reading | None, Errors]:
        """Log in and read the ONT once (the caller holds the lock).

        ``entry_id``: the existing entry the credentials are sent for (a
        proven rejection of them is then recorded for it, also when they are
        the entry's stored ones).
        """
        if runtime.restart is not None:
            # An ONT is restarting: nothing is sent until the pause ends.
            return None, {"base": "restarting"}
        if runtime.async_sync_issue():
            return None, {"base": "login_paused"}
        session = create_session(self.hass, data)
        client = create_client(
            runtime,
            data,
            session,
            expected_product=expected_product,
            expected_model=expected_model,
            entry_id=entry_id,
            first_enrollment=first_enrollment,
        )
        try:
            reading = await client.fetch_data()
        except LoginHoldActiveError:
            return None, {"base": "login_paused"}
        except LoginHoldNotSavedError:
            return None, {"base": "hold_not_saved"}
        except HuaweiOntLoginOutcomeUnknownError:
            return None, {"base": "login_outcome_unknown"}
        except HuaweiOntAuthenticationError as err:
            return None, {
                "base": "invalid_auth_locked" if err.locked else "invalid_auth"
            }
        except HuaweiOntEarlierFailuresError:
            return None, {"base": "earlier_failures"}
        except HuaweiOntLockPolicyError:
            return None, {"base": "lock_policy"}
        except HuaweiOntLastAttemptError:
            return None, {"base": "last_attempt"}
        except HuaweiOntAccountLockedError:
            return None, {"base": "account_locked"}
        except HuaweiOntIdentityMismatchError:
            return None, {"base": "login_page_changed"}
        except HuaweiOntUnverifiedLoginError:
            return None, {"base": "login_unverified"}
        except HuaweiOntCredentialFormatError as err:
            if err.issue in _USERNAME_ISSUES:
                return None, {CONF_USERNAME: "invalid_username"}
            return None, {CONF_PASSWORD: "invalid_password"}
        except HuaweiOntSessionLostError:
            return None, {"base": "session_lost"}
        except HuaweiOntCertificateError:
            return None, {"base": "certificate_mismatch"}
        except HuaweiOntConnectionError:
            return None, {CONF_URL: "cannot_connect"}
        except HuaweiOntParseError, HuaweiOntUnsupportedError:
            return None, {"base": "unsupported"}
        except Exception as err:  # noqa: BLE001
            # Only the type: messages and tracebacks of unexpected errors can
            # carry addresses into logs that users share.
            LOGGER.error(
                "Unexpected error while connecting to the ONT (%s)", type(err).__name__
            )
            return None, {"base": "unknown"}
        finally:
            runtime.async_sync_issue()
            await session.close()
        enrollment = Enrollment(
            reading, client.last_logout, client.last_logout_token_shape
        )
        return (enrollment, client.login_page), {}

    # -- Steps ----------------------------------------------------------------

    @override
    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Handle a flow started by the user."""
        errors: Errors = {}
        if user_input is not None:
            data, errors = self._parse_input(user_input, user_input[CONF_PASSWORD])
            if data is not None:
                errors = await self._async_check_certificate(data)
            if data is not None and not errors:
                runtime = await self._async_runtime()
                host = host_key(data[CONF_URL])
                async with runtime.lock:
                    self._abort_if_indistinguishable(runtime, host)
                    reading, errors = await self._async_read(
                        runtime, data, first_enrollment=True
                    )
                    if reading is not None:
                        return await self._async_create(runtime, host, data, reading)

        return self.async_show_form(
            step_id="user",
            data_schema=self.add_suggested_values_to_schema(
                probatio.Schema(
                    {
                        probatio.Required(CONF_URL): _URL_SELECTOR,
                        probatio.Required(CONF_USERNAME): _USERNAME_SELECTOR,
                        probatio.Required(probatio.Secret(CONF_PASSWORD)): (
                            _PASSWORD_SELECTOR
                        ),
                        probatio.Required(CONF_ALLOW_HTTP, default=False): (
                            BooleanSelector()
                        ),
                        probatio.Optional(CONF_FINGERPRINT): _TEXT_SELECTOR,
                    }
                ),
                {CONF_URL: DEFAULT_URL, **(user_input or {})},
            ),
            errors=errors,
            description_placeholders=self._placeholders,
        )

    async def _async_create(
        self,
        runtime: HuaweiOntRuntime,
        host: str,
        data: dict[str, Any],
        reading: Reading,
    ) -> ConfigFlowResult:
        """Create the entry; an existing ONT is never modified by this flow."""
        enrollment, info = reading
        ont_data = enrollment.data
        if serial := ont_data.device.serial_number:
            await self.async_set_unique_id(serial)
            self._abort_if_unique_id_configured()
        elif self._async_current_entries(include_ignore=False):
            # Without a serial number this ONT cannot be told apart from the
            # ones already configured (another address may reach one of them).
            return self.async_abort(reason="cannot_identify")
        runtime.stash(host, enrollment)
        return self.async_create_entry(
            title=device_name(ont_data.device), data={**data, **_enrollment(info)}
        )

    async def async_step_reauth(
        self, entry_data: Mapping[str, Any]
    ) -> ConfigFlowResult:
        """Start reauthentication after the ONT rejected the credentials."""
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_confirm(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Ask for new credentials."""
        entry = self._get_reauth_entry()
        errors: Errors = {}
        if user_input is None:
            self._revision = entry.modified_at
        else:
            errors = _credential_errors(
                user_input[CONF_USERNAME], user_input[CONF_PASSWORD]
            )
        if user_input is not None and not errors:
            runtime = await self._async_runtime()
            async with runtime.lock:
                # Read the entry under the lock: a reconfiguration that ran
                # meanwhile must not get the password meant for the old one.
                self._abort_if_entry_changed(entry)
                data = {**entry.data, **user_input}
                reading, errors = await self._async_read(
                    runtime,
                    data,
                    expected_product=entry.data.get(CONF_PRODUCT),
                    expected_model=entry.data.get(CONF_MODEL),
                    entry_id=entry.entry_id,
                )
                if reading is not None:
                    enrollment, info = reading
                    self._abort_if_other_device(entry, enrollment.data)
                    self._abort_if_entry_changed(entry)
                    await self._async_forget_rejection(runtime, entry, data)
                    runtime.stash(host_key(data[CONF_URL]), enrollment)
                    if data.get(CONF_HALTED) == HALT_CREDENTIALS_REJECTED:
                        # The new credentials worked: logins may resume.
                        data.pop(CONF_HALTED)
                    return self.async_update_reload_and_abort(
                        entry, data={**data, **_enrollment(info)}
                    )

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=self.add_suggested_values_to_schema(
                probatio.Schema(
                    {
                        probatio.Required(CONF_USERNAME): _USERNAME_SELECTOR,
                        probatio.Required(probatio.Secret(CONF_PASSWORD)): (
                            _PASSWORD_SELECTOR
                        ),
                    }
                ),
                {CONF_USERNAME: entry.data[CONF_USERNAME]},
            ),
            description_placeholders={"name": entry.title, **self._placeholders},
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change the URL, the credentials or the transport security.

        The stored password is only reused for the same address and the same
        certificate settings, and never once the ONT proved it wrong; anything
        else needs the password again. The new address must show the same
        model on its login page and lead to the same ONT; a successful
        reconfiguration also clears a halt. A rejection of the credentials
        sent here is recorded for the entry, whether they are the stored ones
        or new ones.
        """
        entry = self._get_reconfigure_entry()
        errors: Errors = {}
        if user_input is None:
            self._revision = entry.modified_at
        else:
            entered = user_input.get(CONF_PASSWORD) or None
            data, errors = self._parse_input(
                user_input, entered or entry.data[CONF_PASSWORD]
            )
            if (
                data is not None
                and entered is None
                and _endpoint(data) != _endpoint(entry.data)
            ):
                errors = {CONF_PASSWORD: "password_required"}
            if data is not None and not errors:
                errors = await self._async_check_certificate(data)
            if data is not None and not errors:
                runtime = await self._async_runtime()
                host = host_key(data[CONF_URL])
                async with runtime.lock:
                    self._abort_if_entry_changed(entry)
                    self._abort_if_indistinguishable(
                        runtime, host, exclude=entry.entry_id
                    )
                    reading: Reading | None = None
                    if entered is None and (
                        entry.data.get(CONF_HALTED) == HALT_CREDENTIALS_REJECTED
                        or runtime.hold.is_rejected(entry.entry_id, data)
                    ):
                        # The ONT proved the stored credentials wrong: they
                        # are not sent again.
                        errors = {CONF_PASSWORD: "password_rejected"}
                    else:
                        reading, errors = await self._async_read(
                            runtime,
                            data,
                            expected_product=entry.data.get(CONF_PRODUCT),
                            entry_id=entry.entry_id,
                        )
                    if reading is not None:
                        enrollment, info = reading
                        self._abort_if_other_device(entry, enrollment.data)
                        self._abort_if_entry_changed(entry)
                        await self._async_forget_rejection(runtime, entry, data)
                        runtime.stash(host, enrollment)
                        return self.async_update_reload_and_abort(
                            entry, data={**data, **_enrollment(info)}
                        )
        suggested = {**entry.data, **(user_input or {})}
        suggested.pop(CONF_PASSWORD, None)
        if fingerprint := suggested.get(CONF_FINGERPRINT):
            # Keep what the user typed if it is invalid, so it can be corrected.
            with suppress(ValueError):
                suggested[CONF_FINGERPRINT] = format_fingerprint(fingerprint)

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=self.add_suggested_values_to_schema(
                probatio.Schema(
                    {
                        probatio.Required(CONF_URL): _URL_SELECTOR,
                        probatio.Required(CONF_USERNAME): _USERNAME_SELECTOR,
                        probatio.Optional(probatio.Secret(CONF_PASSWORD)): (
                            _PASSWORD_SELECTOR
                        ),
                        probatio.Required(CONF_ALLOW_HTTP, default=False): (
                            BooleanSelector()
                        ),
                        probatio.Optional(CONF_FINGERPRINT): _TEXT_SELECTOR,
                    }
                ),
                suggested,
            ),
            errors=errors,
            description_placeholders=self._placeholders,
        )
