"""Tests for the Huawei ONT config flow (with a mocked client)."""

from __future__ import annotations

import asyncio
from collections.abc import Generator, Mapping
from dataclasses import replace
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import aiohttp
import pytest

from homeassistant.config_entries import SOURCE_USER, ConfigFlowResult
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.util.file import WriteError
from pytest_homeassistant.common import MockConfigEntry

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_HALTED,
    CONF_LOGIN_PROFILE,
    CONF_MODEL,
    CONF_PRODUCT,
    DOMAIN,
    HALT_CREDENTIALS_REJECTED,
)
from custom_components.huawei_ont_monitor.huawei_ont import (
    CredentialIssue,
    DeviceInfo,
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
    HuaweiOntLoginPageChangedError,
    HuaweiOntParseError,
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    OntData,
)
from custom_components.huawei_ont_monitor.runtime import (
    Hold,
    LoginHoldActiveError,
    LoginHoldNotSavedError,
    async_get_runtime,
    create_session,
)

from .conftest import ENTRY_DATA, HOST, PASSWORD, SERIAL, URL, USERNAME, enrolled

pytestmark = pytest.mark.usefixtures("mock_client", "mock_setup_entry")

FINGERPRINT = "ab" * 32
FINGERPRINT_DISPLAY = ":".join(["AB"] * 32)

USER_INPUT = {
    CONF_URL: "192.168.100.1/",
    CONF_USERNAME: USERNAME,
    CONF_PASSWORD: PASSWORD,
    CONF_ALLOW_HTTP: True,
}
HTTPS_INPUT = {**USER_INPUT, CONF_URL: "https://192.168.100.1", CONF_ALLOW_HTTP: False}

ERRORS = [
    (HuaweiOntAuthenticationError(), {"base": "invalid_auth"}),
    (
        HuaweiOntAuthenticationError(locked=True, retry_after=60),
        {"base": "invalid_auth_locked"},
    ),
    (HuaweiOntIdentityMismatchError(), {"base": "login_page_changed"}),
    (HuaweiOntUnverifiedLoginError(), {"base": "login_unverified"}),
    (HuaweiOntLastAttemptError(), {"base": "last_attempt"}),
    (HuaweiOntEarlierFailuresError(), {"base": "earlier_failures"}),
    (HuaweiOntLockPolicyError(), {"base": "lock_policy"}),
    (HuaweiOntLoginPageChangedError(), {"base": "unsupported"}),
    (HuaweiOntAccountLockedError(retry_after=40), {"base": "account_locked"}),
    (HuaweiOntLoginOutcomeUnknownError(), {"base": "login_outcome_unknown"}),
    (LoginHoldActiveError(), {"base": "login_paused"}),
    (LoginHoldNotSavedError(), {"base": "hold_not_saved"}),
    (HuaweiOntSessionLostError(), {"base": "session_lost"}),
    (HuaweiOntCertificateError(), {"base": "certificate_mismatch"}),
    (HuaweiOntConnectionError(), {CONF_URL: "cannot_connect"}),
    (HuaweiOntParseError(), {"base": "unsupported"}),
    (HuaweiOntUnsupportedError(), {"base": "unsupported"}),
    (HuaweiOntSessionNotOwnedError(), {"base": "unsupported"}),
    (
        HuaweiOntCredentialFormatError(CredentialIssue.USERNAME_TOO_LONG),
        {CONF_USERNAME: "invalid_username"},
    ),
    (
        HuaweiOntCredentialFormatError(CredentialIssue.PASSWORD_TOO_LONG),
        {CONF_PASSWORD: "invalid_password"},
    ),
    (RuntimeError("secret detail http://198.51.100.9"), {"base": "unknown"}),
]


@pytest.fixture
def mock_setup_entry() -> Generator[AsyncMock]:
    """Keep created entries from being set up."""
    with patch(
        "custom_components.huawei_ont_monitor.async_setup_entry", return_value=None
    ) as setup_entry:
        yield setup_entry


@pytest.fixture
def mock_fingerprint() -> Generator[AsyncMock]:
    """Patch the credential-free certificate probe."""
    with patch(
        "custom_components.huawei_ont_monitor.config_flow.certificate_fingerprint",
        return_value=FINGERPRINT,
    ) as probe:
        yield probe


async def _start(hass: HomeAssistant) -> ConfigFlowResult:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    return result


def _placeholders(result: ConfigFlowResult) -> Mapping[str, str]:
    placeholders = result["description_placeholders"]
    assert placeholders is not None
    return placeholders


async def _hold(hass: HomeAssistant) -> None:
    runtime = await async_get_runtime(hass)
    runtime.hold.current = Hold("0123456789abcdef", HOST)


# -- User flow -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("changes", "errors"),
    [
        ({CONF_USERNAME: ""}, {CONF_USERNAME: "invalid_username"}),
        ({CONF_USERNAME: "ad\tmin"}, {CONF_USERNAME: "invalid_username"}),
        ({CONF_PASSWORD: ""}, {CONF_PASSWORD: "invalid_password"}),
        ({CONF_PASSWORD: "pässwort"}, {CONF_PASSWORD: "invalid_password"}),
    ],
)
async def test_credentials_the_page_refuses_send_nothing(
    hass: HomeAssistant,
    mock_client_class: MagicMock,
    changes: dict[str, str],
    errors: dict[str, str],
) -> None:
    """Empty or non-printable-ASCII credentials are refused before any request."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**USER_INPUT, **changes}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == errors
    mock_client_class.assert_not_called()


async def test_spaces_in_credentials_are_kept(
    hass: HomeAssistant, mock_client_class: MagicMock
) -> None:
    """Intentional spaces are part of the credentials, as the page sends them."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**USER_INPUT, CONF_PASSWORD: " pass word "}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert mock_client_class.call_args.args[2] == " pass word "


async def test_user_flow(
    hass: HomeAssistant, mock_client: MagicMock, mock_setup_entry: AsyncMock
) -> None:
    """The user flow validates by reading the ONT and stores normalized data."""
    result = await _start(hass)
    assert result["step_id"] == "user"
    assert result["errors"] == {}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Huawei HN8010Ts"
    assert result["data"] == ENTRY_DATA
    assert result["result"].unique_id == SERIAL
    mock_client.fetch_data.assert_awaited_once()
    mock_setup_entry.assert_awaited_once()
    # The validated reading waits for the entry setup (no second login).
    runtime = await async_get_runtime(hass)
    assert runtime.handoff_pending()
    # The integration is loaded, so its repair flow is available.
    assert DOMAIN in hass.config.components


@pytest.mark.parametrize(("error", "errors"), ERRORS)
async def test_user_flow_errors(
    hass: HomeAssistant,
    mock_client: MagicMock,
    mock_client_class: MagicMock,
    error: Exception,
    errors: dict[str, str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Errors are shown on the form and the flow recovers."""
    mock_client.fetch_data.side_effect = error
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == errors
    # The dedicated session of the failed probe is closed.
    assert mock_client_class.call_args.kwargs["session"].closed
    assert "198.51.100.9" not in caplog.text
    assert "secret detail" not in caplog.text

    mock_client.fetch_data.side_effect = None
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY


@pytest.mark.parametrize(
    ("user_input", "errors"),
    [
        ({**USER_INPUT, CONF_URL: "ftp://192.168.100.1"}, {CONF_URL: "invalid_url"}),
        ({**USER_INPUT, CONF_ALLOW_HTTP: False}, {CONF_ALLOW_HTTP: "http_not_allowed"}),
        (
            {**HTTPS_INPUT, CONF_FINGERPRINT: "not a fingerprint"},
            {CONF_FINGERPRINT: "invalid_fingerprint"},
        ),
    ],
)
async def test_user_flow_input_checks(
    hass: HomeAssistant,
    mock_client: MagicMock,
    user_input: dict[str, Any],
    errors: dict[str, str],
) -> None:
    """Invalid input, and plain HTTP without consent, are refused before any login."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == errors
    mock_client.fetch_data.assert_not_awaited()
    mock_client.assert_not_called()


async def test_user_flow_https_shows_fingerprint_then_pins_it(
    hass: HomeAssistant,
    mock_client_class: MagicMock,
    mock_fingerprint: AsyncMock,
) -> None:
    """HTTPS without a pin shows the presented fingerprint; the confirmed one is pinned."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], HTTPS_INPUT
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {CONF_FINGERPRINT: "certificate_unconfirmed"}
    assert _placeholders(result)["fingerprint"] == FINGERPRINT_DISPLAY
    mock_client_class.return_value.fetch_data.assert_not_awaited()

    connectors: list[aiohttp.TCPConnector] = []

    def _create_session(hass: HomeAssistant, data: Any) -> aiohttp.ClientSession:
        session = create_session(hass, data)
        assert isinstance(session.connector, aiohttp.TCPConnector)
        connectors.append(session.connector)
        return session

    with patch(
        "custom_components.huawei_ont_monitor.config_flow.create_session",
        _create_session,
    ):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {**HTTPS_INPUT, CONF_FINGERPRINT: FINGERPRINT_DISPLAY}
        )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {
        CONF_URL: "https://192.168.100.1",
        CONF_USERNAME: USERNAME,
        CONF_PASSWORD: PASSWORD,
        CONF_ALLOW_HTTP: False,
        CONF_FINGERPRINT: FINGERPRINT,
        CONF_PRODUCT: "HN8010Ts",
        CONF_MODEL: "hn8010ts_common5",
        CONF_LOGIN_PROFILE: "form_base64",
    }
    mock_fingerprint.assert_awaited_once()
    # The session the client used was pinned to the fingerprint, and closed.
    session = mock_client_class.call_args.kwargs["session"]
    assert session.closed
    pin = connectors[0]._ssl
    assert isinstance(pin, aiohttp.Fingerprint)
    assert pin.fingerprint == bytes.fromhex(FINGERPRINT)
    assert connectors[0].force_close


async def test_user_flow_https_probe_fails(
    hass: HomeAssistant, mock_client: MagicMock, mock_fingerprint: AsyncMock
) -> None:
    """An unreachable HTTPS address is reported before any login."""
    mock_fingerprint.side_effect = HuaweiOntConnectionError
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], HTTPS_INPUT
    )
    assert result["errors"] == {CONF_URL: "cannot_connect"}
    mock_client.fetch_data.assert_not_awaited()


async def test_user_flow_https_needs_a_pin(
    hass: HomeAssistant, mock_client: MagicMock, mock_fingerprint: AsyncMock
) -> None:
    """HTTPS always needs a confirmed fingerprint; ticking HTTP changes nothing."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**HTTPS_INPUT, CONF_ALLOW_HTTP: True}
    )
    assert result["errors"] == {CONF_FINGERPRINT: "certificate_unconfirmed"}
    mock_client.fetch_data.assert_not_awaited()


async def test_user_flow_http_ignores_a_fingerprint(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """A fingerprint typed for an http:// address is not stored (one mode only)."""
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**USER_INPUT, CONF_FINGERPRINT: FINGERPRINT}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_FINGERPRINT] is None
    assert result["data"][CONF_ALLOW_HTTP] is True


async def test_user_flow_same_host_aborts_before_login(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """An entry for the same ONT (any scheme or port) aborts without logging in."""
    MockConfigEntry(
        domain=DOMAIN, data={**ENTRY_DATA, CONF_URL: "https://192.168.100.1:8443"}
    ).add_to_hass(hass)
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"
    mock_client.fetch_data.assert_not_awaited()


async def test_user_flow_same_serial_does_not_modify_entry(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry
) -> None:
    """The same ONT at another address aborts and leaves the entry untouched."""
    mock_config_entry.add_to_hass(hass)
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {**USER_INPUT, CONF_URL: "http://192.0.2.10", CONF_PASSWORD: "other"},
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"
    assert mock_config_entry.data == ENTRY_DATA


async def test_user_flow_pending_setup_aborts(
    hass: HomeAssistant, mock_client: MagicMock, ont_data: OntData
) -> None:
    """A flow that just validated this ONT blocks a second one before login."""
    runtime = await async_get_runtime(hass)
    runtime.stash(HOST, enrolled(ont_data))
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_in_progress"
    mock_client.fetch_data.assert_not_awaited()


async def test_user_flow_login_hold(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """An unresolved earlier login blocks the flow before anything is sent."""
    await _hold(hass)
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["errors"] == {"base": "login_paused"}
    mock_client.assert_not_called()


async def test_user_flow_during_a_restart_pause(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """While an ONT restarts (the restart action), a flow sends nothing."""
    runtime = await async_get_runtime(hass)
    pause = runtime.begin_restart("entry1", None)
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["errors"] == {"base": "restarting"}
    mock_client.assert_not_called()
    # Not even the credential-free certificate probe of an HTTPS address.
    with patch(
        "custom_components.huawei_ont_monitor.config_flow.certificate_fingerprint"
    ) as probe:
        result = await _start(hass)
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"],
            {
                **USER_INPUT,
                CONF_URL: "https://192.168.100.1",
                CONF_ALLOW_HTTP: False,
            },
        )
    assert result["errors"] == {"base": "restarting"}
    probe.assert_not_called()
    runtime.end_restart(pause)
    assert runtime.restart is None


async def test_certificate_probe_waits_for_a_restart_action(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """A restart action holds the lock and starts the pause before releasing it."""
    runtime = await async_get_runtime(hass)
    result = await _start(hass)
    with patch(
        "custom_components.huawei_ont_monitor.config_flow.certificate_fingerprint"
    ) as probe:
        async with runtime.lock:
            flow = hass.async_create_task(
                hass.config_entries.flow.async_configure(
                    result["flow_id"],
                    {
                        **USER_INPUT,
                        CONF_URL: "https://192.168.100.1",
                        CONF_ALLOW_HTTP: False,
                    },
                )
            )
            for _ in range(5):
                await asyncio.sleep(0)
            probe.assert_not_called()
            pause = runtime.begin_restart("entry1", None)
        result = await flow
    assert result["errors"] == {"base": "restarting"}
    probe.assert_not_called()
    runtime.end_restart(pause)


async def test_concurrent_user_flows_log_in_once(
    hass: HomeAssistant, mock_client: MagicMock, ont_data: OntData
) -> None:
    """Two simultaneous flows for one ONT never both log in."""
    release = asyncio.Event()

    async def _slow_read() -> OntData:
        await release.wait()
        return ont_data

    mock_client.fetch_data.side_effect = _slow_read
    first = await _start(hass)
    second = await _start(hass)
    tasks = [
        hass.async_create_task(
            hass.config_entries.flow.async_configure(flow["flow_id"], USER_INPUT)
        )
        for flow in (first, second)
    ]
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(*tasks)
    assert sorted(str(result["type"]) for result in results) == [
        str(FlowResultType.ABORT),
        str(FlowResultType.CREATE_ENTRY),
    ]
    assert mock_client.fetch_data.await_count == 1


async def test_user_flow_without_serial(
    hass: HomeAssistant, mock_client: MagicMock, ont_data: OntData
) -> None:
    """An ONT whose device page cannot be read is added without unique ID."""
    mock_client.fetch_data.return_value = replace(ont_data, device=DeviceInfo())
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == "Huawei ONT"
    assert result["result"].unique_id is None


async def test_user_flow_without_serial_refuses_ambiguity(
    hass: HomeAssistant,
    mock_client: MagicMock,
    mock_config_entry: MockConfigEntry,
    ont_data: OntData,
) -> None:
    """A serial-less ONT cannot be added next to another (it may be an alias)."""
    mock_config_entry.add_to_hass(hass)
    mock_client.fetch_data.return_value = replace(ont_data, device=DeviceInfo())
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**USER_INPUT, CONF_URL: "http://ont.example"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "cannot_identify"


@pytest.mark.parametrize("model", ["HN8010Ts Jane Q", "HG8245H\nCANARY", "XX9999"])
async def test_title_uses_known_models_only(
    hass: HomeAssistant, mock_client: MagicMock, ont_data: OntData, model: str
) -> None:
    """Text from the device never becomes the entry title (it reaches logs)."""
    mock_client.fetch_data.return_value = replace(
        ont_data, device=replace(ont_data.device, model=model)
    )
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["title"] == "Huawei ONT"


async def test_unidentified_entry_blocks_any_new_one_before_login(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """An entry without a serial number could be any ONT: no second enrollment."""
    MockConfigEntry(
        domain=DOMAIN, data={**ENTRY_DATA, CONF_URL: "http://ont.example"}
    ).add_to_hass(hass)
    result = await _start(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], USER_INPUT
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "cannot_identify"
    mock_client.fetch_data.assert_not_awaited()


# -- Reauthentication --------------------------------------------------------------


async def test_reauth_flow(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    mock_client_class: MagicMock,
) -> None:
    """Reauthentication updates the credentials and reloads the entry."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reauth_flow(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reauth_confirm"
    assert result["description_placeholders"] == {"name": "Huawei HN8010Ts"}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: "root", CONF_PASSWORD: "new-pass"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert mock_config_entry.data == {
        **ENTRY_DATA,
        CONF_USERNAME: "root",
        CONF_PASSWORD: "new-pass",
    }
    kwargs = mock_client_class.call_args.kwargs
    assert kwargs["expected_product"] == "HN8010Ts"
    assert kwargs["expected_model"] == "hn8010ts_common5"


async def test_reauth_flow_entry_changed_meanwhile(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry, mock_client: MagicMock
) -> None:
    """A password typed for the old settings is never sent after a change."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reauth_flow(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry, data={**ENTRY_DATA, CONF_URL: "http://192.0.2.10"}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "x"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "entry_changed"
    mock_client.fetch_data.assert_not_awaited()


@pytest.mark.parametrize(("error", "errors"), ERRORS)
async def test_reauth_flow_errors(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    error: Exception,
    errors: dict[str, str],
) -> None:
    """Reauthentication shows errors and recovers."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reauth_flow(hass)
    mock_client.fetch_data.side_effect = error
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "x"}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == errors

    mock_client.fetch_data.side_effect = None
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "x"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"


@pytest.mark.parametrize(
    ("serial", "reason"),
    [("4857544300000000", "wrong_device"), (None, "identity_unverified")],
)
async def test_reauth_flow_identity(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    serial: str | None,
    reason: str,
) -> None:
    """Credentials are only stored when the reading proves the same ONT."""
    mock_config_entry.add_to_hass(hass)
    mock_client.fetch_data.return_value = replace(
        ont_data, device=replace(ont_data.device, serial_number=serial)
    )
    result = await mock_config_entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "x"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == reason
    assert mock_config_entry.data == ENTRY_DATA


async def test_reauth_flow_entry_without_unique_id(
    hass: HomeAssistant, mock_client: MagicMock, ont_data: OntData
) -> None:
    """Entries created without a serial number pass, unless the serial is taken."""
    entry = MockConfigEntry(domain=DOMAIN, data=ENTRY_DATA)
    entry.add_to_hass(hass)
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "x"}
    )
    assert result["reason"] == "reauth_successful"
    assert entry.unique_id is None

    MockConfigEntry(
        domain=DOMAIN,
        unique_id=SERIAL,
        data={**ENTRY_DATA, CONF_URL: "http://192.0.2.10"},
    ).add_to_hass(hass)
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "y"}
    )
    assert result["reason"] == "already_configured"

    mock_client.fetch_data.return_value = replace(ont_data, device=DeviceInfo())
    result = await entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "z"}
    )
    assert result["reason"] == "reauth_successful"


# -- Reconfiguration -----------------------------------------------------------------


async def test_reconfigure_flow_same_endpoint_keeps_password(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """For the same address and certificate settings the password can be kept."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_URL: URL, CONF_USERNAME: "root", CONF_ALLOW_HTTP: True},
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert mock_config_entry.data == {**ENTRY_DATA, CONF_USERNAME: "root"}


async def test_reconfigure_clears_a_halt(
    hass: HomeAssistant, mock_client: MagicMock, mock_client_class: MagicMock
) -> None:
    """A successful reconfiguration resumes a halted entry (same ONT, same model)."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=SERIAL,
        data={**ENTRY_DATA, CONF_HALTED: "login_page_changed"},
    )
    entry.add_to_hass(hass)
    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_URL: URL, CONF_USERNAME: USERNAME, CONF_ALLOW_HTTP: True},
    )
    assert result["reason"] == "reconfigure_successful"
    assert entry.data == ENTRY_DATA
    # The product must match; the registry entry is recorded anew.
    kwargs = mock_client_class.call_args.kwargs
    assert kwargs["expected_product"] == "HN8010Ts"
    assert kwargs["expected_model"] is None


async def test_reconfigure_flow_entry_changed_meanwhile(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry, mock_client: MagicMock
) -> None:
    """A reconfiguration based on an outdated form sends nothing."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry, data={**ENTRY_DATA, CONF_USERNAME: "other"}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_URL: URL, CONF_USERNAME: USERNAME, CONF_ALLOW_HTTP: True},
    )
    assert result["reason"] == "entry_changed"
    mock_client.fetch_data.assert_not_awaited()


async def test_reconfigure_flow_new_endpoint_needs_password(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """A new address never receives the stored password without re-entry."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    user_input = {
        CONF_URL: "https://192.168.100.1",
        CONF_USERNAME: USERNAME,
        CONF_FINGERPRINT: FINGERPRINT,
    }
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {CONF_PASSWORD: "password_required"}
    mock_client.fetch_data.assert_not_awaited()

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {**user_input, CONF_PASSWORD: "changed"}
    )
    assert result["reason"] == "reconfigure_successful"
    assert mock_config_entry.data == {
        CONF_URL: "https://192.168.100.1",
        CONF_USERNAME: USERNAME,
        CONF_PASSWORD: "changed",
        CONF_ALLOW_HTTP: False,
        CONF_FINGERPRINT: FINGERPRINT,
        CONF_PRODUCT: "HN8010Ts",
        CONF_MODEL: "hn8010ts_common5",
        CONF_LOGIN_PROFILE: "form_base64",
    }


async def test_reconfigure_flow_shows_pinned_fingerprint(
    hass: HomeAssistant, mock_client: MagicMock
) -> None:
    """The stored pin is suggested in the browser notation; a typo stays editable."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=SERIAL,
        data={
            **ENTRY_DATA,
            CONF_URL: "https://192.168.100.1",
            CONF_ALLOW_HTTP: False,
            CONF_FINGERPRINT: FINGERPRINT,
        },
    )
    entry.add_to_hass(hass)
    result = await entry.start_reconfigure_flow(hass)
    schema = result["data_schema"]
    assert schema is not None
    suggested = {
        str(key): key.description["suggested_value"]
        for key in schema.schema
        if getattr(key, "description", None)
    }
    assert suggested[CONF_FINGERPRINT] == FINGERPRINT_DISPLAY
    assert CONF_PASSWORD not in suggested

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_URL: "https://192.168.100.1",
            CONF_USERNAME: USERNAME,
            CONF_FINGERPRINT: "typo",
        },
    )
    assert result["errors"] == {CONF_FINGERPRINT: "invalid_fingerprint"}


@pytest.mark.parametrize(("error", "errors"), ERRORS)
async def test_reconfigure_flow_errors(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    error: Exception,
    errors: dict[str, str],
) -> None:
    """Reconfiguration shows errors, keeps the input and recovers."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    mock_client.fetch_data.side_effect = error
    user_input = {
        CONF_URL: "192.0.2.10",
        CONF_USERNAME: "root",
        CONF_PASSWORD: "pw",
        CONF_ALLOW_HTTP: True,
    }
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == errors

    mock_client.fetch_data.side_effect = None
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input
    )
    assert result["reason"] == "reconfigure_successful"
    assert mock_config_entry.data[CONF_URL] == "http://192.0.2.10"


async def test_reconfigure_flow_invalid_url(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """An invalid URL is rejected during reconfiguration."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_URL: "", CONF_USERNAME: USERNAME, CONF_ALLOW_HTTP: True},
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {CONF_URL: "invalid_url"}
    mock_client.fetch_data.assert_not_awaited()


async def test_reconfigure_flow_other_entry_host(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
) -> None:
    """Reconfiguring onto another entry's ONT aborts before logging in."""
    mock_config_entry.add_to_hass(hass)
    MockConfigEntry(
        domain=DOMAIN, data={**ENTRY_DATA, CONF_URL: "http://192.0.2.10"}
    ).add_to_hass(hass)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_URL: "http://192.0.2.10",
            CONF_USERNAME: USERNAME,
            CONF_PASSWORD: "pw",
            CONF_ALLOW_HTTP: True,
        },
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"
    mock_client.fetch_data.assert_not_awaited()
    assert mock_config_entry.data == ENTRY_DATA


@pytest.mark.parametrize(
    ("serial", "reason"),
    [("4857544300000000", "wrong_device"), (None, "identity_unverified")],
)
async def test_reconfigure_flow_identity(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    serial: str | None,
    reason: str,
) -> None:
    """An address leading to another (or an unidentified) ONT is refused."""
    mock_config_entry.add_to_hass(hass)
    mock_client.fetch_data.return_value = replace(
        ont_data, device=replace(ont_data.device, serial_number=serial)
    )
    result = await mock_config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_URL: "192.0.2.10",
            CONF_USERNAME: USERNAME,
            CONF_PASSWORD: "pw",
            CONF_ALLOW_HTTP: True,
        },
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == reason
    assert mock_config_entry.data == ENTRY_DATA


# -- Recorded rejections and credentials in reauth --------------------------------


async def _reject(
    hass: HomeAssistant,
    entry_id: str,
    username: str = USERNAME,
    password: str = PASSWORD,
) -> None:
    runtime = await async_get_runtime(hass)
    guard = runtime.guard(HOST, entry_id, (username, password))
    await guard.before_submit()
    await guard.rejected()


async def test_reauth_with_new_credentials_keeps_the_old_rejection(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry
) -> None:
    """Nothing is forgotten before the new credentials are saved.

    The rejection of the stored credentials stays on disk (a crash before the
    entry is saved keeps them halted); it no longer applies to the entry once
    it holds the new ones.
    """
    mock_config_entry.add_to_hass(hass)
    await _reject(hass, mock_config_entry.entry_id)
    runtime = await async_get_runtime(hass)
    before = runtime.hold.rejected
    result = await mock_config_entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "new-pass"}
    )
    assert result["reason"] == "reauth_successful"
    assert mock_config_entry.data[CONF_PASSWORD] == "new-pass"
    assert runtime.hold.rejected == before
    assert runtime.hold.is_rejected(mock_config_entry.entry_id, ENTRY_DATA)
    assert not runtime.hold.is_rejected(
        mock_config_entry.entry_id, mock_config_entry.data
    )


async def test_reauth_with_new_credentials_writes_nothing_first(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry
) -> None:
    """New credentials need no write of the record before the entry is saved."""
    mock_config_entry.add_to_hass(hass)
    await _reject(hass, mock_config_entry.entry_id)
    result = await mock_config_entry.start_reauth_flow(hass)
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "new-pass"}
        )
    assert result["reason"] == "reauth_successful"
    assert mock_config_entry.data[CONF_PASSWORD] == "new-pass"


async def test_reauth_accepting_the_rejected_credentials_forgets_them(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry
) -> None:
    """The ONT accepted the very credentials it once rejected: forgotten."""
    mock_config_entry.add_to_hass(hass)
    await _reject(hass, mock_config_entry.entry_id)
    result = await mock_config_entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: PASSWORD}
    )
    assert result["reason"] == "reauth_successful"
    runtime = await async_get_runtime(hass)
    assert not runtime.hold.is_rejected(mock_config_entry.entry_id, ENTRY_DATA)


async def test_reauth_aborts_if_the_accepted_rejection_cannot_be_forgotten(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry
) -> None:
    """The entry stays as it was when the record cannot be written."""
    mock_config_entry.add_to_hass(hass)
    await _reject(hass, mock_config_entry.entry_id)
    result = await mock_config_entry.start_reauth_flow(hass)
    with patch(
        "homeassistant.helpers.storage.Store._async_write_data",
        side_effect=WriteError("disk full"),
    ):
        result = await hass.config_entries.flow.async_configure(
            result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: PASSWORD}
        )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "hold_not_cleared"
    assert mock_config_entry.data == ENTRY_DATA


@pytest.mark.parametrize(
    ("step", "user_input"),
    [
        ("reauth", {CONF_USERNAME: USERNAME, CONF_PASSWORD: "new-pass"}),
        (
            "reconfigure",
            {CONF_URL: URL, CONF_USERNAME: USERNAME, CONF_ALLOW_HTTP: True},
        ),
    ],
)
async def test_flow_records_a_rejection_for_the_entry(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client_class: MagicMock,
    step: str,
    user_input: dict[str, Any],
) -> None:
    """A flow for an entry: a proven rejection of what it sent is recorded for it.

    Reconfiguring with the stored password (left empty) that the ONT now
    rejects: the rejection is recorded together with the clearing of the hold,
    so no poll sends those credentials again.
    """
    mock_config_entry.add_to_hass(hass)

    async def _rejected() -> None:
        guard = mock_client_class.call_args.kwargs["login_guard"]
        await guard.before_submit()
        await guard.rejected()
        raise HuaweiOntAuthenticationError

    mock_client_class.return_value.fetch_data.side_effect = _rejected
    if step == "reauth":
        result = await mock_config_entry.start_reauth_flow(hass)
    else:
        result = await mock_config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], user_input
    )
    assert result["errors"] == {"base": "invalid_auth"}
    runtime = await async_get_runtime(hass)
    assert runtime.hold.current is None
    sent = {**ENTRY_DATA, **user_input}
    assert runtime.hold.is_rejected(mock_config_entry.entry_id, sent)
    assert runtime.hold.is_rejected(
        mock_config_entry.entry_id, mock_config_entry.data
    ) is (step == "reconfigure")


@pytest.mark.parametrize("evidence", ["digest", "entry_halt"])
async def test_reconfigure_never_resends_rejected_stored_credentials(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    evidence: str,
) -> None:
    """The stored password the ONT proved wrong is not reused (nothing sent)."""
    mock_config_entry.add_to_hass(hass)
    if evidence == "entry_halt":
        hass.config_entries.async_update_entry(
            mock_config_entry,
            data={**ENTRY_DATA, CONF_HALTED: HALT_CREDENTIALS_REJECTED},
        )
    else:
        await _reject(hass, mock_config_entry.entry_id)
    result = await mock_config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {CONF_URL: URL, CONF_USERNAME: USERNAME, CONF_ALLOW_HTTP: True},
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {CONF_PASSWORD: "password_rejected"}
    mock_client.fetch_data.assert_not_awaited()
    # Typed again by the owner, the same password is sent once more.
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_URL: URL,
            CONF_USERNAME: USERNAME,
            CONF_PASSWORD: PASSWORD,
            CONF_ALLOW_HTTP: True,
        },
    )
    assert result["reason"] == "reconfigure_successful"
    mock_client.fetch_data.assert_awaited_once()


async def test_reauth_refuses_credentials_the_page_refuses(
    hass: HomeAssistant, mock_config_entry: MockConfigEntry, mock_client: MagicMock
) -> None:
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reauth_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: ""}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {CONF_PASSWORD: "invalid_password"}
    mock_client.fetch_data.assert_not_awaited()


async def test_user_flow_requires_clean_counters(
    hass: HomeAssistant, mock_client_class: MagicMock
) -> None:
    """Only the first enrollment demands zero earlier failures."""
    result = await _start(hass)
    await hass.config_entries.flow.async_configure(result["flow_id"], USER_INPUT)
    assert mock_client_class.call_args.kwargs["first_enrollment"] is True


async def test_reauth_does_not_require_clean_counters(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client_class: MagicMock,
) -> None:
    """After a rejection the counter is one: reauth only needs the margin."""
    mock_config_entry.add_to_hass(hass)
    result = await mock_config_entry.start_reauth_flow(hass)
    await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_USERNAME: USERNAME, CONF_PASSWORD: "new-pass"}
    )
    assert mock_client_class.call_args.kwargs["first_enrollment"] is False
