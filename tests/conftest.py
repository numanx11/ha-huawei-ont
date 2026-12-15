"""Fixtures for the Huawei ONT integration tests."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from unittest.mock import MagicMock, patch

import pytest

from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.const import CONF_PASSWORD, CONF_URL, CONF_USERNAME, Platform
from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import MockConfigEntry

from custom_components.huawei_ont_monitor.const import (
    CONF_ALLOW_HTTP,
    CONF_FINGERPRINT,
    CONF_LOGIN_PROFILE,
    CONF_MODEL,
    CONF_PRODUCT,
    DOMAIN,
)
from custom_components.huawei_ont_monitor.huawei_ont import (
    LoginProfile,
    LogoutOutcome,
    OntData,
    RestartCheck,
    RestartOutcome,
    analyze_login_page,
    registry,
)
from custom_components.huawei_ont_monitor.huawei_ont.const import RESTART_PROBE_DELAY
from custom_components.huawei_ont_monitor.huawei_ont.parsers import (
    parse_device_page,
    parse_lan_port,
    parse_line_page,
    parse_optical_page,
    parse_pon_state,
    parse_setting,
    parse_system,
)
from custom_components.huawei_ont_monitor.runtime import Enrollment, async_get_runtime

from .lib.fake_ont import fixture
from .registry import TEST_ENTRY, TEST_REGISTRY

LAYOUT = TEST_ENTRY.layout

SERIAL = "48575443DEADBEEF"
URL = "http://192.168.100.1"
HOST = "192.168.100.1"
USERNAME = "admin"
PASSWORD = "s3cret-Pass"
ACQUIRED_AT = datetime(2026, 12, 13, 11, 55, tzinfo=UTC)
ENTRY_DATA = {
    CONF_URL: URL,
    CONF_USERNAME: USERNAME,
    CONF_PASSWORD: PASSWORD,
    CONF_ALLOW_HTTP: True,
    CONF_FINGERPRINT: None,
    CONF_PRODUCT: "HN8010Ts",
    CONF_MODEL: "hn8010ts_common5",
    CONF_LOGIN_PROFILE: "form_base64",
}


def enrolled(data: OntData) -> Enrollment:
    """Return a config flow's validated reading with a confirmed logout."""
    return Enrollment(data, LogoutOutcome.CONFIRMED, "verified")


@pytest.fixture(autouse=True)
def _test_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Use the registry entry bound to the synthetic login page (see tests/registry.py)."""
    monkeypatch.setattr(registry, "REGISTRY", TEST_REGISTRY)


def entry_state(entry: ConfigEntry) -> ConfigEntryState:
    """Return an entry's state (a call, so type checkers do not narrow it)."""
    return entry.state


def state_of(hass: HomeAssistant, entity_id: str) -> str:
    """Return the state of an entity, failing the test if it does not exist."""
    state = hass.states.get(entity_id)
    assert state is not None, f"{entity_id} does not exist"
    return state.state


def _fixture_name(path: str) -> str:
    """Return the synthetic fixture of an ONT page path."""
    return "hn8010ts_synthetic/" + path.rsplit("/", 1)[1].replace(".asp", ".html")


def synthetic_reading(acquired_at: datetime = ACQUIRED_AT) -> OntData:
    """Return the reading the client makes of the synthetic HN8010Ts fixtures."""
    device_page = fixture("hn8010ts_synthetic/deviceinfocut.html")
    line_page = fixture("hn8010ts_synthetic/smatontinfo.html")
    assert LAYOUT.system is not None
    assert LAYOUT.line is not None
    assert LAYOUT.lan is not None
    line, _ = parse_line_page(line_page, LAYOUT.line)
    assert line.link_time is not None
    settings = {
        action.key: parse_setting(fixture(_fixture_name(action.page_path)), action)
        for action in TEST_ENTRY.switches
    }
    return OntData(
        device=parse_device_page(device_page, LAYOUT),
        optical=parse_optical_page(
            fixture("hn8010ts_synthetic/opticinfo.html"), LAYOUT
        ),
        pon_state=parse_pon_state(device_page, LAYOUT),
        acquired_at=acquired_at,
        system=parse_system(device_page, LAYOUT.system)[0],
        line=line,
        lan_port=parse_lan_port(line_page, LAYOUT.lan)[0],
        pon_link_since=acquired_at - timedelta(seconds=line.link_time),
        settings=MappingProxyType(settings),
    )


@pytest.fixture
def ont_data() -> OntData:
    """Return a reading parsed from the synthetic HN8010Ts fixtures."""
    return synthetic_reading()


@pytest.fixture
def mock_client_class(ont_data: OntData) -> Generator[MagicMock]:
    """Patch the client class used by the integration and its config flow."""
    with patch(
        "custom_components.huawei_ont_monitor.runtime.HuaweiOntClient", autospec=True
    ) as client_class:
        client = client_class.return_value
        client.fetch_data.return_value = ont_data
        client.base_url = URL
        client.login_profile = LoginProfile.FORM_BASE64
        client.login_page = analyze_login_page(
            fixture("hn8010ts_synthetic/login.html"), TEST_REGISTRY
        )
        client.last_logout = LogoutOutcome.CONFIRMED
        client.last_logout_confirmed = True
        client.last_logout_token_shape = "verified"
        client.restart_pending = False
        client.action_pending = False
        client.last_result = None
        # The library's first verification step: nothing sent, come back later.
        client.verify_restart.return_value = RestartCheck(
            outcome=RestartOutcome.WAITING, retry_after=RESTART_PROBE_DELAY
        )

        def _abandon() -> RestartCheck | None:
            if not client.restart_pending:
                return None
            client.restart_pending = False
            return RestartCheck(outcome=RestartOutcome.UNVERIFIED)

        client.abandon_restart.side_effect = _abandon
        yield client_class


@pytest.fixture
def mock_client(mock_client_class: MagicMock) -> MagicMock:
    """Return the client instance the integration will use."""
    client: MagicMock = mock_client_class.return_value
    return client


@pytest.fixture
def mock_config_entry() -> MockConfigEntry:
    """Return a config entry for an ONT."""
    return MockConfigEntry(
        domain=DOMAIN,
        title="Huawei HN8010Ts",
        unique_id=SERIAL,
        data=ENTRY_DATA,
    )


@pytest.fixture
def platforms() -> list[Platform]:
    """Return the platforms to set up (all by default)."""
    return [Platform.BINARY_SENSOR, Platform.BUTTON, Platform.SENSOR, Platform.SWITCH]


@pytest.fixture
async def init_integration(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_client: MagicMock,
    ont_data: OntData,
    platforms: list[Platform],
) -> MockConfigEntry:
    """Set up the integration as right after its config flow (a mocked client).

    The flow's validated reading is handed to the setup, which never logs in.
    """
    (await async_get_runtime(hass)).stash(HOST, enrolled(ont_data))
    mock_config_entry.add_to_hass(hass)
    with patch("custom_components.huawei_ont_monitor.PLATFORMS", platforms):
        await hass.config_entries.async_setup(mock_config_entry.entry_id)
        await hass.async_block_till_done()
    mock_client.fetch_data.assert_not_awaited()
    return mock_config_entry
