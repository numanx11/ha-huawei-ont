"""Diagnostics support for the Huawei ONT integration.

Diagnostics are built from a closed list of typed values: numbers, booleans,
enum values, fixed page identifiers and fixed categories. Nothing is copied
from the device or the config entry in bulk, and no text from the device is
included: the model only as one of a fixed list of known models (otherwise
``"other"``), versions and the serial number only as "reported" flags, and
never the optical module's serial number or the manufacture information
(the parsers do not even read them). New fields stay out until they are
added here on purpose.

The values added with the line page, the device's load and the switches are
numbers, booleans and enum values too; the PON link time as seconds (not a
date), and the last write action as its key and a fixed outcome. The
verification of this entry's last restart is a fixed outcome, the evidence
flags, whether the verification login was sent, its logout's fixed outcome
and whether the attempt was settled, each separately (only the entry that
sent the restart reports one).

Logout outcomes are reported for two scopes: ``enrollment`` is the login of
the config flow that created (or last re-authenticated or reconfigured) the
entry, as handed to this setup (``null`` after a restart); ``client`` is the
coordinator's own last poll.
"""

from __future__ import annotations

from typing import Any

from homeassistant.const import CONF_URL
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError

from .const import CONF_PRODUCT, DEFAULT_URL, HALT_CREDENTIALS_REJECTED, HALT_REASONS
from .coordinator import HuaweiOntConfigEntry
from .huawei_ont import (
    ActionOutcome,
    LogoutOutcome,
    RestartCheck,
    RestartOutcome,
    __version__ as library_version,
)
from .huawei_ont.safe import known_model
from .runtime import enrolled_entry, transport_mode

# Translation keys the coordinator raises (fixed categories).
_ERROR_CATEGORIES = frozenset(
    {
        "account_locked",
        "action_not_applied",
        "action_unavailable",
        "action_unconfirmed",
        "cannot_connect",
        "entry_changed",
        "invalid_credentials",
        "certificate_mismatch",
        "halted",
        "hold_not_saved",
        "invalid_auth",
        "last_attempt",
        "login_outcome_unknown",
        "login_paused",
        "login_unverified",
        "parse_error",
        "restarting",
        "session_lost",
        "unknown_error",
        "unsupported",
        "waiting_for_first_update",
        *HALT_REASONS,
        HALT_CREDENTIALS_REJECTED,
    }
)
_STOP_REASONS = HALT_REASONS | {HALT_CREDENTIALS_REJECTED}


_READINGS = frozenset(
    {"rx_power", "tx_power", "temperature", "supply_voltage", "bias_current"}
)
# Names OntData.unexpected may hold (anything else is not reported).
_UNEXPECTED = frozenset(
    {
        "cpu_usage",
        "memory_usage",
        "cpu_temperature",
        "pon_mode",
        "line_pon_state",
        "link_time",
        "lan_port",
        "lan_link",
        "lan_speed",
        "lan_duplex",
        "pon_state",
        "status_leds",
        "power_saving",
    }
)
_ACTIONS = frozenset({"status_leds", "power_saving", "restart"})
_TOKEN_SHAPES = frozenset(
    {
        "verified",
        "logged_out_page",
        "not_http_200",
        "not_text_html",
        "empty",
        "bom_hex48",
        "hex48_no_bom",
        "bom_hex48_uppercase",
        "bom_hex_other_length",
        "hex_other_length_no_bom",
        "several_boms",
        "hex_with_whitespace",
        "markup",
        "other",
    }
)


def _logout(outcome: LogoutOutcome | None) -> str | None:
    return None if outcome is None else LogoutOutcome(outcome).value


def _shape(shape: str | None) -> str | None:
    if shape is None:
        return None
    return shape if shape in _TOKEN_SHAPES else "other"


def _error_category(error: BaseException | None) -> str | None:
    if error is None:
        return None
    if isinstance(error, HomeAssistantError) and error.translation_key in (
        _ERROR_CATEGORIES
    ):
        return error.translation_key
    return "other"


def _number(value: float | None) -> float | None:
    return None if value is None else float(value)


def _action(last: tuple[str, ActionOutcome] | None) -> dict[str, str] | None:
    if last is None:
        return None
    key, outcome = last
    return {
        "key": key if key in _ACTIONS else "other",
        "outcome": ActionOutcome(outcome).value,
    }


def _restart_check(check: RestartCheck | None) -> dict[str, Any] | None:
    if check is None:
        return None
    return {
        "outcome": RestartOutcome(check.outcome).value,
        "seen_unreachable": bool(check.seen_unreachable),
        "session_ended": bool(check.session_ended),
        "pon_reregistered": (
            None if check.pon_reregistered is None else bool(check.pon_reregistered)
        ),
        "verification_login": bool(check.verification_login),
        "logout": None if check.logout is None else LogoutOutcome(check.logout).value,
        "settled": bool(check.settled),
    }


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: HuaweiOntConfigEntry
) -> dict[str, Any]:
    """Return diagnostics for a config entry."""
    coordinator = entry.runtime_data
    client = coordinator.client
    data = coordinator.data_or_none
    halted = coordinator.halted
    enrolled = enrolled_entry(entry.data)
    diagnostics: dict[str, Any] = {
        "library_version": library_version,
        "entry": {
            "transport": transport_mode(entry.data) or "not_accepted",
            "default_address": entry.data[CONF_URL] == DEFAULT_URL,
            "identified_by_serial": entry.unique_id is not None,
            "enrolled_model": known_model(entry.data.get(CONF_PRODUCT)),
            "enrolled_registry_entry": enrolled.key if enrolled else None,
            "enrolled_login_profile": enrolled.login.profile if enrolled else None,
            "halted": (halted if halted in _STOP_REASONS else "other")
            if halted
            else None,
            "polling_disabled": entry.pref_disable_polling,
        },
        "enrollment": {
            "logout": _logout(coordinator.enrollment_logout),
            "logout_token_shape": _shape(coordinator.enrollment_logout_token_shape),
        },
        "client": {
            "scope": "coordinator",
            "login_profile": client.login_profile,
            "last_logout": _logout(client.last_logout),
            "last_logout_confirmed": client.last_logout_confirmed,
            "last_logout_token_shape": _shape(client.last_logout_token_shape),
        },
        "coordinator": {
            "last_update_success": coordinator.last_update_success,
            "last_error": _error_category(coordinator.last_exception),
            "login_paused": coordinator.login_hold_active(),
            "update_interval_seconds": (
                coordinator.update_interval.total_seconds()
                if coordinator.update_interval
                else None
            ),
            "restart_pending": coordinator.restart_pending,
            "restart_owner": coordinator.owns_restart,
        },
        "actions": {
            "declared": sorted(
                action.key
                for action in coordinator.model.actions
                if action.key in _ACTIONS
            ),
            "last": _action(coordinator.last_action),
            "last_restart_check": _restart_check(coordinator.last_restart_check),
        },
        "device": None,
        "optical": None,
        "pon_state": None,
        "link_up": None,
        "system": None,
        "line": None,
        "lan_port": None,
        "settings": None,
        "unexpected_representation": None,
    }
    if data is None:
        return diagnostics
    device = data.device
    optical = data.optical
    diagnostics.update(
        {
            "device": {
                "model": known_model(device.model),
                "hardware_version_reported": device.hardware_version is not None,
                "software_version_reported": device.software_version is not None,
                "serial_number_reported": device.serial_number is not None,
            },
            "optical": {
                "rx_power_dbm": _number(optical.rx_power),
                "tx_power_dbm": _number(optical.tx_power),
                "temperature_c": _number(optical.temperature),
                "supply_voltage_v": _number(optical.supply_voltage),
                "bias_current_ma": _number(optical.bias_current),
                "unexpected_representation": sorted(
                    name for name in optical.unexpected if name in _READINGS
                ),
            },
            "pon_state": data.pon_state,
            "link_up": data.link_up,
            "system": {
                "cpu_usage_percent": _number(data.system.cpu_usage),
                "memory_usage_percent": _number(data.system.memory_usage),
                "cpu_temperature_c": _number(data.system.cpu_temperature),
            },
            "line": None
            if data.line is None
            else {
                "pon_mode": data.line.pon_mode,
                "pon_state": data.line.pon_state,
                "link_seconds": (
                    int(data.line.link_time)
                    if data.line.link_time is not None
                    else None
                ),
                "link_up_since_reported": data.pon_link_since is not None,
            },
            "lan_port": None
            if data.lan_port is None
            else {
                "link_up": data.lan_port.link_up,
                "speed_mbps": (
                    int(data.lan_port.speed)
                    if data.lan_port.speed is not None
                    else None
                ),
                "duplex": data.lan_port.duplex,
            },
            "settings": {
                key: bool(value) if value is not None else None
                for key, value in sorted(data.settings.items())
                if key in _ACTIONS
            },
            "unexpected_representation": sorted(
                name for name in data.unexpected if name in _UNEXPECTED
            ),
        }
    )
    return diagnostics
