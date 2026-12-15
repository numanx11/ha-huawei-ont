"""Only this module imports the implementation. All wire expectations live elsewhere."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from functools import partial
import getpass
from pathlib import Path
from unittest.mock import patch

import aiohttp

from homeassistant.config_entries import SOURCE_RECONFIGURE, SOURCE_USER, ConfigEntry
from homeassistant.const import (
    ATTR_ENTITY_ID,
    CONF_PASSWORD,
    CONF_URL,
    CONF_USERNAME,
    Platform,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er, issue_registry as ir

from custom_components.huawei_ont_monitor import runtime
from custom_components.huawei_ont_monitor.const import CONF_ALLOW_HTTP, DOMAIN
from custom_components.huawei_ont_monitor.coordinator import HuaweiOntCoordinator
from custom_components.huawei_ont_monitor.huawei_ont import (
    ActionOutcome,
    HuaweiOntClient,
    HuaweiOntError as ClientError,
    HuaweiOntLastAttemptError as LastAttempt,
    HuaweiOntParseError as ParseError,
    PonState,
    RestartCheck,
    cli,
)
from custom_components.huawei_ont_monitor.huawei_ont.const import (
    RESTART_LOGIN_DELAY,
    RESTART_PROBE_DELAY,
    RESTART_PROBE_INTERVAL,
    RESTART_VERIFY_TIMEOUT,
)

from .hn8010ts import PASSWORD, SERIAL, USER

__all__ = [
    "RESTART_LOGIN_DELAY",
    "RESTART_PROBE_DELAY",
    "RESTART_PROBE_INTERVAL",
    "RESTART_VERIFY_TIMEOUT",
    "ActionFailed",
    "Client",
    "ClientError",
    "LastAttempt",
    "Owner",
    "ParseError",
    "dump",
]

ActionFailed = HomeAssistantError

fast_client = partial(
    HuaweiOntClient, request_interval=0, login_delay=0, request_timeout=2
)


def pinned_client(*args: object, **kwargs: object) -> HuaweiOntClient:
    """A client whose caller states a pinned endpoint.

    The peer speaks plain HTTP only: this stands in for an HTTPS address
    pinned to the ONT's certificate (the transport is otherwise the same).
    """
    kwargs["endpoint_pinned"] = True
    return fast_client(*args, **kwargs)  # type: ignore[arg-type]


RestartEvidence = tuple[str, bool, bool, bool | None, bool, bool]
"""Outcome, seen down, session ended, PON re-registered, login sent, settled."""


def _evidence(check: RestartCheck) -> RestartEvidence:
    return (
        check.outcome.value,
        check.seen_unreachable,
        check.session_ended,
        check.pon_reregistered,
        check.verification_login,
        check.settled,
    )


@dataclass(frozen=True)
class Reading:
    model: str | None
    serial: str | None
    is_o5: bool
    tx: float | None
    rx: float | None
    temperature: float | None
    bias: float | None
    voltage: float | None


class Client:
    """Translate the public data model once for all scenarios."""

    def __init__(
        self,
        origin: str,
        session: aiohttp.ClientSession,
        password: str = PASSWORD,
        *,
        pinned: bool = False,
    ) -> None:
        """Create a real client using the caller's HTTP session."""
        factory = pinned_client if pinned else fast_client
        self.api = factory(origin, USER, password, session=session)

    async def read(self) -> Reading:
        data = await self.api.fetch_data()
        optical = data.optical
        return Reading(
            data.device.model,
            data.device.serial_number,
            data.pon_state == PonState.OPERATION,
            optical.tx_power,
            optical.rx_power,
            optical.temperature,
            optical.bias_current,
            optical.supply_voltage,
        )

    async def read_path(self, path: str) -> None:
        await self.api.fetch_pages([path])

    async def perform(self, key: str, value: bool | None = None) -> str:
        """Run a declared action on the enrolled ONT; return its outcome's value."""
        return (
            await self.api.perform(key, value, expected_serial=SERIAL)
        ).outcome.value

    async def verify_restart(self) -> RestartEvidence:
        """One verification step (see ``RestartEvidence``)."""
        return _evidence(await self.api.verify_restart())

    def restart_pending(self) -> bool:
        return self.api.restart_pending

    def logout_confirmed(self) -> bool:
        """Like ``confirmed``, as a call (type checkers do not narrow it)."""
        return self.api.last_logout_confirmed is True

    async def settings(self) -> dict[str, bool | None]:
        data = await self.api.fetch_data()
        return dict(data.settings)

    async def link_extras(self) -> tuple[str | None, int | None, bool | None]:
        """Return the line protocol, the LAN speed and whether link-since is known."""
        data = await self.api.fetch_data()
        mode = data.line.pon_mode.value if data.line and data.line.pon_mode else None
        speed = data.lan_port.speed if data.lan_port else None
        return mode, speed, data.pon_link_since is not None

    @property
    def confirmed(self) -> bool | None:
        return self.api.last_logout_confirmed


async def dump(origin: str, out: Path) -> int:
    with (
        patch.object(cli, "HuaweiOntClient", fast_client),
        patch.object(getpass, "getpass", return_value=PASSWORD),
    ):
        return await asyncio.to_thread(
            cli.main,
            [
                "dump",
                "--url",
                origin,
                "--allow-http",
                "--username",
                USER,
                "--output",
                str(out),
            ],
        )


class Owner:
    """Drive the normal configuration flow, entry lifecycle and coordinator."""

    def __init__(
        self, hass: HomeAssistant, origin: str, *, pinned: bool = False
    ) -> None:
        """Associate the owner actions with one HA instance.

        ``pinned``: the entry's client states a pinned endpoint (see
        ``pinned_client``), as an HTTPS entry with a fingerprint does.
        """
        self.hass = hass
        self.origin = origin
        self.pinned = pinned
        self.entry: ConfigEntry[HuaweiOntCoordinator] | None = None

    async def enroll(self) -> None:
        assert await self.try_enroll()

    async def try_enroll(self, password: str = PASSWORD) -> bool:
        # The restart button is disabled by default; this owner enabled it
        # (its registry entry exists before the entry adds the entity).
        er.async_get(self.hass).async_get_or_create(
            Platform.BUTTON, DOMAIN, f"{SERIAL}_restart"
        )
        flow = self.hass.config_entries.flow
        step = await flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        result = await flow.async_configure(
            step["flow_id"],
            {
                CONF_URL: self.origin,
                CONF_USERNAME: USER,
                CONF_PASSWORD: password,
                CONF_ALLOW_HTTP: True,
            },
        )
        if result["type"] is FlowResultType.FORM:
            assert result.get("errors"), result
            return False
        assert result["type"] is FlowResultType.CREATE_ENTRY, result
        self.entry = result["result"]
        await self.hass.async_block_till_done()
        return True

    @property
    def enrollment_logout(self) -> str | None:
        assert self.entry is not None
        return self.entry.runtime_data.enrollment_logout

    async def acknowledge_hold(self) -> None:
        state = await runtime.async_get_runtime(self.hass)
        assert state.hold.current is not None
        assert await state.async_acknowledge(state.hold.current.hold_id)

    async def reconfigure_with_stored_password(self) -> str | None:
        assert self.entry is not None
        flow = self.hass.config_entries.flow
        step = await flow.async_init(
            DOMAIN,
            context={"source": SOURCE_RECONFIGURE, "entry_id": self.entry.entry_id},
        )
        result = await flow.async_configure(
            step["flow_id"],
            {CONF_URL: self.origin, CONF_USERNAME: USER, CONF_ALLOW_HTTP: True},
        )
        return (result.get("errors") or {}).get(CONF_PASSWORD)

    async def standalone_session(self) -> str | None:
        state = await runtime.async_get_runtime(self.hass)
        async with aiohttp.ClientSession(
            cookie_jar=aiohttp.DummyCookieJar()
        ) as session:
            api = fast_client(
                self.origin,
                USER,
                PASSWORD,
                session=session,
                login_guard=state.guard(runtime.host_key(self.origin)),
            )
            await api.login()
            assert self.held
            return await api.logout()

    async def restart_without_entry(self) -> None:
        assert self.entry is None
        self.hass.data.pop(runtime.DATA_RUNTIME)
        await runtime.async_get_runtime(self.hass)

    @property
    def held(self) -> bool:
        return self.is_held()

    def is_held(self) -> bool:
        """Like ``held``, as a call (type checkers do not narrow it)."""
        return self.hass.data[runtime.DATA_RUNTIME].hold.current is not None

    @property
    def confirmed(self) -> bool | None:
        assert self.entry is not None
        return self.entry.runtime_data.client.last_logout_confirmed

    def issues(self) -> list[str]:
        """Translation keys of the integration's repair issues."""
        return sorted(
            issue.translation_key or ""
            for (domain, _), issue in ir.async_get(self.hass).issues.items()
            if domain == DOMAIN and issue.active
        )

    @property
    def restart_check(self) -> RestartEvidence | None:
        assert self.entry is not None
        check = self.entry.runtime_data.last_restart_check
        return None if check is None else _evidence(check)

    async def poll(self) -> bool:
        assert self.entry is not None
        coordinator = self.entry.runtime_data
        await coordinator.async_refresh()
        return coordinator.last_update_success

    def entity_id(self, platform: Platform, key: str) -> str:
        assert self.entry is not None
        unique_id = f"{self.entry.runtime_data.device_id}_{key}"
        entity_id = er.async_get(self.hass).async_get_entity_id(
            platform, "huawei_ont_monitor", unique_id
        )
        assert entity_id is not None, key
        return entity_id

    def state(self, platform: Platform, key: str) -> str | None:
        state = self.hass.states.get(self.entity_id(platform, key))
        return None if state is None else state.state

    async def switch(self, key: str, on: bool) -> None:
        """Flip a switch the way the owner does (a service call); raises on failure."""
        await self.hass.services.async_call(
            Platform.SWITCH,
            "turn_on" if on else "turn_off",
            {ATTR_ENTITY_ID: self.entity_id(Platform.SWITCH, key)},
            blocking=True,
        )

    async def perform(self, key: str, value: bool | None = None) -> None:
        """Ask the coordinator directly (an entity may be unavailable meanwhile)."""
        assert self.entry is not None
        await self.entry.runtime_data.async_perform(key, value)

    async def press_restart(self) -> None:
        await self.hass.services.async_call(
            Platform.BUTTON,
            "press",
            {ATTR_ENTITY_ID: self.entity_id(Platform.BUTTON, "restart")},
            blocking=True,
        )

    def restart_pending(self) -> bool:
        assert self.entry is not None
        return self.entry.runtime_data.restart_pending

    @property
    def last_action(self) -> tuple[str, str] | None:
        assert self.entry is not None
        last = self.entry.runtime_data.last_action
        return None if last is None else (last[0], ActionOutcome(last[1]).value)

    @property
    def halted(self) -> str | None:
        assert self.entry is not None
        return self.entry.runtime_data.halted

    async def reload(self) -> None:
        assert self.entry is not None
        assert await self.hass.config_entries.async_reload(self.entry.entry_id)
        await self.hass.async_block_till_done()

    async def restart(self) -> None:
        assert self.entry is not None
        entries = self.hass.config_entries
        assert await entries.async_unload(self.entry.entry_id)
        self.hass.data.pop(runtime.DATA_RUNTIME)
        assert await entries.async_setup(self.entry.entry_id)
        await self.hass.async_block_till_done()

    def _client(self, *args: object, **kwargs: object) -> HuaweiOntClient:
        factory = pinned_client if self.pinned else fast_client
        return factory(*args, **kwargs)  # type: ignore[arg-type]

    @contextmanager
    def fast_transport(self) -> Iterator[None]:
        with patch.object(runtime, "HuaweiOntClient", self._client):
            yield


@contextmanager
def rejection_store_unavailable() -> Iterator[None]:
    """Fail only the durable rejection write. The initial hold succeeds."""
    with patch.object(
        runtime.LoginHold, "async_reject", side_effect=runtime.LoginHoldNotClearedError
    ):
        yield
