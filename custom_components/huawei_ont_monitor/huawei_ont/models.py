"""Data models returned by the Huawei ONT client."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from types import MappingProxyType

__all__ = [
    "ActionOutcome",
    "ActionResult",
    "CredentialIssue",
    "DeviceInfo",
    "Duplex",
    "LanPortInfo",
    "LineInfo",
    "LoginPageIssue",
    "LoginProfile",
    "LogoutOutcome",
    "OntData",
    "OpticalInfo",
    "PonMode",
    "PonState",
    "RestartCheck",
    "RestartOutcome",
    "SystemInfo",
]


class PonState(StrEnum):
    """ONU activation state (ITU-T G.984.3 / G.9807.1), reported as ``O1``-``O7``.

    ``O5`` (operation) is the only state in which the ONT carries traffic.
    """

    INITIAL = "initial"  # O1
    STANDBY = "standby"  # O2
    SERIAL_NUMBER = "serial_number"  # O3
    RANGING = "ranging"  # O4
    OPERATION = "operation"  # O5
    INTERMITTENT_LOS = "intermittent_los"  # O6
    EMERGENCY_STOP = "emergency_stop"  # O7


class PonMode(StrEnum):
    """The line protocol the ONT reports (``ontPonMode``)."""

    GPON = "gpon"
    """ITU-T G.984 GPON (2.5/1.25 Gbit/s)."""

    SYMMETRIC_10G_GPON = "symmetric_10g_gpon"
    """ITU-T G.9807.1 XGS-PON (10/10 Gbit/s), written "Symmetric 10g-gpon"."""


class Duplex(StrEnum):
    """Duplex mode of an Ethernet port."""

    HALF = "half"
    FULL = "full"


class LoginProfile(StrEnum):
    """A login procedure the client can perform (see ``registry.py``)."""

    FORM_BASE64 = "form_base64"
    """POST ``/login.cgi`` with ``base64(password)`` and a ``GetRandCount.asp`` token."""


class LoginPageIssue(StrEnum):
    """Why a login page does not match a verified registry entry."""

    NOT_A_LOGIN_FORM = "not_a_login_form"
    """No login form (``txt_Username`` / ``txt_Password``)."""

    UNKNOWN_MODEL = "unknown_model"
    """The page declares no product, or one without a verified entry."""

    PROCEDURE_CHANGED = "procedure_changed"
    """The submit handler is missing, defined more than once, redefined, or
    its fingerprint differs from the verified one (or a helper it relies on
    is defined in the page)."""

    PAGE_VARIABLES = "page_variables"
    """A variable that selects the verified path (``CfgMode``, the login
    language...) is not the verified literal, or can change."""


class LogoutOutcome(StrEnum):
    """What the logout of a session achieved."""

    CONFIRMED = "confirmed"
    """Sent, and the session's protected page then got the logged-out answer."""

    UNCONFIRMED = "unconfirmed"
    """Sent, but the answer afterwards was not the logged-out answer (or the
    session had not been proven): the session may still be open."""

    TOKEN_UNRECOGNIZED = "token_unrecognized"  # noqa: S105 (not a secret)
    """Not sent: the logout token was not in the verified format."""

    FAILED = "failed"
    """A request of the logout failed (network or HTTP error)."""

    RESTARTED = "restarted"
    """Not sent: the restart request was dropped unanswered, as the ONT does
    when it restarts (which ends every session). Whether it did restart is
    only established by :meth:`HuaweiOntClient.verify_restart`."""


class ActionOutcome(StrEnum):
    """What a write action achieved (see :meth:`HuaweiOntClient.perform`)."""

    CONFIRMED = "confirmed"
    """Posted, and the page then showed the requested state."""

    ALREADY_SET = "already_set"
    """The page already showed the requested state: nothing was posted."""

    NOT_APPLIED = "not_applied"
    """Posted, but the page still showed the previous state afterwards."""

    UNCONFIRMED = "unconfirmed"
    """Posted, but the new state could not be read back (or the ONT answered
    a restart instead of restarting): the attempt stays unsettled."""

    RESTARTING = "restarting"
    """The restart was posted and the ONT dropped the request unanswered, as
    it does when it restarts. That alone proves nothing: the attempt stays
    unsettled until :meth:`HuaweiOntClient.verify_restart` establishes it."""


class RestartOutcome(StrEnum):
    """What one step of :meth:`HuaweiOntClient.verify_restart` established.

    Only about the restart; whether the attempt's record was settled is
    :attr:`RestartCheck.settled`.
    """

    WAITING = "waiting"
    """Nothing conclusive yet: try again after :attr:`RestartCheck.retry_after`
    seconds. Nothing was settled; no login was sent."""

    CONFIRMED = "confirmed"
    """The ONT restarted. Every piece of evidence was seen on the device, in
    this order, within the verification time: the restart's session served
    the restart page right before the form left; then the ONT stopped
    answering; then that session got exactly the logged-out page; then the
    one verification login (only on a pinned endpoint) found the enrolled
    serial number and a PON link time shorter than the time since the
    restart was sent."""

    NOT_RESTARTED = "not_restarted"
    """The ONT did not restart: the restart's session still got the device
    page of the enrolled ONT (it was then logged out), or the verification
    login found a PON link up since before the restart was sent."""

    UNVERIFIED = "unverified"
    """No proof either way, also when the evidence gathered without
    credentials looks like a restart but the endpoint is not pinned (no
    login is then sent: another device may answer at the address). The
    verification time ran out, the session ended without the ONT having been
    seen down, the link time is unknown or too close to the restart, or the
    caller gave up (:meth:`HuaweiOntClient.abandon_restart`)."""


class CredentialIssue(StrEnum):
    """Why credentials cannot be sent the way the login page would send them."""

    USERNAME_EMPTY = "username_empty"
    PASSWORD_EMPTY = "password_empty"  # noqa: S105 (not a secret)
    USERNAME_CHARACTERS = "username_characters"
    PASSWORD_CHARACTERS = "password_characters"  # noqa: S105 (not a secret)
    USERNAME_TOO_LONG = "username_too_long"
    PASSWORD_TOO_LONG = "password_too_long"  # noqa: S105 (not a secret)


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceInfo:
    """Identity of the ONT, from its ``stDeviceInfo`` record."""

    model: str | None = None
    serial_number: str | None = None
    """The 16 hexadecimal digit serial number; identifies the ONT."""

    hardware_version: str | None = None
    software_version: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class OpticalInfo:
    """Readings of the ONT's optical module (its ``stOpticInfo`` record)."""

    rx_power: float | None = None
    """Received optical power in dBm."""

    tx_power: float | None = None
    """Transmitted optical power in dBm."""

    temperature: float | None = None
    """Module temperature in degrees Celsius."""

    supply_voltage: float | None = None
    """Module supply voltage in volts."""

    bias_current: float | None = None
    """Laser bias current in milliamperes."""

    unexpected: frozenset[str] = frozenset()
    """Readings whose value was written in an unexpected way (neither the
    known representation nor the ``--`` placeholder); they are ``None``."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SystemInfo:
    """Load and temperature of the ONT itself (variables of its device page)."""

    cpu_usage: float | None = None
    """CPU usage in percent."""

    memory_usage: float | None = None
    """Memory usage in percent."""

    cpu_temperature: float | None = None
    """CPU temperature in degrees Celsius."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LineInfo:
    """The PON line as the ONT's status page reports it."""

    pon_mode: PonMode | None = None
    """The line protocol (``ontPonMode``, in the scope the entry names: on the
    HN8010Ts the one ``GetAccessMode`` declares, not the page's default)."""

    pon_state: PonState | None = None
    """The activation state the same page reports (``gponStatus``)."""

    link_time: int | None = None
    """Seconds since the PON link came up (``LinkTime``)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LanPortInfo:
    """The ONT's Ethernet port (its ``GEInfo`` record)."""

    link_up: bool | None = None
    speed: int | None = None
    """Negotiated speed in Mbit/s (``None`` while the link is down)."""

    duplex: Duplex | None = None
    """Negotiated duplex mode (``None`` while the link is down)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ActionResult:
    """What one write action did."""

    key: str
    """The action's key in the registry entry."""

    outcome: ActionOutcome
    state: bool | None = None
    """For a switch: the state the page showed last (``None`` if unread)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class RestartCheck:
    """The evidence one step of :meth:`HuaweiOntClient.verify_restart` gathered.

    The evidence (``seen_unreachable``, ``session_ended``,
    ``pon_reregistered``), what the verification login did (``logout``) and
    whether the attempt was settled (``settled``) are reported separately
    from the outcome.
    """

    outcome: RestartOutcome
    seen_unreachable: bool = False
    """A probe of the restart's session after the form left found no
    connection or no answer (before that session was seen ended)."""

    session_ended: bool = False
    """The restart's session then got exactly the logged-out page."""

    pon_reregistered: bool | None = None
    """The verification reading's PON link came up after the restart was
    sent (``True``) or before it (``False``); ``None``: no verification
    reading, no link time (or not in ``O5``), or a link time too close to
    the restart to tell. A re-registration alone is no proof of a restart: a
    fiber outage does it too."""

    verification_login: bool = False
    """The one verification login was sent."""

    logout: LogoutOutcome | None = None
    """What the logout of the session this step ended achieved: the
    verification login's, or the restart's own session's when it was still
    open (``None``: no session was ended)."""

    settled: bool = False
    """The login guard was told that the attempt left nothing open (only for
    :attr:`RestartOutcome.CONFIRMED` with a confirmed logout); otherwise its
    record stays."""

    retry_after: float | None = None
    """For :attr:`RestartOutcome.WAITING`: seconds until the next step can
    send something."""

    data: OntData | None = None
    """The reading of the one verification login, if it was made."""


@dataclass(frozen=True, slots=True, kw_only=True)
class OntData:
    """One complete reading of the ONT."""

    device: DeviceInfo
    optical: OpticalInfo
    pon_state: PonState | None = None
    """ONU activation state (the device page's ``ONTInfo`` record), ``None``
    if the line page reports another one."""

    acquired_at: datetime | None = None
    """When the reading was taken (timezone aware), if known."""

    system: SystemInfo = field(default_factory=SystemInfo)
    line: LineInfo | None = None
    """The line page's values (``None``: the entry has no line page, or the
    ONT did not serve it)."""

    lan_port: LanPortInfo | None = None
    """The Ethernet port (``None``: not declared, or not served)."""

    pon_link_since: datetime | None = None
    """When the PON link came up: the line page's ``LinkTime`` before the
    moment that page arrived, in whole seconds; only while in ``O5``."""

    settings: Mapping[str, bool | None] = field(
        default_factory=lambda: MappingProxyType({})
    )
    """State of each declared switch action, by key (``None`` if unread)."""

    unexpected: frozenset[str] = frozenset()
    """Values beyond the optical readings that were written in an unexpected
    way (they are ``None``), or that contradict each other (``pon_state``)."""

    @property
    def link_up(self) -> bool | None:
        """Return whether the ONT is registered on the PON (``O5``), or ``None``."""
        if self.pon_state is None:
            return None
        return self.pon_state is PonState.OPERATION
