"""The registry of verified models: one immutable entry per model and variant.

A :class:`ModelEntry` ties together everything the client needs for one
verified model and firmware variant:

* :class:`LoginSpec`: how its login page must look before credentials are
  sent (a fingerprint of the submit handler, the page variables that select
  the verified path, the lock evidence), what the login and logout send, and
  what the device answers without a session;
* :class:`PageLayout`: the status pages and their records (names, argument
  counts, positions, units, scales) and the page variables read, each with
  the scope that declares it (:class:`PageVariable`);
* the name of its synthetic fixture set under ``tests/fixtures/``;
* its write actions (:class:`ActionSpec`): only declared actions exist,
  each one login, one form POST exactly as the web interface sends it, a
  read-back of the new state and the logout.

The client resolves the entry once, from the login page and before any
credential, and uses that entry for the login, the parsing and the logout.
Only a page that matches an entry gets credentials; every other page can
still be inspected without credentials.

The entries describe the protocol in the project's own terms. The submit
handler is identified by a SHA-256 fingerprint (see ``jstokens.py``), not by a
copy of its code.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
import re
from types import MappingProxyType

from .jsparse import JsKind
from .models import Duplex, LoginProfile, PonMode

__all__ = [
    "HN8010TS_COMMON5",
    "PAGE_LEVEL",
    "REGISTRY",
    "ActionSpec",
    "CredentialRules",
    "LanPortRecord",
    "LinePage",
    "LockVariables",
    "LoggedOutSignature",
    "LoginSpec",
    "ModelEntry",
    "PageLayout",
    "PageVariable",
    "Reading",
    "SystemVariables",
    "TokenRule",
    "TokenSource",
    "VariableScope",
    "entries",
    "entry_for",
    "known_records",
    "verified_products",
]

UTF8_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True, slots=True, kw_only=True)
class TokenRule:
    """The exact wire format of a token answer.

    HTTP 200 with this media type; the body is exactly ``prefix`` (once)
    followed by exactly ``hex_digits`` lowercase ASCII hexadecimal digits
    (``0-9a-f``, the alphabet the reference device uses), nothing else. The
    digits are used as they arrived.
    """

    content_type: str = "text/html"
    prefix: bytes = UTF8_BOM
    hex_digits: int = 48


@dataclass(frozen=True, slots=True, kw_only=True)
class LoggedOutSignature:
    """How the device answers a protected request without a valid session.

    Recorded on the reference device for every protected page and for the
    logout token request: HTTP 200, media type ``content_type``, exactly
    ``size`` bytes of UTF-8 (no byte order mark) that are, apart from
    whitespace between elements, exactly this XHTML document: the
    ``doctype``; ``<html>`` with only the ``namespace``; ``<head>`` with the
    ``meta`` elements (in this order, each with exactly its attributes), the
    ``title`` and one script element (``script_type``, optionally the
    legacy ``language`` attribute) whose code is exactly
    ``var <redirect_variable> = '<target>'; top.location.replace(<redirect_variable>);``;
    an empty ``<body>``. No comment, text, other element or attribute.

    The client also keeps the bytes it received without a cookie right
    before the login: the old session must get exactly those bytes after the
    logout.
    """

    status: int = 200
    content_type: str = "text/html"
    size: int = 602
    doctype: str = (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">'
    )
    namespace: str = "http://www.w3.org/1999/xhtml"
    meta: tuple[Mapping[str, str], ...] = (
        MappingProxyType(
            {"content": "text/html; charset=utf-8", "http-equiv": "Content-Type"}
        ),
        MappingProxyType(
            {"http-equiv": "X-UA-Compatible", "content": "IE=edge;chrome=1"}
        ),
        MappingProxyType({"content": "no-cache", "http-equiv": "Pragma"}),
    )
    """The ``<meta>`` elements in order, each with exactly these attributes."""

    title: str = "Waiting..."
    script_type: str = "text/javascript"
    redirect_variable: str = "pageName"
    target: str = "/"


@dataclass(frozen=True, slots=True, kw_only=True)
class LockVariables:
    """The login page variables that carry the lock evidence."""

    failed: str = "LoginTimes"
    mode_check: str = "ModeCheckTimes"
    threshold: str = "errloginlockNum"
    fail_stat: str = "FailStat"
    countdown: str = "LockLeftTime"
    countdown_writes: int = 1
    """How often the page decrements ``countdown`` by one in a function (its
    display timer): the only write accepted besides the declaration."""

    captured_threshold: int = 3
    """The lockout threshold the capture showed. A first enrollment needs
    exactly this threshold, both failure counters at zero, ``fail_stat`` 0
    and no countdown (the captured first-run baseline)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CredentialRules:
    """What the login page itself accepts before it sends anything."""

    username_required: bool = True
    password_required: bool = True
    printable_ascii: bool = True
    """Only characters U+0020 to U+007E (spaces kept as typed): the encoding of
    anything else by the page's helpers is not verified."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginSpec:
    """One verified login procedure and the login page that selects it."""

    profile: LoginProfile

    # -- The login page -------------------------------------------------------
    handler: str
    """The submit handler: called by the login button and the Enter key."""

    submit_control: str
    """The ``id`` of the login button: the only element with that ``id``, an
    ``<input type="button">`` (or ``submit``) or a ``<button>``, whose
    ``onclick`` is exactly one call of :attr:`handler`."""

    handler_sha256: str
    """Fingerprint of the handler's definition (``jstokens.handler_fingerprint``)."""

    handler_tokens: int
    """Token count of that definition (a structural check that can be shown)."""

    external_helpers: tuple[str, ...]
    """Functions the handler calls that come from the page's external scripts
    and must not be defined or assigned in the page itself."""

    required_literals: Mapping[str, str]
    """Page variables that select the verified path: each declared once with
    exactly this string literal and never written otherwise."""

    language_variable: str
    language_sources: frozenset[str]
    """Every assignment to ``language_variable`` (and its declaration) assigns
    one of these names, nothing else."""

    lock: LockVariables = field(default_factory=LockVariables)
    credentials: CredentialRules = field(default_factory=CredentialRules)

    # -- What the login sends -------------------------------------------------
    token_path: str
    token: TokenRule
    """The login token answer."""

    login_path: str
    fields: tuple[str, str, str, str]
    """Login form fields in posting order: user, password, language, token."""

    language: str
    cookie_name: str
    pre_login_cookie: str
    """Value of the cookie the login request carries."""

    session_prefix: str
    """How the value of the session cookie the device sets starts."""

    session_hex_digits: int
    """Exactly this many hexadecimal digits follow ``session_prefix``."""

    session_suffix: str
    """And then exactly this, nothing else. Any other value of the session
    cookie is not owned: no protected request carries it."""

    def session_value_ok(self, value: str) -> bool:
        """Return whether ``value`` is a session cookie value of the verified form.

        Exactly the prefix, :attr:`session_hex_digits` lowercase hexadecimal
        digits (the recorded alphabet) and the suffix.
        """
        digits = value.removeprefix(self.session_prefix).removesuffix(
            self.session_suffix
        )
        return (
            value == f"{self.session_prefix}{digits}{self.session_suffix}"
            and len(digits) == self.session_hex_digits
            and re.fullmatch(r"[0-9a-f]+", digits) is not None
        )

    # -- Logout ---------------------------------------------------------------
    session_token_path: str
    session_token: TokenRule
    """The logout token answer (specified on its own, like :attr:`token`)."""

    logout_path: str
    logout_field: str
    logged_out: LoggedOutSignature = field(default_factory=LoggedOutSignature)


@dataclass(frozen=True, slots=True)
class Reading:
    """Where one optical reading sits in the optical record and how it is written."""

    name: str
    index: int
    kind: JsKind
    """The literal's kind. A string is decoded, then read as a plain decimal
    (leading spaces allowed); a number literal likewise."""

    scale: float
    """Factor from the written value to :attr:`unit`."""

    unit: str
    bounds: tuple[float, float]
    """Values outside are rejected (no module reports them); not alarm limits."""


@dataclass(frozen=True, slots=True)
class VariableScope:
    """The scope whose declaration of a page variable is read.

    The page level (:data:`PAGE_LEVEL`, ``function`` ``None``): the page's
    own variable, declared outside every function body. A named function:
    that function's own variable, declared in its body (outside nested
    functions); the function must be defined exactly once, as a page-level
    statement, and never written otherwise.
    """

    function: str | None = None

    def __str__(self) -> str:
        """Describe the scope (``page level`` or ``function <name>()``)."""
        return "page level" if self.function is None else f"function {self.function}()"


PAGE_LEVEL = VariableScope()
"""The page's own variables, declared outside every function."""


@dataclass(frozen=True, slots=True)
class PageVariable:
    """A page variable a reading comes from, and the scope that declares it.

    The value is that scope's one declaration of ``name``: exactly one
    declaration in :attr:`scope`, with a complete string literal (decoded),
    and no write to that scope's variable; every inline script readable.
    Declarations and writes of other scopes are irrelevant (they declare or
    change another variable of the same name), not ambiguous: a page can
    declare a generic default at page level and the actual value in a
    function, or the value only in a function.
    """

    name: str
    scope: VariableScope
    """Where the declaration that is read sits (see :class:`VariableScope`)."""


@dataclass(frozen=True, slots=True, kw_only=True)
class SystemVariables:
    """Variables of the device page with the ONT's own load and temperature.

    The usages as ``'<integer>%'``, the temperature as ``'<integer>'`` (°C),
    after the string's escapes are decoded.
    """

    cpu_usage: PageVariable
    memory_usage: PageVariable
    cpu_temperature: PageVariable


@dataclass(frozen=True, slots=True, kw_only=True)
class LinePage:
    """The status page that describes the PON line."""

    path: str
    link_time: PageVariable
    """Seconds since the PON link came up, a string of digits."""

    pon_mode: PageVariable
    """The line protocol, read in the scope that the web interface shows."""

    pon_status: PageVariable
    """The activation state ``O1``-``O7``, cross-checked with the device page."""

    pon_modes: Mapping[str, PonMode]
    """Decoded ``pon_mode`` literal (lower case) to its protocol."""


@dataclass(frozen=True, slots=True, kw_only=True)
class LanPortRecord:
    """The record that describes the Ethernet port, and its codes."""

    path: str
    record: str = "GEInfo"
    arguments: int = 4
    duplex_index: int = 1
    speed_index: int = 2
    status_index: int = 3
    duplex: Mapping[str, Duplex]
    speeds: Mapping[str, int]
    """Speed code to Mbit/s."""

    status: Mapping[str, bool] = field(
        default_factory=lambda: MappingProxyType({"1": True})
    )
    """Status code to link up (``True``) or down (``False``): only the codes
    the evidence shows. Any other code leaves the link state unknown."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PageLayout:
    """The status pages of a verified model and the records they carry."""

    device_path: str
    optical_path: str
    device_record: str
    device_arguments: int
    serial_index: int
    hardware_index: int
    software_index: int
    model_index: int
    ont_record: str
    ont_arguments: int
    pon_state_index: int
    optic_record: str
    optic_arguments: int
    readings: tuple[Reading, ...]
    other_records: Mapping[str, int]
    """Further records of these pages (never a source of values)."""

    sensitive_positions: Mapping[str, frozenset[int]]
    """Record arguments that identify the device or carry free text; the
    developer tool redacts them in saved pages."""

    system: SystemVariables | None = None
    """The device page's load and temperature variables, if verified."""

    line: LinePage | None = None
    """The line status page, if verified (one more page per reading)."""

    lan: LanPortRecord | None = None
    """The Ethernet port record, if verified (on the line page: no extra page)."""

    @property
    def page_paths(self) -> tuple[str, ...]:
        """Return the pages a reading uses (each once, in reading order)."""
        paths = [self.device_path, self.optical_path]
        for extra in (self.line, self.lan):
            if extra is not None and extra.path not in paths:
                paths.append(extra.path)
        return tuple(paths)

    @property
    def records(self) -> dict[str, int]:
        """Return every record name of these pages and its argument count."""
        records = {
            self.optic_record: self.optic_arguments,
            self.device_record: self.device_arguments,
            self.ont_record: self.ont_arguments,
            **self.other_records,
        }
        if self.lan is not None:
            records[self.lan.record] = self.lan.arguments
        return records


class TokenSource(StrEnum):
    """Where the web interface takes an action form's token from."""

    NONE = "none"
    """The form carries no token."""

    SESSION_TOKEN = "session_token"  # noqa: S105 (not a secret)
    """A fresh token from the entry's session token path (as for the logout),
    in the same verified format."""

    PAGE_INPUT = "page_input"
    """The value of a hidden input of the action's page."""


@dataclass(frozen=True, slots=True, kw_only=True)
class ActionSpec:
    """A write action a verified model declares.

    Only declared actions exist. Each is performed as one owner action: the
    login, a read of :attr:`page_path` (the current state, or the token), at
    most one POST of exactly the web interface's form to :attr:`form_path`,
    a read-back that confirms the new state, and the logout, under the same
    lock and durable login hold as a reading. A ``switch`` posts nothing when
    the page already shows the requested state. A restart
    (:attr:`ends_session`) is never answered: the dropped request is its
    success, the restart ends the session (no logout).
    """

    key: str
    platform: str
    """``switch`` or ``button``."""

    page_path: str
    """The page that shows the current state (switch) or holds the token."""

    form_path: str
    """Where the form is posted, with the web interface's query string."""

    value_field: str | None = None
    """Switch: the form field that carries the new state."""

    state_variable: PageVariable | None = None
    """Switch: the page variable with the current state, and its scope (see
    :class:`PageVariable`)."""

    values: Mapping[bool, str] = field(default_factory=lambda: MappingProxyType({}))
    """Switch: the literal for on and for off, as posted and as read back."""

    token_source: TokenSource = TokenSource.NONE
    token_field: str | None = None
    token_input: str | None = None
    """``PAGE_INPUT``: the ``id`` (or ``name``) of the page's hidden input."""

    token_pattern: str | None = None
    """``PAGE_INPUT``: what the hidden input's value must fully match."""

    ends_session: bool = False
    """The device restarts: the request is not answered and every session ends."""

    evidence: str
    assumed: tuple[str, ...] = ()
    """What was not observed on the device (shown in the documentation)."""

    def form(self, value: bool | None, token: str | None) -> dict[str, str]:
        """Return the form in the web interface's field order."""
        fields: dict[str, str] = {}
        if self.value_field is not None and value is not None:
            fields[self.value_field] = self.values[value]
        if self.token_field is not None and token is not None:
            fields[self.token_field] = token
        return fields

    def state_of(self, literal: str) -> bool | None:
        """Return the switch state a page literal stands for (``None``: unknown)."""
        for state, written in self.values.items():
            if written == literal:
                return state
        return None


@dataclass(frozen=True, slots=True, kw_only=True)
class ModelEntry:
    """One verified model and firmware variant."""

    key: str
    """Stable identifier, stored with an enrolled device."""

    product: str
    """The product name the login page declares."""

    variant: str
    """What distinguishes this variant (configuration mode, language)."""

    evidence: str
    """What the entry was verified against."""

    login: LoginSpec
    layout: PageLayout
    fixtures: str
    """Directory of the entry's synthetic fixtures under ``tests/fixtures/``."""

    actions: tuple[ActionSpec, ...] = ()

    def action(self, key: str) -> ActionSpec | None:
        """Return the declared action ``key``, if any."""
        for action in self.actions:
            if action.key == key:
                return action
        return None

    @property
    def switches(self) -> tuple[ActionSpec, ...]:
        """Return the declared switch actions (their state is read at each poll)."""
        return tuple(action for action in self.actions if action.platform == "switch")

    @property
    def poll_paths(self) -> tuple[str, ...]:
        """Return every page a reading reads: the status pages, then the switches'."""
        paths = list(self.layout.page_paths)
        for action in self.switches:
            if action.page_path not in paths:
                paths.append(action.page_path)
        return tuple(paths)


_HN8010TS_LOGIN = LoginSpec(
    profile=LoginProfile.FORM_BASE64,
    handler="LoginSubmit",
    submit_control="loginbutton",
    handler_sha256="8ce65ddb263876335218beb0c48afee69825a1811465a131acafa045dde032a6",
    handler_tokens=860,
    external_helpers=("base64encode", "webSubmitForm"),
    required_literals=MappingProxyType(
        {
            "CfgMode": "COMMON5",
            "DBAA1": "0",
            "Var_DefaultLang": "english",
            "Var_LastLoginLang": "english",
        }
    ),
    language_variable="Language",
    language_sources=frozenset(
        {"Var_DefaultLang", "Var_LastLoginLang", "paralanguage"}
    ),
    token_path="/asp/GetRandCount.asp",  # noqa: S106 (a path, not a secret)
    # Recorded: a UTF-8 byte order mark and 48 lowercase hexadecimal digits.
    token=TokenRule(content_type="text/html", prefix=UTF8_BOM, hex_digits=48),
    login_path="/login.cgi",
    fields=("UserName", "PassWord", "Language", "x.X_HW_Token"),
    language="english",
    cookie_name="Cookie",
    pre_login_cookie="body:Language:english:id=-1",
    session_prefix="sid=",
    session_hex_digits=64,
    session_suffix=":Language:english:id=1",
    session_token_path="/html/ssmp/common/GetRandToken.asp",  # noqa: S106
    # Recorded independently of the login token, in the same format.
    session_token=TokenRule(content_type="text/html", prefix=UTF8_BOM, hex_digits=48),
    logout_path="/logout.cgi?RequestFile=html/logout.html",
    logout_field="x.X_HW_Token",
)

_HN8010TS_LAYOUT = PageLayout(
    device_path="/html/ssmp/deviceinfo/deviceinfocut.asp",
    optical_path="/html/amp/opticinfo/opticinfo.asp",
    device_record="stDeviceInfo",
    device_arguments=11,
    serial_index=1,
    hardware_index=2,
    software_index=3,
    model_index=4,
    ont_record="ONTInfo",
    ont_arguments=3,
    pon_state_index=2,
    optic_record="stOpticInfo",
    optic_arguments=16,
    # Every stOpticInfo argument is a string literal with \xNN escapes, the
    # decimal point included ("\x206\x2e35", "\x2d23\x2e37", "3289", "57",
    # "20", "\x2d\x2d"): seen on the first live install (2026-12-14).
    readings=(
        Reading("tx_power", 2, JsKind.STRING, 1.0, "dBm", (-45.0, 15.0)),
        Reading("rx_power", 3, JsKind.STRING, 1.0, "dBm", (-45.0, 15.0)),
        Reading("supply_voltage", 4, JsKind.STRING, 0.001, "V", (2.0, 5.5)),
        Reading("temperature", 5, JsKind.STRING, 1.0, "°C", (-40.0, 125.0)),
        Reading("bias_current", 6, JsKind.STRING, 1.0, "mA", (0.0, 150.0)),
    ),
    other_records=MappingProxyType({"stOLTOpticInfo": 4}),
    sensitive_positions=MappingProxyType(
        {
            "stOpticInfo": frozenset({10}),
            "stDeviceInfo": frozenset({1, 5, 6, 7, 8, 9, 10}),
        }
    ),
    # Each page variable with the scope whose declaration is read, as on the
    # reference device's pages (the owner's capture after the live install
    # of 2026-12-14).
    system=SystemVariables(
        cpu_usage=PageVariable("cpuUsed", PAGE_LEVEL),
        memory_usage=PageVariable("memUsed", PAGE_LEVEL),
        cpu_temperature=PageVariable("CpuTemperature", PAGE_LEVEL),
    ),
    line=LinePage(
        path="/html/ssmp/smartontinfo/smatontinfo.asp",
        pon_status=PageVariable("gponStatus", PAGE_LEVEL),
        # The page declares a generic default ('gpon') at page level; the
        # protocol the web interface shows is the one GetAccessMode declares.
        pon_mode=PageVariable("ontPonMode", VariableScope("GetAccessMode")),
        # Declared only inside GetLinkTime (no page-level declaration).
        link_time=PageVariable("LinkTime", VariableScope("GetLinkTime")),
        pon_modes=MappingProxyType(
            {"gpon": PonMode.GPON, "symmetric 10g-gpon": PonMode.SYMMETRIC_10G_GPON}
        ),
    ),
    # The line page carries the port's GEInfo record too (the same record and
    # values as html/amp/ethinfo/ethinfo_cut.asp, whose codes these are), so
    # the port costs no extra page.
    lan=LanPortRecord(
        path="/html/ssmp/smartontinfo/smatontinfo.asp",
        duplex=MappingProxyType({"0": Duplex.HALF, "1": Duplex.FULL}),
        speeds=MappingProxyType(
            {"0": 10, "1": 100, "2": 1000, "3": 2500, "4": 10000, "6": 5000}
        ),
    ),
)

_OWNER_WRITES = "Owner-performed in the web interface and captured on 2026-12-13"

_HN8010TS_ACTIONS = (
    ActionSpec(
        key="status_leds",
        platform="switch",
        page_path="/html/ssmp/ledcfg/ledcfg.asp",
        form_path=(
            "/html/ssmp/ledcfg/set.cgi?x=InternetGatewayDevice.X_HW_SSMPPDT.Deviceinfo"
            "&RequestFile=html/ssmp/ledcfg/ledcfg.asp"
        ),
        value_field="x.X_HW_LedSwitch",
        # Page level: the submit function declares a variable of the same
        # name for itself, from the radio buttons; that one is not the state.
        state_variable=PageVariable("EnableLedSwitch", PAGE_LEVEL),
        # The variable switches the LEDs off: 1 = off (the owner's off-then-on test).
        values=MappingProxyType({True: "0", False: "1"}),
        token_source=TokenSource.SESSION_TOKEN,
        token_field="x.X_HW_Token",  # noqa: S106 (a field name)
        evidence=f"{_OWNER_WRITES}: the form, its fields and the page variable.",
        assumed=(
            (
                "The token comes from the session token path (the page's own "
                "token source was not captured)."
            ),
            "The answer to the POST (not captured); the read-back decides.",
        ),
    ),
    ActionSpec(
        key="power_saving",
        platform="switch",
        page_path="/html/ssmp/apm/apmcfgcut.asp",
        form_path="/html/ssmp/apm/SetApmMode.cgi?RequestFile=html/ssmp/apm/apmcfgcut.asp",
        value_field="mode",
        state_variable=PageVariable("EnableMode", PAGE_LEVEL),
        values=MappingProxyType({True: "1", False: "0"}),
        evidence=(
            f"{_OWNER_WRITES}: the form (no token), the page variable, HTTP 200 "
            "with the page as the answer."
        ),
    ),
    ActionSpec(
        key="restart",
        platform="button",
        page_path="/html/ssmp/accoutcfg/ontmngt.asp",
        form_path=(
            "/html/ssmp/accoutcfg/set.cgi?x=InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard"
            "&RequestFile=html/ssmp/accoutcfg/ontmngt.asp"
        ),
        token_source=TokenSource.PAGE_INPUT,
        token_field="x.X_HW_Token",  # noqa: S106 (a field name)
        token_input="onttoken",  # noqa: S106 (an element ID)
        token_pattern="[0-9A-Za-z]{16,128}",  # noqa: S106 (a format)
        ends_session=True,
        evidence=(
            f"{_OWNER_WRITES}: the form and its hidden-input token; the request "
            "never completes, the link is down for about two minutes and "
            "LinkTime restarts."
        ),
        assumed=("The format of the hidden input's value (not recorded).",),
    ),
)

HN8010TS_COMMON5 = ModelEntry(
    key="hn8010ts_common5",
    product="HN8010Ts",
    variant="CfgMode COMMON5, English",
    evidence=(
        "Owner capture of 2026-12-13: hardware 20D2.A, firmware V5R020C10S120, "
        "plain HTTP: the login (session cookie sid=<64 hex>:Language:english:id=1 "
        "set by a 'Set-cookie' header, a 610-byte 'Waiting...' page to "
        "index.asp), the status pages, the logout (618 bytes to "
        "/html/logout.html; afterwards the 602-byte page to '/') and three "
        "owner-performed writes. First live install on 2026-12-14 (Home "
        "Assistant 2026.12.2): enrollment, confirmed logout, polls, and the "
        "status LED and power-saving switches; the restart not yet."
    ),
    login=_HN8010TS_LOGIN,
    layout=_HN8010TS_LAYOUT,
    fixtures="hn8010ts_synthetic",
    actions=_HN8010TS_ACTIONS,
)
"""The HN8010Ts with ``CfgMode`` ``COMMON5`` in English (the reference device)."""

REGISTRY: tuple[ModelEntry, ...] = (HN8010TS_COMMON5,)
"""Every verified entry. Read through :func:`entries` (tests replace it)."""


def entries() -> tuple[ModelEntry, ...]:
    """Return the verified entries."""
    return REGISTRY


def entry_for(
    key: str | None, registry: Sequence[ModelEntry] | None = None
) -> ModelEntry | None:
    """Return the entry with ``key``, if any."""
    for entry in entries() if registry is None else registry:
        if entry.key == key:
            return entry
    return None


def verified_products(registry: Sequence[ModelEntry] | None = None) -> frozenset[str]:
    """Return the product names with at least one verified entry."""
    return frozenset(
        entry.product for entry in (entries() if registry is None else registry)
    )


def known_records(registry: Sequence[ModelEntry] | None = None) -> dict[str, int]:
    """Return the record names (and argument counts) of every entry's pages."""
    records: dict[str, int] = {}
    for entry in entries() if registry is None else registry:
        records.update(entry.layout.records)
    return records
