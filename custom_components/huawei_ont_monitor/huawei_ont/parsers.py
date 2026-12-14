r"""Parsers for the answers of a verified Huawei ONT web interface.

Status pages are read through a registry entry's :class:`~huawei_ont.registry.PageLayout`
(record names, argument counts, positions, units and scales), binding to the
records by position as captured. For the HN8010Ts:

``stOpticInfo`` (optical page, 16 arguments, every one a string literal
whose characters other than letters and digits are ``\xNN`` escapes)
    ``[2]`` Tx power in dBm (``"\x206\x2e35"``, `` 6.35`` with a leading
    space), ``[3]`` Rx power in dBm (``"\x2d23\x2e37"``), ``[4]`` supply
    voltage in mV (``"3289"``), ``[5]`` temperature in °C (``"57"``) and
    ``[6]`` bias current in mA (``"20"``); ``"\x2d\x2d"`` (``--``) where
    there is no value. Each is decoded, then read as a plain decimal. The
    optical module's serial number (``[10]``) is never read, and the page's
    ``stOLTOpticInfo`` records (the OLT) are never a source.

``stDeviceInfo`` (device page, 11 arguments)
    ``[1]`` serial number (16 hexadecimal digits, not all zeros), ``[2]``
    hardware version (``"20D2\x2eA"``), ``[3]`` software version, ``[4]``
    model.

``ONTInfo`` (device page, 3 arguments)
    ``[2]`` the PON state ``O1``-``O7``.

Device page variables (``SystemVariables``, page level)
    ``cpuUsed`` and ``memUsed`` as ``'47%'``, ``CpuTemperature`` as ``'65'``.

Line page (``smatontinfo.asp``)
    ``gponStatus`` (``'O5'``, page level), ``ontPonMode`` (the protocol the
    web interface shows, ``'Symmetric\x2010g\x2dgpon'``, declared in the
    function ``GetAccessMode``; the page level declares a generic default),
    ``LinkTime`` (seconds since the PON link came up, declared only in the
    function ``GetLinkTime``) and the port's ``GEInfo`` record (4
    arguments: domain, duplex code, speed code, status code, all strings of
    digits).

Every string literal, in a record or a variable, is decoded the same way
(``\xNN``, ``\uNNNN``, ``\u{...}``, ``\\`` and the other JavaScript
escapes) before it is read.

Each page variable is read in the scope its registry entry names
(:class:`~huawei_ont.registry.PageVariable`): the page level or one named
function. Exactly one declaration in that scope, with a complete string
literal, and no write to that scope's variable; declarations and writes of
other scopes are a different variable of the same name and do not count (the
LED page's submit function declares ``EnableLedSwitch`` for itself from the
radio buttons; the line page declares a default ``ontPonMode`` at page
level). See ``jstokens.VariableFacts.in_scope``.

A value is read only in its captured representation; the ``--`` placeholder
(as a string) is "no value"; anything else is unknown (``None``).

Token and logged-out answers are checked on the raw bytes and the media
type, against the entry's :class:`~huawei_ont.registry.TokenRule` and
:class:`~huawei_ont.registry.LoggedOutSignature` (the recorded 602-byte
XHTML page, exactly).
"""

from __future__ import annotations

from collections.abc import Iterable
import re
import string

from .exceptions import HuaweiOntParseError
from .jsparse import JsKind, JsRecord, JsValue, decode_js_string, extract_records
from .jstokens import (
    JsSyntaxError,
    TokenKind,
    VariableFacts,
    function_defined_once,
    tokenize,
    variable_facts,
)
from .loginmarkup import LoginMarkup
from .models import (
    DeviceInfo,
    Duplex,
    LanPortInfo,
    LineInfo,
    OpticalInfo,
    PonState,
    SystemInfo,
)
from .registry import (
    UTF8_BOM,
    ActionSpec,
    LanPortRecord,
    LinePage,
    LoggedOutSignature,
    PageLayout,
    PageVariable,
    Reading,
    SystemVariables,
    TokenRule,
)

__all__ = [
    "PLACEHOLDER",
    "has_device_record",
    "is_logged_out_page",
    "is_login_page",
    "is_login_redirect",
    "logged_out_issue",
    "login_succeeded",
    "parse_device_page",
    "parse_lan_port",
    "parse_line_page",
    "parse_optical_page",
    "parse_page_token",
    "parse_pon_state",
    "parse_setting",
    "parse_system",
    "parse_token",
    "read_variables",
    "token_shape",
]

PLACEHOLDER = "--"
# Pages that only redirect are small; data and login pages are tens of KB.
_MAX_REDIRECT_PAGE = 4096
_HEX_BYTES = frozenset(string.hexdigits.encode("ascii"))
_LOWER_HEX_BYTES = frozenset(b"0123456789abcdef")

# -- Login page and login responses -------------------------------------------

_REDIRECT_RE = re.compile(
    r"""(?:pageName\s*=\s*|location\.(?:replace|assign)\(\s*|location(?:\.href)?\s*=\s*)"""
    r"""["'](?P<target>[^"']*)["']""",
    re.IGNORECASE,
)
_LOGIN_TARGETS = frozenset({"/", "", "/login.asp", "login.asp"})
_FORM_INPUTS = (
    re.compile(r"""\bid\s*=\s*["']txt_Username["']""", re.IGNORECASE),
    re.compile(r"""\bid\s*=\s*["']txt_Password["']""", re.IGNORECASE),
)


def _redirect_targets(page: str) -> list[str]:
    return [
        match.group("target").split("?", 1)[0].lower()
        for match in _REDIRECT_RE.finditer(page)
    ]


def login_succeeded(page: str) -> bool:
    """Return whether a ``login.cgi`` response sends the browser to ``index.asp``."""
    if len(page) > _MAX_REDIRECT_PAGE:
        return False
    targets = [target.lstrip("/") for target in _redirect_targets(page)]
    return bool(targets) and all(target == "index.asp" for target in targets)


def is_login_redirect(page: str) -> bool:
    """Return whether ``page`` is a small page sending the browser to the login page."""
    if len(page) > _MAX_REDIRECT_PAGE:
        return False
    targets = _redirect_targets(page)
    return bool(targets) and all(target in _LOGIN_TARGETS for target in targets)


def is_login_page(page: str) -> bool:
    """Return whether ``page`` is the login form or a redirect to it."""
    return is_login_redirect(page) or all(
        pattern.search(page) for pattern in _FORM_INPUTS
    )


def parse_token(
    status: int, content_type: str | None, body: bytes, rule: TokenRule
) -> str | None:
    """Return the token of a token answer in exactly the verified format, else ``None``.

    HTTP 200, the rule's media type, the rule's prefix exactly once, then
    exactly the rule's number of lowercase ASCII hexadecimal digits and
    nothing else. The digits are returned as they arrived.
    """
    if status != 200 or content_type != rule.content_type:
        return None
    if not body.startswith(rule.prefix):
        return None
    digits = body[len(rule.prefix) :]
    if len(digits) != rule.hex_digits or not all(
        byte in _LOWER_HEX_BYTES for byte in digits
    ):
        return None
    return digits.decode("ascii")


def token_shape(status: int, content_type: str | None, body: bytes) -> str:
    """Describe a token answer in a fixed category (never its value)."""
    if status != 200:
        return "not_http_200"
    if content_type != "text/html":
        return "not_text_html"
    if not body:
        return "empty"
    boms = 0
    rest = body
    while rest.startswith(UTF8_BOM):
        boms += 1
        rest = rest[len(UTF8_BOM) :]
    if rest and all(byte in _HEX_BYTES for byte in rest):
        length = "hex48" if len(rest) == 48 else "hex_other_length"
        shape = {0: f"{length}_no_bom", 1: f"bom_{length}"}.get(boms, "several_boms")
        if shape == "bom_hex48" and not all(byte in _LOWER_HEX_BYTES for byte in rest):
            return "bom_hex48_uppercase"
        return shape
    if rest.strip() and all(byte in _HEX_BYTES for byte in rest.strip()):
        return "hex_with_whitespace"
    if b"<" in rest:
        return "markup"
    return "other"


def _redirect_script(code: str, variable: str, target: str) -> bool:
    """Return whether ``code`` is exactly ``var <variable> = '<target>'; top.location.replace(<variable>);``."""
    try:
        tokens = tokenize(code)
    except JsSyntaxError:
        return False
    texts = [token.text for token in tokens]
    if len(tokens) != 14:
        return False
    literal = tokens[3]
    return (
        texts[:3] == ["var", variable, "="]
        and tokens[1].kind is TokenKind.NAME
        and literal.kind is TokenKind.STRING
        and decode_js_string(literal.text[1:-1]) == target
        and texts[4:]
        == [";", "top", ".", "location", ".", "replace", "(", variable, ")", ";"]
    )


_TAG_RE = re.compile(
    r"<(?P<end>/)?(?P<name>[a-z][a-z0-9]*)"
    r"(?P<attributes>(?:\s+[a-zA-Z][a-zA-Z0-9:-]*\s*=\s*\"[^\"<>]*\")*)"
    r"\s*(?P<slash>/?)>"
)
_ATTRIBUTE_RE = re.compile(r"\s+([a-zA-Z][a-zA-Z0-9:-]*)\s*=\s*\"([^\"<>]*)\"")
_DOCTYPE_RE = re.compile(r"<!DOCTYPE[^<>]*>")

type _Item = tuple[str, str, tuple[tuple[str, str], ...], str]
"""``(kind, name, attributes, content)``: kind ``doctype``, ``start``, ``end``
or ``raw`` (a ``title`` or ``script`` element with its content)."""


def _markup_items(text: str) -> list[_Item] | None:
    """Split a small XHTML document into its items; ``None`` for anything else.

    Only whitespace may appear between items. A comment, any other text, an
    unquoted or single-quoted attribute or an unterminated element is not
    a document of the logged-out page's kind.
    """
    items: list[_Item] = []
    position = 0
    while True:
        while position < len(text) and text[position] in " \t\r\n":
            position += 1
        if position == len(text):
            return items
        if (doctype := _DOCTYPE_RE.match(text, position)) is not None:
            items.append(("doctype", "", (), doctype.group()))
            position = doctype.end()
            continue
        tag = _TAG_RE.match(text, position)
        if tag is None:
            return None
        name = tag.group("name")
        attributes = tuple(_ATTRIBUTE_RE.findall(tag.group("attributes")))
        if len({key for key, _ in attributes}) != len(attributes):
            return None
        position = tag.end()
        if tag.group("end"):
            if attributes or tag.group("slash"):
                return None
            items.append(("end", name, (), ""))
        elif name in ("title", "script"):
            if tag.group("slash"):
                return None
            close = text.find(f"</{name}>", position)
            if close < 0:
                return None
            items.append(("raw", name, attributes, text[position:close]))
            position = close + len(f"</{name}>")
        else:
            items.append(("start", name, attributes, tag.group("slash")))


def logged_out_issue(
    status: int, content_type: str | None, body: bytes, signature: LoggedOutSignature
) -> str | None:
    """Return why an answer is not the device's "not logged in" page (``None``: it is).

    The answer must match the recorded signature exactly (see
    :class:`~huawei_ont.registry.LoggedOutSignature`). The result is a fixed
    category (``status``, ``media_type``, ``size``, ``encoding``,
    ``markup``, ``doctype``, ``html``, ``head``, ``meta``, ``title``,
    ``script`` or ``body``), never page text.
    """
    if status != signature.status:
        return "status"
    if content_type != signature.content_type:
        return "media_type"
    if len(body) != signature.size:
        return "size"
    if body.startswith(UTF8_BOM):
        return "encoding"
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return "encoding"
    items = _markup_items(text)
    if items is None:
        return "markup"
    meta = len(signature.meta)
    if len(items) != 9 + meta:
        return "markup"
    if items[0] != ("doctype", "", (), signature.doctype):
        return "doctype"
    if items[1] != ("start", "html", (("xmlns", signature.namespace),), ""):
        return "html"
    if items[2] != ("start", "head", (), ""):
        return "head"
    for item, wanted in zip(items[3 : 3 + meta], signature.meta, strict=True):
        if item[:3] != ("start", "meta", tuple(wanted.items())):
            return "meta"
    title, script = items[3 + meta], items[4 + meta]
    if title != ("raw", "title", (), signature.title):
        return "title"
    script_attributes = (
        (("type", signature.script_type),),
        (("language", "javascript"), ("type", signature.script_type)),
    )
    if (
        script[:2] != ("raw", "script")
        or script[2] not in script_attributes
        or not _redirect_script(
            script[3], signature.redirect_variable, signature.target
        )
    ):
        return "script"
    if items[5 + meta :] != [
        ("end", "head", (), ""),
        ("start", "body", (), ""),
        ("end", "body", (), ""),
        ("end", "html", (), ""),
    ]:
        return "body"
    return None


def is_logged_out_page(
    status: int, content_type: str | None, body: bytes, signature: LoggedOutSignature
) -> bool:
    """Return whether an answer is exactly the device's "not logged in" page."""
    return logged_out_issue(status, content_type, body, signature) is None


# -- Records -----------------------------------------------------------------


def _only(page: str, type_name: str, arguments: int, label: str) -> JsRecord:
    """Return the page's single record of ``type_name`` with ``arguments`` values."""
    records = [
        record for record in extract_records(page) if record.type_name == type_name
    ]
    if not records:
        raise HuaweiOntParseError(f"The {label} page has no {label} record")
    if len(records) > 1:
        raise HuaweiOntParseError(f"The {label} page has more than one {label} record")
    record = records[0]
    if len(record.values) != arguments:
        raise HuaweiOntParseError(f"The {label} record has an unknown layout")
    return record


def has_device_record(page: str, layout: PageLayout) -> bool:
    """Return whether ``page`` carries exactly one device record of the layout's arity."""
    records = [
        record
        for record in extract_records(page)
        if record.type_name == layout.device_record
    ]
    return len(records) == 1 and len(records[0].values) == layout.device_arguments


# -- Device information page --------------------------------------------------

_SERIAL_RE = re.compile(r"[0-9A-Fa-f]{16}")
_PON_STATE_RE = re.compile(r"[Oo]([1-7])")
_PON_STATES = (
    PonState.INITIAL,
    PonState.STANDBY,
    PonState.SERIAL_NUMBER,
    PonState.RANGING,
    PonState.OPERATION,
    PonState.INTERMITTENT_LOS,
    PonState.EMERGENCY_STOP,
)


def _text(value: JsValue) -> str | None:
    """Return a non-empty printable string argument, else ``None``."""
    if value.kind is not JsKind.STRING or not value.text:
        return None
    text = value.text.strip()
    if not text or text == PLACEHOLDER or not text.isprintable():
        return None
    return text


def parse_device_page(page: str, layout: PageLayout) -> DeviceInfo:
    """Parse the device page's device record.

    Raises :class:`HuaweiOntParseError` without exactly one such record of the
    layout's argument count.
    """
    values = _only(page, layout.device_record, layout.device_arguments, "device").values
    serial = _text(values[layout.serial_index])
    if serial is None or not _SERIAL_RE.fullmatch(serial) or set(serial) == {"0"}:
        # All zeros is a placeholder, no identity.
        serial = None
    return DeviceInfo(
        serial_number=serial,
        hardware_version=_text(values[layout.hardware_index]),
        software_version=_text(values[layout.software_index]),
        model=_text(values[layout.model_index]),
    )


def parse_pon_state(page: str, layout: PageLayout) -> PonState | None:
    """Return the PON state of the device page's single ONT record, if any."""
    records = [
        record
        for record in extract_records(page)
        if record.type_name == layout.ont_record
    ]
    if len(records) != 1 or len(records[0].values) != layout.ont_arguments:
        return None
    state = records[0].values[layout.pon_state_index]
    if state.kind is not JsKind.STRING or state.text is None:
        return None
    match = _PON_STATE_RE.fullmatch(state.text)
    return _PON_STATES[int(match.group(1)) - 1] if match else None


# -- Optical information page -------------------------------------------------

# A plain decimal as the device writes it (after the string is decoded):
# optional padding spaces in front, an optional minus, ASCII digits,
# optionally a point and digits. No plus sign, exponent, unit, comma,
# trailing text or other digits (Python's float() would take "\uff16").
_DECIMAL_RE = re.compile(r" *(-?\d{1,6}(?:\.\d{1,6})?)", re.ASCII)


def _reading(value: JsValue, reading: Reading) -> tuple[float | None, bool]:
    """Return ``(value, expected)``; ``expected`` is false for an unknown form.

    The value must be of the reading's kind (a string literal, decoded, for
    the HN8010Ts) and a plain decimal; the ``--`` placeholder string is no
    value. The scaled value must lie within the reading's bounds.
    """
    if value.kind is JsKind.STRING and value.text == PLACEHOLDER:
        return None, True
    if value.kind is not reading.kind or value.text is None:
        return None, False
    match = _DECIMAL_RE.fullmatch(value.text)
    if match is None:
        return None, False
    number = round(float(match.group(1)) * reading.scale, 6)
    low, high = reading.bounds
    if not low <= number <= high:
        return None, False
    return number, True


def parse_optical_page(page: str, layout: PageLayout) -> OpticalInfo:
    """Parse the optical page's optical record.

    Raises :class:`HuaweiOntParseError` without exactly one such record of the
    layout's argument count.
    """
    values = _only(page, layout.optic_record, layout.optic_arguments, "optical").values
    readings: dict[str, float | None] = {}
    unexpected: set[str] = set()
    for reading in layout.readings:
        number, expected = _reading(values[reading.index], reading)
        readings[reading.name] = number
        if not expected:
            unexpected.add(reading.name)
    return OpticalInfo(
        rx_power=readings.get("rx_power"),
        tx_power=readings.get("tx_power"),
        temperature=readings.get("temperature"),
        supply_voltage=readings.get("supply_voltage"),
        bias_current=readings.get("bias_current"),
        unexpected=frozenset(unexpected),
    )


# -- Page variables -----------------------------------------------------------

_PERCENT_RE = re.compile(r"(\d{1,3})%", re.ASCII)
_INTEGER_RE = re.compile(r"-?\d{1,3}", re.ASCII)
_SECONDS_RE = re.compile(r"\d{1,10}", re.ASCII)


def _declared_once(facts: VariableFacts) -> str | None:
    """Return the decoded literal of one scope's only declaration, never written.

    ``facts`` are one scope's (see :meth:`VariableFacts.in_scope`): exactly
    one declaration, of the scope's own variable, with a complete single
    string literal; no write; every inline script readable. Otherwise
    ``None``.
    """
    if facts.scripts_unreadable or facts.writes or len(facts.declarations) != 1:
        return None
    declaration = facts.declarations[0]
    initializer = declaration.initializer
    if not (
        declaration.own
        and declaration.complete
        and len(initializer) == 1
        and initializer[0].kind is TokenKind.STRING
    ):
        return None
    return decode_js_string(initializer[0].text[1:-1])


def read_variables(
    page: str, variables: Iterable[PageVariable]
) -> dict[PageVariable, str | None]:
    """Return each variable's decoded string literal, read in its registry scope.

    For a function scope the function must be defined exactly once, as a
    page-level statement, and never written otherwise
    (:func:`~huawei_ont.jstokens.function_defined_once`). The scope must hold
    exactly one declaration of its own variable, with a complete single
    string literal, and no write to that variable; every inline script
    readable. Declarations and writes of every other scope are left out
    (:meth:`~huawei_ont.jstokens.VariableFacts.in_scope`). ``None``: not
    readable.
    """
    wanted = tuple(dict.fromkeys(variables))
    markup = LoginMarkup(page)
    facts = variable_facts(markup, (variable.name for variable in wanted))
    values: dict[PageVariable, str | None] = {}
    for variable in wanted:
        function = variable.scope.function
        if function is not None and not function_defined_once(markup, function):
            values[variable] = None
        else:
            values[variable] = _declared_once(facts[variable.name].in_scope(function))
    return values


def _value(
    raw: str | None, pattern: re.Pattern[str], bounds: tuple[float, float]
) -> tuple[float | None, bool]:
    """Return ``(value, expected)`` for a literal in the captured form."""
    if raw is None:
        return None, False
    match = pattern.fullmatch(raw)
    if match is None:
        return None, False
    number = float(match.group(match.lastindex or 0))
    low, high = bounds
    if not low <= number <= high:
        return None, False
    return number, True


def parse_system(
    page: str, names: SystemVariables
) -> tuple[SystemInfo, frozenset[str]]:
    """Return the device page's load and temperature, and the unexpected ones.

    Usages are ``'<0-100>%'``, the temperature ``'<integer>'`` between -40
    and 150 °C; anything else is ``None`` and named as unexpected.
    """
    literals = read_variables(
        page, (names.cpu_usage, names.memory_usage, names.cpu_temperature)
    )
    values: dict[str, float | None] = {}
    unexpected: set[str] = set()
    for key, variable, pattern, bounds in (
        ("cpu_usage", names.cpu_usage, _PERCENT_RE, (0.0, 100.0)),
        ("memory_usage", names.memory_usage, _PERCENT_RE, (0.0, 100.0)),
        ("cpu_temperature", names.cpu_temperature, _INTEGER_RE, (-40.0, 150.0)),
    ):
        values[key], expected = _value(literals[variable], pattern, bounds)
        if not expected:
            unexpected.add(key)
    return (
        SystemInfo(
            cpu_usage=values["cpu_usage"],
            memory_usage=values["memory_usage"],
            cpu_temperature=values["cpu_temperature"],
        ),
        frozenset(unexpected),
    )


def _pon_state(text: str | None) -> PonState | None:
    match = _PON_STATE_RE.fullmatch(text) if text is not None else None
    return _PON_STATES[int(match.group(1)) - 1] if match else None


def parse_line_page(page: str, line: LinePage) -> tuple[LineInfo, frozenset[str]]:
    """Return the line page's protocol, state and link time, and the unexpected ones.

    Each variable is read in its registry scope (see :func:`read_variables`).
    """
    literals = read_variables(page, (line.pon_mode, line.pon_status, line.link_time))
    unexpected: set[str] = set()
    mode = literals[line.pon_mode]
    pon_mode = line.pon_modes.get(mode.strip().lower()) if mode is not None else None
    if pon_mode is None:
        unexpected.add("pon_mode")
    status = _pon_state(literals[line.pon_status])
    if status is None:
        unexpected.add("line_pon_state")
    raw = literals[line.link_time]
    link_time = int(raw) if raw is not None and _SECONDS_RE.fullmatch(raw) else None
    if link_time is None:
        unexpected.add("link_time")
    return (
        LineInfo(pon_mode=pon_mode, pon_state=status, link_time=link_time),
        frozenset(unexpected),
    )


def parse_lan_port(
    page: str, lan: LanPortRecord
) -> tuple[LanPortInfo | None, frozenset[str]]:
    """Return the port of the page's single port record, and the unexpected values.

    ``None`` (and ``lan_port``) when there is not exactly one record of the
    declared length. Otherwise each code is decoded on its own: the status
    only from the codes the entry declares (another one is unknown, never
    "down"), the speed and duplex only while the link is up; a code that is
    not a declared one makes only that value unknown (``lan_link``,
    ``lan_speed``, ``lan_duplex``).
    """
    records = [
        record for record in extract_records(page) if record.type_name == lan.record
    ]
    if len(records) != 1 or len(records[0].values) != lan.arguments:
        return None, frozenset({"lan_port"})
    values = records[0].values

    def code(index: int) -> str | None:
        value = values[index]
        if value.kind is not JsKind.STRING or value.text is None:
            return None
        return value.text

    unexpected: set[str] = set()
    link_up = lan.status.get(code(lan.status_index) or "")
    if link_up is None:
        unexpected.add("lan_link")
    speed: int | None = None
    duplex: Duplex | None = None
    if link_up:
        speed = lan.speeds.get(code(lan.speed_index) or "")
        if speed is None:
            unexpected.add("lan_speed")
        duplex = lan.duplex.get(code(lan.duplex_index) or "")
        if duplex is None:
            unexpected.add("lan_duplex")
    return (
        LanPortInfo(link_up=link_up, speed=speed, duplex=duplex),
        frozenset(unexpected),
    )


def parse_setting(page: str, action: ActionSpec) -> bool | None:
    """Return a switch action's state on its page (``None``: not readable)."""
    variable = action.state_variable
    if variable is None:
        return None
    literal = read_variables(page, (variable,))[variable]
    return None if literal is None else action.state_of(literal)


_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)


def _attribute(tag: str, name: str) -> list[str]:
    pattern = re.compile(
        rf"""\s{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""", re.IGNORECASE
    )
    return [
        next(group for group in match.groups() if group is not None)
        for match in pattern.finditer(tag)
    ]


def parse_page_token(page: str, action: ActionSpec) -> str | None:
    """Return the value of the action page's hidden token input, if exactly one.

    Exactly one ``<input>`` whose ``id`` or ``name`` is the action's token
    input, of type ``hidden``, with exactly one ``value`` that fully matches
    the action's token pattern; otherwise ``None``.
    """
    if action.token_input is None or action.token_pattern is None:
        return None
    tags = [
        tag
        for tag in _INPUT_TAG_RE.findall(page)
        if action.token_input in (*_attribute(tag, "id"), *_attribute(tag, "name"))
    ]
    if len(tags) != 1:
        return None
    tag = tags[0]
    kinds = _attribute(tag, "type")
    values = _attribute(tag, "value")
    if [kind.lower() for kind in kinds] != ["hidden"] or len(values) != 1:
        return None
    return values[0] if re.fullmatch(action.token_pattern, values[0]) else None
