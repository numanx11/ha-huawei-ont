"""Tests for the page parsers, bound to the captured record layouts."""

from __future__ import annotations

import functools
import re

import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    HuaweiOntParseError,
    OntData,
    PonState,
)
from custom_components.huawei_ont_monitor.huawei_ont.models import (
    DeviceInfo,
    OpticalInfo,
)
from custom_components.huawei_ont_monitor.huawei_ont.parsers import (
    has_device_record as _has_device_record,
    is_logged_out_page,
    is_login_page,
    is_login_redirect,
    logged_out_issue,
    login_succeeded,
    parse_device_page as _parse_device_page,
    parse_optical_page as _parse_optical_page,
    parse_pon_state as _parse_pon_state,
    parse_token,
    token_shape,
)
from custom_components.huawei_ont_monitor.huawei_ont.registry import TokenRule
from tests.registry import TEST_ENTRY

from .fake_ont import fixture

LAYOUT = TEST_ENTRY.layout
SIGNATURE = TEST_ENTRY.login.logged_out
parse_device_page = functools.partial(_parse_device_page, layout=LAYOUT)
parse_optical_page = functools.partial(_parse_optical_page, layout=LAYOUT)
parse_pon_state = functools.partial(_parse_pon_state, layout=LAYOUT)
has_device_record = functools.partial(_has_device_record, layout=LAYOUT)
BOM = b"\xef\xbb\xbf"
HEX48 = b"0123456789abcdefabcdef0123456789abcdef0123456789"
UPPER48 = b"0123456789abcdefABCDEF0123456789abcdef0123456789"
LOGGED_OUT = fixture("common/not_logged_in.html").encode()

LOGIN = fixture("hn8010ts_synthetic/login.html")
OPTIC = fixture("hn8010ts_synthetic/opticinfo.html")
DEVICE = fixture("hn8010ts_synthetic/deviceinfocut.html")
DOMAIN = '"InternetGatewayDevice\\x2eX\\x5fHW\\x5fDEBUG\\x2eAMP\\x2eOptic"'
VALUES = (
    f'{DOMAIN}, "ok", "\\x205\\x2e12", "\\x2d21\\x2e73", "3297", "48", "9", '
    '"\\x2d\\x2d", "\\x2d\\x2d"'
)
# The fixture's readings [2]-[6], as the device writes them (escaped strings).
TX, RX, VOLTAGE, TEMPERATURE, BIAS = (
    '"\\x205\\x2e12"',
    '"\\x2d21\\x2e73"',
    '"3297"',
    '"48"',
    '"9"',
)


def _optic(*readings: str) -> str:
    """Return the optical page with the readings [2]-[6] replaced."""
    record = f'{DOMAIN}, "ok", {", ".join(readings)}, "\\x2d\\x2d", "\\x2d\\x2d"'
    assert VALUES in OPTIC
    return OPTIC.replace(VALUES, record)


# -- Login page and login answers ---------------------------------------------


@pytest.mark.parametrize(
    ("page", "expected"),
    [
        (LOGIN, True),
        (fixture("common/not_logged_in.html"), True),
        (fixture("common/waiting_failure.html"), True),
        ("<script>window.location = '/login.asp';</script>", True),
        (fixture("common/waiting_success.html"), False),
        (DEVICE, False),
        (OPTIC, False),
        ("<script>location.href = '/';</script>" + "x" * 5000, False),
        ("<html>nothing</html>", False),
    ],
)
def test_is_login_page(page: str, expected: bool) -> None:
    """The login form, or a small page that sends the browser to it."""
    assert is_login_page(page) is expected


def test_is_login_redirect() -> None:
    """Every redirect target must be the login page."""
    assert is_login_redirect("<script>location.replace('/'); x.href='y';</script>")
    assert not is_login_redirect(
        "<script>location.replace('/'); location.href = '/index.asp';</script>"
    )


@pytest.mark.parametrize(
    ("page", "expected"),
    [
        (fixture("common/waiting_success.html"), True),
        (fixture("common/waiting_failure.html"), False),
        ("<script>top.location.replace('/index.asp?x=1');</script>", True),
        ("<html>no redirect</html>", False),
        ("<script>var pageName = 'index.asp';</script>" + "x" * 5000, False),
    ],
)
def test_login_succeeded(page: str, expected: bool) -> None:
    """Only a small page that sends the browser into the GUI."""
    assert login_succeeded(page) is expected


def test_parse_token_exact_format() -> None:
    """One byte order mark, exactly 48 lowercase hex digits (the device's)."""
    rule = TokenRule()
    assert len(HEX48) == 48
    assert parse_token(200, "text/html", BOM + HEX48, rule) == HEX48.decode()
    assert parse_token(200, "text/html", BOM + UPPER48, rule) is None
    assert parse_token(200, "text/html", BOM + HEX48.upper(), rule) is None
    # One uppercase digit is enough to refuse it.
    assert parse_token(200, "text/html", BOM + HEX48[:47] + b"A", rule) is None


@pytest.mark.parametrize(
    ("status", "content_type", "body"),
    [
        (200, "text/html", HEX48),  # no byte order mark
        (200, "text/html", BOM + BOM + HEX48),  # two
        (200, "text/html", BOM + HEX48[:47]),  # truncated
        (200, "text/html", BOM + HEX48 + b"0"),  # one digit more
        (200, "text/html", BOM + HEX48 + b"\n"),  # trailing newline
        (200, "text/html", BOM + b" " + HEX48[1:]),
        (200, "text/html", BOM + b"g" + HEX48[1:]),  # not hex
        (200, "text/html", BOM + b"ERROR_TOKEN_UNAVAILABLE_" * 2),  # error words
        (200, "text/html", BOM + "\uff10".encode() * 16),  # non-ASCII digits
        (200, "text/html", b""),
        (200, "text/plain", BOM + HEX48),
        (200, None, BOM + HEX48),
        (404, "text/html", BOM + HEX48),
        (200, "text/html", LOGGED_OUT),
    ],
)
def test_parse_token_refuses_anything_else(
    status: int, content_type: str | None, body: bytes
) -> None:
    assert parse_token(status, content_type, body, TokenRule()) is None


@pytest.mark.parametrize(
    ("status", "content_type", "body", "shape"),
    [
        (200, "text/html", BOM + HEX48, "bom_hex48"),
        (200, "text/html", BOM + UPPER48, "bom_hex48_uppercase"),
        (200, "text/html", HEX48, "hex48_no_bom"),
        (200, "text/html", BOM + HEX48[:40], "bom_hex_other_length"),
        (200, "text/html", HEX48[:40], "hex_other_length_no_bom"),
        (200, "text/html", BOM + BOM + HEX48, "several_boms"),
        (200, "text/html", HEX48 + b"\r\n", "hex_with_whitespace"),
        (200, "text/html", LOGGED_OUT, "markup"),
        (200, "text/html", b"", "empty"),
        (200, "text/html", b"error", "other"),
        (200, "application/json", HEX48, "not_text_html"),
        (403, "text/html", HEX48, "not_http_200"),
    ],
)
def test_token_shape(status: int, content_type: str, body: bytes, shape: str) -> None:
    """A fixed category for an answer, never its value."""
    assert token_shape(status, content_type, body) == shape


# -- The logged-out answer ---------------------------------------------------------


def test_logged_out_page() -> None:
    """The recorded structure and size, served as text/html."""
    assert len(LOGGED_OUT) == 602
    assert is_logged_out_page(200, "text/html", LOGGED_OUT, SIGNATURE)
    assert logged_out_issue(200, "text/html", LOGGED_OUT, SIGNATURE) is None


def _variant(old: str, new: str, *, keep_size: bool = True) -> bytes:
    """Return the logged-out page with ``old`` replaced, at 602 bytes if possible."""
    text = LOGGED_OUT.decode()
    assert old in text
    changed = text.replace(old, new)
    if keep_size:
        # Take (or give) the difference from the synthetic body whitespace.
        difference = len(changed.encode()) - len(LOGGED_OUT)
        if difference > 0:
            changed = changed.replace("\n" * difference + "</body>", "</body>", 1)
        elif difference < 0:
            changed = changed.replace("</body>", "\n" * -difference + "</body>", 1)
        assert len(changed.encode()) == len(LOGGED_OUT), (old, new)
    return changed.encode()


def test_initial_denial_signature_allows_different_bytes() -> None:
    baseline = _variant("var pageName", "/* synthetic */ var pageName")
    assert baseline != LOGGED_OUT
    assert is_logged_out_page(200, "text/html", baseline, SIGNATURE)


@pytest.mark.parametrize(
    ("body", "issue"),
    [
        (b"", "size"),
        (LOGGED_OUT + b" ", "size"),  # 603 bytes
        (LOGGED_OUT[:-1], "size"),  # 601 bytes
        (BOM + LOGGED_OUT[3:], "encoding"),
        (b"\xff" + LOGGED_OUT[1:], "encoding"),
        (_variant("no-cache", "anything"), "meta"),  # 602 bytes, wrong metadata
        (
            _variant(
                'content="no-cache" http-equiv="Pragma"',
                'http-equiv="Pragma" content="no-cache"',
            ),
            "meta",
        ),
        (_variant("IE=edge;chrome=1", "IE=edge"), "meta"),
        (_variant('<meta content="no-cache" http-equiv="Pragma" />\n', ""), "markup"),
        (_variant("Transitional", "Strict"), "doctype"),
        (_variant('<html xmlns="http://www.w3.org/1999/xhtml">', "<html>"), "html"),
        (_variant("Waiting...", "Waiting"), "title"),
        (_variant("<title>Waiting...</title>", ""), "markup"),
        (
            _variant(
                "<title>Waiting...</title>",
                "<title>Waiting...</title>\n<title>Waiting...</title>",
            ),
            "markup",
        ),
        (_variant("var pageName = '/';", "var pageName = '/login.asp';"), "script"),
        (_variant("var pageName = '/';", "var target = '/';"), "script"),
        (_variant("var pageName = '/';", "var pageName = '/'; x = 1;"), "script"),
        (
            _variant("top.location.replace(pageName);", "location.replace(pageName);"),
            "script",
        ),
        (_variant('type="text/javascript"', 'type="text/plain"'), "script"),
        (_variant("</head>", "<script>var y = 1;</script></head>"), "markup"),
        (_variant("<body>", "<body>Maintenance"), "markup"),
        (_variant("</html>", "<!-- x --></html>"), "markup"),
        (_variant('http-equiv="Pragma"', "http-equiv='Pragma'"), "markup"),
        (
            _variant(
                "</head>",
                '</head><input id="txt_Username" /><input id="txt_Password" />',
            ),
            "markup",
        ),
        (_variant("<body>", '<body onload="x()">'), "body"),
        (_variant("</body>\n</html>", "</body>"), "markup"),
    ],
)
def test_not_the_logged_out_page(body: bytes, issue: str) -> None:
    """Anything but the recorded page never stands for "logged out"."""
    assert logged_out_issue(200, "text/html", body, SIGNATURE) == issue
    assert not is_logged_out_page(200, "text/html", body, SIGNATURE)


@pytest.mark.parametrize(("status", "issue"), [(302, "status"), (403, "status")])
def test_logged_out_page_needs_http_200(status: int, issue: str) -> None:
    assert logged_out_issue(status, "text/html", LOGGED_OUT, SIGNATURE) == issue


@pytest.mark.parametrize("content_type", ["text/plain", "application/xhtml+xml", None])
def test_logged_out_page_needs_text_html(content_type: str | None) -> None:
    assert logged_out_issue(200, content_type, LOGGED_OUT, SIGNATURE) == "media_type"


def test_device_page_is_not_the_logged_out_page() -> None:
    assert not is_logged_out_page(200, "text/html", DEVICE.encode(), SIGNATURE)


# -- Device page ------------------------------------------------------------------


def test_device_page() -> None:
    """The 11-argument record, by position."""
    device = parse_device_page(DEVICE)
    assert device == DeviceInfo(
        model="HN8010Ts",
        serial_number="48575443DEADBEEF",
        hardware_version="20D2.A",
        software_version="V5R020C10S120",
    )
    assert has_device_record(DEVICE)
    assert not has_device_record(OPTIC)


def test_device_page_ignores_declared_names() -> None:
    """A constructor declaration with other names does not move the fields."""
    page = DEVICE.replace(
        "var ontPonMode",
        "function stDeviceInfo(domain, ModelName, SerialNumber, a, b, c, d, e, f, g, h)"
        " {}\nvar ontPonMode",
    )
    assert parse_device_page(page).serial_number == "48575443DEADBEEF"


@pytest.mark.parametrize(
    "serial",
    [
        "--",
        "",
        "0000000000000000",
        "4857544",
        "HWTCDEADBEEF",
        "48575443DEADBEEZ",
        "48575443DEADBEEF0",
    ],
)
def test_device_page_serial_must_be_16_hex_digits(serial: str) -> None:
    """Anything but 16 hexadecimal digits is no serial number (no identity)."""
    page = DEVICE.replace('"48575443DEADBEEF"', f'"{serial}"')
    assert parse_device_page(page).serial_number is None


def test_device_page_escaped_strings() -> None:
    r"""Every stDeviceInfo string is decoded before it is read ("20D2\x2eA")."""
    page = DEVICE.replace('"48575443DEADBEEF"', '"\\x34857\\u00354\\x343DEADBEEF"')
    page = page.replace('"HN8010Ts"', '"HN8010T\\x73"').replace(
        '"V5R020C10S120"', '"V5R020C10S\\x3120"'
    )
    assert parse_device_page(page) == DeviceInfo(
        model="HN8010Ts",
        serial_number="48575443DEADBEEF",
        hardware_version="20D2.A",
        software_version="V5R020C10S120",
    )
    assert '"20D2\\x2eA"' in DEVICE


def test_device_page_serial_must_be_a_string() -> None:
    """The serial number as a number literal is unknown."""
    page = DEVICE.replace('"48575443DEADBEEF"', "4857544312345678")
    assert parse_device_page(page).serial_number is None


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda page: page.replace("new stDeviceInfo(", "new stDevice("), "no device"),
        (
            lambda page: page.replace(', ""), null);', "), null);"),
            "unknown layout",
        ),
        (
            lambda page: page.replace(
                "var ontPonMode",
                "var x = new stDeviceInfo(1,2,3,4,5,6,7,8,9,10,11);\nvar ontPonMode",
            ),
            "more than one",
        ),
    ],
)
def test_device_page_errors(change: object, message: str) -> None:
    """Exactly one 11-argument record, or a parse error."""
    assert callable(change)
    with pytest.raises(HuaweiOntParseError, match=message):
        parse_device_page(change(DEVICE))


def test_device_record_in_a_comment() -> None:
    """A record in a comment is not a record."""
    page = DEVICE.replace(
        "var deviceInfos = new Array(", "// var deviceInfos = new Array("
    )
    assert not has_device_record(page)


# -- PON state --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ('"O1"', PonState.INITIAL),
        ('"o2"', PonState.STANDBY),
        ('"O3"', PonState.SERIAL_NUMBER),
        ('"O4"', PonState.RANGING),
        ('"O5"', PonState.OPERATION),
        ('"o6"', PonState.INTERMITTENT_LOS),
        ('"O7"', PonState.EMERGENCY_STOP),
        # Escaped as the device escapes record strings: decoded first.
        ('"\\x4f5"', PonState.OPERATION),
        ('"\\u004f\\x35"', PonState.OPERATION),
        ('"O8"', None),
        ('"O5AUTH"', None),
        ('"O2-3"', None),
        ('"operation"', None),
        ('"--"', None),
        ("5", None),
    ],
)
def test_pon_state(state: str, expected: PonState | None) -> None:
    """Exactly O1-O7 (either case, as the page maps them) in the ONTInfo record."""
    page = DEVICE.replace('"O5"', state)
    assert parse_pon_state(page) is expected


def test_pon_state_needs_one_record() -> None:
    """No record, two records, or another layout: unknown."""
    assert parse_pon_state(OPTIC) is None
    two = DEVICE.replace(
        'new ONTInfo("InternetGatewayDevice.X_HW_DEBUG.AMP.ONT","12","O5")',
        'new ONTInfo("a","1","O5"), new ONTInfo("b","2","O1")',
    )
    assert parse_pon_state(two) is None
    four = DEVICE.replace('"12","O5")', '"12","O5","x")')
    assert parse_pon_state(four) is None


# -- Optical page -----------------------------------------------------------------


def test_optical_page() -> None:
    """The 16-argument record: every reading an escaped string literal."""
    optical = parse_optical_page(OPTIC)
    assert optical == OpticalInfo(
        rx_power=-21.73,
        tx_power=5.12,
        temperature=48.0,
        supply_voltage=3.297,
        bias_current=9.0,
    )


def test_optical_page_reference_values() -> None:
    """The first live install's record, written exactly as the device wrote it.

    Every argument is a string literal and every character but a letter or a
    digit an escape, the decimal point included (the live regression: the
    parser read only the Tx power, the four others were unknown).
    """
    page = (
        "<script>var opticInfos = new Array(new stOpticInfo("
        f'{DOMAIN}, "ok", "\\x206\\x2e35", "\\x2d23\\x2e37", "3289", "57", "20", '
        f'"\\x2d\\x2d", "\\x2d\\x2d", {DOMAIN}, "SYNTH\\x20", "1", "1310", "1490", '
        '"20", "0"), null);</script>'
    )
    optical = parse_optical_page(page)
    assert optical.tx_power == 6.35
    assert optical.rx_power == -23.37
    assert optical.supply_voltage == 3.289
    assert optical.temperature == 57
    assert optical.bias_current == 20
    assert optical.unexpected == frozenset()


@pytest.mark.parametrize(
    ("readings", "expected"),
    [
        # Escapes decode the same however they are spelled.
        (
            (
                '"\\x206\\x2E35"',
                '"\\u002d23\\u002e37"',
                '"\\x33289"',
                '"5\\x37"',
                '"2\\u{30}"',
            ),
            (6.35, -23.37, 3.289, 57.0, 20.0),
        ),
        # Without escapes (the same decoded text) and with padding spaces.
        (
            ('" 6.35"', '"-23.37"', '"3289"', '"57"', '"20"'),
            (6.35, -23.37, 3.289, 57.0, 20.0),
        ),
        (
            ('"  -1.5"', '" -8"', '" 3300"', '"  -5"', '" 7.25"'),
            (-1.5, -8.0, 3.3, -5.0, 7.25),
        ),
        # Concatenated literals are one string.
        (
            ('"\\x206" + "\\x2e35"', RX, VOLTAGE, TEMPERATURE, BIAS),
            (6.35, -21.73, 3.297, 48.0, 9.0),
        ),
    ],
)
def test_optical_page_decodes_every_reading(
    readings: tuple[str, ...], expected: tuple[float, ...]
) -> None:
    optical = parse_optical_page(_optic(*readings))
    assert optical.unexpected == frozenset()
    assert (
        optical.tx_power,
        optical.rx_power,
        optical.supply_voltage,
        optical.temperature,
        optical.bias_current,
    ) == pytest.approx(expected)


def test_optical_page_never_uses_the_olt_record() -> None:
    """Without the ONT's record, the OLT records are not a fallback."""
    page = OPTIC.replace("new stOpticInfo(", "new stOther(")
    with pytest.raises(HuaweiOntParseError, match="no optical"):
        parse_optical_page(page)


def test_optical_page_no_signal() -> None:
    """The placeholder (as a string) is no value, not an unexpected one."""
    optical = parse_optical_page(fixture("hn8010ts_synthetic/opticinfo_no_signal.html"))
    assert optical == OpticalInfo()


@pytest.mark.parametrize(
    ("readings", "unknown"),
    [
        (('"5.12"', '"-21.73"', '"3297"', '"48"', '"9"'), set()),
        # A number literal is not the device's representation (any reading).
        (("5.12", RX, VOLTAGE, TEMPERATURE, BIAS), {"tx_power"}),
        ((TX, "-21.73", VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, RX, "3297", TEMPERATURE, BIAS), {"supply_voltage"}),
        ((TX, RX, VOLTAGE, "48", BIAS), {"temperature"}),
        ((TX, RX, VOLTAGE, TEMPERATURE, "9"), {"bias_current"}),
        # Neither a plain decimal nor the placeholder.
        (('"\\x2d\\x2d1"', RX, VOLTAGE, TEMPERATURE, BIAS), {"tx_power"}),
        (('"5.12 dBm"', RX, VOLTAGE, TEMPERATURE, BIAS), {"tx_power"}),
        (('"5.12 "', RX, VOLTAGE, TEMPERATURE, BIAS), {"tx_power"}),
        ((TX, '"\\x2b21\\x2e73"', VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, '"\\x2d21\\x2c73"', VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, '"\\x2d\\x2e5"', VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, '"\\x2d21\\x2e"', VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, RX, '"3\\x2e3e3"', TEMPERATURE, BIAS), {"supply_voltage"}),
        ((TX, RX, VOLTAGE, '"\\uff14\\uff18"', BIAS), {"temperature"}),  # fullwidth
        ((TX, RX, VOLTAGE, '"x"', BIAS), {"temperature"}),
        ((TX, RX, VOLTAGE, TEMPERATURE, '""'), {"bias_current"}),
        ((TX, RX, VOLTAGE, TEMPERATURE, "null"), {"bias_current"}),
        ((TX, RX, VOLTAGE, TEMPERATURE, '" \\x2d\\x2d"'), {"bias_current"}),
        # Out of every plausible range (also unit mix-ups and 65535).
        ((TX, '"\\x2d65535"', VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, '"65535"', VOLTAGE, TEMPERATURE, BIAS), {"rx_power"}),
        ((TX, RX, '"3\\x2e297"', TEMPERATURE, BIAS), {"supply_voltage"}),  # in V
        ((TX, RX, VOLTAGE, '"130"', BIAS), {"temperature"}),
        ((TX, RX, VOLTAGE, TEMPERATURE, '"200"'), {"bias_current"}),
    ],
)
def test_optical_page_unexpected_representations(
    readings: tuple[str, ...], unknown: set[str]
) -> None:
    """Anything but the captured representation is unknown, and reported as such."""
    optical = parse_optical_page(_optic(*readings))
    assert optical.unexpected == frozenset(unknown)
    for name in unknown:
        assert getattr(optical, name) is None


def test_optical_page_negative_tx() -> None:
    """A negative Tx power needs no padding space."""
    optical = parse_optical_page(
        _optic('"\\x2d1\\x2e50"', RX, VOLTAGE, TEMPERATURE, BIAS)
    )
    assert optical.tx_power == -1.5


@pytest.mark.parametrize("index", range(5))
def test_optical_page_placeholder_in_one_reading(index: int) -> None:
    """The escaped placeholder is no value, not an unexpected one."""
    readings = [TX, RX, VOLTAGE, TEMPERATURE, BIAS]
    readings[index] = '"\\x2d\\x2d"'
    optical = parse_optical_page(_optic(*readings))
    name = ("tx_power", "rx_power", "supply_voltage", "temperature", "bias_current")[
        index
    ]
    assert getattr(optical, name) is None
    assert optical.unexpected == frozenset()


@pytest.mark.parametrize("count", [6, 8, 15, 17])
def test_optical_page_unknown_layout(count: int) -> None:
    """Only the captured 16-argument layout is read."""
    args = ", ".join(['"x"'] * count)
    page = f"<script>var o = new Array(new stOpticInfo({args}), null);</script>"
    with pytest.raises(HuaweiOntParseError, match="unknown layout"):
        parse_optical_page(page)


def test_optical_page_two_records() -> None:
    """Two ONT records: which one is the module is not established."""
    record = re.search(r"new stOpticInfo\([^\n]*?\), null\);", OPTIC)
    assert record is not None
    page = OPTIC.replace(
        ", null);", ", " + record.group()[: -len(", null);")] + ", null);", 1
    )
    with pytest.raises(HuaweiOntParseError, match="more than one"):
        parse_optical_page(page)


def test_optical_page_ignores_comments() -> None:
    """The fixture's commented-out record is not counted (it would be a second)."""
    assert "// new stOpticInfo(" in OPTIC
    assert parse_optical_page(OPTIC).tx_power == 5.12


# -- Readings ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("state", "expected"),
    [(PonState.OPERATION, True), (PonState.RANGING, False), (None, None)],
)
def test_link_up(state: PonState | None, expected: bool | None) -> None:
    """The link is up in O5 only; unknown without a state."""
    data = OntData(device=DeviceInfo(), optical=OpticalInfo(), pon_state=state)
    assert data.link_up is expected
