"""Tests for the parsers of the line page, the device's load and the action pages."""

from __future__ import annotations

import dataclasses
from types import MappingProxyType

import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    Duplex,
    LanPortInfo,
    PonMode,
    PonState,
)
from custom_components.huawei_ont_monitor.huawei_ont.parsers import (
    parse_lan_port,
    parse_line_page,
    parse_page_token,
    parse_setting,
    parse_system,
)
from custom_components.huawei_ont_monitor.huawei_ont.registry import ActionSpec
from tests.registry import TEST_ENTRY

from .fake_ont import fixture, set_var

LAYOUT = TEST_ENTRY.layout
assert LAYOUT.system is not None
assert LAYOUT.line is not None
assert LAYOUT.lan is not None
SYSTEM = LAYOUT.system
LINE = LAYOUT.line
LAN = LAYOUT.lan


def _action(key: str) -> ActionSpec:
    action = TEST_ENTRY.action(key)
    assert action is not None
    return action


def _script(code: str) -> str:
    return f"<html><head><script>{code}</script></head><body></body></html>"


# -- Device page variables ----------------------------------------------------


def test_system_values() -> None:
    info, odd = parse_system(fixture("hn8010ts_synthetic/deviceinfocut.html"), SYSTEM)
    assert (info.cpu_usage, info.memory_usage, info.cpu_temperature) == (23, 41, 58)
    assert odd == frozenset()


@pytest.mark.parametrize(
    ("code", "unexpected"),
    [
        # Not the captured form: a number, no percent sign, out of range.
        ("var cpuUsed = 47; var memUsed = '61'; var CpuTemperature = '651';", 3),
        # Declared twice, or written after the declaration.
        (
            (
                "var cpuUsed = '1%'; var cpuUsed = '2%'; var memUsed = '3%';"
                "memUsed = '4%'; var CpuTemperature = x;"
            ),
            3,
        ),
        ("var cpuUsed = '101%'; var memUsed = '0%'; var CpuTemperature = '-41';", 2),
        ("", 3),
    ],
)
def test_system_values_in_another_form_are_unknown(code: str, unexpected: int) -> None:
    info, odd = parse_system(_script(code), SYSTEM)
    assert len(odd) == unexpected
    for name in odd:
        assert getattr(info, name) is None


@pytest.mark.parametrize(
    "code",
    [
        # Escaped, as the device escapes other strings: decoded first.
        "var cpuUsed = '47\\x25'; var memUsed = '\\x361%'; var CpuTemperature = '6\\u0035';",
        # A function's own variable of the same name is not the page's.
        (
            "var cpuUsed = '47%'; var memUsed = '61%'; var CpuTemperature = '65';"
            "function show() { var cpuUsed = bar.value; cpuUsed = cpuUsed + 1; }"
        ),
    ],
)
def test_system_values_decoded(code: str) -> None:
    info, odd = parse_system(_script(code), SYSTEM)
    assert (info.cpu_usage, info.memory_usage, info.cpu_temperature) == (47, 61, 65)
    assert not odd


def test_negative_cpu_temperature() -> None:
    info, odd = parse_system(
        _script("var cpuUsed = '0%'; var memUsed = '100%'; var CpuTemperature = '-5';"),
        SYSTEM,
    )
    assert (info.cpu_usage, info.memory_usage, info.cpu_temperature) == (0, 100, -5)
    assert not odd


# -- Line page ----------------------------------------------------------------


def _line(
    mode: str = "'Symmetric\\x2010g\\x2dgpon'",
    link: str = "'7'",
    status: str = "'O5'",
    extra: str = "",
) -> str:
    """The line page's structure on the reference device (owner capture).

    ``gponStatus`` at page level; ``ontPonMode`` at page level as a generic
    default and again in ``GetAccessMode`` (the one the web interface shows);
    ``LinkTime`` only in ``GetLinkTime``. The function bodies are made up.
    """
    return _script(
        f"var gponStatus = {status};\nvar ontPonMode = 'gpon';\n"
        f"function GetAccessMode() {{\n  var ontPonMode = {mode};\n"
        "  return ontPonMode.toUpperCase();\n}\n"
        f"function GetLinkTime() {{\n  var LinkTime = {link};\n"
        "  return Math.floor(parseInt(LinkTime, 10) / 86400);\n}\n"
        f"{extra}"
    )


def test_line_page() -> None:
    """The synthetic page has the reference device's scopes.

    The earlier parser read the page-level generic default (``gpon``) and found no
    page-level ``LinkTime`` (unknown): the live regression.
    """
    page = fixture("hn8010ts_synthetic/smatontinfo.html")
    assert "\nvar ontPonMode = 'gpon';" in page
    assert "function GetAccessMode() {\n  var ontPonMode = 'Symmetric" in page
    assert "function GetLinkTime() {\n  var LinkTime = '86400';" in page
    assert page.count("var LinkTime") == 1
    info, odd = parse_line_page(page, LINE)
    assert info.pon_mode is PonMode.SYMMETRIC_10G_GPON
    assert info.pon_state is PonState.OPERATION
    assert info.link_time == 86400
    assert not odd


def test_line_scopes_in_the_registry() -> None:
    """Each line variable names the scope whose declaration is read."""
    scopes = {
        variable.name: str(variable.scope)
        for variable in (LINE.pon_status, LINE.pon_mode, LINE.link_time)
    }
    assert scopes == {
        "gponStatus": "page level",
        "ontPonMode": "function GetAccessMode()",
        "LinkTime": "function GetLinkTime()",
    }
    assert {
        str(variable.scope)
        for variable in (SYSTEM.cpu_usage, SYSTEM.memory_usage, SYSTEM.cpu_temperature)
    } == {"page level"}
    assert {
        str(action.state_variable.scope)
        for action in TEST_ENTRY.switches
        if action.state_variable is not None
    } == {"page level"}


def test_line_page_of_the_live_device() -> None:
    """The live regression: the function-scoped values are read."""
    info, odd = parse_line_page(_line(link="'188739'"), LINE)
    assert (info.pon_mode, info.pon_state, info.link_time) == (
        PonMode.SYMMETRIC_10G_GPON,
        PonState.OPERATION,
        188739,
    )
    assert not odd


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("'gpon'", PonMode.GPON),
        ("'GPON'", PonMode.GPON),
        ("'Symmetric 10g-gpon'", PonMode.SYMMETRIC_10G_GPON),
        ("'\\x47PON'", PonMode.GPON),
        ("'epon'", None),
        ("mode", None),
        ("'gpon' + ''", None),
    ],
)
def test_line_protocol(mode: str, expected: PonMode | None) -> None:
    info, odd = parse_line_page(_line(mode=mode), LINE)
    assert info.pon_mode is expected
    assert ("pon_mode" in odd) is (expected is None)


SYMMETRIC = PonMode.SYMMETRIC_10G_GPON


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        # Other scopes are irrelevant: another page-level declaration, a write
        # to the page's variable, another function's own variable.
        ("var ontPonMode = 'epon';", SYMMETRIC),
        ("ontPonMode = 'epon'; window.ontPonMode = 'x';", SYMMETRIC),
        ("function other() { var ontPonMode = 'epon'; ontPonMode = 'x'; }", SYMMETRIC),
        ("function other(ontPonMode) { ontPonMode = 'epon'; }", SYMMETRIC),
        # GetAccessMode defined again, redefined or written: no single scope.
        ("function GetAccessMode() { var ontPonMode = 'gpon'; }", None),
        ("GetAccessMode = function () { return 'gpon'; };", None),
        ("var GetAccessMode;", None),
        ("function wrap() { function GetAccessMode() {} }", None),
    ],
)
def test_line_protocol_scope(extra: str, expected: PonMode | None) -> None:
    info, _ = parse_line_page(_line(extra=extra), LINE)
    assert info.pon_mode is expected


@pytest.mark.parametrize(
    "body",
    [
        # Two declarations in the scope (no "last one wins").
        "var ontPonMode = 'Symmetric 10g-gpon'; var ontPonMode = 'gpon';",
        "var ontPonMode = 'gpon'; if (x) { var ontPonMode = 'Symmetric 10g-gpon'; }",
        # The scope's variable is written: by itself, from a nested function
        # that does not declare it, as a parameter, hoisted before.
        "var ontPonMode = 'Symmetric 10g-gpon'; ontPonMode = 'gpon';",
        "var ontPonMode = 'Symmetric 10g-gpon'; ontPonMode += '';",
        "var ontPonMode = 'Symmetric 10g-gpon'; (function () { ontPonMode = 'gpon'; })();",
        "ontPonMode = 'gpon'; var ontPonMode = 'Symmetric 10g-gpon';",
        # Only a block's or a nested function's variable: not the scope's own.
        "if (x) { let ontPonMode = 'Symmetric 10g-gpon'; }",
        "function inner() { var ontPonMode = 'Symmetric 10g-gpon'; }",
        # No declaration at all, or an incomplete one.
        "return 'Symmetric 10g-gpon';",
        "var ontPonMode = 'Symmetric 10g-gpon'",
    ],
)
def test_line_protocol_function_scope_is_strict(body: str) -> None:
    page = _script(
        "var gponStatus = 'O5'; var ontPonMode = 'gpon';"
        f"function GetAccessMode() {{ {body} }}"
        "function GetLinkTime() { var LinkTime = '7'; }"
    )
    info, odd = parse_line_page(page, LINE)
    assert info.pon_mode is None
    assert odd == {"pon_mode"}


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        # A nested function's own variable, writes to it, and member writes
        # (they cannot reach a function's variable) leave the scope's alone.
        (
            (
                "var ontPonMode = 'Symmetric 10g-gpon';"
                "function inner() { var ontPonMode = 'gpon'; ontPonMode = 'x'; }"
            ),
            SYMMETRIC,
        ),
        (
            "var ontPonMode = 'Symmetric 10g-gpon'; this.ontPonMode = 'gpon';",
            SYMMETRIC,
        ),
        # var anywhere in the function's own body is the function's variable.
        ("if (x) { var ontPonMode = 'Symmetric 10g-gpon'; }", SYMMETRIC),
        ("let ontPonMode = 'gpon';", PonMode.GPON),
    ],
)
def test_line_protocol_function_scope(body: str, expected: PonMode) -> None:
    page = _script(
        "var gponStatus = 'O5'; var ontPonMode = 'epon';"
        f"function GetAccessMode() {{ {body} }}"
        "function GetLinkTime() { var LinkTime = '7'; }"
    )
    info, _ = parse_line_page(page, LINE)
    assert info.pon_mode is expected


def test_line_protocol_without_its_function() -> None:
    """Only the page-level default: the shown protocol is unknown, not 'gpon'."""
    page = _script(
        "var gponStatus = 'O5'; var ontPonMode = 'gpon';"
        "function GetLinkTime() { var LinkTime = '7'; }"
    )
    info, odd = parse_line_page(page, LINE)
    assert info.pon_mode is None
    assert odd == {"pon_mode"}


@pytest.mark.parametrize(
    ("page", "expected"),
    [
        # Only in GetLinkTime, as on the device.
        (_line(), 7),
        # A page-level variable of the same name is another variable.
        (_line(extra="var LinkTime = '99'; LinkTime = '98';"), 7),
        # Only page level, or only another function: not the scope.
        (
            _script(
                "var gponStatus = 'O5'; var LinkTime = '7';"
                "function GetAccessMode() { var ontPonMode = 'gpon'; }"
                "function GetLinkTime() { return LinkTime; }"
            ),
            None,
        ),
        (
            _script(
                "var gponStatus = 'O5';"
                "function GetAccessMode() { var ontPonMode = 'gpon'; }"
                "function upTime() { var LinkTime = '7'; }"
            ),
            None,
        ),
        # The function is missing, written or defined twice.
        (_line().replace("GetLinkTime", "LinkTimeOf"), None),
        (_line(extra="GetLinkTime = null;"), None),
        (_line(extra="function GetLinkTime() { var LinkTime = '8'; }"), None),
        # Defined only inside another function: not a function of the page.
        (
            _script(
                "var gponStatus = 'O5';"
                "function GetAccessMode() { var ontPonMode = 'gpon'; }"
                "function wrap() { function GetLinkTime() { var LinkTime = '7'; } }"
            ),
            None,
        ),
        # Its variable written, or a parameter of that name.
        (
            _script(
                "var gponStatus = 'O5';"
                "function GetAccessMode() { var ontPonMode = 'gpon'; }"
                "function GetLinkTime() { var LinkTime = '7'; LinkTime++; }"
            ),
            None,
        ),
        (
            _script(
                "var gponStatus = 'O5';"
                "function GetAccessMode() { var ontPonMode = 'gpon'; }"
                "function GetLinkTime(LinkTime) { var LinkTime = '7'; }"
            ),
            None,
        ),
        # A script that cannot be analyzed hides what it might write.
        (_line() + "<script>var x = 'open</script>", None),
    ],
)
def test_link_time_scope(page: str, expected: int | None) -> None:
    info, odd = parse_line_page(page, LINE)
    assert info.link_time == expected
    assert ("link_time" in odd) is (expected is None)


def test_line_page_escaped_values() -> None:
    info, odd = parse_line_page(
        _line(mode="'\\x47PON'", link="'\\x3186400'", status="'\\x4f5'"), LINE
    )
    assert (info.pon_mode, info.pon_state, info.link_time) == (
        PonMode.GPON,
        PonState.OPERATION,
        186400,
    )
    assert not odd


@pytest.mark.parametrize(
    # The last one decodes to a fullwidth digit: only ASCII digits are read.
    "link_time",
    ["'-1'", "'1.5'", "7", "''", "'12345678901'", "'\\uff17'"],
)
def test_link_time_in_another_form(link_time: str) -> None:
    info, odd = parse_line_page(_line(link=link_time, status="'O9'"), LINE)
    assert info.link_time is None
    assert info.pon_state is None
    assert odd == {"link_time", "line_pon_state"}


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        # A function's own variable of that name is another variable.
        (
            "function f() { var gponStatus = 'O1'; gponStatus = 'O2'; }",
            PonState.OPERATION,
        ),
        # A second page-level declaration, or a write to the page's variable.
        ("var gponStatus = 'O1';", None),
        ("function f() { gponStatus = 'O1'; }", None),
        ("window['gponStatus'] = 'O1';", None),
    ],
)
def test_line_pon_state_is_page_level(extra: str, expected: PonState | None) -> None:
    info, _ = parse_line_page(_line(extra=extra), LINE)
    assert info.pon_state is expected


# -- Ethernet port ------------------------------------------------------------


def _port(*codes: str) -> str:
    arguments = ",".join(f'"{code}"' for code in codes)
    return _script(
        f'var p = new GEInfo("InternetGatewayDevice.LANPort.1",{arguments});'
    )


@pytest.mark.parametrize(
    ("codes", "expected", "odd"),
    [
        (
            ("1", "4", "1"),
            LanPortInfo(link_up=True, speed=10000, duplex=Duplex.FULL),
            set(),
        ),
        (
            ("0", "1", "1"),
            LanPortInfo(link_up=True, speed=100, duplex=Duplex.HALF),
            set(),
        ),
        (
            ("1", "6", "1"),
            LanPortInfo(link_up=True, speed=5000, duplex=Duplex.FULL),
            set(),
        ),
        (
            ("1", "3", "1"),
            LanPortInfo(link_up=True, speed=2500, duplex=Duplex.FULL),
            set(),
        ),
        # An unknown or placeholder speed (or duplex) only loses that value:
        # the link that is up stays up.
        (
            ("1", "5", "1"),
            LanPortInfo(link_up=True, speed=None, duplex=Duplex.FULL),
            {"lan_speed"},
        ),
        (
            ("1", "--", "1"),
            LanPortInfo(link_up=True, speed=None, duplex=Duplex.FULL),
            {"lan_speed"},
        ),
        (
            ("7", "4", "1"),
            LanPortInfo(link_up=True, speed=10000, duplex=None),
            {"lan_duplex"},
        ),
        # Only "1" (up) is evidenced: no other code invents a disconnect.
        (("1", "4", "0"), LanPortInfo(link_up=None), {"lan_link"}),
        (("1", "4", "2"), LanPortInfo(link_up=None), {"lan_link"}),
        (("1", "4", "--"), LanPortInfo(link_up=None), {"lan_link"}),
    ],
)
def test_port(
    codes: tuple[str, str, str], expected: LanPortInfo, odd: set[str]
) -> None:
    assert parse_lan_port(_port(*codes), LAN) == (expected, frozenset(odd))


def test_port_codes_are_decoded_on_their_own() -> None:
    """A code that is not a string only loses its own value."""
    page = _script('var p = new GEInfo("d","1",4,"1");')
    assert parse_lan_port(page, LAN) == (
        LanPortInfo(link_up=True, speed=None, duplex=Duplex.FULL),
        frozenset({"lan_speed"}),
    )


def test_port_codes_are_decoded_first() -> None:
    """Escaped codes (as the device escapes record strings) are the same codes."""
    page = _script(
        'var p = new GEInfo("InternetGatewayDevice\\x2eLANPort\\x2e1",'
        '"\\x31","\\u0034","\\x31");'
    )
    assert parse_lan_port(page, LAN) == (
        LanPortInfo(link_up=True, speed=10000, duplex=Duplex.FULL),
        frozenset(),
    )


def test_declared_down_code() -> None:
    """A status code an entry declares as down (none is evidenced yet)."""
    lan = dataclasses.replace(LAN, status=MappingProxyType({"1": True, "0": False}))
    assert parse_lan_port(_port("1", "4", "0"), lan) == (
        LanPortInfo(link_up=False),
        frozenset(),
    )


@pytest.mark.parametrize(
    "page",
    [
        _script('var p = new GEInfo("d","1","4");'),
        _port("1", "4", "1") + _port("1", "4", "1"),
        _script(""),
    ],
)
def test_port_in_another_form(page: str) -> None:
    assert parse_lan_port(page, LAN) == (None, frozenset({"lan_port"}))


# -- Action pages ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "literal", "state"),
    [
        ("status_leds", "0", True),
        ("status_leds", "1", False),
        ("power_saving", "1", True),
        ("power_saving", "0", False),
        ("power_saving", "2", None),
    ],
)
def test_setting(key: str, literal: str, state: bool | None) -> None:
    action = _action(key)
    assert action.state_variable is not None
    page = _script(f"var {action.state_variable.name} = '{literal}';")
    assert parse_setting(page, action) is state


def test_setting_written_or_missing_is_unknown() -> None:
    action = _action("power_saving")
    assert (
        parse_setting(_script("var EnableMode = '1'; EnableMode = '0';"), action)
        is None
    )
    assert parse_setting(_script(""), action) is None
    assert parse_setting(_script("var EnableMode = '1';"), _action("restart")) is None


@pytest.mark.parametrize(("literal", "state"), [("0", True), ("1", False)])
def test_led_page_with_the_submit_functions_own_variable(
    literal: str, state: bool
) -> None:
    """The live LED page: only the page-level declaration is the state.

    The submit function declares ``EnableLedSwitch`` again for itself, from
    the radio buttons; that made the state unknown before.
    """
    page = set_var(
        fixture("hn8010ts_synthetic/ledcfg.html"), "EnableLedSwitch", literal
    )
    assert "  var EnableLedSwitch = document.getElementById(" in page
    assert parse_setting(page, _action("status_leds")) is state


SHADOW = "function f() { var EnableMode = box.checked ? '1' : '0'; "


@pytest.mark.parametrize(
    ("code", "state"),
    [
        # A function's own variable: its declaration and writes do not count.
        (f"var EnableMode = '1'; {SHADOW}}}", True),
        (f"{SHADOW}}} var EnableMode = '1';", True),
        (f"var EnableMode = '1'; {SHADOW}EnableMode = '0'; EnableMode++; }}", True),
        (
            f"var EnableMode = '1'; {SHADOW}function g() {{ EnableMode = '0'; }} }}",
            True,
        ),
        ("var EnableMode = '1'; function f(EnableMode) { EnableMode = '0'; }", True),
        ("var EnableMode = '\\x31';", True),
        # The page's own variable is written, or declared twice: unknown.
        (f"var EnableMode = '1'; {SHADOW}}} EnableMode = '0';", None),
        ("var EnableMode = '1'; function f() { EnableMode = '0'; }", None),
        (f"var EnableMode = '1'; {SHADOW}window.EnableMode = '0'; }}", None),
        (f"var EnableMode = '1'; {SHADOW}window['EnableMode'] = '0'; }}", None),
        ("var EnableMode = '1'; if (x) { var EnableMode = '0'; }", None),
        ("var EnableMode = '1'; var EnableMode = '1';", None),
        (f"{SHADOW}}}", None),  # only a function's own variable
        ("function f() { if (x) { let EnableMode = 1; } EnableMode = '0'; }", None),
    ],
)
def test_setting_is_the_page_variable(code: str, state: bool | None) -> None:
    assert parse_setting(_script(code), _action("power_saving")) is state


def test_page_token() -> None:
    action = _action("restart")
    page = fixture("hn8010ts_synthetic/ontmngt.html")
    assert (
        parse_page_token(page, action)
        == "5f1e0c2a9b7d4e3f8a6c1b0d2e4f6a8c0b2d4f6e8a1c3e5f"
    )
    single = "<input type='hidden' name='onttoken' value='0123456789abcdefAB'>"
    assert parse_page_token(single, action) == "0123456789abcdefAB"
    bare = "<input type=hidden id=onttoken value=0123456789abcdef0123>"
    assert parse_page_token(bare, action) == "0123456789abcdef0123"
    assert parse_page_token(page, _action("status_leds")) is None


@pytest.mark.parametrize(
    "page",
    [
        "",
        '<input type="hidden" id="other" value="0123456789abcdef0123">',
        '<input id="onttoken" value="0123456789abcdef0123">',
        '<input type="hidden" id="onttoken">',
        '<input type="hidden" id="onttoken" value="0123456789abcdef012!">',
        '<input type="hidden" id="onttoken" value="' + "a" * 129 + '">',
    ],
)
def test_page_token_in_another_form(page: str) -> None:
    assert parse_page_token(page, _action("restart")) is None
