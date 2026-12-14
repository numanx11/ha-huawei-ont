"""Tests for the redaction of pages shared as fixtures."""

from __future__ import annotations

import pytest

from custom_components.huawei_ont_monitor.huawei_ont.parsers import (
    parse_device_page,
    parse_optical_page,
)
from custom_components.huawei_ont_monitor.huawei_ont.redact import (
    is_sensitive_name,
    redact_page,
)
from tests.registry import TEST_ENTRY

from .fake_ont import fixture

LAYOUT = TEST_ENTRY.layout


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("SerialNumber", True),
        ("VendorSN", True),
        ("PonSn", True),
        ("SN", True),
        ("Mac", True),
        ("X_HW_LanMac", True),
        ("LOID", True),
        ("UserName", True),
        ("PassWord", True),
        ("hwonttoken", True),
        ("IPAddress", True),
        ("ip", True),
        ("SSID1", True),
        ("Description", True),
        ("DeviceAlias", True),
        ("ModelName", False),
        ("revOpticPower", False),
        ("Language", False),
        ("", False),
        ("__", False),
    ],
)
def test_is_sensitive_name(name: str, expected: bool) -> None:
    """Names of identifying fields are recognized."""
    assert is_sensitive_name(name) is expected


def test_redact_device_page_keeps_it_parseable() -> None:
    """Serial numbers and the free text disappear; the page still parses."""
    page = fixture("hn8010ts_synthetic/deviceinfocut.html")
    result = redact_page(page)
    for identifying in (
        "DEADBEEF",
        "SYNTHETIC\\x2dSTRING",
        "Synthetic\\x20description",
        "SYNTHETIC\\x2dMANUFACTURE",
    ):
        assert identifying not in result.text, identifying
    assert result.counts["serial"] == 2

    device = parse_device_page(result.text, LAYOUT)
    assert device.model == "HN8010Ts"
    assert device.software_version == "V5R020C10S120"
    # The vendor prefix (HWTC) survives, the unit-specific part does not.
    assert device.serial_number == "4857544300000000"


def test_redact_optical_page_keeps_readings() -> None:
    """Readings survive redaction; the module serial number (by position) does not."""
    page = fixture("hn8010ts_synthetic/opticinfo.html")
    assert "SYNTHSN000001\\x20\\x20" in page
    result = redact_page(page)
    assert "SYNTHSN" not in result.text
    assert "XXXXXXX000000" in result.text
    optical = parse_optical_page(result.text, LAYOUT)
    assert optical.rx_power == -21.73
    assert optical.tx_power == 5.12


def test_redact_extra_strings() -> None:
    """Credentials and other given strings are removed everywhere."""
    page = "<p>Welcome admin, ISP Example Fiber</p><script>var x='s3cret';</script>"
    result = redact_page(page, extra=["admin", "s3cret", "Example Fiber", "ab"])
    assert "admin" not in result.text
    assert "s3cret" not in result.text
    assert "Example Fiber" not in result.text
    assert result.counts["extra"] == 3


def test_redact_encoded_credentials() -> None:
    """A typed secret is also removed in the encodings pages and requests use."""
    secret = "Pa$$ w0rd/+"
    page = (
        "<p>Pa$$ w0rd/+</p>"
        "<script>var a = 'UGEkJCB3MHJkLys='; var b = 'UGEkJCB3MHJkLys';"
        "var c = 'Pa%24%24%20w0rd%2F%2B'; var d = 'Pa%24%24+w0rd%2F%2B';"
        "var e = 'Pa\\x24\\x24\\x20w0rd\\x2f\\x2b';"
        "var f = '5061242420773072642f2b'; var g = 'Pa$$ w0rd/+';</script>"
        "<input value='Pa$$ w0rd/+'>"
    )
    result = redact_page(page, extra=[secret])
    for variant in (
        secret,
        "UGEkJCB3MHJkLys",
        "Pa%24%24",
        "Pa\\x24",
        "5061242420773072642f2b",
    ):
        assert variant not in result.text, variant


@pytest.mark.parametrize(
    ("text", "absent", "present"),
    [
        ("ip='198.51.100.23'", "198.51.100.23", "192.0.2.1"),
        (
            "ip='198\\x2e51\\x2e100\\x2e23'",
            "198\\x2e51\\x2e100\\x2e23",
            "192\\x2e0\\x2e2\\x2e1",
        ),
        ("gw 192.168.100.1 mask 255.255.255.0", None, "192.168.100.1"),
        ("version 1.2.3.4.5", None, "1.2.3.4.5"),
        ("mac 00:00:5e:00:53:aa", "00:00:5e:00:53:aa", "00:00:5E:00:53:01"),
        ("mac 00-00-5E-00-53-AA", "00-00-5E-00-53-AA", "00-00-5E-00-53-01"),
        ("mac 00:00:00:00:00:00 ff:ff:ff:ff:ff:ff", None, "ff:ff:ff:ff:ff:ff"),
        ("v6 2001:db8:1234::1", "2001:db8:1234::1", "2001:db8::1"),
        ("v6 2001\\x3adb8\\x3a1234\\x3a\\x3a1", "1234", "2001\\x3adb8\\x3a\\x3a1"),
        ("time 12:30:45 and ::1 and ::", None, "12:30:45"),
        ("sn HWTC1A2B3C4D", "1A2B3C4D", "HWTC00000000"),
        ("sn HWTC-1A2B3C4D", "1A2B3C4D", "HWTC-00000000"),
        ("sn 485754431A2B3C4D", "1A2B3C4D", "4857544300000000"),
        ("hex 0123456789abcdef01234", "0123456789abcdef01234", "000000000000000000000"),
        ("Cookie=sid=abcdef0123456789:Language", "abcdef0123456789", "sid=0000"),
        ("x.X_HW_Token=abc123def456&", "abc123def456", "X_HW_Token=000000000000"),
        ("token = 'getToken'", "getToken", "token = '00000000'"),
        (
            "function giveToken() { return 'abcdefghijklmnop'; }",
            "abcdefghijklmnop",
            "return '0000000000000000'",
        ),
        (
            "function(){return ['abcdefghij','c2FsdHNhbHQ','1000'];}",
            "abcdefghij",
            "return ['0000000000'",
        ),
        ("token = 'ab1'", None, "ab1"),
        ("not a serial ABCDEFGHIJKL", None, "ABCDEFGHIJKL"),
        ("lower abcd12345678", None, "abcd12345678"),
        ("vendor-like 4142434412345678", "12345678", "4142434400000000"),
        ("not-vendor 3132333412345678", None, "3132333412345678"),
        ("nonascii 0000000012345678", None, "0000000012345678"),
    ],
)
def test_redact_patterns(text: str, absent: str | None, present: str) -> None:
    """Addresses, serials, tokens and long hex strings are replaced."""
    result = redact_page(text)
    if absent is not None:
        assert absent not in result.text
    assert present in result.text


def test_redact_keeps_harmless_values() -> None:
    """Short or boolean values of sensitive-looking fields are left alone."""
    page = (
        "function stWlan(domain,SSIDEnable,MacFilter){}"
        'new stWlan("d","true","0"); var userLevel = \'1\';'
    )
    assert redact_page(page).text == page
