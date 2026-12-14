"""Tests for scripts/check_capture.py (run as the owner would, in a subprocess)."""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).parent.parent.parent
SCRIPT = ROOT / "scripts" / "check_capture.py"
FIXTURES = ROOT / "tests" / "fixtures"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, "-I", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def test_synthetic_page_fails_the_shipped_fingerprint() -> None:
    """The test page is not the reference device's: FAIL, only structural facts."""
    result = _run(
        str(FIXTURES / "hn8010ts_synthetic" / "login.html"),
        "--logged-out",
        str(FIXTURES / "common" / "not_logged_in.html"),
    )
    assert result.returncode == 1
    out = result.stdout
    assert "PASS  product: HN8010Ts" in out
    assert "FAIL  submit handler fingerprint: differs" in out
    assert (
        "PASS  answer without a session matches the recorded logged-out structure: "
        "602 bytes" in out
    )
    assert "PASS  login button bound to the submit handler: yes" in out
    assert "PASS  lockout threshold is the captured first-run baseline: yes" in out
    assert out.rstrip().endswith("RESULT (all files): FAIL")
    # Facts only: no page text, values or fingerprints.
    for leak in ("COMMON5", "english", "ca4e7b5d", "LoginSubmit", "GetRandCount"):
        assert leak not in out
    assert all(
        line.startswith(("PASS  ", "FAIL  ", "info  ", "RESULT"))
        for line in out.splitlines()
    )


@pytest.mark.parametrize(
    ("change", "category"),
    [
        (lambda page: page.replace(b"no-cache", b"anything"), "meta"),
        (lambda page: page + b" ", "size"),
    ],
)
def test_logged_out_decoy_fails_with_a_category(
    tmp_path: Path, change: object, category: str
) -> None:
    """Only the category of the difference is printed, never page text."""
    decoy = tmp_path / "decoy.html"
    decoy.write_bytes(
        change((FIXTURES / "common" / "not_logged_in.html").read_bytes())  # type: ignore[operator]
    )
    result = _run(
        str(FIXTURES / "hn8010ts_synthetic" / "login.html"), "--logged-out", str(decoy)
    )
    assert (
        "FAIL  answer without a session matches the recorded logged-out structure"
        in result.stdout
    )
    assert f"differs in: {category}" in result.stdout
    assert "anything" not in result.stdout
    assert result.returncode == 1


def test_status_and_action_pages() -> None:
    """Each page: only whether the entry finds its values, never the values."""
    synthetic = FIXTURES / "hn8010ts_synthetic"
    result = _run(
        str(synthetic / "login.html"),
        "--page",
        f"device={synthetic / 'deviceinfocut.html'}",
        "--page",
        f"optical={synthetic / 'opticinfo.html'}",
        "--page",
        f"line={synthetic / 'smatontinfo.html'}",
        "--page",
        f"status_leds={synthetic / 'ledcfg.html'}",
        "--page",
        f"power_saving={synthetic / 'apmcfgcut.html'}",
        "--page",
        f"restart={synthetic / 'ontmngt.html'}",
    )
    out = result.stdout
    for line in (
        "PASS  device page: device record",
        "PASS  device page: serial_number",
        "PASS  device page: hardware_version",
        "PASS  device page: pon_state",
        "PASS  device page: cpu_usage",
        "PASS  device page: cpu_temperature",
        "PASS  optical page: optical record",
        "PASS  optical page: tx_power",
        "PASS  optical page: rx_power",
        "PASS  optical page: supply_voltage",
        "PASS  optical page: temperature",
        "PASS  optical page: bias_current",
        "PASS  line page: pon_mode",
        "PASS  line page: link_time",
        "PASS  line page: port record",
        "PASS  line page: port link",
        "PASS  line page: port speed",
        "PASS  line page: port duplex",
        "PASS  status_leds page: state variable in the verified form",
        # Each variable in the scope the entry reads it from: the
        # LED page's submit function declares the name for itself, the line
        # page declares a default protocol at page level and the shown one in
        # GetAccessMode, and LinkTime only in GetLinkTime.
        (
            "info  status_leds page: EnableLedSwitch (page level): 1 "
            "declaration(s) in that scope, 1 in other scopes; 0 write(s) to "
            "that scope's variable"
        ),
        (
            "info  line page: ontPonMode (function GetAccessMode(), defined "
            "once at page level: yes): 1 declaration(s) in that scope, 1 in "
            "other scopes; 0 write(s) to that scope's variable"
        ),
        (
            "info  line page: LinkTime (function GetLinkTime(), defined once "
            "at page level: yes): 1 declaration(s) in that scope, 0 in other "
            "scopes; 0 write(s) to that scope's variable"
        ),
        (
            "info  line page: gponStatus (page level): 1 declaration(s) in that "
            "scope, 0 in other scopes; 0 write(s) to that scope's variable"
        ),
        "PASS  power_saving page: state variable in the verified form",
        "PASS  restart page: hidden token in the verified form",
    ):
        assert line in out
    # The synthetic login page fails the shipped fingerprint (see above).
    assert result.returncode == 1
    for leak in (
        "5f1e0c2a",
        "86400",
        "23%",
        "Symmetric",
        "gpon",
        "5.12",
        "21.73",
        "3297",
        "DEADBEEF",
        "20D2",
        "SYNTHSN",
    ):
        # Variable names (gponStatus) are the registry's, not page values.
        assert leak not in out.replace("gponStatus", ""), leak


def test_optical_page_in_another_form(tmp_path: Path) -> None:
    """The form the parser expected before the live install: numbers, named as such."""
    synthetic = FIXTURES / "hn8010ts_synthetic"
    page = (synthetic / "opticinfo.html").read_text()
    old = '"\\x2d21\\x2e73", "3297", "48", "9"'
    assert old in page
    numbers = tmp_path / "numbers.html"
    numbers.write_text(page.replace(old, "-21.73, 3297, 48, 9"))
    result = _run(
        str(synthetic / "login.html"),
        "--page",
        f"optical={numbers}",
        "--page",
        f"optical={synthetic / 'opticinfo_no_signal.html'}",
    )
    out = result.stdout
    assert out.count("PASS  optical page: tx_power") == 1
    for name in ("rx_power", "supply_voltage", "temperature", "bias_current"):
        assert f"FAIL  optical page: {name}: another form (number)" in out
    for name in ("tx_power", "rx_power", "bias_current"):
        assert f"FAIL  optical page: {name}: no value (placeholder)" in out
    assert result.returncode == 1
    for leak in ("21.73", "3297", "5.12"):
        assert leak not in out


def test_pages_in_another_form(tmp_path: Path) -> None:
    empty = tmp_path / "empty.html"
    empty.write_text("<html></html>")
    result = _run(
        str(FIXTURES / "hn8010ts_synthetic" / "login.html"),
        "--page",
        f"line={empty}",
        "--page",
        f"restart={empty}",
        "--page",
        f"device={empty}",
        "--page",
        f"status_leds={empty}",
        "--page",
        f"optical={empty}",
    )
    assert "FAIL  optical page: optical record" in result.stdout
    assert "FAIL  device page: device record" in result.stdout
    assert "FAIL  device page: pon_state" in result.stdout
    assert "FAIL  line page: port record" in result.stdout
    assert "FAIL  restart page: hidden token in the verified form" in result.stdout
    assert "FAIL  device page: cpu_usage" in result.stdout
    assert "FAIL  status_leds page: state variable" in result.stdout
    assert result.returncode == 1


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("a", "b"),
        ("missing.html",),
        ("x.html", "--other", "y.html"),
        ("x.html", "--page", "unknown=y.html"),
        ("x.html", "--logged-out", "a", "--logged-out", "b"),
    ],
)
def test_usage_errors(args: tuple[str, ...]) -> None:
    result = _run(*args)
    assert result.returncode == 2
    assert result.stdout == ""


def test_not_utf8(tmp_path: Path) -> None:
    page = tmp_path / "page.html"
    page.write_bytes(b"\xff\xfe<html></html>")
    result = _run(str(page))
    assert result.returncode == 1
    assert "info  decoding: not utf-8" in result.stdout
