"""Tests for the developer command line tool."""

from __future__ import annotations

import argparse
import asyncio
import base64
from collections.abc import Generator
import functools
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any
from unittest.mock import AsyncMock, patch

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntClient,
    HuaweiOntError,
    HuaweiOntLastAttemptError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntUnverifiedLoginError,
    LogoutOutcome,
    cli,
)

from .conftest import Certificate
from .fake_ont import (
    DEVICE as DEVICE_PATH,
    OPTICAL as OPTICAL_PATH,
    PASSWORD,
    USERNAME,
    FakeOnt,
    fixture,
    set_var,
)

LOGIN = fixture("hn8010ts_synthetic/login.html")
DEVICE = fixture("hn8010ts_synthetic/deviceinfocut.html")
OPTICAL = fixture("hn8010ts_synthetic/opticinfo.html")

# Canaries: values that must never reach a shareable output.
CANARY_PASSWORD = "Canary-Pass-9137"
CANARY_USER = "canaryuser"
CANARY_SERIAL = "48575443C0FFEE42"
CANARY_HWTC = "HWTCC0FFEE42"
CANARY_DESCRIPTION = "Subscriber 4471-55"
CANARY_MANUFACTURE = "Plant Q 2021-06-22 Line 7"
CANARY_MODULE_SERIAL = "MODSN98765432"
CANARY_CFG_MODE = "ISPNAMEQ"


def _canary_device_page() -> str:
    return (
        DEVICE.replace("48575443DEADBEEF", CANARY_SERIAL)
        .replace("HWTCDEADBEEF", CANARY_HWTC)
        .replace("Synthetic\\x20description\\x20text", CANARY_DESCRIPTION)
        .replace("SYNTHETIC\\x2dMANUFACTURE\\x2dINF", CANARY_MANUFACTURE)
        + f"<p>Welcome {CANARY_USER}</p>"
        + f"<script>var enc = '{base64.b64encode(CANARY_PASSWORD.encode()).decode()}';"
        + "var unknownField = 'fe80::1234';</script>"
    )


def _canary_optical_page() -> str:
    return OPTICAL.replace("SYNTHSN000001", CANARY_MODULE_SERIAL)


def _assert_no_canary(text: str) -> None:
    for canary in (
        CANARY_PASSWORD,
        base64.b64encode(CANARY_PASSWORD.encode()).decode(),
        CANARY_USER,
        CANARY_SERIAL,
        "C0FFEE42",
        CANARY_DESCRIPTION,
        CANARY_MANUFACTURE,
        CANARY_MODULE_SERIAL,
        CANARY_CFG_MODE,
        "fe80::1234",
    ):
        assert canary not in text, canary


def _strings(value: Any) -> list[str]:
    """Every string value (not key) in a JSON document."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for item in value.values() for text in _strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return []


@pytest.fixture(autouse=True)
def _no_pacing() -> Generator[None]:
    """Run the CLI's client without the pacing delays real ONTs need."""
    fast = functools.partial(HuaweiOntClient, login_delay=0, request_interval=0)
    with patch.object(cli, "HuaweiOntClient", fast):
        yield


def _args(tmp_path: Path, **overrides: object) -> argparse.Namespace:
    values: dict[str, object] = {
        "command": "dump",
        "url": "http://192.168.100.1",
        "fingerprint": None,
        "username": CANARY_USER,
        "output": tmp_path / "out",
        "page": [],
        "save_pages": False,
        "redact": [],
        "allow_http": True,
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def _recorder(*, submitted: bool = True, finished: bool = True) -> cli._Recorder:
    recorder = cli._Recorder()
    recorder.submitted = submitted
    recorder.finished = finished
    return recorder


def _collected(**overrides: object) -> cli._Collected:
    collected = cli._Collected(
        login_page=set_var(LOGIN, "CfgMode", CANARY_CFG_MODE),
        pages={
            DEVICE_PATH: _canary_device_page(),
            OPTICAL_PATH: _canary_optical_page(),
            "/html/ssmp/userlog/logviewbin6.asp": None,
        },
        logout=LogoutOutcome.CONFIRMED,
        logout_token_shape="verified",
        recorder=_recorder(),
    )
    for name, value in overrides.items():
        setattr(collected, name, value)
    return collected


def _dump(args: argparse.Namespace, password: str = CANARY_PASSWORD) -> int:
    output: Path = args.output
    return cli._dump(args, password, output)


# -- Collecting --------------------------------------------------------------


async def test_collect_reads_pages(server: TestServer, ont: FakeOnt) -> None:
    """The collector logs in once and returns every page."""
    args = _args(Path(), url=str(server.make_url("/")), username=USERNAME)
    collected = await cli._collect(args, PASSWORD, [OPTICAL_PATH, "/html/none.asp"])
    assert collected.login_page is not None
    assert "txt_Password" in collected.login_page
    assert collected.pages is not None
    assert collected.pages["/html/none.asp"] is None
    assert "stOpticInfo" in (collected.pages[OPTICAL_PATH] or "")
    assert collected.error is None
    assert collected.logout is LogoutOutcome.CONFIRMED
    assert collected.settlement == cli.SETTLED
    assert collected.entry is not None
    assert ont.login_arrivals == 1
    assert ont.logouts == 1


async def test_collect_keeps_login_page_on_error(
    server: TestServer, ont: FakeOnt
) -> None:
    """A proven rejection is settled; the login page is kept for troubleshooting."""
    args = _args(Path(), url=str(server.make_url("/")), username=USERNAME)
    collected = await cli._collect(args, "wrong", ["/x.asp"])
    assert collected.login_page is not None
    assert collected.pages is None
    assert isinstance(collected.error, HuaweiOntAuthenticationError)
    assert collected.logout is None
    assert collected.settlement == cli.SETTLED


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (lambda ont: setattr(ont, "product", "HG8245H"), HuaweiOntUnverifiedLoginError),
        (lambda ont: setattr(ont, "failed_attempts", 2), HuaweiOntLastAttemptError),
    ],
)
async def test_collect_refuses_on_the_page_it_acts_on(
    server: TestServer, ont: FakeOnt, change: Any, error: type[Exception]
) -> None:
    """The client's preflight decides, on the login page the login would use."""
    change(ont)
    args = _args(Path(), url=str(server.make_url("/")), username=USERNAME)
    collected = await cli._collect(args, PASSWORD, ["/x.asp"])
    assert isinstance(collected.error, error)
    assert collected.login_page is not None
    assert collected.settlement == cli.NOTHING_SENT
    assert ont.login_arrivals == 0
    assert [path for _, path in ont.requests] == ["/"]


async def test_collect_reports_an_unconfirmed_logout(
    server: TestServer, ont: FakeOnt
) -> None:
    """The collector tells when the logout was not confirmed."""
    ont.end_session_on_logout = False
    args = _args(Path(), url=str(server.make_url("/")), username=USERNAME)
    collected = await cli._collect(args, PASSWORD, [OPTICAL_PATH])
    assert collected.error is None
    assert collected.logout is LogoutOutcome.UNCONFIRMED
    assert collected.settlement == cli.UNSETTLED


async def test_collect_outcome_unknown(server: TestServer, ont: FakeOnt) -> None:
    """An unrecognized login answer is reported as such."""
    ont.hooks["/login.cgi"] = lambda _: web.Response(text="<html>?</html>")
    args = _args(Path(), url=str(server.make_url("/")), username=USERNAME)
    collected = await cli._collect(args, PASSWORD, ["/x.asp"])
    assert isinstance(collected.error, HuaweiOntLoginOutcomeUnknownError)
    assert collected.settlement == cli.UNSETTLED
    assert ont.login_arrivals == 1


async def test_collect_pinned_https(
    https_server: TestServer, ont: FakeOnt, certificate: Certificate
) -> None:
    """Over HTTPS the certificate is pinned."""
    args = _args(
        Path(),
        url=str(https_server.make_url("/")),
        username=USERNAME,
        fingerprint=certificate.fingerprint,
    )
    collected = await cli._collect(args, PASSWORD, [OPTICAL_PATH])
    assert collected.error is None
    assert ont.logouts == 1


def test_connector_requires_a_pin_for_https() -> None:
    """There is no unpinned HTTPS connector."""
    with pytest.raises(ValueError, match="fingerprint"):
        cli._connector("https://192.168.100.1", None)


# -- Dump -----------------------------------------------------------------------


def test_dump_writes_structural_summary_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """By default only a summary of fixed categories is written, privately."""
    with patch.object(cli, "_collect", AsyncMock(return_value=_collected())):
        assert _dump(_args(tmp_path)) == 0

    out = tmp_path / "out"
    assert sorted(path.name for path in out.iterdir()) == ["summary.json"]
    assert out.stat().st_mode & 0o777 == 0o700
    assert (out / "summary.json").stat().st_mode & 0o777 == 0o600
    text = (out / "summary.json").read_text()
    summary = json.loads(text)
    captured = capsys.readouterr()
    for output in (text, captured.out, captured.err):
        _assert_no_canary(output)
    assert text.isascii()
    assert text == json.dumps(summary, indent=2, sort_keys=True) + "\n"
    vocabulary = cli._vocabulary()
    assert all(
        text in vocabulary or cli._PAGE_ID_RE.fullmatch(text)
        for text in _strings(summary)
    )

    login = summary["login_page"]
    # The canary CfgMode is not the verified variant's: no entry, no leak.
    assert login["model"] is None
    assert login["issue"] == "page_variables"
    assert login["profile"] is None
    assert login["verified"] is False
    assert login["handler"] == "verified"
    assert login["safety_margin"] is True
    assert login["product"] == "HN8010Ts"
    assert login["cfg_mode_present"] is True
    # Counters are local evidence, not shareable structure.
    for counter in ("failed_attempts", "mode_check_failures", "max_attempts"):
        assert counter not in login
    assert summary["unreadable_pages"] == ["custom_1"]
    assert summary["settlement"] == "settled"
    assert summary["logout"] == "confirmed"
    assert summary["logout_token_shape"] == "verified"
    assert summary["error"] is None
    optical = summary["pages"]["optical_page"]
    assert optical["optical_info"]["rx_power"] == "present"
    assert optical["optical_info"]["unexpected"] == []
    assert "-21.73" not in text
    record = next(
        record for record in optical["records"] if record["type"] == "stOpticInfo"
    )
    assert record["arguments"] == 16
    # As on the reference device: every reading an (escaped) string literal.
    assert record["values"][:9] == [
        "text",
        "text",
        "numeric_text",
        "numeric_text",
        "numeric_text",
        "numeric_text",
        "numeric_text",
        "placeholder",
        "placeholder",
    ]
    assert [r["type"] for r in optical["records"]] == [
        "stOpticInfo",
        "stOLTOpticInfo",
        "stOLTOpticInfo",
    ]
    device = summary["pages"]["device_page"]["device_info"]
    assert device == {
        "model": "HN8010Ts",
        "hardware_version": "present",
        "software_version": "present",
        "serial_number": "present",
    }
    assert summary["pages"]["device_page"]["pon_state"] == "operation"
    for value in ("20D2.A", "V5R020C10S120", "HWTC", "/html/"):
        assert value not in text
    assert "no device values" in captured.out
    assert "/html/" not in captured.out
    assert "settlement: settled" in captured.err


@pytest.mark.parametrize(
    "model", [CANARY_DESCRIPTION, "HN8010TsC0FFEE42", "XX1234ABCD"]
)
def test_dump_unknown_models(tmp_path: Path, model: str) -> None:
    """A model outside the fixed list is "other", even if it looks like a model."""
    page = DEVICE.replace('"HN8010Ts", "HWTC', f'"{model}", "HWTC')
    collected = _collected(pages={DEVICE_PATH: page})
    with patch.object(cli, "_collect", AsyncMock(return_value=collected)):
        assert _dump(_args(tmp_path)) == 0
    text = (tmp_path / "out" / "summary.json").read_text()
    assert model not in text
    device = json.loads(text)["pages"]["device_page"]["device_info"]
    assert device["model"] == "other"


def test_dump_names_only_known_records_and_pages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unknown record types and custom paths become categories, also on stdout."""
    custom = "/html/ssmp/jane/q4471.asp"
    page = (
        "<script>function stJaneHome(domain, secret /* Jane Q */) {}"
        " var r = new stJaneHome('a', 'Jane', 7);</script>"
    )
    collected = _collected(pages={custom: page, "/html/other/c0ffee.asp": None})
    args = _args(tmp_path, page=[custom, "/html/other/c0ffee.asp"], save_pages=True)
    with patch.object(cli, "_collect", AsyncMock(return_value=collected)):
        assert _dump(args) == 0
    text = (tmp_path / "out" / "summary.json").read_text()
    captured = capsys.readouterr()
    for leak in ("Jane", "jane", "q4471", "c0ffee", "stJaneHome", "secret"):
        assert leak not in text
        assert leak not in captured.out
        assert leak not in captured.err
    for path in (tmp_path / "out").iterdir():
        assert "jane" not in path.name
        assert "c0ffee" not in path.name
    summary = json.loads(text)
    assert summary["unreadable_pages"] == ["custom_2"]
    record = summary["pages"]["custom_1"]["records"][0]
    assert record == {
        "type": "other",
        "arguments": 3,
        "values": ["text", "text", "number"],
    }
    assert (tmp_path / "out" / "custom_1.html").exists()


def test_canonical_json_replaces_unknown_strings() -> None:
    """Every string value outside the vocabulary becomes "other"."""
    text = cli.canonical_json(
        {
            "b": ["present", "Jane", 1.5, True, None],
            "a": {"x": "HN8010Ts", "y": object()},
        }
    )
    assert json.loads(text) == {
        "a": {"x": "HN8010Ts", "y": "other"},
        "b": ["present", "other", 1.5, True, None],
    }
    assert text.index('"a"') < text.index('"b"')
    assert json.loads(cli.canonical_json({"pages": {"custom_3": "custom_12"}})) == {
        "pages": {"custom_3": "custom_12"}
    }


def test_dump_save_pages(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """--save-pages keeps redacted pages locally, under neutral names."""
    args = _args(tmp_path, save_pages=True, redact=["Example ISP"])
    with patch.object(cli, "_collect", AsyncMock(return_value=_collected())):
        assert _dump(args) == 0

    out = tmp_path / "out"
    assert sorted(path.name for path in out.iterdir()) == [
        "README.txt",
        "device_page.html",
        "login.html",
        "optical_page.html",
        "summary.json",
    ]
    for path in out.iterdir():
        assert path.stat().st_mode & 0o777 == 0o600
    for name in ("device_page.html", "optical_page.html"):
        _assert_no_canary((out / name).read_text())
    captured = capsys.readouterr()
    _assert_no_canary(captured.out + captured.err)
    assert "keep them local" in captured.out


def test_dump_refuses_an_existing_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nothing is mixed with older files (the CLI checks this before any login)."""
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "old.html").write_text("older page")
    with patch.object(cli, "_collect", AsyncMock(return_value=_collected())):
        assert _dump(_args(tmp_path)) == cli.EXIT_ERROR
    assert sorted(path.name for path in (tmp_path / "out").iterdir()) == ["old.html"]
    assert "could not be written" in capsys.readouterr().err


def test_dump_without_login_page(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Nothing is written when the ONT could not be reached at all."""
    collected = cli._Collected(error=HuaweiOntError("Could not connect to the ONT"))
    with patch.object(cli, "_collect", AsyncMock(return_value=collected)):
        assert _dump(_args(tmp_path)) == 1
    assert not (tmp_path / "out").exists()
    err = capsys.readouterr().err
    assert "Could not connect" in err
    assert "settlement: nothing_sent" in err


@pytest.mark.parametrize(
    ("error", "category", "recorder"),
    [
        (HuaweiOntAuthenticationError(), "invalid_auth", _recorder()),
        (HuaweiOntLastAttemptError(), "last_attempt", _recorder(submitted=False)),
        (
            HuaweiOntUnverifiedLoginError(),
            "unverified_model",
            _recorder(submitted=False),
        ),
    ],
)
def test_dump_with_login_error(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    error: HuaweiOntError,
    category: str,
    recorder: cli._Recorder,
) -> None:
    """A refused or rejected login still saves the summary and reports the error."""
    collected = cli._Collected(login_page=LOGIN, error=error, recorder=recorder)
    with patch.object(cli, "_collect", AsyncMock(return_value=collected)):
        assert _dump(_args(tmp_path)) == 1
    summary = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert summary["error"] == category
    assert "warning" not in capsys.readouterr().err


@pytest.mark.parametrize(
    "overrides",
    [
        {
            "logout": LogoutOutcome.UNCONFIRMED,
            "recorder": _recorder(finished=False),
        },
        {
            "logout": LogoutOutcome.TOKEN_UNRECOGNIZED,
            "logout_token_shape": "hex48_no_bom",
            "recorder": _recorder(finished=False),
        },
        {
            "pages": None,
            "logout": None,
            "error": HuaweiOntLoginOutcomeUnknownError(),
            "recorder": _recorder(finished=False),
        },
    ],
)
def test_dump_unsettled_exits_3(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], overrides: dict[str, Any]
) -> None:
    """Credentials sent and not settled: exit 3, a warning, an explicit field."""
    collected = _collected(**overrides)
    with patch.object(cli, "_collect", AsyncMock(return_value=collected)):
        assert _dump(_args(tmp_path)) == cli.EXIT_UNSETTLED
    err = capsys.readouterr().err
    assert "settlement: unsettled" in err
    assert "Do not run dump again" in err
    assert "do not let Home Assistant log in" in err
    summary = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert summary["settlement"] == "unsettled"
    logout = overrides["logout"]
    assert summary["logout"] == (logout.value if logout else None)


def test_dump_reports_settlement_before_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The settlement is reported first; an output error keeps exit 3."""
    order: list[str] = []
    collected = _collected(recorder=_recorder(finished=False))
    with (
        patch.object(cli, "_collect", AsyncMock(return_value=collected)),
        patch.object(
            cli,
            "_report_settlement",
            side_effect=lambda _: order.append("settlement"),
        ),
        patch.object(
            cli, "_private_directory", side_effect=OSError(30, "read-only file system")
        ),
    ):
        assert _dump(_args(tmp_path)) == cli.EXIT_UNSETTLED
    assert order == ["settlement"]
    assert "could not be written (read-only file system)" in capsys.readouterr().err


def test_dump_output_error_without_submission_exits_1(tmp_path: Path) -> None:
    """Nothing sent (or settled) and the output fails: an ordinary error."""
    collected = _collected(recorder=_recorder(submitted=True, finished=True))
    with (
        patch.object(cli, "_collect", AsyncMock(return_value=collected)),
        patch.object(cli, "_write_private", side_effect=OSError(28, "no space")),
    ):
        assert _dump(_args(tmp_path)) == cli.EXIT_ERROR


def test_dump_interrupted_reports_settlement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Interrupted after the submission: the settlement is still reported, exit 3."""

    async def _interrupted(
        args: Any, password: str, paths: list[str], result: Any = None
    ) -> Any:
        result.recorder.submitted = True
        raise KeyboardInterrupt

    with patch.object(cli, "_collect", _interrupted):
        assert _dump(_args(tmp_path)) == cli.EXIT_UNSETTLED
    err = capsys.readouterr().err
    assert "settlement: unsettled" in err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize("stage", ["output", "report", "error_report"])
def test_unsettled_exit_after_output_interrupt_or_broken_stderr(
    tmp_path: Path, stage: str
) -> None:
    collected = _collected(recorder=_recorder(finished=False))
    args = _args(tmp_path)
    with (
        patch.object(cli, "_collect", AsyncMock(return_value=collected)),
        patch.object(cli, "_write_output", side_effect=KeyboardInterrupt),
        patch.object(sys, "stderr", wraps=sys.stderr) as stderr,
    ):
        if stage != "output":

            def write(message: str) -> int:
                if stage == "report" or "error:" in message:
                    raise BrokenPipeError
                return len(message)

            stderr.write.side_effect = write
        assert _dump(args) == cli.EXIT_UNSETTLED


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_unsettled_process_status_with_broken_pipe(tmp_path: Path, stream: str) -> None:
    """Interpreter shutdown must preserve status 3 when a standard pipe has closed."""
    script = """
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch
from tests.lib.test_cli import _args, _collected, _dump, _recorder, cli
result = _collected(recorder=_recorder(finished=False))
with patch.object(cli, "_collect", AsyncMock(return_value=result)):
    sys.exit(_dump(_args(Path(sys.argv[1]))))
"""
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    with os.fdopen(write_fd, "wb") as broken_pipe:
        run = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script, str(tmp_path)],
            stdout=broken_pipe if stream == "stdout" else subprocess.DEVNULL,
            stderr=broken_pipe if stream == "stderr" else subprocess.PIPE,
            check=False,
        )
    assert run.returncode == cli.EXIT_UNSETTLED, run.stderr


def test_error_category() -> None:
    """Categories are fixed strings; unknown exception types are "other"."""
    assert cli.error_category(None) is None
    assert cli.error_category(HuaweiOntError("x")) == "error"
    assert cli.error_category(ValueError("x")) == "other"


# -- Parse ----------------------------------------------------------------------


def test_parse_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Saved pages are described structurally; --values shows the readings."""
    (tmp_path / "login.html").write_text(LOGIN)
    (tmp_path / "optical_page.html").write_text(_canary_optical_page())
    (tmp_path / "jane-device.html").write_text(_canary_device_page())
    assert cli.main(["parse", str(tmp_path)]) == 0
    text = capsys.readouterr().out
    _assert_no_canary(text)
    assert "jane" not in text
    summary = json.loads(text)
    assert summary["login_page"]["profile"] == "form_base64"
    assert "failed_attempts" not in summary["login_page"]
    known = summary["pages"]["optical_page"]
    assert known["optical_info"]["tx_power"] == "present"
    assert known["device_info"]["error"] == "parse_error"
    assert summary["pages"]["other_1"]["device_info"]["serial_number"] == "present"

    assert cli.main(["parse", "--values", str(tmp_path)]) == 0
    values = json.loads(capsys.readouterr().out)
    assert values["login_page"]["failed_attempts"] == 0
    assert values["pages"]["optical_page.html"]["optical_info"]["tx_power"] == 5.12
    device = values["pages"]["jane-device.html"]
    assert device["device_info"]["serial_number"] == "REDACTED"
    assert device["pon_state"] == "operation"


def test_parse_command_without_login_page(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A directory without a login page is fine."""
    assert cli.main(["parse", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["pages"] == {}


def test_parse_command_missing_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A missing directory is a usage error."""
    assert cli.main(["parse", str(tmp_path / "missing")]) == 2
    assert "not a directory" in capsys.readouterr().err


# -- Inspect --------------------------------------------------------------------


async def test_inspect_sends_no_credentials(server: TestServer, ont: FakeOnt) -> None:
    """The inspect command reads the login page only; counters are local only."""
    args = argparse.Namespace(url=str(server.make_url("/")), fingerprint=None)
    report = await cli._inspect_async(args)
    assert report["login_page"]["model"] == "hn8010ts_common5"
    assert report["login_page"]["profile"] == "form_base64"
    assert report["login_page"]["verified"] is True
    assert report["login_page"]["safety_margin"] is True
    assert "failed_attempts" not in report["login_page"]
    assert report["local_only"] == {
        "failed_attempts": 0,
        "mode_check_failures": 0,
        "max_attempts": 3,
        "fail_stat": 0,
        "lock_remaining": None,
    }
    assert [path for _, path in ont.requests] == ["/"]
    assert ont.request_cookies == [("/", "")]


async def test_inspect_unknown_model(server: TestServer, ont: FakeOnt) -> None:
    """An unknown model is described without credentials and without an entry."""
    ont.product = "HG8145V5"
    args = argparse.Namespace(url=str(server.make_url("/")), fingerprint=None)
    report = await cli._inspect_async(args)
    assert report["login_page"]["model"] is None
    assert report["login_page"]["issue"] == "unknown_model"
    assert report["login_page"]["product"] == "HG8145V5"
    assert report["login_page"]["handler"] == "verified"
    assert report["login_page"]["lock_state_known"] is True
    assert ont.login_arrivals == 0


async def test_inspect_https(
    https_server: TestServer, ont: FakeOnt, certificate: Certificate
) -> None:
    """Over HTTPS inspect is pinned; its report never shows the certificate."""
    args = argparse.Namespace(
        url=str(https_server.make_url("/")), fingerprint=certificate.fingerprint
    )
    report = await cli._inspect_async(args)
    assert report["login_page"]["profile"] == "form_base64"
    text = json.dumps(report).lower()
    assert certificate.fingerprint not in text
    assert certificate.fingerprint[:16] not in text.replace(":", "")
    assert ont.login_arrivals == 0


async def test_inspect_https_pin_mismatch_reads_nothing(
    https_server: TestServer, ont: FakeOnt
) -> None:
    """Another certificate stops inspect before any request."""
    args = argparse.Namespace(
        url=str(https_server.make_url("/")), fingerprint="00" * 32
    )
    with pytest.raises(HuaweiOntCertificateError):
        await cli._inspect_async(args)
    assert ont.requests == []


def test_inspect_command(capsys: pytest.CaptureFixture[str]) -> None:
    """The inspect command prints the canonical report, or the error."""
    report = {"tool_version": "0.2.0", "login_page": {"product": "Jane's ONT"}}
    with patch.object(cli, "_inspect_async", AsyncMock(return_value=report)):
        assert cli.main(["inspect"]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "login_page": {"product": "other"},
        "tool_version": "0.2.0",
    }
    error = HuaweiOntError("boom")
    with patch.object(cli, "_inspect_async", AsyncMock(side_effect=error)):
        assert cli.main(["inspect"]) == 1
    assert "boom" in capsys.readouterr().err
    mismatch = HuaweiOntCertificateError("does not match")
    with patch.object(cli, "_inspect_async", AsyncMock(side_effect=mismatch)):
        assert (
            cli.main(
                ["inspect", "--url", "https://192.0.2.1", "--fingerprint", "00" * 32]
            )
            == 1
        )
    assert "does not match" in capsys.readouterr().err


# -- Arguments ------------------------------------------------------------------


def test_main_dump_prompts_for_password(tmp_path: Path) -> None:
    """The password is read with getpass, never from the command line."""
    output = tmp_path / "new"
    with (
        patch("getpass.getpass", return_value="pw") as getpass,
        patch.object(cli, "_dump", return_value=0) as dump,
    ):
        assert (
            cli.main(
                ["dump", "--username", "u", "--allow-http", "--output", str(output)]
            )
            == 0
        )
    getpass.assert_called_once()
    args, password, chosen = dump.call_args.args
    assert password == "pw"
    assert chosen == output
    assert args.url == "http://192.168.100.1"
    assert not hasattr(args, "password")


def test_main_default_output_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without --output a new timestamped directory is used."""
    monkeypatch.chdir(tmp_path)
    with (
        patch("getpass.getpass", return_value="pw"),
        patch.object(cli, "_dump", return_value=0) as dump,
    ):
        assert cli.main(["dump", "--username", "u", "--allow-http"]) == 0
    assert dump.call_args.args[2].name.startswith("ont-dump-")


async def test_main_dump_end_to_end(
    tmp_path: Path, server: TestServer, ont: FakeOnt
) -> None:
    """A full dump against the fake ONT: settled, exit 0, summary written."""
    output = tmp_path / "dump"
    argv = [
        "dump",
        "--username",
        USERNAME,
        "--allow-http",
        "--url",
        str(server.make_url("/")),
        "--output",
        str(output),
    ]
    with patch("getpass.getpass", return_value=PASSWORD):
        # The tool runs its own event loop: run it beside the server's.
        status = await asyncio.to_thread(cli.main, argv)
    assert status == 0
    summary = json.loads((output / "summary.json").read_text())
    assert summary["settlement"] == "settled"
    assert ont.login_arrivals == 1


@pytest.mark.parametrize(
    ("argv", "message"),
    [
        (["dump", "--username", "u"], "--allow-http"),
        (["dump", "--username", "u", "--url", "https://192.0.2.1"], "--fingerprint"),
        (["inspect", "--url", "https://192.0.2.1"], "--fingerprint"),
        (["inspect", "--fingerprint", "00" * 32], "only applies to https://"),
        (
            ["dump", "--username", "u", "--allow-http", "--fingerprint", "00" * 32],
            "only applies to https://",
        ),
        (
            ["dump", "--username", "u", "--allow-http", "--first-attended-login"],
            "unrecognized arguments",
        ),
        (["dump", "--username", "u", "--url", "ftp://x"], "http://"),
        (["dump", "--username", "u", "--fingerprint", "abc"], "64 hexadecimal"),
        (
            [
                "dump",
                "--username",
                "u",
                "--allow-http",
                "--page",
                "http://198.51.100.7/x",
            ],
            "absolute path",
        ),
        (
            ["dump", "--username", "u", "--allow-http", "--page", "//198.51.100.7/x"],
            "absolute path",
        ),
        (
            ["dump", "--username", "u", "--allow-http", "--page", "/x.asp?token=1"],
            "query",
        ),
        (
            ["dump", "--username", "ab", "--allow-http", "--save-pages"],
            "cannot reliably redact",
        ),
    ],
)
def test_main_rejects_unsafe_arguments(
    argv: list[str], message: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unsafe URLs, transports and pages are refused before any password prompt."""
    with (
        patch("getpass.getpass") as getpass,
        patch.object(cli, "_inspect_async") as inspect,
        pytest.raises(SystemExit),
    ):
        cli.main(argv)
    getpass.assert_not_called()
    inspect.assert_not_called()
    assert message in capsys.readouterr().err


@pytest.mark.parametrize("existing", ["directory", "file"])
def test_main_refuses_an_existing_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], existing: str
) -> None:
    """An existing output path is a usage error before the password prompt."""
    output = tmp_path / "out"
    if existing == "directory":
        output.mkdir()
    else:
        output.write_text("x")
    with patch("getpass.getpass") as getpass, pytest.raises(SystemExit):
        cli.main(["dump", "--username", "u", "--allow-http", "--output", str(output)])
    getpass.assert_not_called()
    assert "exists" in capsys.readouterr().err


def test_main_refuses_a_missing_parent(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "missing" / "out"
    with patch("getpass.getpass") as getpass, pytest.raises(SystemExit):
        cli.main(["dump", "--username", "u", "--allow-http", "--output", str(output)])
    getpass.assert_not_called()
    assert "not a directory" in capsys.readouterr().err


def test_main_refuses_a_short_password_for_saved_pages(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A password too short to redact reliably: nothing is sent."""
    with (
        patch("getpass.getpass", return_value="pw"),
        patch.object(cli, "_dump") as dump,
    ):
        status = cli.main(
            [
                "dump",
                "--username",
                "user",
                "--allow-http",
                "--save-pages",
                "--output",
                str(tmp_path / "out"),
            ]
        )
    assert status == cli.EXIT_USAGE
    dump.assert_not_called()
    assert "cannot reliably redact" in capsys.readouterr().err


def test_main_accepts_pinned_https(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """HTTPS with a fingerprint needs no --allow-http."""
    monkeypatch.chdir(tmp_path)
    with (
        patch("getpass.getpass", return_value="pw"),
        patch.object(cli, "_dump", return_value=0) as dump,
    ):
        assert (
            cli.main(
                [
                    "dump",
                    "--username",
                    "u",
                    "--url",
                    "https://192.0.2.1",
                    "--fingerprint",
                    "AB:" * 31 + "AB",
                    "--page",
                    "/html/x.asp",
                ]
            )
            == 0
        )
    args, _, _ = dump.call_args.args
    assert args.fingerprint == "ab" * 32
    assert args.page == ["/html/x.asp"]


def test_module_entry_point() -> None:
    """``python -m huawei_ont`` works without Home Assistant imports."""
    code = (
        "import sys, runpy;"
        "sys.modules['homeassistant'] = None;"
        "sys.argv = ['huawei_ont', '--help'];"
        "runpy.run_module('huawei_ont', run_name='__main__')"
    )
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
        cwd=Path(cli.__file__).parent.parent,
    )
    assert result.returncode == 0, result.stderr
    assert "inspect" in result.stdout
