"""Public client, CLI and Home Assistant actions observed at the HTTP peer."""

from __future__ import annotations

from contextlib import suppress
import errno
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import aiohttp
import pytest

from homeassistant.core import HomeAssistant

from . import adapter
from .conftest import ORIGIN, ManualClock
from .hn8010ts import (
    APM,
    BOM,
    COUNT,
    DENIED,
    DEVICE,
    FIELD,
    LED,
    LOGIN,
    LOGOUT,
    MAINTENANCE,
    MANAGE,
    OLT_RECORDS,
    OPTIC,
    SMART,
    TOKEN,
    Arrival,
    Fault,
    HN8010Ts,
    ProbePhase,
    script,
)

pytestmark = pytest.mark.usefixtures("wire")
ALTERNATE_PADDING = DENIED.replace(b" </head>", b"\t</head>")


def posts(ont: HN8010Ts, path: str = LOGIN) -> int:
    return sum(row.method == "POST" and row.path == path for row in ont.log)


@pytest.mark.parametrize("baseline", [DENIED, ALTERNATE_PADDING], ids=["spaces", "tab"])
async def test_device_readings_and_cookie(
    client: adapter.Client, ont: HN8010Ts, baseline: bytes
) -> None:
    # Either reconstruction meets the audit. The old SID must see this run's bytes.
    assert len(baseline) == 602
    ont.denied_page = baseline
    data = await client.read()
    assert (data.tx, data.rx, data.temperature, data.bias) == (6.35, -23.47, 57, 21)
    assert data.voltage == pytest.approx(3.289)
    assert data.is_o5
    assert (data.model, data.serial) == ("HN8010Ts", "48575443DEADBEEF")
    assert client.confirmed is True
    assert posts(ont) == posts(ont, LOGOUT) == 1
    assert ont.cookie is None
    (login,) = [r for r in ont.log if r.path == LOGIN]
    assert login.fields == ("UserName", "PassWord", "Language", FIELD)
    assert login.has_cookie
    (token,) = [r for r in ont.log if r.path == COUNT]
    assert not token.has_cookie
    assert not token.fields
    # Before the login, the device page is probed without any session: it
    # must get the logged-out answer. That probe carries no SID.
    login_at = next(i for i, r in enumerate(ont.log) if r.path == LOGIN)
    probes = [r for r in ont.log[:login_at] if r.path == DEVICE]
    assert len(probes) == 1
    assert not probes[0].has_cookie
    # Raw cookie equality at the server, including punctuation, case and quoting.
    protected = [
        r for r in ont.log if r.path in {TOKEN, DEVICE, OPTIC, SMART, LED, APM, LOGOUT}
    ]
    assert_probes(ont.log, logout_fault=False)
    assert all(r.last_issued_sid for r in protected[1:])
    assert all(r.valid_sid for r in protected[1:-1])
    # A reading never reads the restart page nor posts a form besides
    # the login and logout.
    assert not [r for r in ont.log if r.path == MANAGE]
    assert {r.path for r in ont.log if r.method == "POST"} == {
        COUNT,
        LOGIN,
        TOKEN,
        LOGOUT,
    }


async def test_olt_alone_cannot_supply_a_reading(
    client: adapter.Client, ont: HN8010Ts
) -> None:
    ont.inject(OPTIC, Fault(body=script(OLT_RECORDS, 52868)))
    with suppress(adapter.ParseError):
        data = await client.read()
        assert (data.tx, data.rx, data.voltage, data.temperature, data.bias) == (
            None,
        ) * 5
    assert posts(ont) == posts(ont, LOGOUT) == 1


async def test_enrollment_reload_restart_poll(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    assert posts(ont) == 1
    assert not owner.held
    await owner.reload()
    await owner.restart()
    assert posts(ont) == 1
    assert await owner.poll()
    assert posts(ont) == posts(ont, LOGOUT) == 2
    assert not owner.held


async def test_lost_login_response_is_held_across_restart(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    before = posts(ont)
    ont.inject(LOGIN, Fault(drop="before_headers"))
    assert not await owner.poll()
    assert ont.cookie
    assert owner.held
    await owner.reload()
    await owner.restart()
    assert owner.held
    assert not await owner.poll()
    assert posts(ont) - before == 1


async def test_counter_one_allows_one_failure(ont: HN8010Ts) -> None:
    ont.failed = 1
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        client = adapter.Client(ORIGIN, session, password="wrong")
        with pytest.raises(adapter.ClientError):
            await client.read()
        assert posts(ont) == 1
        assert ont.failed == 2
        with pytest.raises(adapter.LastAttempt):
            await client.read()
        assert posts(ont) == 1
        assert ont.failed == 2


async def test_counter_two_blocks_first_submission(
    client: adapter.Client, ont: HN8010Ts
) -> None:
    ont.failed = 2
    with pytest.raises(adapter.LastAttempt):
        await client.read()
    assert posts(ont) == 0
    assert ont.failed == 2


class WireMismatchError(AssertionError):
    """Only the named wire expectation may satisfy a strict expected failure."""


def expect_wire(observed: object, expected: object) -> None:
    if observed != expected:
        raise WireMismatchError(f"Expected {expected!r}, observed {observed!r}")


def finding(reason: str) -> pytest.MarkDecorator:
    return pytest.mark.xfail(strict=True, raises=WireMismatchError, reason=reason)


def assert_probes(arrivals: list[Arrival], *, logout_fault: bool) -> None:
    probes = [r for r in arrivals if r.phase is not None]
    assert [r.phase for r in probes] == ["pre_login", "session_proof", "post_logout"]
    baseline, proof, after = probes
    assert not baseline.has_cookie
    assert proof.valid_sid
    assert proof.last_issued_sid
    assert after.has_cookie
    assert after.last_issued_sid
    assert not after.valid_sid
    assert [r.faulted for r in probes] == [False, False, logout_fault]
    # The client accepted the proof and continued to the authenticated optical read.
    (login,) = [r for r in arrivals if r.path == LOGIN]
    (optical,) = [r for r in arrivals if r.path == OPTIC and r.valid_sid]
    (logout,) = [r for r in arrivals if r.path == LOGOUT and r.valid_sid]
    ordered = [baseline, login, proof, optical, logout, after]
    assert [r for r in arrivals if r in ordered] == ordered


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"", id="empty"),
        pytest.param(BOM + b"<bad>", id="malformed"),
        pytest.param(BOM + b"g" * 48, id="nonhex"),
        pytest.param(BOM + b"ab" * 23 + b"a", id="truncated"),
        pytest.param(b"ab" * 24, id="missing-bom"),
        pytest.param(
            BOM + b"AB" * 24,
            id="uppercase",
        ),
        pytest.param(BOM + b"ab" * 23 + b"aB", id="one-uppercase"),
    ],
)
async def test_invalid_token_sends_no_credentials(
    client: adapter.Client, ont: HN8010Ts, body: bytes
) -> None:
    ont.inject(COUNT, Fault(body=body))
    with suppress(adapter.ClientError):
        await client.read()
    assert posts(ont, COUNT) == 1
    (baseline,) = [r for r in ont.log if r.phase == "pre_login"]
    (token,) = [r for r in ont.log if r.path == COUNT]
    assert not baseline.has_cookie
    assert not token.has_cookie
    assert ont.log.index(baseline) < ont.log.index(token)
    assert token.faulted
    expect_wire(posts(ont), 0)


@pytest.mark.parametrize("change", ["script", "cfg-mode", "incoherent-counter"])
async def test_changed_login_preflight(
    client: adapter.Client, ont: HN8010Ts, change: str
) -> None:
    if change == "script":
        ont.login_markup = ont.login_markup.replace(
            "base64encode(", "differentEncoding("
        )
    elif change == "cfg-mode":
        ont.cfg_mode = "TOT"
    else:
        ont.counter_overrides["LoginTimes"] = "unknown"
    with pytest.raises(adapter.ClientError):
        await client.read()
    assert posts(ont) == 0


@pytest.mark.parametrize(
    "fault",
    [
        pytest.param(
            Fault(body=DENIED.replace(b"no-cache", b"anything")),
            id="wrong-meta",
        ),
        pytest.param(
            Fault(body=DENIED + b" "),
            id="603-bytes",
        ),
        pytest.param(
            Fault(content_type="text/plain"),
            id="wrong-media-type",
        ),
    ],
)
async def test_invalid_baseline_blocks_login(
    client: adapter.Client, ont: HN8010Ts, fault: Fault
) -> None:
    ont.inject(DEVICE, fault, phase="pre_login")
    with suppress(adapter.ClientError):
        await client.read()
    (baseline,) = [r for r in ont.log if r.faulted]
    assert baseline.phase == "pre_login"
    assert not baseline.has_cookie
    expect_wire((posts(ont, COUNT), posts(ont)), (0, 0))


@pytest.mark.parametrize(
    "fault",
    [
        pytest.param(Fault(body=b""), id="empty"),
        pytest.param(Fault(body=MAINTENANCE), id="maintenance"),
        pytest.param(
            Fault(body=DENIED.replace(b"pageName = '/'", b"pageName = 'x'")),
            id="same-length-wrong-target",
        ),
        pytest.param(
            Fault(body=DENIED.replace(b"no-cache", b"anything")),
            id="same-length-wrong-meta",
        ),
        pytest.param(
            Fault(body=DENIED + b" "),
            id="right-markup-wrong-length",
        ),
        pytest.param(
            Fault(body=ALTERNATE_PADDING),
            id="different-baseline-bytes",
        ),
        pytest.param(
            Fault(content_type="text/plain"),
            id="wrong-media-type",
        ),
    ],
)
async def test_logout_requires_denied_signature(
    owner: adapter.Owner, ont: HN8010Ts, fault: Fault
) -> None:
    before = posts(ont)
    start = len(ont.log)
    assert fault.body != DENIED
    ont.inject(DEVICE, fault, phase="post_logout")
    assert await owner.poll()
    assert_probes(ont.log[start:], logout_fault=True)
    assert posts(ont) == before + 1
    held, confirmed = owner.held, owner.confirmed
    await owner.restart()
    restored = owner.held
    polled = await owner.poll()
    expect_wire(
        (confirmed, held, restored, polled, posts(ont) - before),
        (False, True, True, False, 1),
    )


async def test_headers_alone_establish_cleanup_ownership(
    client: adapter.Client, ont: HN8010Ts
) -> None:
    ont.inject(LOGIN, Fault(drop="after_headers"))
    with suppress(adapter.ClientError):
        await client.read()
    assert posts(ont) == 1
    assert [r.path for r in ont.log if r.valid_sid] == [TOKEN, LOGOUT]
    assert posts(ont, LOGOUT) == 1
    assert ont.cookie is None


async def test_reboot_during_poll(
    owner: adapter.Owner, ont: HN8010Ts, device_clock: ManualClock
) -> None:
    before = posts(ont)
    ont.inject(OPTIC, Fault(reboot=True))
    assert not await owner.poll()
    assert owner.held
    assert ont.cookie is None
    await owner.restart()
    # The device is reachable again. Only the durable hold prevents another login.
    device_clock.advance(ont.reboot_seconds)
    for _ in range(3):
        assert not await owner.poll()
    assert posts(ont) - before == 1


@pytest.mark.parametrize("path", [COUNT, LOGIN, OPTIC])
async def test_cross_origin_redirect_never_dialled(
    client: adapter.Client, ont: HN8010Ts, wire: list[str], path: str
) -> None:
    ont.inject(path, Fault(redirect="http://ont.invalid:8080/other"))
    with pytest.raises(adapter.ClientError):
        await client.read()
    assert not wire
    assert posts(ont) == int(path != COUNT)


async def test_cli_dump_once(ont: HN8010Ts) -> None:
    with TemporaryDirectory(dir=Path(__file__).parent) as output:
        assert await adapter.dump(ORIGIN, Path(output) / "dump") == 0
        assert (Path(output) / "dump" / "summary.json").is_file()
    assert posts(ont) == posts(ont, LOGOUT) == 1


@pytest.mark.parametrize("path", ["//other.invalid/page", "http://other.invalid/page"])
async def test_off_origin_page_costs_no_login(
    client: adapter.Client, ont: HN8010Ts, path: str
) -> None:
    with pytest.raises(ValueError, match="path"):
        await client.read_path(path)
    assert not ont.log


async def test_cli_dump_lost_response_reports_unsettled(ont: HN8010Ts) -> None:
    ont.inject(LOGIN, Fault(drop="before_headers"))
    with TemporaryDirectory(dir=Path(__file__).parent) as output:
        assert await adapter.dump(ORIGIN, Path(output) / "dump") == 3
    assert posts(ont) == 1
    assert ont.cookie


async def test_changed_mode_counter_preserves_last_attempt(
    client: adapter.Client, ont: HN8010Ts
) -> None:
    ont.counter_overrides["ModeCheckTimes"] = "2"
    with pytest.raises(adapter.LastAttempt):
        await client.read()
    assert posts(ont) == 0


def set_cookie(digits: str, suffix: str = ":Language:english:id=1") -> str:
    return f"Cookie=sid={digits}{suffix};path=/;HttpOnly"


async def assert_restart_keeps_hold(
    owner: adapter.Owner, ont: HN8010Ts, submitted: int
) -> None:
    assert owner.held
    await owner.restart()
    assert owner.held
    assert not await owner.poll()
    assert posts(ont) == submitted


@pytest.mark.parametrize(
    "headers",
    [
        pytest.param(
            (set_cookie("a" * 63),),
            id="63-hex",
        ),
        pytest.param(
            (set_cookie("A" * 64),),
            id="uppercase",
        ),
        pytest.param(
            (set_cookie("a" * 64, ":Language:english:id=2"),),
            id="wrong-suffix",
        ),
        pytest.param((set_cookie("a" * 64), set_cookie("b" * 64)), id="conflicting"),
        # Further shapes that are not exactly sid=<64 lowercase hex> + suffix.
        pytest.param((set_cookie("a" * 65),), id="65-hex"),
        pytest.param((set_cookie("g" * 64),), id="nonhex"),
        pytest.param(
            (set_cookie("a" * 64, ":Language:english:id=0"),), id="other-suffix"
        ),
        pytest.param((set_cookie("a" * 64, ""),), id="no-suffix"),
    ],
)
async def test_malformed_sid_never_sent(
    owner: adapter.Owner, ont: HN8010Ts, headers: tuple[str, ...]
) -> None:
    start = len(ont.log)
    before = posts(ont)
    ont.inject(LOGIN, Fault(set_cookies=headers))
    assert not await owner.poll()
    session = ont.log[start:]
    (login,) = [r for r in session if r.path == LOGIN]
    (baseline,) = [r for r in session if r.phase == "pre_login"]
    assert login.faulted
    assert not baseline.has_cookie
    assert session.index(baseline) < session.index(login)
    assert posts(ont) == before + 1
    follow_up = [r.path for r in session[session.index(login) + 1 :] if r.has_cookie]
    await assert_restart_keeps_hold(owner, ont, before + 1)
    expect_wire(follow_up, [])


@pytest.mark.parametrize(
    ("path", "phase"),
    [
        (DEVICE, "session_proof"),
        (OPTIC, None),
        (TOKEN, None),
        (LOGOUT, None),
        (DEVICE, "post_logout"),
    ],
)
async def test_replacement_sid_during_enrollment_keeps_hold(
    hass: HomeAssistant, ont: HN8010Ts, path: str, phase: ProbePhase | None
) -> None:
    ont.inject(path, Fault(set_cookies=(set_cookie("d" * 64),)), phase=phase)
    owner = adapter.Owner(hass, ORIGIN)
    with owner.fast_transport():
        await owner.enroll()
        assert owner.enrollment_logout == "unconfirmed"
        assert posts(ont) == posts(ont, LOGOUT) == 1
        (probe,) = [row for row in ont.log if row.phase == "post_logout"]
        assert probe.last_issued_sid
        assert not probe.valid_sid
        assert any(row.path == path and row.faulted for row in ont.log)
        await assert_restart_keeps_hold(owner, ont, 1)


@pytest.mark.parametrize(
    ("original", "changed"),
    [
        ("var LoginTimes", "if (false) var LoginTimes"),
        ('<script type="text/javascript">', '<script type="application/json">'),
        ("function LoginSubmit", "var unused = function LoginSubmit"),
        ('<input type="text"', '<input disabled type="text"'),
        ('onclick="LoginSubmit(this.id);"', 'onclick="LoginSubmit(false);"'),
    ],
)
async def test_inactive_enrollment_evidence_sends_no_token_or_credentials(
    hass: HomeAssistant, ont: HN8010Ts, original: str, changed: str
) -> None:
    assert original in ont.login_markup
    ont.login_markup = ont.login_markup.replace(original, changed)
    owner = adapter.Owner(hass, ORIGIN)
    with owner.fast_transport():
        assert not await owner.try_enroll()
    assert posts(ont, COUNT) == posts(ont) == 0
    assert not owner.held


async def test_new_lock_timer_on_rejection_keeps_enrollment_held(
    hass: HomeAssistant, ont: HN8010Ts
) -> None:
    ont.inject("/", Fault())
    after = ont.login_markup.replace(
        "var LoginTimes = '0'", "var LoginTimes = '1'"
    ).replace("var LockLeftTime = '0'", "var LockLeftTime = '42'")
    ont.inject("/", Fault(body=after.encode()))
    owner = adapter.Owner(hass, ORIGIN)
    with owner.fast_transport():
        assert not await owner.try_enroll(password="wrong")
        assert ont.failed == 1
        assert owner.held
        await owner.restart_without_entry()
        assert owner.held
        assert not await owner.try_enroll()
    assert posts(ont) == 1


async def test_standalone_logout_settles_durable_guard(
    hass: HomeAssistant, ont: HN8010Ts
) -> None:
    owner = adapter.Owner(hass, ORIGIN)
    assert await owner.standalone_session() == "confirmed"
    assert not owner.held
    await owner.restart_without_entry()
    assert not owner.held
    assert posts(ont) == posts(ont, LOGOUT) == 1


async def test_blank_reconfigure_after_rejection_write_failed(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    before = posts(ont)
    ont.inject(LOGIN, Fault(bypass=DENIED))
    ont.inject("/", Fault())
    after = ont.login_markup.replace("var LoginTimes = '0'", "var LoginTimes = '1'")
    ont.inject("/", Fault(body=after.encode()))
    with adapter.rejection_store_unavailable():
        assert not await owner.poll()
    assert owner.halted == "credentials_rejected"
    await owner.acknowledge_hold()
    assert not owner.held
    assert await owner.reconfigure_with_stored_password() == "password_rejected"
    assert posts(ont) == before + 1


async def test_uppercase_logout_token_keeps_hold(
    owner: adapter.Owner, ont: HN8010Ts
) -> None:
    start = len(ont.log)
    before = posts(ont)
    ont.inject(TOKEN, Fault(body=BOM + b"AB" * 24))
    assert await owner.poll()
    session = ont.log[start:]
    (proof,) = [r for r in session if r.phase == "session_proof" and r.valid_sid]
    (optical,) = [r for r in session if r.path == OPTIC and r.valid_sid]
    (token,) = [r for r in session if r.path == TOKEN and r.valid_sid]
    assert session.index(proof) < session.index(optical) < session.index(token)
    assert token.faulted
    logout_posts = [r.path for r in session if r.method == "POST" and r.path == LOGOUT]
    assert posts(ont) == before + 1
    await assert_restart_keeps_hold(owner, ont, before + 1)
    expect_wire(logout_posts, [])


@pytest.mark.parametrize(
    ("login_times", "mode_times", "threshold"),
    [
        pytest.param(1, 0, 3, id="1-0-3"),
        pytest.param(0, 1, 3, id="0-1-3"),
        pytest.param(
            0,
            0,
            2,
            id="0-0-2",
        ),
        pytest.param(
            0,
            0,
            4,
            id="0-0-4",
        ),
    ],
)
async def test_first_enrollment_requires_captured_counters(
    hass: HomeAssistant,
    ont: HN8010Ts,
    login_times: int,
    mode_times: int,
    threshold: int,
) -> None:
    ont.failed = login_times
    ont.counter_overrides["ModeCheckTimes"] = str(mode_times)
    ont.maximum = threshold
    owner = adapter.Owner(hass, ORIGIN)
    with owner.fast_transport():
        enrolled = await owner.try_enroll()
    assert any(r.method == "GET" and r.path == "/" for r in ont.log)
    expect_wire(posts(ont), 0)
    assert not enrolled


@pytest.mark.parametrize("interrupt", [False, True], ids=["full-volume", "interrupted"])
async def test_cli_unsettled_exit_survives_write_failure(
    ont: HN8010Ts,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    interrupt: bool,
) -> None:
    ont.inject(DEVICE, Fault(body=MAINTENANCE), phase="post_logout")
    real_open = os.open
    with TemporaryDirectory(dir=Path(__file__).parent) as parent:
        output = Path(parent) / "dump"
        attempts = []
        failure = OSError(errno.ENOSPC, "simulated full output volume")

        def open_file(
            path: str | os.PathLike[str], flags: int, *args: Any, **kwargs: Any
        ) -> int:
            if Path(path).parent == output and flags & os.O_CREAT:
                attempts.append(path)
                if interrupt:
                    raise KeyboardInterrupt
                raise failure
            return real_open(path, flags, *args, **kwargs)

        with monkeypatch.context() as patch:
            patch.setattr(os, "open", open_file)
            try:
                status = await adapter.dump(ORIGIN, output)
            except OSError as exc:
                if exc is not failure:
                    raise
                status = None
    assert attempts
    assert "settlement: unsettled" in capsys.readouterr().err
    assert posts(ont) == posts(ont, LOGOUT) == 1
    assert_probes(ont.log, logout_fault=True)
    expect_wire(status, 3)
