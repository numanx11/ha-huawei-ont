"""Tests for the client against the fake ONT web server.

Submission counts are taken on the wire: ``FakeOnt.login_arrivals`` counts the
requests that reached ``/login.cgi``, before any hook or handler ran.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from datetime import timedelta
import logging
import time
from unittest.mock import patch
from urllib.parse import quote_plus

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    CredentialIssue,
    Duplex,
    HuaweiOntAccountLockedError,
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntClient,
    HuaweiOntConnectionError,
    HuaweiOntCredentialFormatError,
    HuaweiOntEarlierFailuresError,
    HuaweiOntIdentityMismatchError,
    HuaweiOntLastAttemptError,
    HuaweiOntLockPolicyError,
    HuaweiOntLoginBlockedError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntLoginPageChangedError,
    HuaweiOntParseError,
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    LanPortInfo,
    LineInfo,
    LoginProfile,
    LogoutOutcome,
    PonMode,
    PonState,
    SystemInfo,
    client as client_module,
    normalize_url,
    validate_page_path,
)
from custom_components.huawei_ont_monitor.huawei_ont.registry import (
    HN8010TS_COMMON5,
    ActionSpec,
)
from tests.registry import TEST_ENTRY

from .conftest import Certificate, ClientFactory
from .fake_ont import (
    APM,
    DEVICE,
    LED,
    LINE,
    MANAGE,
    OPTICAL,
    PASSWORD,
    USERNAME,
    WIRE_BASE64_PASSWORD,
    WIRE_PRE_LOGIN_COOKIE,
    FakeOnt,
    fixture,
)

TOKEN = "/asp/GetRandCount.asp"
SESSION_TOKEN = "/html/ssmp/common/GetRandToken.asp"
LOGOUT = "/logout.cgi?RequestFile=html/logout.html"
BOM = "\N{BYTE ORDER MARK}".encode()
LOGGED_OUT = fixture("common/not_logged_in.html").encode()
# Another reconstruction with the recorded structure and size: a whitespace
# byte differs (the logout must get exactly the bytes seen before the login).
OTHER_LOGGED_OUT = LOGGED_OUT.replace(b"<body>\n\n", b"<body>\n ", 1)


def _html(body: bytes, content_type: str = "text/html") -> web.Response:
    return web.Response(body=body, content_type=content_type)


class RecordingGuard:
    """A login guard that records its calls (and the wire count at each)."""

    def __init__(self, ont: FakeOnt, fail: Exception | None = None) -> None:
        """Initialize the guard."""
        self.ont = ont
        self.fail = fail
        self.events: list[tuple[str, int]] = []
        self.writes: list[str] = []
        """The actions announced by ``before_write`` (kept apart from ``events``)."""
        self.write_fail: BaseException | None = None
        self.write_gate: asyncio.Event | None = None

    async def before_submit(self) -> None:
        self.events.append(("before", self.ont.login_arrivals))
        if self.fail is not None:
            raise self.fail

    async def before_write(self, action: ActionSpec) -> None:
        self.writes.append(action.key)
        if self.write_gate is not None:
            await self.write_gate.wait()
        if self.write_fail is not None:
            raise self.write_fail

    async def rejected(self, *, settle: bool = True) -> None:
        name = "rejected" if settle else "rejected_kept"
        self.events.append((name, self.ont.login_arrivals))

    async def settled(self) -> None:
        self.events.append(("settled", self.ont.login_arrivals))


def _waiting_failure(_: web.Request) -> web.Response:
    return web.Response(text=fixture("common/waiting_failure.html"))


def _paths(ont: FakeOnt) -> list[str]:
    return [path for _, path in ont.requests]


def _serve_login_page(ont: FakeOnt, change: Callable[[str], str]) -> None:
    def _page(_: web.Request) -> web.Response:
        return web.Response(text=change(ont.login_page()), content_type="text/html")

    ont.hooks["/"] = _page


@pytest.fixture
def guard(ont: FakeOnt) -> RecordingGuard:
    """Return a recording login guard."""
    return RecordingGuard(ont)


@pytest.fixture
async def guarded(make_client: ClientFactory, guard: RecordingGuard) -> HuaweiOntClient:
    """Return a client of the fake ONT with a recording guard."""
    return await make_client(login_guard=guard)


# -- The verified procedure ----------------------------------------------------


async def test_fetch_data(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A full read: the login page's procedure, the pages, the GUI's logout."""
    data = await guarded.fetch_data()

    assert data.device.model == "HN8010Ts"
    assert data.device.serial_number == "48575443DEADBEEF"
    assert data.device.hardware_version == "20D2.A"
    assert data.optical.rx_power == -21.73
    assert data.optical.tx_power == 5.12
    assert data.optical.supply_voltage == pytest.approx(3.297)
    assert data.optical.temperature == 48
    assert data.optical.bias_current == 9
    assert data.pon_state is PonState.OPERATION
    assert data.link_up is True
    assert data.acquired_at is not None
    assert data.system == SystemInfo(
        cpu_usage=23.0, memory_usage=41.0, cpu_temperature=58.0
    )
    assert data.line == LineInfo(
        pon_mode=PonMode.SYMMETRIC_10G_GPON,
        pon_state=PonState.OPERATION,
        link_time=86400,
    )
    assert data.lan_port == LanPortInfo(link_up=True, speed=10000, duplex=Duplex.FULL)
    assert data.pon_link_since is not None
    assert data.pon_link_since.microsecond == 0
    assert abs(data.acquired_at - timedelta(seconds=86400) - data.pon_link_since) < (
        timedelta(seconds=2)
    )
    assert dict(data.settings) == {"status_leds": True, "power_saving": False}
    assert data.unexpected == frozenset()

    # The exact sequence: without a session the device page gets the
    # logged-out answer; with the new session it proves the login and, after
    # the logout, gets the logged-out answer again. The line page (with the
    # port record) and the switches' pages are read once each.
    assert _paths(ont)[:6] == ["/", DEVICE, TOKEN, "/login.cgi", DEVICE, OPTICAL]
    assert ont.requests[6:] == [
        ("GET", LINE),
        ("GET", LED),
        ("GET", APM),
        ("POST", SESSION_TOKEN),
        ("POST", LOGOUT),
        ("GET", DEVICE),
    ]
    assert MANAGE not in _paths(ont)
    assert not ont.writes
    # One submission in the browser's wire format and cookie.
    assert ont.login_arrivals == 1
    prefix = (
        f"UserName={USERNAME}&PassWord={quote_plus(WIRE_BASE64_PASSWORD)}"
        "&Language=english&x.X_HW_Token="
    )
    assert ont.login_bodies[0].startswith(prefix)
    # No cookie before the login (the handler sets its cookie only after the
    # token request), the pre-login cookie on the login, the session after.
    cookies = ont.request_cookies
    assert cookies[0] == ("/", "")
    assert cookies[1] == (DEVICE, "")
    assert cookies[2] == (TOKEN, "")
    assert cookies[3] == ("/login.cgi", WIRE_PRE_LOGIN_COOKIE)
    assert all(cookie.startswith("Cookie=sid=") for _, cookie in cookies[4:])
    # The logout carries the token GetRandToken.asp handed out.
    assert ont.logouts == 1
    assert len(ont.logout_tokens) == 1
    assert ont.logout_tokens[0] is not None
    # Settled only after the confirmed logout.
    assert guard.events == [("before", 0), ("settled", 1)]
    assert guarded.last_logout_confirmed is True
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guarded.last_logout_token_shape == "verified"
    assert guarded.entry is TEST_ENTRY
    assert guarded.login_profile is LoginProfile.FORM_BASE64
    assert guarded.login_page_text is not None
    assert not guarded.logged_in
    assert ont.session_id is None


async def test_expected_product_and_procedure(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """The login page that shows the enrolled model and procedure is used."""
    client = await make_client(
        expected_product="HN8010Ts", expected_model="hn8010ts_common5"
    )
    await client.fetch_data()
    assert ont.login_arrivals == 1


async def test_other_registry_entry_sends_nothing(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """A page that resolves to another entry than the enrolled one gets nothing."""
    client = await make_client(expected_model="hn8010ts_other_variant")
    with pytest.raises(HuaweiOntIdentityMismatchError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


async def test_shipped_registry_refuses_the_synthetic_page(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """The shipped entry pins the reference device's handler, not the test page's."""
    client = await make_client(registry=(HN8010TS_COMMON5,))
    with pytest.raises(HuaweiOntLoginPageChangedError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


async def test_redirect_to_index_with_session_cookie(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """A login answered by an HTTP redirect into the GUI works the same way."""

    async def _redirect(request: web.Request) -> web.Response:
        answer = await ont.handle_login(request)
        response = web.Response(status=302, headers={"Location": "/index.asp"})
        response.headers.add("Set-Cookie", answer.headers["Set-Cookie"])
        return response

    ont.hooks["/login.cgi"] = _redirect
    data = await client.fetch_data()
    assert data.optical.rx_power == -21.73
    assert client.last_logout_confirmed is True


# -- Checks before the submission ----------------------------------------------


async def test_changed_login_page_sends_nothing(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A handler that no longer matches the procedure gets no credentials."""
    _serve_login_page(
        ont,
        lambda page: page.replace(
            "base64encode(secretField.value)", "base64encode(MD5(secretField.value))"
        ),
    )
    with pytest.raises(HuaweiOntLoginPageChangedError):
        await guarded.fetch_data()
    assert _paths(ont) == ["/"]
    assert guard.events == []
    assert guarded.login_page is not None
    assert guarded.login_page.issue == "procedure_changed"


async def test_unverified_model_sends_nothing(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """The same procedure on another model is not verified: nothing is sent."""
    ont.product = "HG8245H"
    with pytest.raises(HuaweiOntUnverifiedLoginError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


@pytest.mark.parametrize(
    "expected",
    [{"expected_product": "HG8245H"}, {"expected_product": None}],
)
async def test_other_product_sends_nothing(
    make_client: ClientFactory, ont: FakeOnt, expected: dict[str, object]
) -> None:
    """A login page that shows another model than enrolled gets no credentials."""
    if expected["expected_product"] is None:
        expected = {"expected_product": "HN8010Ts"}
        ont.product = "HN8245X6"
    client = await make_client(**expected)
    with pytest.raises(HuaweiOntIdentityMismatchError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


@pytest.mark.parametrize(
    ("failed", "mode_check", "maximum"),
    [(2, 0, 3), (0, 2, 3), (0, 0, 1), (0, 0, 0), (4, 0, 5)],
)
async def test_last_attempt_is_never_spent(
    client: HuaweiOntClient, ont: FakeOnt, failed: int, mode_check: int, maximum: int
) -> None:
    """Refused unless failed + 1 < threshold (both counters) and threshold >= 1."""
    ont.failed_attempts = failed
    ont.mode_check_times = mode_check
    ont.max_attempts = maximum
    with pytest.raises(HuaweiOntLastAttemptError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


async def test_wrong_password_stops_before_the_lockout(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """Two proven rejections, then the client refuses to spend the last attempt."""
    client = await make_client(password="wrong", login_guard=guard)
    with pytest.raises(HuaweiOntAuthenticationError) as first:
        await client.fetch_data()
    assert first.value.attempts_remaining == 2
    assert not first.value.locked
    with pytest.raises(HuaweiOntAuthenticationError) as second:
        await client.fetch_data()
    assert second.value.attempts_remaining == 1
    with pytest.raises(HuaweiOntLastAttemptError):
        await client.fetch_data()
    assert ont.login_arrivals == 2
    assert ont.failed_attempts == 2
    assert ont.lock_left == 0
    # Proven rejections are settled; the refusal sent nothing.
    assert guard.events == [
        ("before", 0),
        ("rejected", 1),
        ("before", 1),
        ("rejected", 2),
    ]


async def test_new_lock_timer_keeps_guard_pending(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A counted failure with a new timer is ambiguous. Keep the timer for diagnosis."""
    ont.max_attempts = 2

    def _lock(request: web.Request) -> web.Response:
        ont.failed_attempts += 1
        ont.locked_until = ont.lock_seconds + time.monotonic()
        return _waiting_failure(request)

    ont.hooks["/login.cgi"] = _lock
    with pytest.raises(
        HuaweiOntLoginOutcomeUnknownError, match=f"{ont.lock_seconds} seconds"
    ):
        await guarded.fetch_data()
    assert guarded.login_page is not None
    assert guarded.login_page.lock_remaining == ont.lock_seconds
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (lambda ont: setattr(ont, "fail_stat", "1"), HuaweiOntAccountLockedError),
        (lambda ont: setattr(ont, "mode_check_times", 3), HuaweiOntAccountLockedError),
        (
            lambda ont: setattr(ont, "locked_until", 30 + time.monotonic()),
            HuaweiOntAccountLockedError,
        ),
        (lambda ont: setattr(ont, "fail_stat", "2"), HuaweiOntUnsupportedError),
    ],
)
async def test_lock_state_blocks_login(
    client: HuaweiOntClient,
    ont: FakeOnt,
    change: Callable[[FakeOnt], None],
    error: type[Exception],
) -> None:
    """A lock (or an unknown FailStat) on the login page sends nothing."""
    change(ont)
    with pytest.raises(error):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


async def test_lock_reports_retry_after(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """The countdown of the lock is reported."""
    ont.locked_until = 42 + time.monotonic()
    with pytest.raises(HuaweiOntAccountLockedError) as locked:
        await client.fetch_data()
    assert locked.value.retry_after == 42


@pytest.mark.parametrize(
    "change",
    [
        lambda page: page.replace("var LoginTimes = '0';", ""),
        lambda page: page.replace(
            "function showError", "LoginTimes = '0';\nfunction showError"
        ),
        lambda page: page.replace("var LoginTimes = '0';", "var LoginTimes = 'x';"),
        lambda page: page.replace("var LoginTimes = '0';", "var LoginTimes = '0' + n;"),
        lambda page: page.replace(
            "function showError", "ModeCheckTimes++;\nfunction showError"
        ),
    ],
)
async def test_incoherent_lock_evidence_sends_nothing(
    client: HuaweiOntClient, ont: FakeOnt, change: Callable[[str], str]
) -> None:
    """Without coherent counters no credentials are sent."""
    _serve_login_page(ont, change)
    with pytest.raises(HuaweiOntUnsupportedError, match="coherent"):
        await client.fetch_data()
    assert _paths(ont) == ["/"]


async def test_guard_blocks_before_anything_is_sent(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """A guard that refuses stops the login before the credentials leave."""
    guard = RecordingGuard(ont, fail=HuaweiOntLoginBlockedError())
    client = await make_client(login_guard=guard)
    with pytest.raises(HuaweiOntLoginBlockedError):
        await client.fetch_data()
    assert ont.login_arrivals == 0
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    ("username", "password", "issue"),
    [
        (USERNAME, "pässwörd", CredentialIssue.PASSWORD_CHARACTERS),
        ("", PASSWORD, CredentialIssue.USERNAME_EMPTY),
        (USERNAME, "", CredentialIssue.PASSWORD_EMPTY),
        ("ad\tmin", PASSWORD, CredentialIssue.USERNAME_CHARACTERS),
        ("a" * 32, PASSWORD, CredentialIssue.USERNAME_TOO_LONG),
        (USERNAME, "p" * 128, CredentialIssue.PASSWORD_TOO_LONG),
    ],
)
async def test_credentials_the_page_would_refuse(
    make_client: ClientFactory,
    ont: FakeOnt,
    username: str,
    password: str,
    issue: CredentialIssue,
) -> None:
    """What the page itself would refuse is refused before the token request."""
    client = await make_client(username=username, password=password)
    with pytest.raises(HuaweiOntCredentialFormatError) as refused:
        await client.fetch_data()
    assert refused.value.issue == issue
    assert _paths(ont) == ["/"]


async def test_spaces_in_credentials_are_sent_as_typed(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """Intentional spaces are kept (no trimming), as a browser sends them."""
    ont.password = " s3cret Pass "
    client = await make_client(username=" admin ", password=" s3cret Pass ")
    with pytest.raises(HuaweiOntAuthenticationError):
        await client.fetch_data()
    assert ont.login_bodies[0].startswith(
        f"UserName=+admin+&PassWord={quote_plus('IHMzY3JldCBQYXNzIA==')}&"
    )


async def test_no_login_page(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """Something that is not a Huawei ONT is reported as unsupported."""
    ont.hooks["/"] = lambda _: web.Response(text="<html>router</html>")
    ont.hooks["/login.asp"] = lambda _: web.Response(status=404)
    with pytest.raises(HuaweiOntUnsupportedError, match="login page"):
        await client.fetch_data()


@pytest.mark.parametrize(
    "response",
    [
        lambda: web.Response(status=404),
        lambda: web.Response(text="<html><body>Error 0</body></html>"),
        lambda: web.Response(status=302, headers={"Location": "/"}),
        lambda: web.Response(text=""),
        # The observed format: one byte order mark, exactly 48 hex digits.
        lambda: web.Response(body=b"a" * 48, content_type="text/html"),
        lambda: web.Response(body=BOM + BOM + b"a" * 48, content_type="text/html"),
        lambda: web.Response(body=BOM + b"a" * 47, content_type="text/html"),
        lambda: web.Response(body=BOM + b"a" * 49, content_type="text/html"),
        lambda: web.Response(body=BOM + b"a" * 48 + b"\n", content_type="text/html"),
        lambda: web.Response(body=BOM + b"ERROR", content_type="text/html"),
        lambda: web.Response(body=BOM + b"z" * 48, content_type="text/html"),
        lambda: web.Response(body=BOM + b"a" * 48, content_type="text/plain"),
        lambda: web.Response(
            body=fixture("common/not_logged_in.html").encode(),
            content_type="text/html",
        ),
    ],
)
async def test_token_must_be_exact(
    client: HuaweiOntClient, ont: FakeOnt, response: Callable[[], web.Response]
) -> None:
    """Anything but the verified token format: zero login POSTs."""
    ont.hooks[TOKEN] = lambda _: response()
    with pytest.raises(HuaweiOntUnsupportedError, match="token"):
        await client.fetch_data()
    assert ont.login_arrivals == 0
    assert _paths(ont) == ["/", DEVICE, TOKEN]


async def test_token_is_posted_as_handed_out(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """The 48 lowercase digits are posted exactly as handed out."""
    token = "0123456789abcdefabcdef0123456789abcdefabcdef0123"

    def _token(_: web.Request) -> web.Response:
        ont.token = token
        return web.Response(body=BOM + token.encode(), content_type="text/html")

    ont.hooks[TOKEN] = _token
    await client.fetch_data()
    assert ont.login_bodies[0].endswith(f"&x.X_HW_Token={token}")


@pytest.mark.parametrize(
    "token",
    [
        "0123456789ABCDEFabcdef0123456789ABCDEFabcdef0123",
        "ABCDEF" * 8,
    ],
)
async def test_uppercase_token_sends_nothing(
    client: HuaweiOntClient, ont: FakeOnt, token: str
) -> None:
    """The reference device hands out lowercase digits only: anything else stops."""

    def _token(_: web.Request) -> web.Response:
        ont.token = token
        return web.Response(body=BOM + token.encode(), content_type="text/html")

    ont.hooks[TOKEN] = _token
    with pytest.raises(HuaweiOntUnsupportedError, match="verified format"):
        await client.fetch_data()
    assert ont.login_arrivals == 0


@pytest.mark.parametrize(
    "response",
    [
        lambda: web.Response(text=fixture("hn8010ts_synthetic/deviceinfocut.html")),
        lambda: web.Response(text=""),
        lambda: web.Response(status=302, headers={"Location": "/"}),
        lambda: web.Response(text="<html><title>Waiting...</title></html>"),
        # The recorded page with other metadata (602 bytes), one byte more,
        # a byte order mark, or as text/plain.
        lambda: _html(LOGGED_OUT.replace(b"no-cache", b"anything")),
        lambda: _html(LOGGED_OUT + b" "),
        lambda: _html(BOM + LOGGED_OUT[3:]),
        lambda: _html(LOGGED_OUT, "text/plain"),
    ],
)
async def test_unverified_answer_without_session_sends_nothing(
    client: HuaweiOntClient, ont: FakeOnt, response: Callable[[], web.Response]
) -> None:
    """The logged-out answer must be the verified one before anything is sent."""
    ont.hooks[DEVICE] = lambda _: response()
    with pytest.raises(HuaweiOntUnsupportedError, match="without a session"):
        await client.fetch_data()
    assert _paths(ont) == ["/", DEVICE]


async def test_token_with_byte_order_mark(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """A byte order mark (dropped by the browser's decoder) is not part of it."""
    await client.fetch_data()
    token = ont.login_bodies[0].rsplit("=", 1)[1]
    assert len(token) == 48
    assert "%EF%BB%BF" not in ont.login_bodies[0]


async def test_redirect_elsewhere_before_login(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """A redirect to another origin is never followed, on any request."""
    ont.hooks[TOKEN] = lambda _: web.Response(
        status=307, headers={"Location": "http://198.51.100.7/x"}
    )
    with pytest.raises(HuaweiOntConnectionError, match="another address"):
        await client.fetch_data()
    assert ont.login_arrivals == 0


async def test_timeout_before_credentials(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """A slow login page is a connection error; nothing was sent."""

    async def _slow(_: web.Request) -> web.Response:
        await asyncio.sleep(1)
        return web.Response(text="late")

    ont.hooks["/"] = _slow
    client = await make_client(request_timeout=0.05)
    with pytest.raises(HuaweiOntConnectionError, match="Timed out"):
        await client.fetch_data()
    assert ont.login_arrivals == 0


# -- Outcomes after the submission -----------------------------------------------


async def test_rejection_without_counted_failure_is_unknown(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """Refused while another administrator is logged in: unknown, unsettled."""
    ont.refuse_when_busy = True
    ont.session_id = "browser"
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError, match="another"):
        await guarded.fetch_data()
    assert ont.login_arrivals == 1
    assert guard.events == [("before", 0)]


async def test_counter_jump_is_not_our_rejection(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """A counter that went up by two (someone else failed too) proves nothing."""

    def _double(request: web.Request) -> web.Response:
        ont.failed_attempts += 2
        return _waiting_failure(request)

    ont.hooks["/login.cgi"] = _double
    client = await make_client(password="wrong")
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()


@pytest.mark.parametrize(
    "response",
    [
        lambda: web.Response(status=403),
        lambda: web.Response(status=302, headers={"Location": "/index.asp"}),
        lambda: web.Response(text="<html>something else</html>"),
    ],
)
async def test_unrecognized_login_response_is_unknown(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    response: Callable[[], web.Response],
) -> None:
    """Any answer without a session cookie that proves nothing is unknown."""
    ont.hooks["/login.cgi"] = lambda _: response()
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await guarded.fetch_data()
    assert guard.events == [("before", 0)]


async def test_login_page_unreadable_after_failure_is_unknown(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """The counter cannot be read after a failure: unknown."""
    calls = 0

    def _login_page(_: web.Request) -> web.Response | None:
        nonlocal calls
        calls += 1
        return web.Response(status=503) if calls > 1 else None

    ont.hooks["/"] = _login_page
    ont.hooks["/login.cgi"] = _waiting_failure
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()


async def test_session_without_cookie_is_not_used(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A login accepted without a session cookie is not used, nor logged out."""
    ont.send_cookie = False
    with pytest.raises(HuaweiOntSessionNotOwnedError):
        await guarded.fetch_data()
    assert guard.events == [("before", 0)]
    assert LOGOUT not in _paths(ont)


@pytest.mark.parametrize(
    "cookie",
    ["Cookie=body:Language:english:id=-1", "CookieHttps=sid=abc:id=1"],
)
async def test_session_cookie_must_be_a_session(
    guarded: HuaweiOntClient, ont: FakeOnt, cookie: str
) -> None:
    """Only a ``sid=`` value of the ``Cookie`` cookie is a session."""

    def _odd_cookie(_: web.Request) -> web.Response:
        response = ont.waiting("index.asp")
        response.headers.add("Set-Cookie", cookie)
        return response

    ont.hooks["/login.cgi"] = _odd_cookie
    with pytest.raises(HuaweiOntSessionNotOwnedError):
        await guarded.fetch_data()


@pytest.mark.parametrize(
    "cookies",
    [
        ["Cookie=sid="],
        ["Cookie=sid=" + "a" * 300],
        ["Cookie=sid=abc:x", "Cookie=sid=def:y"],
        # Exactly the recorded form, but uppercase digits.
        [f"Cookie=sid={'A' * 64}:Language:english:id=1"],
        [f"Cookie=sid={'a' * 63}A:Language:english:id=1"],
        # A session value and another value of the same cookie (conflict).
        [
            f"Cookie=sid={'a' * 64}:Language:english:id=1",
            "Cookie=body:Language:english:id=-1",
        ],
        [
            "Cookie=body:Language:english:id=-1",
            f"Cookie=sid={'a' * 64}:Language:english:id=1",
        ],
    ],
)
async def test_unusable_session_cookies_are_unknown(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    cookies: list[str],
) -> None:
    """Session cookies that cannot be owned: unknown outcome, no logout, held."""

    def _cookies(_: web.Request) -> web.Response:
        response = ont.waiting("index.asp")
        for cookie in cookies:
            response.headers.add("Set-Cookie", cookie)
        return response

    ont.hooks["/login.cgi"] = _cookies
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await guarded.fetch_data()
    assert SESSION_TOKEN not in _paths(ont)
    assert guard.events == [("before", 0)]


async def test_session_cookie_without_served_page_is_unknown(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A session cookie the ONT does not serve its pages to proves nothing."""

    def _cookie_only(_: web.Request) -> web.Response:
        response = ont.waiting("index.asp")
        response.headers.add(
            "Set-Cookie", f"Cookie=sid={'f' * 64}:Language:english:id=1;path=/"
        )
        return response

    ont.hooks["/login.cgi"] = _cookie_only
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError, match="device page"):
        await guarded.fetch_data()
    # The cookie is owned: the logout is attempted, but it is not confirmed.
    assert SESSION_TOKEN in _paths(ont)
    assert guarded.last_logout_confirmed is False
    assert guard.events == [("before", 0)]


async def test_session_cookie_with_error_status_is_unknown(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A session cookie on an error answer is owned (logged out), but unknown."""

    async def _forbidden(request: web.Request) -> web.Response:
        answer = await ont.handle_login(request)
        response = web.Response(status=403)
        response.headers.add("Set-Cookie", answer.headers["Set-Cookie"])
        return response

    ont.hooks["/login.cgi"] = _forbidden
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await guarded.fetch_data()
    # Logged out, but never proven: not settled.
    assert ont.logouts == 1
    assert guarded.last_logout_confirmed is False
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    "response",
    [
        lambda: web.Response(status=403),
        lambda: web.Response(status=404),
        lambda: web.Response(text="<html>a page without the record</html>"),
    ],
)
async def test_device_page_unreadable_at_login_is_unknown(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    response: Callable[[], web.Response],
) -> None:
    """The login is only proven by the device page; without it the outcome is open."""
    ont.hooks[DEVICE] = lambda request: (
        response() if request.headers.get("Cookie") else None
    )
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await guarded.fetch_data()
    assert ont.logouts == 1
    assert guard.events == [("before", 0)]


async def test_lost_response_counts_once(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """The ONT counts the login but its answer never arrives: unknown, sent once."""

    async def _hang(_: web.Request) -> web.Response:
        await asyncio.sleep(1)
        return _waiting_failure(_)

    ont.hooks["/login.cgi"] = _hang
    client = await make_client(login_guard=guard, request_timeout=0.1)
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()
    assert ont.login_arrivals == 1
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize("force_close", [False, True])
async def test_disconnect_after_receipt_is_not_replayed(
    server: TestServer, ont: FakeOnt, force_close: bool
) -> None:
    """A connection dropped after the ONT read the login is never retried."""

    async def _drop(request: web.Request) -> web.Response:
        await request.read()
        assert request.transport is not None
        request.transport.close()
        await asyncio.sleep(0.2)
        return _waiting_failure(request)

    ont.hooks["/login.cgi"] = _drop
    connector = aiohttp.TCPConnector(force_close=force_close)
    async with aiohttp.ClientSession(
        connector=connector, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        client = HuaweiOntClient(
            str(server.make_url("/")),
            USERNAME,
            PASSWORD,
            session=session,
            login_delay=0,
            request_interval=0,
        )
        with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
            await client.fetch_data()
    assert ont.login_arrivals == 1


async def test_cancelled_after_submission(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """Cancelled while the ONT handles the login: no second submission, unsettled."""
    arrived = asyncio.Event()

    async def _slow(_: web.Request) -> web.Response:
        arrived.set()
        await asyncio.sleep(1)
        return _waiting_failure(_)

    ont.hooks["/login.cgi"] = _slow
    task = asyncio.create_task(guarded.fetch_data())
    await arrived.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert ont.login_arrivals == 1
    assert guard.events == [("before", 0)]


async def _session_headers_then(
    ont: FakeOnt, request: web.Request, status: int = 200
) -> web.StreamResponse:
    """Accept the login, send the headers with the session cookie, return the stream."""
    answer = await ont.handle_login(request)
    response = web.StreamResponse(status=status)
    response.headers.add("Set-Cookie", answer.headers["Set-Cookie"])
    response.content_type = "text/html"
    await response.prepare(request)
    await response.write(b"<html>")
    return response


async def test_session_owned_when_the_body_times_out(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """A session cookie in the headers is owned: a lost body still gets the logout."""

    async def _stall(request: web.Request) -> web.StreamResponse:
        response = await _session_headers_then(ont, request)
        await asyncio.sleep(2)
        return response

    ont.hooks["/login.cgi"] = _stall
    client = await make_client(login_guard=guard, request_timeout=0.3)
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()
    assert ont.login_arrivals == 1
    assert ont.logouts == 1
    # Never proven (no device page served to it): logged out, but held.
    assert client.last_logout is LogoutOutcome.UNCONFIRMED
    assert guard.events == [("before", 0)]
    assert not client.logged_in


async def test_session_owned_when_the_body_is_oversized(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    async def _huge(request: web.Request) -> web.StreamResponse:
        response = await _session_headers_then(ont, request)
        await response.write(b"x" * 20000)
        await response.write_eof()
        return response

    ont.hooks["/login.cgi"] = _huge
    client = await make_client(login_guard=guard, max_response_bytes=16384)
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()
    assert ont.logouts == 1
    assert guard.events == [("before", 0)]


async def test_session_owned_on_a_server_error(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    async def _error(request: web.Request) -> web.StreamResponse:
        response = await _session_headers_then(ont, request, status=503)
        await response.write_eof()
        return response

    ont.hooks["/login.cgi"] = _error
    client = await make_client(login_guard=guard)
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()
    assert ont.logouts == 1
    assert guard.events == [("before", 0)]


async def test_session_owned_when_cancelled_while_the_body_arrives(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    async def _stall(request: web.Request) -> web.StreamResponse:
        response = await _session_headers_then(ont, request)
        await asyncio.sleep(2)
        return response

    ont.hooks["/login.cgi"] = _stall
    task = asyncio.create_task(guarded.fetch_data())
    for _ in range(200):
        if guarded.logged_in:
            break
        await asyncio.sleep(0.01)
    assert guarded.logged_in
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert ont.logouts == 1
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    "also",
    [
        lambda ont: setattr(ont, "max_attempts", 4),
        lambda ont: setattr(ont, "mode_check_times", 1),
        lambda ont: setattr(ont, "fail_stat", "1"),
        lambda ont: setattr(ont, "product", "HG8245H"),
    ],
)
async def test_rejection_needs_an_otherwise_unchanged_page(
    make_client: ClientFactory,
    ont: FakeOnt,
    guard: RecordingGuard,
    also: Callable[[FakeOnt], None],
) -> None:
    """A counter up by one proves nothing if anything else changed too."""

    def _fail(request: web.Request) -> web.Response:
        ont.failed_attempts += 1
        also(ont)
        return _waiting_failure(request)

    ont.hooks["/login.cgi"] = _fail
    client = await make_client(password="wrong", login_guard=guard)
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()
    assert guard.events == [("before", 0)]


async def test_rejection_with_a_changed_handler_is_unknown(
    make_client: ClientFactory, ont: FakeOnt, guard: RecordingGuard
) -> None:
    changed = False

    def _page(_: web.Request) -> web.Response:
        page = ont.login_page()
        if changed:
            page = page.replace("'UserName'", "'User'")
        return web.Response(text=page, content_type="text/html")

    def _fail(request: web.Request) -> web.Response:
        nonlocal changed
        ont.failed_attempts += 1
        changed = True
        return _waiting_failure(request)

    ont.hooks["/"] = _page
    ont.hooks["/login.cgi"] = _fail
    client = await make_client(login_guard=guard)
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await client.fetch_data()
    assert guard.events == [("before", 0)]


# -- Logout ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "response"),
    [
        (SESSION_TOKEN, lambda: web.Response(text="<html>not a token</html>")),
        (SESSION_TOKEN, lambda: web.Response(status=403)),
        (SESSION_TOKEN, lambda: web.Response(body=b"a" * 48, content_type="text/html")),
        (
            SESSION_TOKEN,
            lambda: web.Response(body=BOM + b"a" * 32, content_type="text/html"),
        ),
        ("/logout.cgi", lambda: web.Response(status=500)),
    ],
)
async def test_logout_failure_stays_unsettled(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    path: str,
    response: Callable[[], web.Response],
) -> None:
    """The reading is returned, but a logout that did not happen does not settle."""
    ont.hooks[path] = lambda _: response()
    data = await guarded.fetch_data()
    assert data.optical.rx_power == -21.73
    assert guard.events == [("before", 0)]
    assert guarded.last_logout_confirmed is False
    assert not guarded.logged_in


async def test_logout_without_token_is_not_sent(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """Without a token from GetRandToken.asp no logout is improvised."""
    ont.hooks[SESSION_TOKEN] = lambda _: web.Response(text="")
    await client.fetch_data()
    assert LOGOUT not in _paths(ont)
    assert client.last_logout is LogoutOutcome.TOKEN_UNRECOGNIZED


@pytest.mark.parametrize(
    ("body", "shape"),
    [
        (b"a" * 48, "hex48_no_bom"),
        (BOM + b"a" * 32, "bom_hex_other_length"),
        (BOM + BOM + b"a" * 48, "several_boms"),
        (b"a" * 48 + b"\r\n", "hex_with_whitespace"),
    ],
)
async def test_logout_token_shape_is_reported(
    client: HuaweiOntClient, ont: FakeOnt, body: bytes, shape: str
) -> None:
    """An unrecognized logout token is not used; only its category is kept."""
    ont.hooks[SESSION_TOKEN] = lambda _: web.Response(
        body=body, content_type="text/html"
    )
    await client.fetch_data()
    assert LOGOUT not in _paths(ont)
    assert client.last_logout is LogoutOutcome.TOKEN_UNRECOGNIZED
    assert client.last_logout_token_shape == shape
    assert client.last_logout_confirmed is False


async def test_page_still_served_after_logout_is_unconfirmed(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """The postcondition: the device page must stop being served."""
    ont.end_session_on_logout = False
    await guarded.fetch_data()
    assert ont.logouts == 1
    assert guarded.last_logout_confirmed is False
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    "response",
    [
        lambda: web.Response(status=302, headers={"Location": "/"}),
        lambda: web.Response(text="<html>" + "x" * 5000 + "</html>"),
        lambda: web.Response(status=403),
        lambda: web.Response(text=""),
        lambda: web.Response(text="<html><body>Error 0</body></html>"),
        lambda: web.Response(
            text="<html><title>Maintenance</title><body>Please wait</body></html>"
        ),
        lambda: web.Response(
            text="<html><title>Waiting...</title><script>top.location.replace('/');"
            "</script><body>Busy</body></html>"
        ),
    ],
)
async def test_unexpected_answer_after_logout_is_unconfirmed(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    response: Callable[[], web.Response],
) -> None:
    """Only the device's logged-out page confirms; empty, error or unrelated pages do not."""
    served = 0

    def _after_logout(_: web.Request) -> web.Response | None:
        # Served without a session, then to prove the session, then after
        # the logout.
        nonlocal served
        served += 1
        return response() if served > 2 else None

    ont.hooks[DEVICE] = _after_logout
    await guarded.fetch_data()
    assert guarded.last_logout_confirmed is False
    assert guarded.last_logout is LogoutOutcome.UNCONFIRMED
    assert guard.events == [("before", 0)]


@pytest.mark.parametrize(
    "response",
    [
        # Valid by structure and size, but not the bytes seen before the login.
        lambda: _html(OTHER_LOGGED_OUT),
        lambda: _html(LOGGED_OUT, "text/plain"),
        lambda: _html(LOGGED_OUT.replace(b"no-cache", b"anything")),
    ],
)
async def test_logout_needs_exactly_the_baseline_bytes(
    guarded: HuaweiOntClient,
    ont: FakeOnt,
    guard: RecordingGuard,
    response: Callable[[], web.Response],
) -> None:
    """After a proven session, only the pre-login bytes confirm the logout."""
    assert OTHER_LOGGED_OUT != LOGGED_OUT
    assert len(OTHER_LOGGED_OUT) == len(LOGGED_OUT)
    served = 0

    def _after_logout(_: web.Request) -> web.Response | None:
        nonlocal served
        served += 1
        return response() if served > 2 else None

    ont.hooks[DEVICE] = _after_logout
    await guarded.fetch_data()
    assert ont.logouts == 1
    assert guarded.last_logout is LogoutOutcome.UNCONFIRMED
    assert guard.events == [("before", 0)]


async def test_logout_confirmed_with_another_baseline(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """Whatever recorded-form bytes the ONT sends, the same ones before and after."""

    def _other(request: web.Request) -> web.Response | None:
        if ont.session_valid(request):
            return None
        return _html(OTHER_LOGGED_OUT)

    ont.hooks[DEVICE] = _other
    await guarded.fetch_data()
    assert guarded.last_logout is LogoutOutcome.CONFIRMED
    assert guard.events == [("before", 0), ("settled", 1)]


async def test_standalone_login_logs_out_on_error(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """login() on its own: a session it cannot prove is logged out before it raises."""

    def _no_proof(request: web.Request) -> web.Response | None:
        if ont.session_valid(request):
            return web.Response(text="<html><body>Busy</body></html>")
        return None

    ont.hooks[DEVICE] = _no_proof
    with pytest.raises(HuaweiOntLoginOutcomeUnknownError):
        await guarded.login()
    assert not guarded.logged_in
    assert ont.logouts == 1
    assert ont.session_id is None
    assert guarded.last_logout is LogoutOutcome.UNCONFIRMED
    # Unproven: the attempt stays unsettled.
    assert guard.events == [("before", 0)]


async def test_standalone_login_then_logout(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard
) -> None:
    """login() and logout() used directly: the logout is confirmed."""
    await guarded.login()
    assert guard.events == [("before", 0)]
    assert await guarded.logout() is LogoutOutcome.CONFIRMED
    assert not guarded.logged_in
    assert await guarded.logout() is None
    assert guard.events == [("before", 0), ("settled", 1)]


async def test_logout_without_session(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """Logging out without a session sends nothing."""
    assert await client.logout() is None
    assert ont.requests == []
    assert client.last_logout_confirmed is None


@pytest.mark.parametrize("change", ["replace", "malformed", "echo", "unrelated"])
async def test_logout_response_cookie(
    guarded: HuaweiOntClient, ont: FakeOnt, guard: RecordingGuard, change: str
) -> None:
    async def logout(request: web.Request) -> web.Response:
        answer = await ont.handle_logout(request)
        cookies = {
            "replace": f"Cookie=sid={'f' * 64}:Language:english:id=1",
            "malformed": "Cookie=sid=other",
            "echo": request.headers["Cookie"],
            "unrelated": "Language=english",
        }
        answer.headers.add("Set-Cookie", cookies[change])
        return answer

    ont.hooks["/logout.cgi"] = logout
    await guarded.login()
    if change in ("replace", "malformed"):
        assert await guarded.logout() is LogoutOutcome.UNCONFIRMED
        assert guard.events == [("before", 0)]
    else:
        assert await guarded.logout() is LogoutOutcome.CONFIRMED
        assert guard.events == [("before", 0), ("settled", 1)]
    assert ont.logouts == ont.login_arrivals == 1


async def test_session_replaced_by_browser(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """When a browser takes over, the logout carries our cookie, not theirs."""
    ours: list[str | None] = []

    def _replace(request: web.Request) -> web.Response:
        ours.append(ont.session_id)
        ont.session_id = "browser"
        return ont.not_logged_in()

    ont.hooks[OPTICAL] = _replace
    with pytest.raises(HuaweiOntSessionLostError):
        await client.fetch_data()
    assert ont.session_id == "browser"
    sent = [cookie for path, cookie in ont.request_cookies if path == SESSION_TOKEN]
    assert sent == [f"Cookie=sid={ours[0]}:Language:english:id=1"]
    assert ont.logouts == 0
    assert client.last_logout_confirmed is False
    assert client.last_logout is LogoutOutcome.TOKEN_UNRECOGNIZED
    assert client.last_logout_token_shape == "logged_out_page"


async def test_cancelled_during_read_still_logs_out(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """Cancellation while reading does not abandon the session."""
    reading = asyncio.Event()

    async def _slow(request: web.Request) -> None:
        reading.set()
        await asyncio.sleep(0.2)

    ont.hooks[OPTICAL] = _slow
    task = asyncio.create_task(client.fetch_data())
    await reading.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert ont.logouts == 1
    assert not client.logged_in


async def test_cancelled_during_logout_still_sends_it(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """A cancellation that arrives while logging out does not abandon the logout."""
    logging_out = asyncio.Event()

    async def _slow(request: web.Request) -> None:
        logging_out.set()
        await asyncio.sleep(0.1)

    ont.hooks[SESSION_TOKEN] = _slow
    task = asyncio.create_task(client.fetch_data())
    await logging_out.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert ont.logouts == 1
    assert not client.logged_in


# -- Pages -------------------------------------------------------------------------


async def test_missing_optical_page(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """Without the optical page the firmware is unsupported; logout still runs."""
    del ont.pages[OPTICAL]
    with pytest.raises(HuaweiOntUnsupportedError, match="no such page"):
        await client.fetch_data()
    assert ont.logouts == 1


async def test_forbidden_optical_page(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """A 403 on the optical page is reported, and the session is still closed."""
    ont.hooks[OPTICAL] = lambda _: web.Response(status=403)
    with pytest.raises(HuaweiOntUnsupportedError, match="may not read"):
        await client.fetch_data()
    assert ont.logouts == 1


async def test_unreadable_optical_page(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """An optical page without its record is a parse error."""
    ont.pages[OPTICAL] = "<html><body>nothing here</body></html>"
    with pytest.raises(HuaweiOntParseError):
        await client.fetch_data()
    assert ont.logouts == 1


async def test_session_lost_on_redirect(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """A same-origin redirect while reading means the session ended."""
    ont.hooks[OPTICAL] = lambda _: web.Response(status=302, headers={"Location": "/"})
    with pytest.raises(HuaweiOntSessionLostError):
        await client.fetch_data()
    assert ont.logouts == 1


async def test_unexpected_status_on_page(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """Other HTTP errors are connection errors; the session is still closed."""
    ont.hooks[OPTICAL] = lambda _: web.Response(status=400)
    with pytest.raises(HuaweiOntConnectionError, match="HTTP 400"):
        await client.fetch_data()
    assert ont.logouts == 1


async def test_no_signal_readings(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """Placeholders are no values; the state still comes from the device page."""
    ont.pages[OPTICAL] = fixture("hn8010ts_synthetic/opticinfo_no_signal.html")
    data = await client.fetch_data()
    assert data.optical.rx_power is None
    assert data.optical.unexpected == frozenset()
    assert data.pon_state is PonState.OPERATION


async def test_get_page_requires_login(client: HuaweiOntClient) -> None:
    """Pages cannot be read without a session."""
    with pytest.raises(HuaweiOntSessionLostError):
        await client.get_page(OPTICAL)


async def test_explicit_session(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """The context manager and the page reader can be used directly."""
    async with client.logged_in_session():
        inside = client.logged_in
        page = await client.get_page(OPTICAL)
    assert inside
    assert "stOpticInfo" in page
    assert not client.logged_in
    assert client.last_logout_confirmed is True


async def test_fetch_pages(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """Raw pages are returned, None for pages that cannot be read."""
    ont.hooks["/html/forbidden.asp"] = lambda _: web.Response(status=403)
    pages = await client.fetch_pages(
        [OPTICAL, "/html/missing.asp", "/html/forbidden.asp"]
    )
    optical = pages[OPTICAL]
    assert optical is not None
    assert "stOpticInfo" in optical
    assert pages["/html/missing.asp"] is None
    assert pages["/html/forbidden.asp"] is None
    assert ont.logouts == 1


async def test_concurrent_reads_are_serialized(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """Two reads on one client never hold two sessions at once."""
    first, second = await asyncio.gather(client.fetch_data(), client.fetch_data())
    assert first.optical == second.optical
    assert ont.login_arrivals == 2
    assert ont.logouts == 2
    assert ont.overlaps == 0


async def test_pacing(make_client: ClientFactory, ont: FakeOnt) -> None:
    """Requests are spaced by the configured interval and login delay."""
    client = await make_client(request_interval=0.01, login_delay=0.02)
    loop = asyncio.get_running_loop()
    start = loop.time()
    await client.fetch_data()
    # login page, device, token, login, device, optical, token, logout, device
    assert loop.time() - start >= 0.02 + 8 * 0.01


# -- The HTTP boundary -------------------------------------------------------------


@pytest.mark.parametrize(
    "path",
    [
        "http://127.0.0.1:1/x",
        "//127.0.0.1:1/x",
        "html/x.asp",
        "/html\\x.asp",
        "/html/x.asp#frag",
        "/html/x .asp",
        "",
    ],
)
async def test_requests_never_leave_the_origin(
    client: HuaweiOntClient, ont: FakeOnt, path: str
) -> None:
    """Paths are validated before any header, cookie or form is attached."""
    other = FakeOnt()
    other_server = TestServer(other.app())
    await other_server.start_server()
    try:
        with pytest.raises(ValueError, match="absolute path"):
            await client.fetch_pages(
                [path.replace("127.0.0.1:1", f"127.0.0.1:{other_server.port}")]
            )
        async with client.logged_in_session():
            with pytest.raises(ValueError, match="absolute path"):
                await client.get_page(
                    path.replace("127.0.0.1:1", f"127.0.0.1:{other_server.port}")
                )
    finally:
        await other_server.close()
    assert other.requests == []
    assert ont.login_arrivals == 1


def test_validate_page_path() -> None:
    """Absolute ONT paths pass, with or without a query."""
    assert validate_page_path("/html/x.asp") == "/html/x.asp"
    assert validate_page_path("/a?b=1&c") == "/a?b=1&c"


async def test_target_origin_check(client: HuaweiOntClient) -> None:
    """The resolved target must keep scheme, host and port (defense in depth)."""
    with (
        patch.object(client_module, "validate_page_path", lambda path: path),
        pytest.raises(ValueError, match="outside"),
    ):
        client._target("//198.51.100.7/x")


@pytest.mark.parametrize("chunked", [False, True])
async def test_oversized_response(
    make_client: ClientFactory, ont: FakeOnt, chunked: bool
) -> None:
    """Responses larger than the limit are not read into memory."""

    async def _big(request: web.Request) -> web.StreamResponse:
        response = web.StreamResponse()
        if not chunked:
            response.content_length = 4096
        await response.prepare(request)
        await response.write(b"x" * 4096)
        await response.write_eof()
        return response

    ont.hooks["/"] = _big
    client = await make_client(max_response_bytes=1024)
    with pytest.raises(HuaweiOntConnectionError, match="oversized"):
        await client.fetch_data()


async def test_redirect_to_other_origin(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """A redirect to HTTPS is explained instead of followed."""
    ont.hooks["/"] = lambda _: web.Response(
        status=302, headers={"Location": "https://192.168.100.1/"}
    )
    with pytest.raises(HuaweiOntConnectionError, match="https://"):
        await client.fetch_data()


async def test_invalid_redirect(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """An unparsable redirect is a connection error."""
    ont.hooks["/"] = lambda _: web.Response(
        status=302, headers={"Location": "http://[::1"}
    )
    with pytest.raises(HuaweiOntConnectionError, match="invalid redirect"):
        await client.fetch_data()


async def test_unknown_charset(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """An unknown charset falls back to UTF-8."""
    page = ont.login_page()
    ont.hooks["/"] = lambda _: web.Response(
        body=page.encode(), headers={"Content-Type": "text/html; charset=x-nope"}
    )
    data = await client.fetch_data()
    assert data.optical.rx_power == -21.73


async def test_server_error(client: HuaweiOntClient, ont: FakeOnt) -> None:
    """HTTP 5xx is a connection error."""
    ont.hooks["/"] = lambda _: web.Response(status=500)
    with pytest.raises(HuaweiOntConnectionError, match="HTTP 500"):
        await client.fetch_data()


async def test_connection_refused(session: aiohttp.ClientSession) -> None:
    """An unreachable ONT is a connection error."""
    server = TestServer(web.Application())
    await server.start_server()
    url = str(server.make_url("/"))
    await server.close()
    client = HuaweiOntClient(url, "u", "p", session=session, request_interval=0)
    with pytest.raises(HuaweiOntConnectionError, match="Could not connect"):
        await client.fetch_data()


async def test_session_cookie_sent_verbatim(
    client: HuaweiOntClient, ont: FakeOnt
) -> None:
    """The cookie value is not quoted (the ONT expects what a browser sends)."""
    await client.fetch_data()
    sent = [cookie for path, cookie in ont.request_cookies if path == OPTICAL]
    assert sent[0].startswith("Cookie=sid=")
    assert '"' not in sent[0]


async def test_logs_contain_no_address(
    make_client: ClientFactory,
    server: TestServer,
    ont: FakeOnt,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Debug logs and error chains of the client name no host, port or secret."""
    client = await make_client()
    with caplog.at_level(logging.DEBUG):
        await client.fetch_data()
        ont.hooks["/"] = lambda _: web.Response(status=503)
        with pytest.raises(HuaweiOntConnectionError) as err:
            await client.fetch_data()
    ours = "\n".join(
        record.getMessage()
        for record in caplog.records
        if record.name.startswith("custom_components.huawei_ont_monitor")
    )
    assert "Logged in" in ours
    assert "Logout: confirmed" in ours
    for secret in (str(server.port), "127.0.0.1", PASSWORD, USERNAME, "sid="):
        assert secret not in ours
        assert secret not in str(err.value)
    assert err.value.__cause__ is None


# -- HTTPS pinning -----------------------------------------------------------------


async def _pinned_client(
    server: TestServer, fingerprint: str
) -> tuple[HuaweiOntClient, aiohttp.ClientSession]:
    connector = aiohttp.TCPConnector(
        force_close=True, ssl=aiohttp.Fingerprint(bytes.fromhex(fingerprint))
    )
    session = aiohttp.ClientSession(
        connector=connector, cookie_jar=aiohttp.DummyCookieJar()
    )
    client = HuaweiOntClient(
        str(server.make_url("/")),
        USERNAME,
        PASSWORD,
        session=session,
        login_delay=0,
        request_interval=0,
    )
    return client, session


async def test_pinned_https(
    https_server: TestServer, ont: FakeOnt, certificate: Certificate
) -> None:
    """With the right pin, HTTPS works like HTTP."""
    client, session = await _pinned_client(https_server, certificate.fingerprint)
    async with session:
        data = await client.fetch_data()
    assert data.optical.rx_power == -21.73
    assert ont.login_arrivals == 1


async def test_pin_mismatch_sends_nothing(
    https_server: TestServer, ont: FakeOnt
) -> None:
    """With another certificate, no HTTP request is sent at all."""
    client, session = await _pinned_client(https_server, "00" * 32)
    async with session:
        with pytest.raises(HuaweiOntCertificateError, match="pinned"):
            await client.fetch_data()
    assert ont.requests == []


async def test_unverifiable_certificate(
    https_server: TestServer, ont: FakeOnt, session: aiohttp.ClientSession
) -> None:
    """A self-signed certificate fails normal verification before any request."""
    client = HuaweiOntClient(
        str(https_server.make_url("/")), USERNAME, PASSWORD, session=session
    )
    with pytest.raises(HuaweiOntCertificateError, match="verified"):
        await client.fetch_data()
    assert ont.requests == []


# -- Helpers -----------------------------------------------------------------------


def test_repr_hides_credentials() -> None:
    """The representation shows the URL only."""
    client = HuaweiOntClient(
        "192.168.100.1",
        "user",
        "hunter2",
        session=None,  # type: ignore[arg-type]
    )
    assert repr(client) == "HuaweiOntClient(url='http://192.168.100.1')"
    assert client.base_url == "http://192.168.100.1"
    assert client.login_profile is None
    assert client.login_page_text is None


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("192.168.100.1", "http://192.168.100.1"),
        (" http://192.168.100.1/ ", "http://192.168.100.1"),
        ("https://ont.example:8443/login.asp?x=1#y", "https://ont.example:8443"),
        ("HTTP://ONT.example", "http://ont.example"),
        ("[2001:db8::1]", "http://[2001:db8::1]"),
    ],
)
def test_normalize_url(url: str, expected: str) -> None:
    """Addresses are reduced to scheme, host and port."""
    assert normalize_url(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "",
        "   ",
        "ftp://192.168.100.1",
        "http://",
        "http://user:pw@host",
        "http://h:99999",
    ],
)
def test_normalize_url_invalid(url: str) -> None:
    """Anything that is not an http(s) address is rejected."""
    with pytest.raises(ValueError):  # noqa: PT011
        normalize_url(url)


@pytest.mark.parametrize(("failed", "mode_check"), [(1, 0), (0, 1)])
async def test_first_enrollment_needs_clean_counters(
    make_client: ClientFactory, ont: FakeOnt, failed: int, mode_check: int
) -> None:
    """A first enrollment refuses earlier failures that a later poll would accept."""
    ont.failed_attempts = failed
    ont.mode_check_times = mode_check
    client = await make_client(first_enrollment=True)
    with pytest.raises(HuaweiOntEarlierFailuresError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]
    later = await make_client()
    await later.fetch_data()
    assert ont.login_arrivals == 1


@pytest.mark.parametrize("threshold", [2, 4, 5])
async def test_first_enrollment_needs_the_captured_threshold(
    make_client: ClientFactory, ont: FakeOnt, threshold: int
) -> None:
    """0/0 with another lockout threshold than the captured 3: nothing sent."""
    ont.max_attempts = threshold
    client = await make_client(first_enrollment=True)
    with pytest.raises(HuaweiOntLockPolicyError):
        await client.fetch_data()
    assert _paths(ont) == ["/"]
    assert ont.login_arrivals == 0
    # A later poll only needs the margin.
    later = await make_client()
    await later.fetch_data()
    assert ont.login_arrivals == 1


async def test_first_enrollment_at_the_captured_baseline(
    make_client: ClientFactory, ont: FakeOnt
) -> None:
    """0/0/3, FailStat 0, no countdown: the one submission is sent."""
    client = await make_client(first_enrollment=True)
    await client.fetch_data()
    assert ont.login_arrivals == 1
