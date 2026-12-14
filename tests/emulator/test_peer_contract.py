"""Test the peer with a plain HTTP caller, independently of the integration."""

from __future__ import annotations

import re

import aiohttp
import pytest

from .conftest import ORIGIN, ManualClock
from .hn8010ts import (
    APM,
    COUNT,
    DEVICE,
    FIELD,
    LED,
    LED_OBJECT,
    LOGIN,
    LOGOUT,
    MANAGE,
    OPTIC,
    RESET,
    RESET_OBJECT,
    SET_APM,
    SET_LED,
    SMART,
    TOKEN,
    Fault,
    HN8010Ts,
)

pytestmark = pytest.mark.usefixtures("wire")


async def get_token(http: aiohttp.ClientSession, path: str, cookie: str = "") -> str:
    headers = {"Cookie": cookie} if cookie else {}
    async with http.post(path, headers=headers) as response:
        raw = await response.read()
        assert response.status == 200
        assert re.fullmatch(rb"\xef\xbb\xbf[0-9a-f]{48}", raw)
        return raw[3:].decode()


async def login(
    http: aiohttp.ClientSession, *, bad: bool = False, stale: str = ""
) -> aiohttp.ClientResponse:
    token = await get_token(http, COUNT)
    pre = "Cookie=body:Language:english:id=-1"
    return await http.post(
        LOGIN,
        headers={"Cookie": pre + (f"; {stale}" if stale else "")},
        data={
            "UserName": "root",
            "PassWord": "YmFk" if bad else "ZmliZXItdGVzdA==",
            "Language": "english",
            FIELD: token,
        },
    )


def sid(response: aiohttp.ClientResponse) -> str:
    key, header = next(
        (k, v) for k, v in response.raw_headers if k.lower() == b"set-cookie"
    )
    assert key == b"Set-cookie"
    assert re.fullmatch(
        rb"Cookie=sid=[a-f0-9]{64}:Language:english:id=1;path=/;HttpOnly", header
    )
    return header.decode().split(";")[0]


def check_denied(body: bytes) -> None:
    assert len(body) == 602
    for part in (
        b"XHTML 1.0 Transitional",
        b'<meta content="text/html; charset=utf-8" http-equiv="Content-Type" />',
        b'<meta http-equiv="X-UA-Compatible" content="IE=edge;chrome=1">',
        b'<meta content="no-cache" http-equiv="Pragma" />',
        b"<title>Waiting...</title>",
        b'<script type="text/javascript">',
        b"var pageName = '/';",
        b"top.location.replace(pageName);",
        b"<body></body>",
    ):
        assert part in body


async def test_pages_logout_and_server_side_invalidation() -> None:
    async with aiohttp.ClientSession(
        ORIGIN, cookie_jar=aiohttp.DummyCookieJar()
    ) as http:
        async with http.get(DEVICE) as response:
            baseline = await response.read()
            check_denied(baseline)
            assert response.headers["Content-Type"] == "text/html; charset=UTF-8"
        for path in ("/index.asp", OPTIC, SMART, MANAGE, "/unknown"):
            async with http.get(path) as response:
                assert response.status == 200
                check_denied(await response.read())
        check_denied(await (await http.post(TOKEN)).read())
        async with await login(http) as response:
            cookie = sid(response)
            body = await response.read()
            assert len(body) == 610
            assert b"var pageName = 'index.asp';" in body
            assert response.headers["Content-Type"] == "text/html; charset=UTF-8"
        headers = {"Cookie": cookie}
        async with http.get(SMART, headers=headers) as response:
            smart = await response.read()
            assert len(smart) == 18769
            assert b"var gponStatus = 'O5';" in smart
            # Owner capture: a generic ontPonMode at page level, the
            # protocol the GUI shows declared inside GetAccessMode, and
            # LinkTime declared only inside GetLinkTime.
            assert b"var gponStatus = 'O5'; var ontPonMode = 'gpon';\n" in smart
            assert re.search(
                rb"\nfunction GetAccessMode\(\) \{\n"
                rb"  var ontPonMode = 'Symmetric\\x2010g\\x2dgpon'; [^{}]*\}\n",
                smart,
            )
            assert smart.count(b"var ontPonMode") == 2
            assert re.search(
                rb"\nfunction GetLinkTime\(\) \{\n  var LinkTime = '188739';\n[^{}]*\}\n",
                smart,
            )
            assert smart.count(b"LinkTime =") == 1
            assert (
                b'new GEInfo("InternetGatewayDevice.X_HW_DEBUG.AMP.LANPort.1.CommonConfig","1","4","1")'
                in smart
            )
        # Live install: every stOpticInfo argument is a string
        # literal whose characters other than letters and digits are \xNN
        # escapes, the decimal point included; numbers would not be the device's.
        async with http.get(OPTIC, headers=headers) as response:
            optic = await response.read()
        record = re.search(rb"new stOpticInfo\((.*?)\)\]", optic)
        assert record
        arguments = record.group(1).split(b",")
        assert len(arguments) == 16
        assert all(
            re.fullmatch(rb'"(?:[A-Za-z0-9]|\\x[0-9a-f]{2})*"', argument)
            for argument in arguments
        )
        assert arguments[2:9] == [
            rb'"\x206\x2e35"',
            rb'"\x2d23\x2e47"',
            b'"3289"',
            b'"57"',
            b'"21"',
            rb'"\x2d\x2d"',
            rb'"\x2d\x2d"',
        ]
        async with http.get(DEVICE, headers=headers) as response:
            assert rb'"20D2\x2eA"' in await response.read()
        async with http.get(LED, headers=headers) as response:
            led = await response.read()
            # The page-level state, and the submit function's own variable.
            assert b"var EnableLedSwitch = '0';" in led
            assert b"function apply() { var EnableLedSwitch = picked(" in led
        token = await get_token(http, TOKEN, cookie)
        async with http.post(
            LOGOUT + "?RequestFile=html/logout.html",
            headers=headers,
            data={FIELD: token},
        ) as response:
            body = await response.read()
            assert len(body) == 618
            assert b"var pageName = '/html/logout.html';" in body
        for path in (DEVICE, LED, APM):
            async with http.get(path, headers=headers) as response:
                assert response.status == 200
                assert response.headers["Content-Type"] == "text/html; charset=UTF-8"
                assert await response.read() == baseline
        check_denied(await (await http.post(TOKEN, headers=headers)).read())
        result = await (await http.get("/html/logout.html")).read()
        assert len(result) == 821
        assert b"Cookie=default;path=/" in result


@pytest.mark.parametrize("refuse", [False, True])
async def test_single_admin_policy(ont: HN8010Ts, refuse: bool) -> None:
    ont.busy = "refuse" if refuse else "replace"
    async with aiohttp.ClientSession(
        ORIGIN, cookie_jar=aiohttp.DummyCookieJar()
    ) as http:
        async with await login(http) as first:
            old = sid(first)
        async with await login(http, stale=old) as second:
            if refuse:
                assert "Set-Cookie" not in second.headers
                check_denied(await second.read())
            else:
                new = sid(second)
                assert new != old
                assert (
                    len(await (await http.get(DEVICE, headers={"Cookie": new})).read())
                    == 15277
                )
        old_body = await (await http.get(DEVICE, headers={"Cookie": old})).read()
        if refuse:
            assert len(old_body) == 15277
        else:
            check_denied(old_body)


async def test_lock_expires_only_when_timer_elapses(
    ont: HN8010Ts, device_clock: ManualClock
) -> None:
    async with aiohttp.ClientSession(
        ORIGIN, cookie_jar=aiohttp.DummyCookieJar()
    ) as http:
        for counted in (1, 2, 3):
            async with await login(http, bad=True) as response:
                assert "Set-cookie" not in response.headers
                check_denied(await response.read())
            assert ont.failed == counted
        device_clock.advance(ont.lock_seconds - 1)
        body = await (await http.get("/")).read()
        assert b"var LockLeftTime = '1';" in body
        assert b"var LoginTimes = '3';" in body
        async with await login(http) as response:
            assert "Set-cookie" not in response.headers
            assert ont.failed == 3
        device_clock.advance(1)
        async with await login(http) as response:
            assert sid(response)
            assert ont.failed == 0


async def test_writes_use_their_own_fields_and_tokens(
    ont: HN8010Ts, device_clock: ManualClock
) -> None:
    async with aiohttp.ClientSession(
        ORIGIN, cookie_jar=aiohttp.DummyCookieJar()
    ) as http:
        async with await login(http) as response:
            cookie = sid(response)
        headers = {"Cookie": cookie}
        apm = SET_APM + "?RequestFile=" + APM[1:]
        led = SET_LED + "?x=" + LED_OBJECT + "&RequestFile=" + LED[1:]
        reset = RESET + "?x=" + RESET_OBJECT + "&RequestFile=" + MANAGE[1:]
        token = await get_token(http, TOKEN, cookie)
        assert (
            await http.post(apm, headers=headers, data={"mode": "1", FIELD: token})
        ).status == 400
        assert (
            await http.post(led, headers=headers, data={"x.X_HW_LedSwitch": "1"})
        ).status == 400
        for value in ("1", "0"):
            async with http.post(apm, headers=headers, data={"mode": value}) as answer:
                # Recorded: HTTP 200 with the apmcfgcut page itself.
                assert answer.status == 200
                assert f"var EnableMode = '{value}'" in await answer.text()
            assert (
                f"var EnableMode = '{value}'"
                in await (await http.get(APM, headers=headers)).text()
            )
            assert (
                await http.post(
                    led, headers=headers, data={"x.X_HW_LedSwitch": value, FIELD: token}
                )
            ).status == 200
            assert (
                f"var EnableLedSwitch = '{value}'"
                in await (await http.get(LED, headers=headers)).text()
            )
        page = await (await http.get(MANAGE, headers=headers)).text()
        hidden = re.search(r'name="onttoken" value="([^"]+)"', page)
        assert hidden
        assert (
            await http.post(reset, headers=headers, data={FIELD: token})
        ).status == 400
        with pytest.raises(aiohttp.ServerDisconnectedError):
            await http.post(reset, headers=headers, data={FIELD: hidden[1]})
        assert ont.cookie is None
        device_clock.advance(ont.reboot_seconds - 1)
        with pytest.raises(aiohttp.ServerDisconnectedError):
            await http.get("/")
        device_clock.advance(1)
        check_denied(await (await http.get(DEVICE, headers=headers)).read())
        async with await login(http) as response:
            headers = {"Cookie": sid(response)}
        assert (
            "var LinkTime = '0'"
            in await (await http.get(SMART, headers=headers)).text()
        )
        device_clock.advance(7)
        assert (
            "var LinkTime = '7'"
            in await (await http.get(SMART, headers=headers)).text()
        )


async def test_partial_body_fault_preserves_complete_headers(ont: HN8010Ts) -> None:
    ont.inject(LOGIN, Fault(drop="after_headers"))
    async with (
        aiohttp.ClientSession(ORIGIN, cookie_jar=aiohttp.DummyCookieJar()) as http,
        await login(http) as response,
    ):
        assert sid(response) == ont.cookie
        assert response.content_length == 610
        with pytest.raises(aiohttp.ClientPayloadError):
            await response.read()


async def test_conflicting_cookie_headers_reach_caller(ont: HN8010Ts) -> None:
    headers = tuple(
        f"Cookie=sid={digit * 64}:Language:english:id=1;path=/;HttpOnly"
        for digit in ("a", "b")
    )
    ont.inject(LOGIN, Fault(set_cookies=headers))
    async with (
        aiohttp.ClientSession(ORIGIN, cookie_jar=aiohttp.DummyCookieJar()) as http,
        await login(http) as response,
    ):
        assert tuple(response.headers.getall("Set-cookie")) == headers


async def test_lost_fault_never_reaches_the_endpoint(ont: HN8010Ts) -> None:
    """A request lost on the way: the connection drops and nothing is processed."""
    ont.inject(RESET, Fault(lost=True))
    async with aiohttp.ClientSession(
        ORIGIN, cookie_jar=aiohttp.DummyCookieJar()
    ) as http:
        async with await login(http) as response:
            cookie = sid(response)
        headers = {"Cookie": cookie}
        page = await (await http.get(MANAGE, headers=headers)).text()
        hidden = re.search(r'name="onttoken" value="([^"]+)"', page)
        assert hidden
        reset = RESET + "?x=" + RESET_OBJECT + "&RequestFile=" + MANAGE[1:]
        with pytest.raises(aiohttp.ServerDisconnectedError):
            await http.post(reset, headers=headers, data={FIELD: hidden[1]})
        # Still running, and the session still open.
        assert ont.cookie == cookie
        async with http.get(DEVICE, headers=headers) as answer:
            assert answer.status == 200
            await answer.read()
        assert ont.log[-2].faulted
