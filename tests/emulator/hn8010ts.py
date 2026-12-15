"""Synthetic wire peer for the HN8010Ts, independent of the client package."""

from __future__ import annotations

import asyncio
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass
import math
from pathlib import Path
import re
import secrets
import time
from typing import Literal
from urllib.parse import parse_qsl

from aiohttp import web

LOGIN = "/login.cgi"
COUNT = "/asp/GetRandCount.asp"
TOKEN = "/html/ssmp/common/GetRandToken.asp"
LOGOUT = "/logout.cgi"
DEVICE = "/html/ssmp/deviceinfo/deviceinfocut.asp"
OPTIC = "/html/amp/opticinfo/opticinfo.asp"
SMART = "/html/ssmp/smartontinfo/smatontinfo.asp"
APM = "/html/ssmp/apm/apmcfgcut.asp"
LED = "/html/ssmp/ledcfg/ledcfg.asp"
MANAGE = "/html/ssmp/accoutcfg/ontmngt.asp"
SET_APM = "/html/ssmp/apm/SetApmMode.cgi"
SET_LED = "/html/ssmp/ledcfg/set.cgi"
RESET = "/html/ssmp/accoutcfg/set.cgi"
LED_OBJECT = "InternetGatewayDevice.X_HW_SSMPPDT.Deviceinfo"
RESET_OBJECT = "InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard"
PRE_COOKIE = "Cookie=body:Language:english:id=-1"
FIELD = "x.X_HW_Token"
BOM = b"\xef\xbb\xbf"
USER = "root"
PASSWORD = "fiber-test"
LOGIN_FIXTURE = Path(__file__).parents[1] / "fixtures/hn8010ts_synthetic/login.html"


def sized(page: str, length: int) -> bytes:
    """Supply uncaptured whitespace without changing the last HTML element."""
    raw = page.encode()
    if len(raw) > length:
        raise ValueError("Synthetic markup exceeds the documented page size")
    return raw.replace(b"</head>", b" " * (length - len(raw)) + b"</head>", 1)


def waiting(target: str, size: int) -> bytes:
    """Reconstruct only the XHTML signature and byte count recorded in the audit."""
    return sized(
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
        '<html xmlns="http://www.w3.org/1999/xhtml"><head>\n'
        '<meta content="text/html; charset=utf-8" http-equiv="Content-Type" />\n'
        '<meta http-equiv="X-UA-Compatible" content="IE=edge;chrome=1">\n'
        '<meta content="no-cache" http-equiv="Pragma" /><title>Waiting...</title>\n'
        f"<script type=\"text/javascript\"> var pageName = '{target}'; "
        "top.location.replace(pageName); </script>\n</head><body></body></html>",
        size,
    )


DENIED = waiting("/", 602)
SUCCESS = waiting("index.asp", 610)
SIGNED_OUT = waiting("/html/logout.html", 618)
MAINTENANCE = b"<html><title>Maintenance</title><body>Offline</body></html>"


def script(js: str, length: int) -> bytes:
    return sized(
        f"<html><head><script>{js}</script></head><body></body></html>", length
    )


SERIAL = "48575443DEADBEEF"


def js_string(text: str) -> str:
    r"""A double-quoted literal as the device writes record arguments (live install).

    Every character but an ASCII letter or digit is a ``\xNN`` escape, the
    decimal point included: `` 6.35`` is ``"\x206\x2e35"``, ``--`` is
    ``"\x2d\x2d"``.
    """
    escaped = "".join(
        char if char.isascii() and char.isalnum() else f"\\x{ord(char):02x}"
        for char in text
    )
    return f'"{escaped}"'


def record(name: str, *values: str) -> str:
    return f"new {name}({','.join(js_string(value) for value in values)})"


def device_page(serial: str = SERIAL) -> bytes:
    """The device page with the records and load variables the audit recorded."""
    device = record(
        "stDeviceInfo",
        "InternetGatewayDevice.DeviceInfo",
        serial,
        "20D2.A",
        "V5R020C10S120",
        "HN8010Ts",
        "HWTCDEADBEEF",
        "A" * 32,
        "B" * 32,
        "D" * 128,
        "M" * 25,
        "",
    )
    return script(
        f"var devices = [{device}];\n"
        'var ontInfos = new Array(new ONTInfo("InternetGatewayDevice.X_HW_DEBUG.AMP.ONT",'
        '"64","O5"),null);\n'
        "var cpuUsed = '47%'; var memUsed = '61%'; var CpuTemperature = '65';",
        15277,
    )


DEVICE_PAGE = device_page()
OPTIC_DOMAIN = "InternetGatewayDevice.X_HW_DEBUG.AMP.Optic"
OLT_DOMAIN = "InternetGatewayDevice.X_HW_DEBUG.AMP.OLTOptic"
OLT_RECORDS = (
    f'var upstream = [new stOLTOpticInfo("{OLT_DOMAIN}","N1","--",30313037),'
    f'new stOLTOpticInfo("{OLT_DOMAIN}","--","--","")];'
)
# Live install (2026-12-14): every stOpticInfo argument is an escaped string
# literal, the readings included ("\x206\x2e35", "\x2d23\x2e47", "3289").
OPTIC_RECORD = record(
    "stOpticInfo",
    OPTIC_DOMAIN,
    "ok",
    " 6.35",
    "-23.47",
    "3289",
    "57",
    "21",
    "--",
    "--",
    OPTIC_DOMAIN,
    "TESTMODULE00001",
    "211104",
    "1310",
    "1490",
    "20",
    "0",
)
OPTIC_PAGE = script(OLT_RECORDS + f"\nvar local = [{OPTIC_RECORD}];", 52868)

ProbePhase = Literal["pre_login", "session_proof", "post_logout"]


@dataclass(frozen=True)
class Arrival:
    """An arrival after the entire request body arrived. Never retain field values."""

    method: str
    path: str
    fields: tuple[str, ...]
    has_cookie: bool
    valid_sid: bool
    last_issued_sid: bool
    phase: ProbePhase | None
    faulted: bool


@dataclass(frozen=True)
class Fault:
    """One response intervention. The endpoint processes the request first."""

    body: bytes | None = None  # b"" is an empty 200
    bypass: bytes | None = None
    """Answer 200 with this body without processing the request at all."""
    delay: float = 0
    drop: Literal["before_headers", "after_headers"] | None = None
    redirect: str | None = None
    content_type: str | None = None
    set_cookies: tuple[str, ...] | None = None
    reboot: bool = False
    lost: bool = False
    """Abort the connection without processing the request (lost on the way)."""


class HN8010Ts:
    """Stateful HTTP peer. Lock and link times use an injectable monotonic clock."""

    def __init__(
        self,
        *,
        busy: Literal["replace", "refuse"] = "replace",
        lock_seconds: float = 60,
        reboot_seconds: float = 120,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Start with an unlocked counter, one registered link and no active session."""
        self.clock = clock
        self.busy = busy  # ASSUMED: concurrent administrator behavior was not captured.
        self.lock_seconds = lock_seconds
        self.reboot_seconds = reboot_seconds
        self.failed = 0
        self.maximum = 3
        self.lock_until = 0.0
        self.link_since = clock() - 188739
        self.cfg_mode = "COMMON5"
        self.login_markup = LOGIN_FIXTURE.read_text(encoding="utf-8")
        self.denied_page = DENIED
        self.counter_overrides: dict[str, str] = {}
        self.cookie: str | None = None
        self.last_issued_cookie: str | None = None
        self.logout_attempt_cookie: str | None = None
        self.served_device_page = False
        self.login_token: str | None = None
        self.session_token: str | None = None
        self.page_token: str | None = None
        self.apm = "0"
        self.led = "0"
        self.device_page = DEVICE_PAGE
        """What this peer's device page shows (another ONT may answer here)."""
        self.log: list[Arrival] = []
        self.faults: dict[tuple[str, ProbePhase | None], deque[Fault]] = defaultdict(
            deque
        )
        self.app = web.Application()
        self.app.router.add_route("*", "/{path:.*}", self.handle)

    def inject(
        self, path: str, fault: Fault, *, phase: ProbePhase | None = None
    ) -> None:
        """Device-page faults must name the probe they are meant to affect."""
        if (path == DEVICE) != (phase is not None):
            raise ValueError("A phase is required exclusively for the device page")
        self.faults[path, phase].append(fault)

    def _probe_phase(self, request: web.Request, cookie: str) -> ProbePhase | None:
        if request.method == "GET" and request.path == DEVICE:
            if "Cookie" not in request.headers:
                return "pre_login"
            if cookie == self.logout_attempt_cookie:
                return "post_logout"
            if cookie == self.cookie and not self.served_device_page:
                return "session_proof"
        return None

    def reboot(self) -> None:
        self.cookie = self.login_token = self.session_token = self.page_token = None
        self.link_since = self.clock() + self.reboot_seconds

    def _login_page(self) -> bytes:
        remaining = max(0, math.ceil(self.lock_until - self.clock()))
        variables = {
            "FailStat": str(int(bool(remaining))),
            "LoginTimes": str(self.failed),
            "ModeCheckTimes": "0",
            "LockLeftTime": str(remaining),
            "errloginlockNum": str(self.maximum),
            "CfgMode": self.cfg_mode,
            **self.counter_overrides,
        }

        def declaration(match: re.Match[str]) -> str:
            name = match[1]
            if name in variables:
                return f"var {name} = '{variables[name]}';"
            return match[0]

        page = re.sub(r"var (\w+) = '[^']*';", declaration, self.login_markup)
        return sized(page, 50000)

    def _login(self, form: list[tuple[str, str]], cookie: str) -> web.Response:
        expected = [
            ("UserName", USER),
            ("PassWord", "ZmliZXItdGVzdA=="),
            ("Language", "english"),
            (FIELD, self.login_token),
        ]
        if self.lock_until or (self.cookie and self.busy == "refuse"):
            return html(self.denied_page)
        if (
            self.login_token is None
            or form != expected
            or PRE_COOKIE not in cookie.split("; ")
        ):
            # ASSUMED: rejection increments once and redirects to root without a SID.
            self.failed += 1
            if self.failed >= self.maximum:
                self.lock_until = self.clock() + self.lock_seconds
            return html(self.denied_page)
        self.failed = 0
        self.login_token = self.session_token = self.page_token = None
        self.cookie = f"Cookie=sid={secrets.token_hex(32)}:Language:english:id=1"
        self.last_issued_cookie = self.cookie
        self.logout_attempt_cookie = None
        self.served_device_page = False
        return html(SUCCESS, {"Set-cookie": f"{self.cookie};path=/;HttpOnly"})

    def _protected_get(self, path: str) -> web.Response:
        if path == DEVICE:
            self.served_device_page = True
        if path == MANAGE:
            self.page_token = secrets.token_hex(24)
            return html(
                f'<input type="hidden" id="onttoken" name="onttoken" value="{self.page_token}">'.encode()
            )
        if path == SMART:
            # Owner capture: the page level declares a generic
            # ontPonMode; the protocol the GUI shows is declared inside
            # GetAccessMode, and LinkTime only inside GetLinkTime.
            return html(
                script(
                    "var gponStatus = 'O5'; var ontPonMode = 'gpon';\n"
                    "function GetAccessMode() {\n"
                    "  var ontPonMode = 'Symmetric\\x2010g\\x2dgpon'; return ontPonMode; }\n"
                    "function GetLinkTime() {\n"
                    f"  var LinkTime = '{int(self.clock() - self.link_since)}';\n"
                    "  return LinkTime + ' s'; }\n"
                    'var ports = [new GEInfo("InternetGatewayDevice.X_HW_DEBUG.AMP.LANPort.1.CommonConfig","1","4","1")];',
                    18769,
                )
            )
        pages = {
            DEVICE: self.device_page,
            OPTIC: OPTIC_PAGE,
            "/index.asp": sized(
                "<html><head></head><body>HN8010Ts</body></html>", 51000
            ),
            APM: f"<script>var EnableMode = '{self.apm}';</script>".encode(),
            # Live install: the submit function declares the same name for
            # itself; only the page-level declaration is the state.
            LED: (
                f"<script>var EnableLedSwitch = '{self.led}';\n"
                "function apply() { var EnableLedSwitch = "
                "picked('LedSwitchEnable'); }</script>"
            ).encode(),
        }
        return html(pages[path]) if path in pages else web.Response(status=404)

    def _process(
        self,
        request: web.Request,
        form: list[tuple[str, str]],
        cookie: str,
        body: bytes,
    ) -> web.Response | None:
        path, method = request.path, request.method
        if self.lock_until and self.clock() >= self.lock_until:
            self.lock_until = 0
            self.failed = 0
        if (method, path) == ("GET", "/"):
            return html(self._login_page())
        if (method, path) == ("POST", COUNT) and not body:
            self.login_token = secrets.token_hex(24)
            return html(BOM + self.login_token.encode())
        if (method, path) == ("POST", LOGIN):
            if request.content_type != "application/x-www-form-urlencoded":
                return web.Response(status=415)
            return self._login(form, cookie)
        if (method, path) == ("GET", "/html/logout.html"):
            return html(script('document.cookie = "Cookie=default;path=/";', 821))
        if self.cookie is None or cookie != self.cookie:
            return html(self.denied_page)
        if method == "GET":
            return self._protected_get(path)
        if method != "POST":
            return web.Response(status=405)
        if form and request.content_type != "application/x-www-form-urlencoded":
            return web.Response(status=415)
        query = sorted(request.query.items())
        if path == TOKEN and not body:
            self.session_token = secrets.token_hex(24)
            return html(BOM + self.session_token.encode())
        if path == LOGOUT:
            self.logout_attempt_cookie = cookie
            if query == [("RequestFile", "html/logout.html")] and form == [
                (FIELD, self.session_token)
            ]:
                self.cookie = self.session_token = self.page_token = None
                return html(SIGNED_OUT)
            return web.Response(status=400)
        fields = dict(form)
        if (
            path == SET_APM
            and query == [("RequestFile", APM[1:])]
            and len(form) == 1
            and fields.get("mode") in ("0", "1")
        ):
            self.apm = fields["mode"]
            # Recorded: HTTP 200 with the apmcfgcut page as the answer.
            return self._protected_get(APM)
        if (
            path == SET_LED
            and query == [("RequestFile", LED[1:]), ("x", LED_OBJECT)]
            and len(form) == 2
            and fields.get("x.X_HW_LedSwitch") in ("0", "1")
            and self.session_token
            and fields.get(FIELD) == self.session_token
        ):
            # ASSUMED: the LED page obtains its token from GetRandToken.
            self.led = fields["x.X_HW_LedSwitch"]
            return html(b"")
        if (
            path == RESET
            and query == [("RequestFile", MANAGE[1:]), ("x", RESET_OBJECT)]
            and form == [(FIELD, self.page_token)]
        ):
            self.reboot()
            return None
        return web.Response(status=400)

    async def handle(self, request: web.Request) -> web.StreamResponse:
        body = await request.read()
        form = parse_qsl(body.decode("utf-8", errors="replace"), keep_blank_values=True)
        cookie = "; ".join(request.headers.getall("Cookie", ()))
        phase = self._probe_phase(request, cookie)
        queue = self.faults.get((request.path, phase))
        fault = queue.popleft() if queue else None
        self.log.append(
            Arrival(
                request.method,
                request.path,
                tuple(k for k, _ in form),
                "Cookie" in request.headers,
                cookie == self.cookie,
                cookie == self.last_issued_cookie,
                phase,
                fault is not None,
            )
        )
        transport = request.transport
        assert transport is not None
        if fault is None:
            fault = Fault()
        if fault.lost:
            transport.abort()
            return html(b"")
        if fault.bypass is not None and self.clock() >= self.link_since:
            return html(fault.bypass)
        response = (
            None
            if self.clock() < self.link_since
            else self._process(request, form, cookie, body)
        )
        if fault.reboot:
            self.reboot()
        if fault.delay:
            await asyncio.sleep(fault.delay)
        if response is None or fault.reboot or fault.drop == "before_headers":
            transport.abort()
            return html(b"")
        if fault.redirect:
            return web.Response(status=307, headers={"Location": fault.redirect})
        if fault.body is not None:
            response.body = fault.body
        if fault.content_type is not None:
            response.headers["Content-Type"] = fault.content_type
        if fault.set_cookies is not None:
            response.headers.popall("Set-cookie", None)
            for value in fault.set_cookies:
                response.headers.add("Set-cookie", value)
        if fault.drop == "after_headers":
            # Make receipt of a complete header block distinguishable from a lost reply.
            partial = web.StreamResponse(headers=response.headers)
            partial.content_length = max(2, response.content_length or 0)
            await partial.prepare(request)
            await partial.write(b"<")
            transport.close()
            return partial
        return response


def html(body: bytes, headers: dict[str, str] | None = None) -> web.Response:
    return web.Response(
        body=body, content_type="text/html", charset="UTF-8", headers=headers
    )
