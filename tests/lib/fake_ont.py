"""A fake Huawei ONT web server for client tests (the verified HN8010Ts procedure).

It serves the synthetic fixtures and emulates what was captured on the
reference device: the login page's procedure (a token from
``GetRandCount.asp``, the base64 form posted to ``login.cgi`` with the
pre-login cookie), failed-login counting with a lockout, a single
administrator session with a ``sid=`` cookie the client must send back
verbatim, pages served only to that session (otherwise HTTP 200 with a small
page that redirects to the login page), and the logout of ``util.js`` (a
token from ``GetRandToken.asp`` posted to ``logout.cgi``). Both tokens are
a UTF-8 byte order mark and 48 hexadecimal digits, as the reference device
hands out its login token.

Expected credentials are independent wire vectors (literal strings computed
outside this code base), not the production encoder, so a wrong encoding in
the client cannot be mirrored by the fake. Every request that reaches the
server is recorded before any hook runs, so tests can count arrivals at
``/login.cgi`` on the wire.

It also serves the line page and the pages of the three declared write
actions, and takes their forms: the LED switch (a session token), power
saving (no token) and the restart (the management page's hidden token; the
connection is dropped unanswered and every session ends).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
import inspect
from pathlib import Path
import re
import secrets
import time
from urllib.parse import parse_qsl, quote_plus

from aiohttp import web

FIXTURES = Path(__file__).parent.parent / "fixtures"
USERNAME = "admin"
PASSWORD = "s3cret-Pass"

# Independent wire vector for PASSWORD: base64("s3cret-Pass"), as
# `printf %s 's3cret-Pass' | base64` prints it.
WIRE_BASE64_PASSWORD = "czNjcmV0LVBhc3M="
WIRE_PRE_LOGIN_COOKIE = "Cookie=body:Language:english:id=-1"

DEVICE = "/html/ssmp/deviceinfo/deviceinfocut.asp"
OPTICAL = "/html/amp/opticinfo/opticinfo.asp"
LINE = "/html/ssmp/smartontinfo/smatontinfo.asp"
LED = "/html/ssmp/ledcfg/ledcfg.asp"
APM = "/html/ssmp/apm/apmcfgcut.asp"
MANAGE = "/html/ssmp/accoutcfg/ontmngt.asp"
SET_LED = "/html/ssmp/ledcfg/set.cgi"
SET_APM = "/html/ssmp/apm/SetApmMode.cgi"
SET_RESET = "/html/ssmp/accoutcfg/set.cgi"


def fixture(name: str) -> str:
    """Return the text of a fixture file."""
    return (FIXTURES / name).read_text(encoding="utf-8")


def set_var(page: str, name: str, value: str) -> str:
    """Set ``var name = '...'`` in a page."""
    return re.sub(
        rf"var {name}\s*=\s*'[^']*';", f"var {name} = '{value}';", page, count=1
    )


def wire_form(password: str, token: str, username: str = USERNAME) -> str:
    """Return the exact login body a browser posts (field order of the page)."""
    return (
        f"UserName={quote_plus(username)}&PassWord={quote_plus(password)}"
        f"&Language=english&x.X_HW_Token={token}"
    )


type Hook = Callable[
    [web.Request], web.StreamResponse | Awaitable[web.StreamResponse | None] | None
]


@dataclass
class FakeOnt:
    """State and behavior of the fake ONT."""

    password: str = PASSWORD
    username: str = USERNAME
    product: str = "HN8010Ts"
    max_attempts: int = 3
    lock_seconds: int = 60
    mode_check_times: int = 0
    fail_stat: str = "0"
    send_cookie: bool = True
    refuse_when_busy: bool = False
    end_session_on_logout: bool = True
    pages: dict[str, str] = field(
        default_factory=lambda: {
            DEVICE: fixture("hn8010ts_synthetic/deviceinfocut.html"),
            OPTICAL: fixture("hn8010ts_synthetic/opticinfo.html"),
            LINE: fixture("hn8010ts_synthetic/smatontinfo.html"),
        }
    )
    led_switch: str = "0"
    apm_mode: str = "0"
    page_token: str | None = None
    restarts: int = 0
    writes: list[tuple[str, str]] = field(default_factory=list)
    """``(path with query, body)`` of every write that reached the server."""
    failed_attempts: int = 0
    locked_until: float = 0.0
    session_id: str | None = None
    token: str | None = None
    session_token: str | None = None
    login_posts: int = 0
    overlaps: int = 0
    login_bodies: list[str] = field(default_factory=list)
    logouts: int = 0
    logout_tokens: list[str | None] = field(default_factory=list)
    request_cookies: list[tuple[str, str]] = field(default_factory=list)
    requests: list[tuple[str, str]] = field(default_factory=list)
    hooks: dict[str, Hook] = field(default_factory=dict)

    # -- helpers -------------------------------------------------------------

    @property
    def login_arrivals(self) -> int:
        """Requests that reached /login.cgi on the wire (before any hook)."""
        return sum(1 for _, path in self.requests if path.startswith("/login.cgi"))

    def arrivals(self, path: str) -> int:
        """Requests that reached ``path`` on the wire."""
        return sum(1 for _, requested in self.requests if requested == path)

    @property
    def lock_left(self) -> int:
        return max(0, round(self.locked_until - time.monotonic()))

    def login_page(self) -> str:
        page = fixture("hn8010ts_synthetic/login.html")
        page = set_var(page, "LoginTimes", str(self.failed_attempts))
        page = set_var(page, "LockLeftTime", str(self.lock_left))
        page = set_var(page, "errloginlockNum", str(self.max_attempts))
        page = set_var(page, "ModeCheckTimes", str(self.mode_check_times))
        page = set_var(page, "ProductName", self.product)
        return set_var(page, "FailStat", self.fail_stat)

    @staticmethod
    def waiting(target: str) -> web.Response:
        page = fixture(
            "common/waiting_success.html"
            if target == "index.asp"
            else "common/waiting_failure.html"
        )
        return web.Response(text=page, content_type="text/html")

    @staticmethod
    def not_logged_in() -> web.Response:
        return web.Response(
            text=fixture("common/not_logged_in.html"), content_type="text/html"
        )

    def session_valid(self, request: web.Request) -> bool:
        if self.session_id is None:
            return False
        if not self.send_cookie:
            return True
        header = request.headers.get("Cookie", "")
        return header.startswith(f"Cookie=sid={self.session_id}:")

    def _expected_body(self) -> str | None:
        if self.token is None:
            return None
        expected = WIRE_BASE64_PASSWORD if self.password == PASSWORD else ""
        return wire_form(expected, self.token, self.username)

    # -- handlers ------------------------------------------------------------

    @web.middleware
    async def middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        self.requests.append((request.method, request.path_qs))
        self.request_cookies.append((request.path, request.headers.get("Cookie", "")))
        if hook := self.hooks.get(request.path):
            response = hook(request)
            if inspect.isawaitable(response):
                response = await response
            if response is not None:
                return response
        return await handler(request)

    async def handle_login_page(self, request: web.Request) -> web.Response:
        return web.Response(text=self.login_page(), content_type="text/html")

    async def handle_token(self, request: web.Request) -> web.Response:
        self.token = secrets.token_hex(24)
        return web.Response(
            body="\N{BYTE ORDER MARK}".encode() + self.token.encode(),
            content_type="text/html",
        )

    async def handle_login(self, request: web.Request) -> web.Response:
        self.login_posts += 1
        if self.session_id is not None:
            self.overlaps += 1
        body = (await request.read()).decode()
        self.login_bodies.append(body)
        if self.lock_left > 0:
            return self.waiting("/")
        if self.session_id is not None and self.refuse_when_busy:
            return self.waiting("/")
        cookie_ok = request.headers.get("Cookie") == WIRE_PRE_LOGIN_COOKIE
        if not cookie_ok or body != self._expected_body():
            self.token = None
            self.failed_attempts += 1
            if self.failed_attempts >= self.max_attempts:
                self.locked_until = time.monotonic() + self.lock_seconds
            return self.waiting("/")
        self.token = None
        self.failed_attempts = 0
        self.session_id = secrets.token_hex(32)
        response = self.waiting("index.asp")
        if self.send_cookie:
            response.headers.add(
                "Set-Cookie",
                f"Cookie=sid={self.session_id}:Language:english:id=1; path=/",
            )
        return response

    async def handle_session_token(self, request: web.Request) -> web.Response:
        if not self.session_valid(request):
            return self.not_logged_in()
        self.session_token = secrets.token_hex(24)
        return web.Response(
            body="\N{BYTE ORDER MARK}".encode() + self.session_token.encode(),
            content_type="text/html",
        )

    async def handle_logout(self, request: web.Request) -> web.Response:
        form = await request.post()
        token = form.get("x.X_HW_Token")
        self.logout_tokens.append(str(token) if token is not None else None)
        if (
            self.session_valid(request)
            and token is not None
            and token == self.session_token
        ):
            self.logouts += 1
            if self.end_session_on_logout:
                self.session_id = None
            self.session_token = None
        return web.Response(
            text="<script>top.location.replace('/');</script>",
            content_type="text/html",
        )

    def action_page(self, path: str) -> str | None:
        if path == LED:
            return set_var(
                fixture("hn8010ts_synthetic/ledcfg.html"),
                "EnableLedSwitch",
                self.led_switch,
            )
        if path == APM:
            return set_var(
                fixture("hn8010ts_synthetic/apmcfgcut.html"),
                "EnableMode",
                self.apm_mode,
            )
        if path == MANAGE:
            self.page_token = secrets.token_hex(24)
            return re.sub(
                r'value="[0-9a-f]+"',
                f'value="{self.page_token}"',
                fixture("hn8010ts_synthetic/ontmngt.html"),
            )
        return None

    async def handle_page(self, request: web.Request) -> web.Response:
        if request.path not in self.pages and request.path not in (LED, APM, MANAGE):
            raise web.HTTPNotFound
        if not self.session_valid(request):
            return self.not_logged_in()
        text = self.action_page(request.path) or self.pages[request.path]
        return web.Response(text=text, content_type="text/html")

    async def handle_write(self, request: web.Request) -> web.StreamResponse:
        body = (await request.read()).decode()
        self.writes.append((request.path_qs, body))
        if not self.session_valid(request):
            return self.not_logged_in()
        form = dict(parse_qsl(body, keep_blank_values=True))
        query = dict(request.query)
        if request.path == SET_APM and query == {"RequestFile": APM[1:]}:
            if set(form) == {"mode"} and form["mode"] in ("0", "1"):
                self.apm_mode = form["mode"]
                return web.Response(
                    text=self.action_page(APM), content_type="text/html"
                )
        elif (
            request.path == SET_LED
            and query
            == {
                "x": "InternetGatewayDevice.X_HW_SSMPPDT.Deviceinfo",
                "RequestFile": LED[1:],
            }
            and list(form) == ["x.X_HW_LedSwitch", "x.X_HW_Token"]
            and form["x.X_HW_LedSwitch"] in ("0", "1")
            and self.session_token is not None
            and form["x.X_HW_Token"] == self.session_token
        ):
            self.session_token = None
            self.led_switch = form["x.X_HW_LedSwitch"]
            return web.Response(text="", content_type="text/html")
        elif (
            request.path == SET_RESET
            and query
            == {
                "x": "InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard",
                "RequestFile": MANAGE[1:],
            }
            and list(form) == ["x.X_HW_Token"]
            and self.page_token is not None
            and form["x.X_HW_Token"] == self.page_token
        ):
            self.restarts += 1
            self.session_id = self.page_token = self.session_token = None
            transport = request.transport
            assert transport is not None
            transport.abort()
            return web.Response()
        return web.Response(status=400)

    def app(self) -> web.Application:
        app = web.Application(middlewares=[self.middleware])
        app.router.add_get("/", self.handle_login_page)
        app.router.add_get("/login.asp", self.handle_login_page)
        app.router.add_post("/asp/GetRandCount.asp", self.handle_token)
        app.router.add_route("*", "/login.cgi", self.handle_login)
        app.router.add_post(
            "/html/ssmp/common/GetRandToken.asp", self.handle_session_token
        )
        app.router.add_post("/logout.cgi", self.handle_logout)
        for path in (SET_LED, SET_APM, SET_RESET):
            app.router.add_post(path, self.handle_write)
        app.router.add_get("/{tail:.*}", self.handle_page)
        return app
