"""Async client for the local web interface of verified Huawei ONTs."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import logging
from types import MappingProxyType
from typing import Protocol

import aiohttp
from yarl import URL

from .auth import base64_password, credential_issue
from .const import (
    DEFAULT_TIMEOUT,
    LOGIN_DELAY,
    LOGIN_PAGE_PATHS,
    MAX_COOKIE_LENGTH,
    MAX_RESPONSE_BYTES,
    REQUEST_INTERVAL,
    RESTART_QUIET,
    RESTART_VERIFY_TIMEOUT,
)
from .exceptions import (
    HuaweiOntAccountLockedError,
    HuaweiOntActionUnavailableError,
    HuaweiOntAnswerLostError,
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntConnectionError,
    HuaweiOntCredentialFormatError,
    HuaweiOntEarlierFailuresError,
    HuaweiOntError,
    HuaweiOntIdentityMismatchError,
    HuaweiOntLastAttemptError,
    HuaweiOntLockPolicyError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntLoginPageChangedError,
    HuaweiOntRestartPendingError,
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnreachableError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    HuaweiOntWrongDeviceError,
)
from .loginpage import LoginPageInfo, analyze_login_page
from .models import (
    ActionOutcome,
    ActionResult,
    DeviceInfo,
    LanPortInfo,
    LineInfo,
    LoginPageIssue,
    LoginProfile,
    LogoutOutcome,
    OntData,
    OpticalInfo,
    PonState,
    RestartCheck,
    RestartOutcome,
    SystemInfo,
)
from .parsers import (
    has_device_record,
    is_logged_out_page,
    is_login_page,
    login_succeeded,
    parse_device_page,
    parse_lan_port,
    parse_line_page,
    parse_optical_page,
    parse_page_token,
    parse_pon_state,
    parse_setting,
    parse_system,
    parse_token,
    token_shape,
)
from .registry import ActionSpec, ModelEntry, TokenSource, entries, entry_for

__all__ = ["HuaweiOntClient", "LoginGuard", "normalize_url", "validate_page_path"]

_LOGGER = logging.getLogger(__name__)
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


def normalize_url(url: str) -> str:
    """Return ``scheme://host[:port]`` for a user supplied address.

    A missing scheme defaults to ``http``. Paths, queries and fragments are
    dropped: the web interface always lives at the root.

    Raises :class:`ValueError` for anything that is not an http(s) address.
    """
    text = url.strip()
    if not text:
        raise ValueError("The URL is empty")
    if "://" not in text:
        text = f"http://{text}"
    try:
        parsed = URL(text)
        port = parsed.explicit_port
    except ValueError as err:
        raise ValueError("The URL is not valid") from err
    if parsed.scheme not in ("http", "https") or not parsed.host:
        raise ValueError("The URL must start with http:// or https:// and name a host")
    if parsed.user is not None or parsed.password is not None:
        raise ValueError("The URL must not contain credentials")
    return str(URL.build(scheme=parsed.scheme, host=parsed.host, port=port))


def validate_page_path(path: str) -> str:
    """Return ``path`` if it is an absolute path on the ONT, else raise ``ValueError``.

    Only ``/...`` paths are accepted: no scheme, no ``//host`` (which would
    name another server), no backslashes, fragments, spaces or control
    characters.
    """
    if (
        not path.startswith("/")
        or path.startswith("//")
        or "\\" in path
        or "#" in path
        or any(ord(char) <= 0x20 or ord(char) == 0x7F for char in path)
    ):
        raise ValueError(
            "A page must be an absolute path on the ONT, such as /html/..."
        )
    return path


class LoginGuard(Protocol):
    """Hooks around the one request that carries the credentials.

    The client awaits :meth:`before_submit` immediately before sending the
    login, after every credential-free check has passed. If it raises, nothing
    is sent: use it to durably record a pending attempt, and to refuse while
    an earlier attempt is not settled (raise
    :class:`~huawei_ont.exceptions.HuaweiOntLoginBlockedError`).

    Exactly one of the two settling hooks may follow, and only when the
    attempt is known to have left nothing open on the ONT:

    * :meth:`rejected`: the ONT proved the credentials wrong (its failure
      counter went up by exactly one, nothing else changed). Record that
      these credentials must not be sent again **before** clearing the
      record, so that no crash can lose both.
    * :meth:`settled`: the session the login opened served a protected page
      and then got the device's logged-out answer after the logout.

    In every other case (outcome unknown, a session accepted without a
    cookie, a logout without that confirmation, a cancellation, a crash)
    neither is called, so the record stays until a person checks the ONT.

    :meth:`before_write` is awaited right before a write action's form may
    leave (after every check of the write). If it raises, nothing is posted:
    use it to record durably that a write may be applied. From then on the
    record is only settled once the write's effect is established; for a
    restart that is :meth:`HuaweiOntClient.verify_restart` confirming it.
    """

    async def before_submit(self) -> None:
        """Record the pending submission; raise to prevent it."""

    async def before_write(self, action: ActionSpec) -> None:
        """Record that ``action``'s form is about to be posted; raise to prevent it."""

    async def rejected(self) -> None:
        """The ONT proved this submission's credentials wrong; record it, then clear."""

    async def settled(self) -> None:
        """The submission left nothing open on the ONT; clear the record."""


@dataclass(frozen=True, slots=True)
class _Response:
    status: int
    body: bytes
    content_type: str | None
    charset: str | None
    location: str | None

    @property
    def text(self) -> str:
        """Return the body as text, for page parsing (never for tokens)."""
        try:
            text = self.body.decode(self.charset or "utf-8", errors="replace")
        except LookupError:
            text = self.body.decode("utf-8", errors="replace")
        return text.removeprefix("\N{BYTE ORDER MARK}")


@dataclass(frozen=True, slots=True)
class _Cookie:
    name: str
    value: str

    def header(self) -> str:
        # Sent verbatim: the ONT expects the raw value a browser sends, which
        # aiohttp's cookie jar would quote (it contains ':' and '=').
        return f"{self.name}={self.value}"


@dataclass(slots=True, kw_only=True)
class _PendingRestart:
    """A restart dropped unanswered, until :meth:`HuaweiOntClient.verify_restart` ends."""

    entry: ModelEntry
    cookie: _Cookie = field(repr=False)
    """The restart's session (kept to check that it ended; never logged)."""

    baseline: bytes | None = field(repr=False)
    """The answer without a session right before the restart's login."""

    device_page: str | None = field(repr=False)
    serial: str = field(repr=False)
    sent_at: float
    """Loop time right before the form could leave."""

    quiet_until: float
    deadline: float
    seen_unreachable: bool = False


def _set_cookies(headers: Iterable[str]) -> list[tuple[str, str]]:
    """Return the ``(name, value)`` pairs of ``Set-Cookie`` headers."""
    pairs: list[tuple[str, str]] = []
    for header in headers:
        name, _, value = header.split(";", 1)[0].partition("=")
        pairs.append((name.strip(), value.strip()))
    return pairs


class HuaweiOntClient:
    """Read optical and device information from a verified Huawei ONT.

    The ONT allows a single administrator session and locks the account after
    a few failed logins, so the client keeps a session open only for the
    duration of a read: :meth:`fetch_data` logs in, reads, and logs out.

    Before sending credentials it reads the login page without credentials
    and resolves the page's **registry entry** (``registry.py``): a verified
    model and variant whose submit handler fingerprint, path-selecting page
    variables and lock evidence the page shows unchanged. It then checks that
    no lock runs, that a failure would not lock the account, that the
    credentials are what the page itself would send, that the device's
    answer without a session is the verified logged-out answer, and that the
    login token has exactly the verified format. Only then does it send the
    credentials once (a POST, which HTTP clients do not replay). The entry
    resolved there is used for the login, the parsing and the logout.

    A login only counts as successful once the ONT serves the protected
    device page with the session cookie it set; a rejection only when the
    ONT's failure counter went up by exactly one and nothing else changed;
    anything else is :class:`HuaweiOntLoginOutcomeUnknownError`.

    The caller owns ``session``. Every request is checked to stay on the
    configured scheme, host and port before a cookie or form is attached.
    Recommended session settings: a cookie jar that stores nothing
    (``aiohttp.DummyCookieJar()``; the client sends the ONT's cookie itself)
    and a connector with ``force_close=True``, so the credentials always
    travel on a fresh connection. For HTTPS, pin the certificate with
    ``ssl=aiohttp.Fingerprint(...)`` on the connector. Over plain HTTP the
    client cannot tell the configured ONT from another device at the same
    address before it sends the credentials: that guarantee has to come from
    the network path.

    ``login_guard`` (see :class:`LoginGuard`) lets the caller record each
    submission durably and block logins while an earlier one is not settled.
    ``expected_product`` and ``expected_model`` (a registry key) are what the
    login page showed when the caller enrolled the ONT; a login page that
    shows something else is refused before any credential is sent.
    ``first_enrollment`` also refuses, before anything is sent, a login page
    that does not show the captured first-run baseline: both failure
    counters zero (:class:`HuaweiOntEarlierFailuresError`) and exactly the
    captured lockout threshold (:class:`HuaweiOntLockPolicyError`).
    ``registry`` replaces the built-in registry (tests).

    :meth:`perform` runs one of the entry's declared write actions the same
    way: one login, the action's page, at most one form POST, a read-back,
    and the logout. A restart is not answered and sends no logout; until
    :meth:`verify_restart` reaches a final outcome the client sends no login
    (:class:`HuaweiOntRestartPendingError`). ``restart_quiet`` is how long
    after the restart nothing is sent, ``restart_timeout`` when its
    verification gives up.
    """

    def __init__(
        self,
        url: str,
        username: str,
        password: str,
        *,
        session: aiohttp.ClientSession,
        request_timeout: float = DEFAULT_TIMEOUT,
        login_delay: float = LOGIN_DELAY,
        request_interval: float = REQUEST_INTERVAL,
        login_guard: LoginGuard | None = None,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
        expected_product: str | None = None,
        expected_model: str | None = None,
        first_enrollment: bool = False,
        registry: Sequence[ModelEntry] | None = None,
        restart_quiet: float = RESTART_QUIET,
        restart_timeout: float = RESTART_VERIFY_TIMEOUT,
    ) -> None:
        """Initialize the client. Nothing is sent until a method is awaited."""
        self._base_url = URL(normalize_url(url))
        self._username = username
        self._password = password
        self._session = session
        self._timeout_seconds = request_timeout
        # An explicit connect timeout: a connection that cannot be opened is
        # then told apart from a request whose answer is lost (a total
        # timeout alone reports both alike).
        self._timeout = aiohttp.ClientTimeout(
            total=request_timeout, connect=request_timeout / 2
        )
        self._login_delay = login_delay
        self._request_interval = request_interval
        self._guard = login_guard
        self._max_response_bytes = max_response_bytes
        self._expected_product = expected_product
        self._expected_model = expected_model
        self._first_enrollment = first_enrollment
        self._registry = registry
        self._next_request = 0.0
        self._lock = asyncio.Lock()
        self._owned: _Cookie | None = None
        self._ambiguous_session = False
        self._entry: ModelEntry | None = None
        self._device_page: str | None = None
        self._baseline: bytes | None = None
        self._login_page: LoginPageInfo | None = None
        self._login_page_text: str | None = None
        self._last_logout: LogoutOutcome | None = None
        self._last_logout_token_shape: str | None = None
        self._action_pending = False
        self._restart_quiet = restart_quiet
        self._restart_timeout = restart_timeout
        self._pending_restart: _PendingRestart | None = None

    def __repr__(self) -> str:
        """Return a representation without credentials."""
        return f"{type(self).__name__}(url={str(self._base_url)!r})"

    @property
    def base_url(self) -> str:
        """Return the address of the web interface."""
        return str(self._base_url)

    @property
    def entry(self) -> ModelEntry | None:
        """Return the registry entry the last login resolved (or the last page showed)."""
        return self._entry

    @property
    def login_profile(self) -> LoginProfile | None:
        """Return the login procedure of the last login page read."""
        return self._login_page.profile if self._login_page else None

    @property
    def login_page(self) -> LoginPageInfo | None:
        """Return what the last login page read showed (no credentials needed)."""
        return self._login_page

    @property
    def login_page_text(self) -> str | None:
        """Return the last login page read (the one the last login acted on)."""
        return self._login_page_text

    @property
    def last_logout(self) -> LogoutOutcome | None:
        """Return what the last session's logout achieved (``None``: no session)."""
        return self._last_logout

    @property
    def last_logout_confirmed(self) -> bool | None:
        """Return whether the last session's logout was confirmed (``None``: none)."""
        if self._last_logout is None:
            return None
        return self._last_logout is LogoutOutcome.CONFIRMED

    @property
    def last_logout_token_shape(self) -> str | None:
        """Return the fixed category of the last logout token answer (never its value)."""
        return self._last_logout_token_shape

    @property
    def logged_in(self) -> bool:
        """Return whether the client currently holds a web session."""
        return self._owned is not None

    @property
    def restart_pending(self) -> bool:
        """Return whether a restart awaits :meth:`verify_restart` (no login until then)."""
        return self._pending_restart is not None

    @property
    def action_pending(self) -> bool:
        """Return whether the last session posted a write whose effect is not established."""
        return self._action_pending

    def _entries(self) -> Sequence[ModelEntry]:
        return entries() if self._registry is None else self._registry

    # -- HTTP ----------------------------------------------------------------

    def _target(self, path: str) -> URL:
        """Resolve ``path`` on the ONT; refuse anything that leaves its origin."""
        validate_page_path(path)
        target = self._base_url.join(URL(path, encoded=True))
        if target.origin() != self._base_url.origin():
            raise ValueError("Refusing a request outside the ONT's address")
        return target

    async def _pace(self) -> None:
        delay = self._next_request - asyncio.get_running_loop().time()
        if delay > 0:
            await asyncio.sleep(delay)

    async def _read_body(self, response: aiohttp.ClientResponse) -> bytes:
        if (
            response.content_length is not None
            and response.content_length > self._max_response_bytes
        ):
            raise HuaweiOntConnectionError("The ONT sent an oversized response")
        chunks: list[bytes] = []
        size = 0
        async for chunk in response.content.iter_chunked(64 * 1024):
            size += len(chunk)
            if size > self._max_response_bytes:
                raise HuaweiOntConnectionError("The ONT sent an oversized response")
            chunks.append(chunk)
        return b"".join(chunks)

    def _check_redirect(self, status: int, location: str | None) -> None:
        """Refuse a redirect to another scheme, host or port (never followed)."""
        if status not in _REDIRECT_STATUSES or not location:
            return
        try:
            target = self._base_url.join(URL(location))
        except ValueError as err:
            raise HuaweiOntConnectionError("The ONT sent an invalid redirect") from err
        if target.origin() != self._base_url.origin():
            raise HuaweiOntConnectionError(
                f"The ONT redirects to another address ({target.scheme}://...); "
                "use that address instead"
            )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        data: Mapping[str, str] | None = None,
        cookie: _Cookie | None = None,
        credentials: bool = False,
    ) -> _Response:
        """Send one request (see :meth:`_exchange`); raise for HTTP 5xx too.

        Raises for transport errors, HTTP 5xx and redirects to another origin.
        """
        response = await self._exchange(
            method,
            path,
            data=data,
            cookie=cookie,
            credentials=credentials,
        )
        if response.status >= 500:
            raise HuaweiOntConnectionError(
                f"The ONT answered with HTTP {response.status}"
            )
        self._check_redirect(response.status, response.location)
        return response

    async def _exchange(
        self,
        method: str,
        path: str,
        *,
        data: Mapping[str, str] | None = None,
        cookie: _Cookie | None = None,
        credentials: bool = False,
        referer: str | None = None,
    ) -> _Response:
        """Send one request to the ONT's own origin and return any answer.

        The single exit to the network: the target is checked before any
        header or form is attached. Session cookies are checked at header time,
        before the body is read. ``referer`` names the page a form is posted
        from, as the browser does; the root otherwise. Raises
        :class:`HuaweiOntCertificateError` or :class:`HuaweiOntUnreachableError`
        when nothing was sent, and :class:`HuaweiOntAnswerLostError` when the
        request may have arrived but its answer did not.
        """
        target = self._target(path)
        origin = self._target(referer) if referer is not None else None
        answered = False
        await self._pace()
        headers = {"Referer": str(origin) if origin else f"{self._base_url}/"}
        if cookie is not None:
            headers["Cookie"] = cookie.header()
        if credentials:
            headers["Connection"] = "close"
        try:
            async with self._session.request(
                method,
                target,
                data=data,
                headers=headers,
                allow_redirects=False,
                timeout=self._timeout,
            ) as response:
                answered = True
                cookies = _set_cookies(response.headers.getall("Set-Cookie", ()))
                if credentials:
                    self._take_session(cookies)
                elif (
                    cookie is not None
                    and cookie is self._owned
                    and any(
                        name == cookie.name and value != cookie.value
                        for name, value in cookies
                    )
                ):
                    # Denial for the original SID cannot prove a replacement ended.
                    self._ambiguous_session = True
                body = await self._read_body(response)
                location = response.headers.get("Location")
                status = response.status
                content_type = response.content_type
                charset = response.charset
        except aiohttp.ServerFingerprintMismatch:
            raise HuaweiOntCertificateError(
                "The ONT's certificate does not match the pinned fingerprint"
            ) from None
        except aiohttp.ClientConnectorCertificateError:
            raise HuaweiOntCertificateError(
                "The ONT's certificate could not be verified"
            ) from None
        except aiohttp.ConnectionTimeoutError:
            raise HuaweiOntUnreachableError("Timed out connecting to the ONT") from None
        except aiohttp.ClientConnectorError as err:
            raise HuaweiOntUnreachableError(
                f"Could not connect to the ONT ({type(err).__name__})"
            ) from None
        except aiohttp.ClientResponseError as err:
            # A status line or headers arrived, but could not be read.
            raise HuaweiOntAnswerLostError(
                f"The ONT's answer could not be read ({type(err).__name__})",
                answered=True,
            ) from None
        except TimeoutError:
            raise HuaweiOntAnswerLostError(
                "Timed out talking to the ONT", answered=answered
            ) from None
        except aiohttp.ClientError as err:
            raise HuaweiOntAnswerLostError(
                f"Could not connect to the ONT ({type(err).__name__})",
                answered=answered,
            ) from None
        finally:
            loop = asyncio.get_running_loop()
            self._next_request = loop.time() + self._request_interval
        return _Response(status, body, content_type, charset, location)

    # -- Login page ----------------------------------------------------------

    async def get_login_page(self) -> str:
        """Return the unauthenticated login page (sends no credentials or cookie)."""
        for path in LOGIN_PAGE_PATHS:
            response = await self._request("GET", path)
            if response.status == 200 and is_login_page(response.text):
                return response.text
        raise HuaweiOntUnsupportedError("The ONT did not serve a known login page")

    async def inspect_login_page(self) -> LoginPageInfo:
        """Read and analyze the login page without sending credentials."""
        text = await self.get_login_page()
        info = analyze_login_page(text, self._entries())
        self._login_page, self._login_page_text = info, text
        return info

    def _preflight(self, info: LoginPageInfo) -> ModelEntry:
        """Return the page's verified entry, or raise before anything is sent."""
        if info.locked:
            raise HuaweiOntAccountLockedError(retry_after=info.lock_remaining)
        if (
            self._expected_product is not None
            and info.product_name != self._expected_product
        ):
            raise HuaweiOntIdentityMismatchError
        entry = info.entry
        if entry is None:
            if info.issue is LoginPageIssue.UNKNOWN_MODEL:
                raise HuaweiOntUnverifiedLoginError
            raise HuaweiOntLoginPageChangedError
        if self._expected_model is not None and entry.key != self._expected_model:
            raise HuaweiOntIdentityMismatchError
        if not info.lock_state_known:
            raise HuaweiOntUnsupportedError(
                "The login page does not show coherent failed-login counters and "
                "lockout threshold"
            )
        if not info.safety_margin:
            raise HuaweiOntLastAttemptError
        if self._first_enrollment:
            # The captured first-run baseline (the lock evidence is coherent
            # and nothing is locked: FailStat 0, no countdown).
            if info.failed_attempts or info.mode_check_failures:
                raise HuaweiOntEarlierFailuresError
            if info.max_attempts != entry.login.lock.captured_threshold:
                raise HuaweiOntLockPolicyError
        issue = credential_issue(
            self._username,
            self._password,
            rules=entry.login.credentials,
            username_max_length=info.username_max_length,
            password_max_length=info.password_max_length,
        )
        if issue is not None:
            raise HuaweiOntCredentialFormatError(issue)
        return entry

    # -- Session -------------------------------------------------------------

    def _take_session(self, cookies: list[tuple[str, str]]) -> None:
        """Own the session cookie of the login answer as soon as its headers arrive.

        Exactly one value of the session cookie, of exactly the verified form
        (the entry's prefix, exactly its number of lowercase hexadecimal
        digits and its suffix), is owned at once, so that every later exit
        (an error, a timeout or a cancellation while the body is read) still
        sends the logout. A session value together with any other value of
        the same cookie (conflicting headers), or one of another form, cannot
        be owned: no protected request carries it, and the outcome stays
        unknown.
        """
        entry = self._entry
        if entry is None:
            return
        spec = entry.login
        values = {value for name, value in cookies if name == spec.cookie_name}
        if not any(value.startswith(spec.session_prefix) for value in values):
            return
        value = values.pop() if len(values) == 1 else ""
        if (
            0 < len(value) <= MAX_COOKIE_LENGTH
            and value.isascii()
            and spec.session_value_ok(value)
        ):
            self._owned = _Cookie(spec.cookie_name, value)
        else:
            self._ambiguous_session = True

    async def _settled(self) -> None:
        if self._guard is not None:
            await self._guard.settled()

    async def login(self) -> None:
        """Log in to the web interface (one credential submission at most).

        Raises, without sending credentials:
        :class:`HuaweiOntAccountLockedError` while the login page reports a
        lock, :class:`HuaweiOntIdentityMismatchError` for another model or
        variant than expected, :class:`HuaweiOntUnverifiedLoginError` for a
        model without a verified entry, :class:`HuaweiOntLoginPageChangedError`
        when a verified model's page does not match its entry,
        :class:`HuaweiOntLastAttemptError` when a failure would lock the
        account, :class:`HuaweiOntEarlierFailuresError` and
        :class:`HuaweiOntLockPolicyError` for a first enrollment away from the
        captured baseline, :class:`HuaweiOntCredentialFormatError` for
        credentials the page would not send, :class:`HuaweiOntUnsupportedError`
        (no coherent lock evidence, an answer without a session that is not
        of the recorded logged-out structure, or a login token that is not in
        the verified format), and whatever the login guard raises.

        After sending: :class:`HuaweiOntAuthenticationError` only for a
        proven rejection, :class:`HuaweiOntSessionNotOwnedError` when the
        login was accepted without a session cookie, and
        :class:`HuaweiOntLoginOutcomeUnknownError` for anything else. A
        session cookie is owned from the moment the answer's headers arrive,
        whatever happens next; if the login then fails, it is logged out
        before the error is raised (also when :meth:`login` is called on its
        own rather than through :meth:`logged_in_session`).
        """
        try:
            await self._login()
        except BaseException:
            await self._end_session()
            raise

    async def _login(self, *, verification: bool = False) -> None:
        """Log in; ``verification``: the one login of :meth:`verify_restart`.

        That login is covered by the restart's own unsettled record: the
        guard is neither asked again nor told of a rejection, and the session
        counts as holding a pending write until the restart is confirmed.
        """
        if self._pending_restart is not None and not verification:
            raise HuaweiOntRestartPendingError
        self._owned = None
        self._ambiguous_session = False
        self._device_page = None
        self._baseline = None
        self._entry = None
        self._action_pending = verification
        before = await self.inspect_login_page()
        entry = self._preflight(before)
        self._entry = entry
        spec = entry.login
        # The device's answer without a session, right before the login: it
        # must match the recorded structure, and the logout is only confirmed
        # when the old session gets exactly these bytes.
        probe = await self._request("GET", entry.layout.device_path)
        if not is_logged_out_page(
            probe.status, probe.content_type, probe.body, spec.logged_out
        ):
            raise HuaweiOntUnsupportedError(
                "The ONT's answer without a session is not the verified one; "
                "nothing was sent"
            )
        self._baseline = probe.body
        answer = await self._request("POST", spec.token_path)
        token = parse_token(answer.status, answer.content_type, answer.body, spec.token)
        if token is None:
            raise HuaweiOntUnsupportedError(
                "The ONT did not hand out a login token in the verified format; "
                "nothing was sent"
            )
        user, secret, language, token_field = spec.fields
        form = {
            user: self._username,
            secret: base64_password(self._password),
            language: spec.language,
            token_field: token,
        }
        await asyncio.sleep(self._login_delay)
        if self._guard is not None and not verification:
            await self._guard.before_submit()
        try:
            response = await self._request(
                "POST",
                spec.login_path,
                data=form,
                cookie=_Cookie(spec.cookie_name, spec.pre_login_cookie),
                credentials=True,
            )
        except HuaweiOntError as err:
            raise HuaweiOntLoginOutcomeUnknownError from err
        await self._conclude_login(response, before, entry, verification)
        _LOGGER.debug("Logged in")

    async def _conclude_login(
        self,
        response: _Response,
        before: LoginPageInfo,
        entry: ModelEntry,
        verification: bool,
    ) -> None:
        if self._owned is not None:
            if response.status not in (200, *_REDIRECT_STATUSES):
                raise HuaweiOntLoginOutcomeUnknownError
            await self._prove_session(entry)
            return
        if self._ambiguous_session:
            raise HuaweiOntLoginOutcomeUnknownError(
                "The ONT set session cookies that cannot be used"
            )
        text = response.text
        if response.status == 200 and login_succeeded(text):
            # A session may be open that this client cannot end: the
            # guard's record stays.
            raise HuaweiOntSessionNotOwnedError
        if response.status != 200 or not is_login_page(text):
            raise HuaweiOntLoginOutcomeUnknownError
        try:
            after = await self.inspect_login_page()
        except HuaweiOntError as err:
            raise HuaweiOntLoginOutcomeUnknownError from err
        if _proves_rejection(before, after):
            if self._guard is not None and not verification:
                await self._guard.rejected()
            remaining = None
            if after.locked:
                remaining = 0
            elif after.max_attempts and after.failed_attempts is not None:
                remaining = max(after.max_attempts - after.failed_attempts, 0)
            raise HuaweiOntAuthenticationError(
                attempts_remaining=remaining,
                locked=after.locked,
                retry_after=after.lock_remaining,
            )
        if after.lock_state_known and after.lock_remaining:
            raise HuaweiOntLoginOutcomeUnknownError(
                f"The ONT started a lock timer ({after.lock_remaining} seconds) "
                "after the login"
            )
        # Not exactly this attempt's failure: refused while busy, a lock or
        # counter change that may come from someone else, another page...
        # The attempt may still count, so it stays unsettled.
        raise HuaweiOntLoginOutcomeUnknownError(
            "The ONT refused the login without counting exactly this failed attempt "
            "(another administrator may be logged in)"
        )

    async def _prove_session(self, entry: ModelEntry) -> None:
        """Require the protected device page to be served with the new session."""
        try:
            page = await self.get_page(entry.layout.device_path)
        except HuaweiOntError as err:
            raise HuaweiOntLoginOutcomeUnknownError(
                "The ONT set a session cookie but did not serve the device page with it"
            ) from err
        if not has_device_record(page, entry.layout):
            raise HuaweiOntLoginOutcomeUnknownError(
                "The ONT set a session cookie but did not serve the device page with it"
            )
        self._device_page = page

    async def logout(self) -> LogoutOutcome | None:
        """End the owned web session, if any; return what the logout achieved.

        The logout is the web interface's own: a token from the entry's
        session token path, posted to its logout path with this client's own
        session cookie (so it cannot end anybody else's session). The token
        must have exactly the verified format, otherwise nothing is posted.
        It is confirmed only when this session had been served the protected
        device page and the original SID then gets the same logged-out answer,
        byte for byte, as the unauthenticated probe before login. A change to
        the session cookie through the final probe prevents confirmation. Errors
        are logged and reported as :attr:`LogoutOutcome.FAILED`.
        """
        owned, entry = self._owned, self._entry
        if owned is None or entry is None:
            return None
        spec = entry.login
        proven = self._device_page is not None
        baseline = self._baseline
        action_pending = self._action_pending
        outcome = LogoutOutcome.FAILED
        shape: str | None = None
        try:
            answer = await self._request("POST", spec.session_token_path, cookie=owned)
            token = parse_token(
                answer.status, answer.content_type, answer.body, spec.session_token
            )
            if token is None:
                shape = (
                    "logged_out_page"
                    if is_logged_out_page(
                        answer.status, answer.content_type, answer.body, spec.logged_out
                    )
                    else token_shape(answer.status, answer.content_type, answer.body)
                )
                outcome = LogoutOutcome.TOKEN_UNRECOGNIZED
            else:
                shape = "verified"
                await self._request(
                    "POST",
                    spec.logout_path,
                    data={spec.logout_field: token},
                    cookie=owned,
                )
                after = await self._request(
                    "GET", entry.layout.device_path, cookie=owned
                )
                ended = (
                    baseline is not None
                    and after.body == baseline
                    and is_logged_out_page(
                        after.status, after.content_type, after.body, spec.logged_out
                    )
                )
                outcome = (
                    LogoutOutcome.CONFIRMED
                    if proven
                    and ended
                    and self._owned is owned
                    and not self._ambiguous_session
                    else LogoutOutcome.UNCONFIRMED
                )
            _LOGGER.debug("Logout: %s", outcome)
        except HuaweiOntError as err:
            _LOGGER.debug("Logout failed: %s", err)
        finally:
            # A logout that outlived its caller (cancelled) must not end the
            # record of a newer session.
            if self._owned is owned:
                self._owned = None
                self._device_page = None
                self._baseline = None
                self._last_logout = outcome
                self._last_logout_token_shape = shape
        if outcome is LogoutOutcome.CONFIRMED and not action_pending:
            await self._settled()
        return outcome

    async def _end_session(self) -> None:
        """Log out, even if the caller is cancelled meanwhile (bounded).

        Only a confirmed logout settles the guard's record; otherwise the
        session may still be open on the ONT and the record stays.
        """
        if self._owned is None:
            return
        task = asyncio.create_task(self.logout())
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            # Keep the lock until the logout is sent, but not forever: a
            # token request, the logout and the check.
            await asyncio.wait(
                {task}, timeout=3 * (self._timeout_seconds + self._request_interval)
            )
            raise

    @asynccontextmanager
    async def logged_in_session(self) -> AsyncIterator[ModelEntry]:
        """Log in for the duration of the ``async with`` block, then log out.

        Yields the registry entry the login resolved. Concurrent blocks on
        the same client are serialized: the ONT allows a single session.
        (Callers with several clients for one ONT must serialize them
        themselves.)
        """
        async with self._lock, self._logged_in() as entry:
            yield entry

    @asynccontextmanager
    async def _logged_in(
        self, *, verification: bool = False
    ) -> AsyncIterator[ModelEntry]:
        """Log in, yield the entry, log out (the caller holds the lock)."""
        self._last_logout = None
        self._last_logout_token_shape = None
        try:
            await self._login(verification=verification)
            entry = self._entry
            if entry is None:  # pragma: no cover - login() sets it
                raise HuaweiOntSessionLostError("Not logged in to the ONT")
            yield entry
        finally:
            await self._end_session()

    # -- Pages ---------------------------------------------------------------

    async def get_page(self, path: str) -> str:
        """Return a page of the logged-in web interface.

        Raises :class:`HuaweiOntSessionLostError` if the ONT answers with its
        login page or a redirect, which means the session ended (timeout, or
        another login replaced it), and :class:`HuaweiOntUnsupportedError`
        for a page that does not exist or that the account may not read. The
        session stays owned either way, so the logout is still sent.
        """
        if self._owned is None:
            raise HuaweiOntSessionLostError("Not logged in to the ONT")
        response = await self._request("GET", path, cookie=self._owned)
        if response.status == 404:
            raise HuaweiOntUnsupportedError("The ONT has no such page")
        if response.status in (401, 403):
            raise HuaweiOntUnsupportedError("The account may not read this page")
        text = response.text
        if response.status in _REDIRECT_STATUSES or is_login_page(text):
            raise HuaweiOntSessionLostError("The ONT ended the web session")
        if response.status >= 400:
            raise HuaweiOntConnectionError(
                f"The ONT answered a page with HTTP {response.status}"
            )
        return text

    async def _optional_page(
        self, path: str, pages: dict[str, str | None]
    ) -> str | None:
        """Return a further page of this reading (each read once), ``None`` if refused.

        A page the ONT does not have (or that the account may not read) only
        leaves its values unknown; a lost session still ends the reading.
        """
        if path not in pages:
            try:
                pages[path] = await self.get_page(path)
            except HuaweiOntUnsupportedError:
                pages[path] = None
        return pages[path]

    async def fetch_data(self) -> OntData:
        """Log in, read the entry's status and switch pages, and log out.

        The device page (read by the login) and the optical page are
        required; the line page and the switches' pages only add values.
        """
        async with self.logged_in_session() as entry:
            data, _ = await self._read(entry)
        return data

    async def _read(self, entry: ModelEntry) -> tuple[OntData, float | None]:
        """Read the entry's pages in the open session.

        Returns the reading and the loop time at which the line page was
        requested (``None``: no line page).
        """
        layout = entry.layout
        page = self._device_page or ""
        device: DeviceInfo = parse_device_page(page, layout)
        pon_state = parse_pon_state(page, layout)
        unexpected: set[str] = set()
        system = SystemInfo()
        if layout.system is not None:
            system, odd = parse_system(page, layout.system)
            unexpected |= odd
        optical: OpticalInfo = parse_optical_page(
            await self.get_page(layout.optical_path), layout
        )
        pages: dict[str, str | None] = {}
        line: LineInfo | None = None
        link_since: datetime | None = None
        requested_at: float | None = None
        if layout.line is not None:
            requested_at = asyncio.get_running_loop().time()
            text = await self._optional_page(layout.line.path, pages)
            received = datetime.now(UTC)
            if text is not None:
                line, odd = parse_line_page(text, layout.line)
                unexpected |= odd
                if (
                    line.pon_state is not None
                    and pon_state is not None
                    and line.pon_state is not pon_state
                ):
                    unexpected.add("pon_state")
                    pon_state = None
                if line.link_time is not None and pon_state is PonState.OPERATION:
                    link_since = (received - timedelta(seconds=line.link_time)).replace(
                        microsecond=0
                    )
        lan_port: LanPortInfo | None = None
        if layout.lan is not None:
            text = await self._optional_page(layout.lan.path, pages)
            if text is not None:
                lan_port, odd = parse_lan_port(text, layout.lan)
                unexpected |= odd
        settings: dict[str, bool | None] = {}
        for action in entry.switches:
            text = await self._optional_page(action.page_path, pages)
            settings[action.key] = None if text is None else parse_setting(text, action)
            if text is not None and settings[action.key] is None:
                unexpected.add(action.key)
        data = OntData(
            device=device,
            optical=optical,
            pon_state=pon_state,
            acquired_at=datetime.now(UTC),
            system=system,
            line=line,
            lan_port=lan_port,
            pon_link_since=link_since,
            settings=MappingProxyType(settings),
            unexpected=frozenset(unexpected),
        )
        return data, requested_at

    # -- Write actions --------------------------------------------------------

    async def perform(
        self,
        key: str,
        value: bool | None = None,
        *,
        expected_serial: str,
    ) -> ActionResult:
        """Run the declared write action ``key`` as one owner action.

        One login (after every check a reading makes), the action's page,
        at most one POST of exactly the web interface's form, a read-back of
        the new state, and the logout. ``value`` is the requested state of a
        ``switch`` (``None`` for a ``button``). ``expected_serial`` is the
        serial number of the ONT the caller means (recorded when it was set
        up, not read just now): nothing is posted unless the logged-in ONT
        reports exactly it (:class:`HuaweiOntWrongDeviceError`); without one,
        nothing is sent at all.

        A switch whose page already shows ``value`` posts nothing. Unless the
        outcome is :attr:`ActionOutcome.CONFIRMED`,
        :attr:`ActionOutcome.ALREADY_SET` or :attr:`ActionOutcome.NOT_APPLIED`,
        the login guard's record stays even after a confirmed logout. A
        restart dropped unanswered is :attr:`ActionOutcome.RESTARTING`: no
        logout is sent, the record stays, and :meth:`verify_restart` decides.
        Raises :class:`HuaweiOntActionUnavailableError` for an action the
        entry does not declare, a value that does not fit it, a missing
        serial number, or a page that does not show the state (or token) in
        the verified form (nothing posted).
        """
        if not isinstance(expected_serial, str) or not expected_serial:
            raise HuaweiOntActionUnavailableError(
                "A write needs the expected serial number; nothing was sent"
            )
        expected = entry_for(self._expected_model, self._entries())
        candidates = [expected] if expected is not None else self._entries()
        specs = [spec for entry in candidates if (spec := entry.action(key))]
        if not specs:
            raise HuaweiOntActionUnavailableError(
                "No verified entry declares such an action; nothing was sent"
            )
        for spec in specs:
            _check_value(spec, value)
        async with self.logged_in_session() as entry:
            action = entry.action(key)
            if action is None:
                raise HuaweiOntActionUnavailableError(
                    "The ONT's verified entry declares no such action; nothing "
                    "was posted"
                )
            _check_value(action, value)
            self._check_identity(entry, expected_serial)
            if action.ends_session:
                return await self._restart(entry, action, expected_serial)
            return await self._switch(entry, action, bool(value))

    def _check_identity(self, entry: ModelEntry, expected_serial: str) -> None:
        serial = parse_device_page(self._device_page or "", entry.layout).serial_number
        if serial is None:
            raise HuaweiOntWrongDeviceError(reported=False)
        if serial != expected_serial:
            raise HuaweiOntWrongDeviceError

    async def _switch(
        self, entry: ModelEntry, action: ActionSpec, value: bool
    ) -> ActionResult:
        current = parse_setting(await self.get_page(action.page_path), action)
        if current is None:
            raise HuaweiOntActionUnavailableError(
                "The ONT's page does not show the setting in the verified form; "
                "nothing was posted"
            )
        if current is value:
            return ActionResult(
                key=action.key, outcome=ActionOutcome.ALREADY_SET, state=current
            )
        token: str | None = None
        if action.token_source is TokenSource.SESSION_TOKEN:
            answer = await self._exchange(
                "POST",
                entry.login.session_token_path,
                cookie=self._owned,
                referer=action.page_path,
            )
            token = parse_token(
                answer.status,
                answer.content_type,
                answer.body,
                entry.login.session_token,
            )
            if token is None:
                raise HuaweiOntActionUnavailableError(
                    "The ONT did not hand out a token in the verified format; "
                    "nothing was posted"
                )
        await self._prepare_write(action)
        await self._send_write(action, action.form(value, token))
        try:
            after = parse_setting(await self.get_page(action.page_path), action)
        except HuaweiOntError as err:
            _LOGGER.debug("Read-back failed: %s", err)
            after = None
        if after is None:
            return ActionResult(key=action.key, outcome=ActionOutcome.UNCONFIRMED)
        self._action_pending = False
        outcome = (
            ActionOutcome.CONFIRMED if after is value else ActionOutcome.NOT_APPLIED
        )
        return ActionResult(key=action.key, outcome=outcome, state=after)

    async def _prepare_write(self, action: ActionSpec) -> None:
        """Let the guard record the write, then wait for the request's turn.

        A cancellation here leaves nothing posted (and nothing pending).
        """
        if self._guard is not None:
            await self._guard.before_write(action)
        await self._pace()

    async def _send_write(self, action: ActionSpec, form: Mapping[str, str]) -> bool:
        """Post the action's form; return whether the ONT answered at all.

        Called right after :meth:`_prepare_write` (no wait in between). Any
        answer counts, also one whose body or headers could not be read.
        From here on the attempt stays unsettled unless the effect is
        established. A request that could not be sent at all raises.
        """
        self._action_pending = True
        try:
            await self._exchange(
                "POST",
                action.form_path,
                data=form,
                cookie=self._owned,
                referer=action.page_path,
            )
        except (HuaweiOntUnreachableError, HuaweiOntCertificateError):
            self._action_pending = False
            raise
        except HuaweiOntAnswerLostError as err:
            _LOGGER.debug("The action's answer was lost: %s", err)
            return err.answered
        return True

    async def _restart(
        self, entry: ModelEntry, action: ActionSpec, serial: str
    ) -> ActionResult:
        token = parse_page_token(await self.get_page(action.page_path), action)
        if token is None:
            raise HuaweiOntActionUnavailableError(
                "The ONT's page does not hold the restart token in the verified "
                "form; nothing was posted"
            )
        form = action.form(None, token)
        await self._prepare_write(action)
        # From here the form may leave: what its answer (or the lack of one)
        # means is recorded even if the caller is cancelled meanwhile.
        task = asyncio.ensure_future(
            self._dispatch_restart(entry, action, form, serial)
        )
        try:
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            await asyncio.wait(
                {task}, timeout=self._timeout_seconds + self._request_interval
            )
            if task.done() and not task.cancelled():
                task.exception()  # retrieved: the caller is gone
            raise

    async def _dispatch_restart(
        self,
        entry: ModelEntry,
        action: ActionSpec,
        form: Mapping[str, str],
        serial: str,
    ) -> ActionResult:
        owned = self._owned
        if owned is None:  # pragma: no cover - the session is checked before
            raise HuaweiOntSessionLostError("Not logged in to the ONT")
        sent_at = asyncio.get_running_loop().time()
        if await self._send_write(action, form):
            # The ONT answered (even partly) instead of restarting as
            # captured: its state is unknown and the attempt stays unsettled
            # (after the logout).
            return ActionResult(key=action.key, outcome=ActionOutcome.UNCONFIRMED)
        # Sent and dropped unanswered (connection closed or reset, or no
        # answer in time), as when the ONT restarts. That is no proof: the
        # session stays this client's, unsettled and not logged out, until
        # verify_restart() establishes what happened.
        self._pending_restart = _PendingRestart(
            entry=entry,
            cookie=owned,
            baseline=self._baseline,
            device_page=self._device_page,
            serial=serial,
            sent_at=sent_at,
            quiet_until=sent_at + self._restart_quiet,
            deadline=sent_at + self._restart_timeout,
        )
        self._owned = None
        self._device_page = None
        self._baseline = None
        self._last_logout = LogoutOutcome.RESTARTED
        self._last_logout_token_shape = None
        return ActionResult(key=action.key, outcome=ActionOutcome.RESTARTING)

    async def verify_restart(self) -> RestartCheck:
        """Take one step towards establishing whether the restart happened.

        Sends nothing before ``restart_quiet`` seconds after the restart
        (:attr:`RestartOutcome.WAITING`). Then each call asks the ONT for the
        device page with the restart's own session, and nothing else:

        * no connection or no answer: the ONT is down (remembered), WAITING;
        * the device page: the session is still open, so the ONT did not
          restart; that session is logged out, :attr:`RestartOutcome.NOT_RESTARTED`;
        * exactly the logged-out page recorded before the restart's login:
          the session ended. Then one verification login (covered by the
          restart's record, so the guard is not asked again) checks the
          serial number and reads the ONT: the PON link came up after the
          restart was sent, or, if the link time is not known, the ONT was
          seen down: :attr:`RestartOutcome.CONFIRMED`, and the clean logout
          of that login settles the record. A link up since before the
          restart is NOT_RESTARTED, anything else UNVERIFIED;
        * anything else: WAITING.

        After ``restart_timeout`` seconds the verification ends as
        UNVERIFIED without sending anything. Every outcome but WAITING is
        final: the client then logs in again as usual, and the guard's
        record stays unless the restart was confirmed. Errors of the
        verification login are raised (also final). Raises
        :class:`HuaweiOntActionUnavailableError` when no restart awaits
        verification.
        """
        async with self._lock:
            pending = self._pending_restart
            if pending is None:
                raise HuaweiOntActionUnavailableError(
                    "No restart awaits verification; nothing was sent"
                )
            now = asyncio.get_running_loop().time()
            if now >= pending.deadline:
                self._pending_restart = None
                return RestartCheck(
                    outcome=RestartOutcome.UNVERIFIED,
                    seen_unreachable=pending.seen_unreachable,
                )
            if now < pending.quiet_until:
                return RestartCheck(outcome=RestartOutcome.WAITING)
            ended = await self._probe_restart(pending)
            if ended is None:
                return RestartCheck(
                    outcome=RestartOutcome.WAITING,
                    seen_unreachable=pending.seen_unreachable,
                )
            self._pending_restart = None
            if not ended:
                await self._end_restart_session(pending)
                return RestartCheck(
                    outcome=RestartOutcome.NOT_RESTARTED,
                    seen_unreachable=pending.seen_unreachable,
                )
            async with self._logged_in(verification=True) as entry:
                self._check_identity(entry, pending.serial)
                data, requested_at = await self._read(entry)
                reregistered = _came_up_after(data, requested_at, pending.sent_at)
                if reregistered is None:
                    outcome = (
                        RestartOutcome.CONFIRMED
                        if pending.seen_unreachable
                        else RestartOutcome.UNVERIFIED
                    )
                elif reregistered:
                    outcome = RestartOutcome.CONFIRMED
                else:
                    outcome = RestartOutcome.NOT_RESTARTED
                # Only a confirmed restart lets this login's clean logout
                # settle the record.
                self._action_pending = outcome is not RestartOutcome.CONFIRMED
        return RestartCheck(
            outcome=outcome,
            seen_unreachable=pending.seen_unreachable,
            session_ended=True,
            pon_reregistered=reregistered,
            data=data,
        )

    async def _probe_restart(self, pending: _PendingRestart) -> bool | None:
        """Return whether the restart's session ended (``None``: not known yet)."""
        layout, spec = pending.entry.layout, pending.entry.login
        try:
            answer = await self._exchange(
                "GET", layout.device_path, cookie=pending.cookie
            )
        except HuaweiOntUnreachableError:
            pending.seen_unreachable = True
            return None
        except HuaweiOntAnswerLostError as err:
            if not err.answered:
                pending.seen_unreachable = True
            return None
        except HuaweiOntError as err:
            _LOGGER.debug("Restart check failed: %s", err)
            return None
        if (
            pending.baseline is not None
            and answer.body == pending.baseline
            and is_logged_out_page(
                answer.status, answer.content_type, answer.body, spec.logged_out
            )
        ):
            return True
        if answer.status == 200 and has_device_record(answer.text, layout):
            return False
        return None

    async def _end_restart_session(self, pending: _PendingRestart) -> None:
        """Log out the restart's session, which is still open (not settled)."""
        self._entry = pending.entry
        self._owned = pending.cookie
        self._device_page = pending.device_page
        self._baseline = pending.baseline
        self._action_pending = True
        self._last_logout = None
        self._last_logout_token_shape = None
        await self._end_session()

    async def fetch_pages(self, paths: Iterable[str]) -> dict[str, str | None]:
        """Log in, return the raw text of ``paths`` (``None`` if unreadable), log out.

        Every path is validated (see :func:`validate_page_path`) before the
        login, so an invalid one costs no login.
        """
        wanted = [validate_page_path(path) for path in paths]
        pages: dict[str, str | None] = {}
        async with self.logged_in_session():
            for path in wanted:
                try:
                    pages[path] = await self.get_page(path)
                except HuaweiOntUnsupportedError:
                    pages[path] = None
        return pages


def _check_value(action: ActionSpec, value: bool | None) -> None:
    """Refuse a value that does not fit the action (a switch needs one)."""
    if (action.platform == "switch") != (value is not None):
        raise HuaweiOntActionUnavailableError(
            "The value does not fit the action; nothing was sent"
        )


def _came_up_after(
    data: OntData, requested_at: float | None, sent_at: float
) -> bool | None:
    """Return whether the PON link came up after ``sent_at`` (``None``: unknown).

    ``LinkTime`` counts whole seconds up to a moment after the line page was
    requested, so the link came up later than ``requested_at - LinkTime - 1``:
    no tolerance towards an earlier registration.
    """
    line = data.line
    if (
        requested_at is None
        or line is None
        or line.link_time is None
        or data.pon_state is not PonState.OPERATION
    ):
        return None
    return requested_at - line.link_time - 1 >= sent_at


def _proves_rejection(before: LoginPageInfo, after: LoginPageInfo) -> bool:
    """Return whether the login page proves that exactly this attempt failed.

    The same verified entry (product, handler, variant) and threshold before
    and after, the second counter, ``FailStat`` and countdown unchanged, and the failure
    counter up by exactly one.
    """
    return (
        before.entry is not None
        and after.model == before.model
        and after.product_name == before.product_name
        and before.lock_state_known
        and after.lock_state_known
        and after.max_attempts == before.max_attempts
        and after.mode_check_failures == before.mode_check_failures
        and after.fail_stat == before.fail_stat
        and after.lock_remaining == before.lock_remaining
        and before.failed_attempts is not None
        and after.failed_attempts == before.failed_attempts + 1
    )
