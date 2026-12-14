"""Exceptions raised by the Huawei ONT client.

Messages are fixed, human readable strings. They never contain credentials,
tokens, cookies, serial numbers, addresses or page content, so they are safe
to log and to show in user interfaces.
"""

from __future__ import annotations

__all__ = [
    "HuaweiOntAccountLockedError",
    "HuaweiOntActionUnavailableError",
    "HuaweiOntAnswerLostError",
    "HuaweiOntAuthenticationError",
    "HuaweiOntCertificateError",
    "HuaweiOntConnectionError",
    "HuaweiOntCredentialFormatError",
    "HuaweiOntEarlierFailuresError",
    "HuaweiOntError",
    "HuaweiOntIdentityMismatchError",
    "HuaweiOntLastAttemptError",
    "HuaweiOntLockPolicyError",
    "HuaweiOntLoginBlockedError",
    "HuaweiOntLoginOutcomeUnknownError",
    "HuaweiOntLoginPageChangedError",
    "HuaweiOntParseError",
    "HuaweiOntRestartPendingError",
    "HuaweiOntSessionLostError",
    "HuaweiOntSessionNotOwnedError",
    "HuaweiOntUnreachableError",
    "HuaweiOntUnsupportedError",
    "HuaweiOntUnverifiedLoginError",
    "HuaweiOntWrongDeviceError",
]


class HuaweiOntError(Exception):
    """Base class for every error raised by this library."""


class HuaweiOntConnectionError(HuaweiOntError):
    """The ONT could not be reached or answered with an HTTP error."""


class HuaweiOntCertificateError(HuaweiOntConnectionError):
    """The HTTPS certificate did not match the pinned fingerprint or failed checks.

    Raised before any HTTP request is sent on the connection.
    """


class HuaweiOntUnreachableError(HuaweiOntConnectionError):
    """No connection to the ONT could be opened: the request was not sent."""


class HuaweiOntAnswerLostError(HuaweiOntConnectionError):
    """The request may have reached the ONT, but no usable answer came back.

    The connection was dropped or reset, the answer timed out or could not
    be read. Whatever the request asked for may have happened. ``answered``
    tells whether the ONT did start to answer (a status line or headers,
    possibly malformed, arrived) before the answer was lost.
    """

    def __init__(self, message: str, *, answered: bool = False) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.answered = answered


class HuaweiOntAuthenticationError(HuaweiOntError):
    """The ONT rejected the username or password, with evidence.

    Raised only when the ONT's failed-login counter went up by exactly one
    after this client's attempt. Retrying with the same credentials only
    brings the account closer to the lockout, so callers must not retry
    automatically. ``locked`` and ``retry_after`` tell whether this failure
    locked the account, and for how long (seconds), if the ONT says so.
    """

    def __init__(
        self,
        message: str = "The ONT rejected the username or password",
        *,
        attempts_remaining: int | None = None,
        locked: bool = False,
        retry_after: int | None = None,
    ) -> None:
        """Initialize the error with what the ONT reported after the attempt."""
        super().__init__(message)
        self.attempts_remaining = attempts_remaining
        self.locked = locked
        self.retry_after = retry_after


class HuaweiOntAccountLockedError(HuaweiOntError):
    """The ONT reports that logins are blocked (lockout after failed logins)."""

    def __init__(
        self,
        message: str = "The ONT temporarily locked the account after failed logins",
        *,
        retry_after: int | None = None,
    ) -> None:
        """Initialize the error with the remaining lock time in seconds, if known."""
        super().__init__(message)
        self.retry_after = retry_after


class HuaweiOntLastAttemptError(HuaweiOntError):
    """One more failed login would lock the account; nothing was sent.

    The client needs ``failed attempts + 1 < threshold`` on the login page it
    just read (for both of the page's failure counters); a failure by another
    client in between is not seen. Check the counters without credentials
    (``inspect``) and wait until the ONT resets them; do not log in to test.
    """

    def __init__(
        self,
        message: str = (
            "The ONT would lock the account at the next failed login, so nothing "
            "was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntLoginBlockedError(HuaweiOntError):
    """The caller's login guard refused the submission; nothing was sent.

    Login guards (see :class:`~huawei_ont.client.LoginGuard`) raise this, or a
    subclass, to stop a login before the credentials leave the client.
    """

    def __init__(
        self, message: str = "The login was blocked before any credentials were sent"
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntRestartPendingError(HuaweiOntLoginBlockedError):
    """A restart sent by this client awaits verification; nothing was sent.

    Until :meth:`~huawei_ont.client.HuaweiOntClient.verify_restart` reaches a
    final outcome, the client sends no login and no write: the restart's
    session may still be open on the ONT.
    """

    def __init__(
        self,
        message: str = (
            "A restart awaits verification (verify_restart); nothing was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntLoginOutcomeUnknownError(HuaweiOntError):
    """The credentials were sent, but the ONT's verdict could not be established.

    The ONT may have counted the attempt (as a success or as a failure) and
    may hold a session of this client. Do not send the credentials again
    before a person has checked the ONT: a lost answer to a wrong password,
    retried, can lock the account.
    """

    def __init__(
        self,
        message: str = (
            "The login was sent, but the ONT's answer was lost or not recognized"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntIdentityMismatchError(HuaweiOntError):
    """The login page shows another model or variant than the one enrolled.

    Raised before any credential is sent: the address may now reach another
    device, or the firmware changed.
    """

    def __init__(
        self,
        message: str = (
            "The ONT's login page shows a different model or login procedure than "
            "expected; nothing was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntWrongDeviceError(HuaweiOntError):
    """The logged-in ONT does not report the expected serial number.

    Raised before a write action posts anything. ``reported`` tells whether
    the ONT reported a serial number at all (another one) or none.
    """

    def __init__(
        self,
        message: str = (
            "The ONT does not report the expected serial number; nothing was posted"
        ),
        *,
        reported: bool = True,
    ) -> None:
        """Initialize the error."""
        super().__init__(message)
        self.reported = reported


class HuaweiOntSessionLostError(HuaweiOntError):
    """The web session ended while reading (timeout or replaced by another login)."""


class HuaweiOntParseError(HuaweiOntError):
    """A page did not contain the expected data."""


class HuaweiOntUnsupportedError(HuaweiOntError):
    """The ONT's web interface does not match any supported variant."""


class HuaweiOntActionUnavailableError(HuaweiOntUnsupportedError):
    """The action is not declared for this model, or its page cannot be used.

    Nothing was posted: the action is not in the registry entry, the value
    does not fit it, or its page did not show the current state (or token)
    in the verified form.
    """


class HuaweiOntLoginPageChangedError(HuaweiOntUnsupportedError):
    """The login page of a verified model does not match its registry entry.

    Nothing was sent. The submit handler's fingerprint differs, it is missing
    or redefined, or a page variable takes another path. A firmware update
    can do this; the new page must be verified before it gets credentials.
    """

    def __init__(
        self,
        message: str = (
            "The ONT's login page does not show the verified login procedure; "
            "nothing was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntUnverifiedLoginError(HuaweiOntUnsupportedError):
    """The login page shows a product without a verified registry entry.

    Raised before any credential is sent (see ``registry.py``).
    """

    def __init__(
        self,
        message: str = (
            "No login procedure has been verified on this model; nothing was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntSessionNotOwnedError(HuaweiOntUnsupportedError):
    """The ONT accepted the login but gave no session cookie.

    Without a cookie the session cannot be told apart from another one coming
    from the same address (for example a browser behind the same router), so
    the client does not use it and does not send a logout that could end
    somebody else's session. The session it may have opened on the ONT
    stays open until the ONT ends it.
    """

    def __init__(
        self,
        message: str = (
            "The ONT accepted the login without a session cookie; this session "
            "mode is not supported"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntCredentialFormatError(HuaweiOntUnsupportedError):
    """The credentials cannot be sent the way the login page would; nothing was sent.

    The verified login page refuses an empty user name or password itself, a
    browser cannot type more than an input's ``maxlength``, and how the
    page's helpers encode characters outside printable ASCII is not
    verified. ``issue`` says which (a :class:`~huawei_ont.models.CredentialIssue`).
    """

    def __init__(
        self,
        issue: str,
        message: str = (
            "The username or password cannot be sent the way the login page would "
            "(empty, too long, or not printable ASCII); nothing was sent"
        ),
    ) -> None:
        """Initialize the error with the fixed issue category."""
        super().__init__(message)
        self.issue = issue


class HuaweiOntEarlierFailuresError(HuaweiOntLastAttemptError):
    """The login page shows earlier failed logins; a first enrollment needs none.

    Raised before anything is sent, only for clients created with
    ``first_enrollment`` (the first, attended enrollment).
    """

    def __init__(
        self,
        message: str = (
            "The login page shows earlier failed logins; a first enrollment needs "
            "none, so nothing was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)


class HuaweiOntLockPolicyError(HuaweiOntError):
    """The login page's lockout threshold is not the captured first-run baseline.

    Raised before anything is sent, only for clients created with
    ``first_enrollment``: the first, attended enrollment needs exactly the
    threshold the capture showed (and both failure counters at zero).
    """

    def __init__(
        self,
        message: str = (
            "The login page's lockout threshold is not the one the verified capture "
            "showed; a first enrollment needs it, so nothing was sent"
        ),
    ) -> None:
        """Initialize the error."""
        super().__init__(message)
