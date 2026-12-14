"""Credentials: what the login page accepts, and the password encoding it posts."""

from __future__ import annotations

import base64

from .models import CredentialIssue
from .registry import CredentialRules

__all__ = ["base64_password", "credential_issue", "is_printable_ascii"]

_DEFAULT_RULES = CredentialRules()


def is_printable_ascii(text: str) -> bool:
    """Return whether every character is between U+0020 and U+007E (spaces included)."""
    return all(" " <= char <= "~" for char in text)


def credential_issue(
    username: str,
    password: str,
    *,
    rules: CredentialRules = _DEFAULT_RULES,
    username_max_length: int | None = None,
    password_max_length: int | None = None,
) -> CredentialIssue | None:
    """Return why the credentials cannot be sent as the login page would, if so.

    The verified page refuses an empty user name and an empty password before
    it sends anything; a browser cannot enter more than an input's
    ``maxlength``. Only printable ASCII is accepted (spaces are kept exactly
    as typed): how the page's helpers encode anything else is not verified.
    """
    if rules.username_required and not username:
        return CredentialIssue.USERNAME_EMPTY
    if rules.password_required and not password:
        return CredentialIssue.PASSWORD_EMPTY
    if rules.printable_ascii and not is_printable_ascii(username):
        return CredentialIssue.USERNAME_CHARACTERS
    if rules.printable_ascii and not is_printable_ascii(password):
        return CredentialIssue.PASSWORD_CHARACTERS
    if username_max_length is not None and len(username) > username_max_length:
        return CredentialIssue.USERNAME_TOO_LONG
    if password_max_length is not None and len(password) > password_max_length:
        return CredentialIssue.PASSWORD_TOO_LONG
    return None


def base64_password(password: str) -> str:
    """Return ``base64(password)`` as the login page posts it (printable ASCII)."""
    return base64.b64encode(password.encode("ascii")).decode("ascii")
