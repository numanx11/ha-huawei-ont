"""Tests for the credential checks and the password encoding."""

from __future__ import annotations

import pytest

from custom_components.huawei_ont_monitor.huawei_ont import CredentialIssue
from custom_components.huawei_ont_monitor.huawei_ont.auth import (
    base64_password,
    credential_issue,
    is_printable_ascii,
)
from custom_components.huawei_ont_monitor.huawei_ont.registry import CredentialRules


def test_base64_password() -> None:
    """Independent vectors (printf %s '...' | base64)."""
    assert base64_password("s3cret-Pass") == "czNjcmV0LVBhc3M="
    assert base64_password(" a b ") == "IGEgYiA="


@pytest.mark.parametrize(
    ("username", "password", "issue"),
    [
        ("admin", "s3cret", None),
        (" admin ", " s3 cret ", None),  # spaces are kept as typed
        ("", "s3cret", CredentialIssue.USERNAME_EMPTY),
        ("admin", "", CredentialIssue.PASSWORD_EMPTY),
        ("", "", CredentialIssue.USERNAME_EMPTY),
        ("ad\tmin", "s3cret", CredentialIssue.USERNAME_CHARACTERS),
        ("admin\n", "s3cret", CredentialIssue.USERNAME_CHARACTERS),
        ("admín", "s3cret", CredentialIssue.USERNAME_CHARACTERS),
        ("admin", "pässword", CredentialIssue.PASSWORD_CHARACTERS),
        ("admin", "pass\x7f", CredentialIssue.PASSWORD_CHARACTERS),
        ("admin", "pass\x00", CredentialIssue.PASSWORD_CHARACTERS),
    ],
)
def test_credential_issue(
    username: str, password: str, issue: CredentialIssue | None
) -> None:
    """Empty or non-printable-ASCII credentials are refused before anything is sent."""
    assert credential_issue(username, password) == issue


def test_credential_lengths() -> None:
    """A browser cannot type more than an input's maxlength."""
    assert (
        credential_issue("a" * 32, "x", username_max_length=31)
        is CredentialIssue.USERNAME_TOO_LONG
    )
    assert (
        credential_issue("a", "x" * 128, password_max_length=127)
        is CredentialIssue.PASSWORD_TOO_LONG
    )
    assert (
        credential_issue(
            "a" * 31, "x" * 127, username_max_length=31, password_max_length=127
        )
        is None
    )


def test_rules_can_relax_requirements() -> None:
    """A future entry may declare other rules (the verified one requires both)."""
    rules = CredentialRules(password_required=False)
    assert credential_issue("admin", "", rules=rules) is None


def test_is_printable_ascii() -> None:
    assert is_printable_ascii(" ~!azAZ09")
    assert is_printable_ascii("")
    assert not is_printable_ascii("\x1f")
    assert not is_printable_ascii("é")
