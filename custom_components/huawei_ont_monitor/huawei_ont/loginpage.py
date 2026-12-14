"""Analysis of the (unauthenticated) login page, and its registry entry.

Before any credential is sent, the live login page must match one verified
registry entry (``registry.py``) exactly:

* the login form: one ``txt_Username`` and one ``txt_Password`` input, and
  the login button (the entry's submit control, the only element with its
  ``id``) whose ``onclick`` is exactly one call of the entry's submit handler
  (markup inside comments and scripts does not count);
* the handler defined exactly once, never redefined, with the verified
  fingerprint (its tokens, string literals byte for byte, in order); the
  helpers it calls from the page's external scripts not defined in the page;
* the product the page declares, and the page variables that select the
  verified path (``CfgMode``, ``DBAA1``, the login languages), each declared
  once, as a page-level statement, with exactly the verified literal and
  never written otherwise (also not through ``window['name']``);
* every assignment to the login language taking one of the verified sources.

The lock evidence is read the same strict way: each lock variable declared
once, as a page-level statement, with a complete literal non-negative
integer, never written, except the captured countdown
(``LockLeftTime = LockLeftTime - 1;`` inside a function).

Nothing here executes the page's code; ``inspect`` uses the same analysis
for any model, without credentials.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import re

from .jsparse import decode_js_string
from .jstokens import (
    Fingerprint,
    JsSyntaxError,
    JsToken,
    TokenKind,
    VariableFacts,
    handler_fingerprint,
    tokenize,
    variable_facts,
)
from .loginmarkup import LoginInput, LoginMarkup
from .models import LoginPageIssue, LoginProfile
from .registry import LockVariables, LoginSpec, ModelEntry, entries

__all__ = ["LoginPageInfo", "analyze_login_page", "input_max_length", "submit_bound"]

_DEFAULT_LOCK = LockVariables()
# The login form's inputs and the product variable: fixed for the one
# verified product (and read the same way on any page, without credentials).
_INPUTS = ("txt_Username", "txt_Password")
_PRODUCT = "ProductName"
_CFG_MODE = "CfgMode"


@dataclass(frozen=True, slots=True, kw_only=True)
class LoginPageInfo:
    """What the client learned from the login page (no credentials needed)."""

    entry: ModelEntry | None
    """The verified registry entry the page matches, if any (see :attr:`issue`)."""

    issue: LoginPageIssue | None = None
    """Why the page matches no entry."""

    product_name: str | None = None
    """The model (``var ProductName``), if declared once as a stable literal."""

    cfg_mode: str | None = None
    """The firmware's customization (``var CfgMode``), if a stable literal.
    It may name the ISP: do not publish it."""

    handler: Fingerprint | None = None
    """Facts about the entry's (or the default) submit handler on the page."""

    lock_state_known: bool = False
    """Whether the lock variables are coherent evidence (see the module)."""

    failed_attempts: int | None = None
    """Consecutive failed logins (``LoginTimes``)."""

    mode_check_failures: int | None = None
    """The page's second failure counter (``ModeCheckTimes``)."""

    max_attempts: int | None = None
    """Failed logins that lock the account (``errloginlockNum``)."""

    fail_stat: int | None = None
    """``FailStat`` (``1``: logins disabled)."""

    lock_remaining: int | None = None
    """Seconds until the account unlocks (``LockLeftTime``), if locked."""

    locked: bool = False
    """Whether the page's own code would disable the login button."""

    username_max_length: int | None = None
    """``maxlength`` of the user name input, if the page sets one."""

    password_max_length: int | None = None
    """``maxlength`` of the password input, if the page sets one."""

    @property
    def model(self) -> str | None:
        """Return the key of the matched registry entry."""
        return self.entry.key if self.entry else None

    @property
    def profile(self) -> LoginProfile | None:
        """Return the login procedure of the matched entry."""
        return self.entry.login.profile if self.entry else None

    @property
    def verified(self) -> bool:
        """Return whether the page matches a verified registry entry."""
        return self.entry is not None

    @property
    def safety_margin(self) -> bool:
        """Return whether a failed attempt now would still not lock the account.

        Both failure counters plus this attempt must stay below the
        threshold (at least one), with coherent evidence and no lock.
        """
        return (
            self.lock_state_known
            and not self.locked
            and self.max_attempts is not None
            and self.max_attempts >= 1
            and self.failed_attempts is not None
            and self.failed_attempts + 1 < self.max_attempts
            and self.mode_check_failures is not None
            and self.mode_check_failures + 1 < self.max_attempts
        )


def _decoded(token: JsToken | None) -> str | None:
    """Return the value of a string literal token (``None`` for anything else)."""
    if token is None or token.kind is not TokenKind.STRING:
        return None
    return decode_js_string(token.text[1:-1])


def _stable_string(facts: VariableFacts | None) -> str | None:
    """Return the page-level string literal of a variable that is never written."""
    if facts is None or not facts.stable or not facts.page_level:
        return None
    return _decoded(facts.literal())


def _count(facts: VariableFacts | None) -> int | None:
    """Return a page-level declared non-negative integer literal (string or number)."""
    if facts is None or not facts.page_level:
        return None
    token = facts.literal()
    if token is None:
        return None
    text = _decoded(token) if token.kind is TokenKind.STRING else token.text
    if text is None or not (text.isascii() and text.isdigit()) or len(text) > 6:
        return None
    return int(text)


def _countdown_ok(facts: VariableFacts, lock: LockVariables) -> bool:
    """Accept only the captured countdown as a write of ``LockLeftTime``."""
    name = lock.countdown
    captured = (name, "=", name, "-", "1", ";")
    return len(facts.writes) == lock.countdown_writes and all(
        write.kind == "assign"
        and not write.member
        and write.in_function
        and write.statement == captured
        for write in facts.writes
    )


@dataclass(frozen=True, slots=True)
class _Lock:
    known: bool
    failed: int | None
    mode_check: int | None
    threshold: int | None
    fail_stat: int | None
    remaining: int | None


def _lock(page: LoginMarkup, lock: LockVariables) -> _Lock:
    names = (
        lock.failed,
        lock.mode_check,
        lock.threshold,
        lock.fail_stat,
        lock.countdown,
    )
    facts = variable_facts(page, names)
    values = {name: _count(facts[name]) for name in names}
    coherent = all(
        facts[name].scripts_unreadable == 0
        and len(facts[name].declarations) == 1
        and values[name] is not None
        for name in names
    )
    coherent = (
        coherent
        and all(not facts[name].writes for name in names[:4])
        and _countdown_ok(facts[lock.countdown], lock)
        and values[lock.fail_stat] in (0, 1)
    )
    return _Lock(
        coherent,
        values[lock.failed],
        values[lock.mode_check],
        values[lock.threshold],
        values[lock.fail_stat],
        values[lock.countdown],
    )


def _max_length(control: LoginInput | None) -> int | None:
    value = control.attrs.get("maxlength", "") if control else ""
    return int(value) if re.fullmatch(r"[0-9]{1,4}", value) else None


def input_max_length(page: str, element_id: str) -> int | None:
    """Return the maxlength of the named login input."""
    return _max_length(LoginMarkup(page).control(element_id))


def submit_bound(page: str | LoginMarkup, spec: LoginSpec) -> bool:
    """Require the captured button and its single call with this.id."""
    markup = LoginMarkup(page) if isinstance(page, str) else page
    button = markup.control(spec.submit_control, "button")
    if button is None or any(
        field is None or field.form != button.form
        for field in (markup.control(name) for name in _INPUTS)
    ):
        return False
    try:
        call = [token.text for token in tokenize(button.attrs.get("onclick", ""))]
    except JsSyntaxError:
        return False
    expected = [spec.handler, "(", "this", ".", "id", ")"]
    return call in (expected, [*expected, ";"])


def _procedure_matches(
    page: LoginMarkup, spec: LoginSpec, fingerprint: Fingerprint
) -> bool:
    if not submit_bound(page, spec):
        return False
    if (
        fingerprint.definitions != 1
        or fingerprint.redefinitions != 0
        or fingerprint.scripts_unreadable != 0
        or fingerprint.tokens != spec.handler_tokens
        or fingerprint.sha256 != spec.handler_sha256
    ):
        return False
    helpers = variable_facts(page, spec.external_helpers)
    return all(
        not facts.declarations and not facts.writes for facts in helpers.values()
    )


def _language_matches(facts: VariableFacts, spec: LoginSpec) -> bool:
    """Every assignment to the language takes one of the verified sources."""
    name = spec.language_variable
    if facts.scripts_unreadable or not facts.page_level:
        return False
    declaration = facts.declarations[0]
    initializer = declaration.initializer
    if not (
        declaration.complete
        and len(initializer) == 1
        and initializer[0].kind is TokenKind.NAME
        and initializer[0].text in spec.language_sources
    ):
        return False
    return all(
        write.kind == "assign"
        and not write.member
        and len(write.statement) == 4
        and write.statement[:2] == (name, "=")
        and write.statement[2] in spec.language_sources
        and write.statement[3] == ";"
        for write in facts.writes
    )


def _variables_match(page: LoginMarkup, spec: LoginSpec) -> bool:
    names = (*spec.required_literals, spec.language_variable)
    facts = variable_facts(page, names)
    return all(
        _stable_string(facts[name]) == value
        for name, value in spec.required_literals.items()
    ) and _language_matches(facts[spec.language_variable], spec)


def _resolve(
    page: LoginMarkup, product: str | None, registry: Sequence[ModelEntry]
) -> tuple[ModelEntry | None, LoginPageIssue | None, Fingerprint | None]:
    candidates = [entry for entry in registry if entry.product == product]
    if not candidates:
        return None, LoginPageIssue.UNKNOWN_MODEL, None
    issue = LoginPageIssue.PROCEDURE_CHANGED
    fingerprint: Fingerprint | None = None
    for entry in candidates:
        spec = entry.login
        fingerprint = handler_fingerprint(page, spec.handler)
        if not _procedure_matches(page, spec, fingerprint):
            continue
        if not _variables_match(page, spec):
            issue = LoginPageIssue.PAGE_VARIABLES
            continue
        return entry, None, fingerprint
    return None, issue, fingerprint


def analyze_login_page(
    page: str, registry: Sequence[ModelEntry] | None = None
) -> LoginPageInfo:
    """Analyze the login page and resolve its verified registry entry, if any.

    The lock state follows the conditions under which the page's own code
    disables the login button (``FailStat`` 1, ``ModeCheckTimes`` at the
    threshold, a running countdown).
    """
    registry = entries() if registry is None else registry
    markup = LoginMarkup(page)
    facts: Mapping[str, VariableFacts] = variable_facts(markup, (_PRODUCT, _CFG_MODE))
    product = _stable_string(facts[_PRODUCT])
    entry: ModelEntry | None
    issue: LoginPageIssue | None
    fingerprint: Fingerprint | None
    username = markup.control(_INPUTS[0], "text")
    password = markup.control(_INPUTS[1], "password")
    if (
        username is None
        or password is None
        or "readonly" in username.attrs
        or "readonly" in password.attrs
    ):
        entry, issue, fingerprint = None, LoginPageIssue.NOT_A_LOGIN_FORM, None
    else:
        entry, issue, fingerprint = _resolve(markup, product, registry)
    spec = entry.login if entry else None
    lock = _lock(markup, spec.lock if spec else _DEFAULT_LOCK)
    if fingerprint is None and issue is not LoginPageIssue.NOT_A_LOGIN_FORM:
        fingerprint = handler_fingerprint(markup, "LoginSubmit")
    locked = (
        lock.fail_stat == 1
        or (bool(lock.threshold) and (lock.mode_check or 0) >= (lock.threshold or 0))
        or bool(lock.remaining)
    )
    return LoginPageInfo(
        entry=entry,
        issue=issue,
        product_name=product,
        cfg_mode=_stable_string(facts[_CFG_MODE]),
        handler=fingerprint,
        lock_state_known=lock.known,
        failed_attempts=lock.failed,
        mode_check_failures=lock.mode_check,
        max_attempts=lock.threshold,
        fail_stat=lock.fail_stat,
        lock_remaining=lock.remaining or None,
        locked=locked,
        username_max_length=_max_length(username),
        password_max_length=_max_length(password),
    )
