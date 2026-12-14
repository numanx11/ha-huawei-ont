"""Tests for the login page analysis and its registry resolution."""

from __future__ import annotations

import dataclasses

import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    LoginPageIssue,
    LoginProfile,
    analyze_login_page,
)
from custom_components.huawei_ont_monitor.huawei_ont.registry import HN8010TS_COMMON5
from tests.registry import TEST_ENTRY, TEST_REGISTRY

from .fake_ont import fixture, set_var

PAGE = fixture("hn8010ts_synthetic/login.html")


def test_synthetic_page_resolves_to_the_test_entry() -> None:
    info = analyze_login_page(PAGE)
    assert info.entry is TEST_ENTRY
    assert info.model == "hn8010ts_common5"
    assert info.profile is LoginProfile.FORM_BASE64
    assert info.verified
    assert info.issue is None
    assert info.product_name == "HN8010Ts"
    assert info.cfg_mode == "COMMON5"
    assert info.handler is not None
    assert info.handler.definitions == 1
    assert info.lock_state_known
    assert (info.failed_attempts, info.mode_check_failures, info.max_attempts) == (
        0,
        0,
        3,
    )
    assert info.fail_stat == 0
    assert info.lock_remaining is None
    assert not info.locked
    assert info.safety_margin
    assert info.username_max_length == 31
    assert info.password_max_length == 127


def test_shipped_entry_refuses_the_synthetic_handler() -> None:
    """The shipped fingerprint is the reference device's, not the test page's."""
    info = analyze_login_page(PAGE, (HN8010TS_COMMON5,))
    assert info.entry is None
    assert info.issue is LoginPageIssue.PROCEDURE_CHANGED
    assert HN8010TS_COMMON5.login.handler_sha256 != TEST_ENTRY.login.handler_sha256


@pytest.mark.parametrize(
    "binding", ["LoginSubmit(this.id);", "preview(this.id);", None]
)
def test_formless_login_uses_the_button_in_the_document(binding: str | None) -> None:
    """A button in alternate-mode script text cannot supply the live binding."""
    page = PAGE.replace('<form id="signin" action="#">', "").replace("</form>", "")
    page = page.replace('autocomplete="off"', 'autocomplete="off" AUTOCOMPLETE="off"')
    page = page.replace(
        "function LoginSubmit",
        '</script><script language="JavaScript" type="text/javascript">\n'
        "function LoginSubmit",
    )
    button = '<input id="loginbutton" type="button" onClick="LoginSubmit(this.id);">'
    alternate = (
        f"<script>if (CfgMode === 'DEMO') {{ document.write('{button}'); }}</script>"
    )
    live = button.replace("LoginSubmit(this.id);", binding) if binding else ""
    page = page.replace(
        '<input type="button" id="loginbutton" value="Sign in" onclick="LoginSubmit(this.id);" />',
        alternate + live,
    )
    info = analyze_login_page(page, TEST_REGISTRY)
    if binding == "LoginSubmit(this.id);":
        assert info.entry is TEST_ENTRY
    else:
        assert info.entry is None
        assert info.issue is LoginPageIssue.PROCEDURE_CHANGED


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        # The handler: a literal, a field, an added statement, a second definition.
        (("'PassWord'", "'Password'"), LoginPageIssue.PROCEDURE_CHANGED),
        (("'/login.cgi'", "'/login.cgi '"), LoginPageIssue.PROCEDURE_CHANGED),
        (
            (
                "request.submit();",
                "request.addParameter('Extra', 1); request.submit();",
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        (
            ("function looksPlain", "function LoginSubmit() {}\nfunction looksPlain"),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        (
            ("function looksPlain", "LoginSubmit = null;\nfunction looksPlain"),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # A helper the handler takes from util.js, defined in the page instead.
        (
            (
                "function looksPlain",
                "function base64encode(s) { return s; }\nfunction looksPlain",
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # No button calls the handler.
        (
            ('onclick="LoginSubmit(this.id);"', 'onclick="other();"'),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # The login button calls something else first, or more than the handler.
        (
            (
                'onclick="LoginSubmit(this.id);"',
                'onclick="other(); LoginSubmit(this.id);"',
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        (
            ('onclick="LoginSubmit(this.id);"', 'onclick="LoginSubmit(other());"'),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # The handler is bound to another element than the login button.
        (
            (
                (
                    '<input type="button" id="loginbutton" value="Sign in" '
                    'onclick="LoginSubmit(this.id);" />'
                ),
                (
                    '<input type="button" id="loginbutton" value="Sign in" />'
                    '<a id="other" onclick="LoginSubmit(this.id);">Sign in</a>'
                ),
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # The binding only appears in a comment or inside a script.
        (
            (
                (
                    '<input type="button" id="loginbutton" value="Sign in" '
                    'onclick="LoginSubmit(this.id);" />'
                ),
                (
                    '<!-- <input type="button" id="loginbutton" '
                    'onclick="LoginSubmit(this.id);" /> -->'
                ),
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        (
            (
                (
                    '<input type="button" id="loginbutton" value="Sign in" '
                    'onclick="LoginSubmit(this.id);" />'
                ),
                (
                    '<script>var s = \'<input type="button" id="loginbutton" '
                    'onclick="LoginSubmit()">\';</script>'
                    '<input type="button" id="signin" value="Sign in" />'
                ),
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # A second element with the login button's id.
        (
            ("</form>", '<div id="loginbutton"></div></form>'),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # The login button is not a button.
        (
            (
                '<input type="button" id="loginbutton"',
                '<input type="text" id="loginbutton"',
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
        # Path-selecting variables.
        (("'COMMON5'", "'PLDT'"), LoginPageIssue.PAGE_VARIABLES),
        (("'COMMON5'", "'common5'"), LoginPageIssue.PAGE_VARIABLES),
        (
            ("var CfgMode = 'COMMON5';", "var CfgMode = 'COMMON5' + suffix;"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            ("function tick()", "CfgMode = 'TOT';\nfunction tick()"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        # Written through a computed member, or declared in a function or block.
        (
            ("function tick()", "window['CfgMode'] = 'TOT';\nfunction tick()"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            (
                "var CfgMode = 'COMMON5';",
                "function setup() { var CfgMode = 'COMMON5'; }",
            ),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            ("var DBAA1 = '0';", "if (ready) { var DBAA1 = '0'; }"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            (
                "var Language = Var_DefaultLang;",
                "function f() { var Language = Var_DefaultLang; }",
            ),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (("var DBAA1 = '0';", "var DBAA1 = '1';"), LoginPageIssue.PAGE_VARIABLES),
        (
            ("var Var_LastLoginLang = 'english';", "var Var_LastLoginLang = 'arabic';"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            ("var Var_DefaultLang = 'english';", "var Var_DefaultLang = 'english ';"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            ("Language = paralanguage;", "Language = 'chinese';"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            ("Language = paralanguage;", "top.Language = paralanguage;"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        (
            ("var Language = Var_DefaultLang;", "var Language = otherLanguage;"),
            LoginPageIssue.PAGE_VARIABLES,
        ),
        # Product.
        (("'HN8010Ts'", "'HG8245H'"), LoginPageIssue.UNKNOWN_MODEL),
        (
            ("var ProductName = 'HN8010Ts';", "var ProductName = name;"),
            LoginPageIssue.UNKNOWN_MODEL,
        ),
        # Form.
        (('id="txt_Password"', 'id="password"'), LoginPageIssue.NOT_A_LOGIN_FORM),
    ],
)
def test_changes_match_no_entry(change: tuple[str, str], issue: LoginPageIssue) -> None:
    """Any change to what selects or performs the procedure: no entry, no credentials."""
    assert change[0] in PAGE
    info = analyze_login_page(PAGE.replace(*change))
    assert info.entry is None
    assert info.issue is issue


@pytest.mark.parametrize(
    "change",
    [
        ("function LoginSubmit", "function wrapper() { function LoginSubmit"),
        ('onclick="LoginSubmit(this.id);"', 'onclick="LoginSubmit(this.id = 1);"'),
        ('onclick="LoginSubmit(this.id);"', 'onclick="LoginSubmit();"'),
        ('<script type="text/javascript">', '<script type="text/plain">'),
        ('<script type="text/javascript">', '<script type="module">'),
        ('<script type="text/javascript">', '<script src="/other.js">'),
        ('type="password"', 'type="hidden"'),
        ('type="password"', 'type="password" disabled'),
        ('type="password"', 'type="text" type="password"'),
        ('type="button"', 'type="button" disabled'),
        ('onclick="LoginSubmit', 'onclick="preview()" onClick="LoginSubmit'),
        ('<p id="message">', '</form><form id="other"><p id="message">'),
        ('<input type="text"', '<!-- <input type="text"'),
        ('<form id="signin"', '<template><form id="signin"'),
        ('<form id="signin"', '<template/><form id="signin"'),
        ("</form>", '<template id="txt_Password"></template></form>'),
    ],
)
def test_inactive_login_evidence(change: tuple[str, str]) -> None:
    page = PAGE.replace(*change)
    if "function wrapper" in page:
        page = page.replace("function looksPlain", "} function looksPlain")
    if "<!-- <input" in page:
        page = page.replace(
            '<label for="txt_Password">', '--><label for="txt_Password">'
        )
    assert analyze_login_page(page).entry is None


_REDEFINE = "LoginSubmit = null;"


@pytest.mark.parametrize(
    "addition",
    [
        # Classic scripts under the other JavaScript types the HTML standard runs.
        f'<script type="text/ecmascript">{_REDEFINE}</script>',
        f'<script type=" application/x-javascript ">{_REDEFINE}</script>',
        f'<script language="javascript1.2">{_REDEFINE}</script>',
        # A non-empty type wins over the language attribute.
        f'<script type="text/javascript" language="javascript1.2">{_REDEFINE}</script>',
        # May run, but cannot be analyzed: the page's code is incomplete.
        f'<script type="text/javascript" type="text/plain">{_REDEFINE}</script>',
        '<script type="module">window.LoginSubmit = null;</script>',
        f'<script for="window" event="onload">{_REDEFINE}</script>',
        f'<script nomodule="">{_REDEFINE}</script>',
        f'<script type="text/javascript; charset=utf-8">{_REDEFINE}</script>',
        f"<svg><script>{_REDEFINE}</script></svg>",
    ],
)
def test_scripts_that_may_run_are_never_skipped(addition: str) -> None:
    """Code a browser may run is analyzed, or the page matches no entry."""
    page = PAGE.replace("</body>", f"{addition}</body>")
    assert analyze_login_page(page).entry is None


@pytest.mark.parametrize(
    "addition",
    [
        f'<script type="application/json">{_REDEFINE}</script>',
        f'<script type="text/plain">{_REDEFINE}</script>',
        # The text of an external script never runs.
        f'<script src="/resource/common/extra.js">{_REDEFINE}</script>',
        f"<template><script>{_REDEFINE}</script></template>",
        f"<noscript><script>{_REDEFINE}</script></noscript>",
        f"<!-- <script>{_REDEFINE}</script> -->",
    ],
)
def test_scripts_that_never_run_are_ignored(addition: str) -> None:
    page = PAGE.replace("</body>", f"{addition}</body>")
    assert analyze_login_page(page).entry is TEST_ENTRY


@pytest.mark.parametrize(
    ("change", "issue"),
    [
        (
            (
                '<form id="signin"',
                '<svg><g id="txt_Password"></g></svg><form id="signin"',
            ),
            LoginPageIssue.NOT_A_LOGIN_FORM,
        ),
        (
            (
                '<form id="signin"',
                '<math><mi id="loginbutton"></mi></math><form id="signin"',
            ),
            LoginPageIssue.PROCEDURE_CHANGED,
        ),
    ],
)
def test_foreign_elements_share_the_document_ids(
    change: tuple[str, str], issue: LoginPageIssue
) -> None:
    """``getElementById`` also finds SVG and MathML elements."""
    info = analyze_login_page(PAGE.replace(*change))
    assert info.entry is None
    assert info.issue is issue


@pytest.mark.parametrize(
    ("change", "matches"),
    [
        # A line break ends the statement before (automatic semicolons).
        (("function LoginSubmit", "tick()\nfunction LoginSubmit"), True),
        (("function LoginSubmit", "if (Language) tick()\nfunction LoginSubmit"), True),
        (("function LoginSubmit", "var probe = 1\nfunction LoginSubmit"), True),
        (("function LoginSubmit", "var probe = [1]\nfunction LoginSubmit"), True),
        (("function LoginSubmit", "tick\nfunction LoginSubmit"), True),
        # An unbraced control body or a part of an expression.
        (("function LoginSubmit", "if (Language)\nfunction LoginSubmit"), False),
        (("function LoginSubmit", "if (x) {}\nelse\nfunction LoginSubmit"), False),
        (("function LoginSubmit", "var probe = typeof\nfunction LoginSubmit"), False),
        (("function LoginSubmit", "var probe = 1 +\nfunction LoginSubmit"), False),
        (("function LoginSubmit", "tick() function LoginSubmit"), False),
    ],
)
def test_handler_after_a_line_break(change: tuple[str, str], matches: bool) -> None:
    info = analyze_login_page(PAGE.replace(*change))
    assert (info.entry is TEST_ENTRY) is matches


@pytest.mark.parametrize(
    ("before", "page_level"),
    [
        ("tick()\n", True),
        ("tick\n", True),
        ("while (false)\n", False),
        ("for (;false;)\n", False),
        ("if (false) {}\nelse\n", False),
        ("do\n", False),
    ],
)
def test_lock_variable_after_a_line_break(before: str, page_level: bool) -> None:
    page = PAGE.replace("var LockLeftTime", f"{before}var LockLeftTime")
    assert analyze_login_page(page).lock_state_known is page_level


def test_username_input_without_type_is_a_text_input() -> None:
    page = PAGE.replace(
        '<input type="text" id="txt_Username"', '<input id="txt_Username"'
    )
    assert analyze_login_page(page).entry is TEST_ENTRY


def test_two_password_inputs_are_not_the_login_form() -> None:
    page = PAGE.replace("</form>", '<input type="password" id="txt_Password" /></form>')
    assert analyze_login_page(page).issue is LoginPageIssue.NOT_A_LOGIN_FORM


def test_unreadable_script_matches_no_entry() -> None:
    page = PAGE.replace("</head>", "<script>var broken = 'open</script></head>")
    info = analyze_login_page(page)
    assert info.entry is None
    assert not info.lock_state_known


@pytest.mark.parametrize(
    "change",
    [
        # Initializers that go on after the literal.
        ("var LoginTimes = '0';", "var LoginTimes = '0' + later;"),
        ("var LoginTimes = '0';", "var LoginTimes = '0'\n"),
        # Writes of a counter.
        ("function tick()", "LoginTimes++;\nfunction tick()"),
        ("function tick()", "window.ModeCheckTimes = 0;\nfunction tick()"),
        ("function tick()", "errloginlockNum += 1;\nfunction tick()"),
        (
            "function tick()",
            "function shadow(FailStat) { return FailStat; }\nfunction tick()",
        ),
        # A second declaration.
        ("function tick()", "var LoginTimes = '0';\nfunction tick()"),
        # Declared in a function or a block (not the page-level variable).
        ("var LoginTimes = '0';", "function init() { var LoginTimes = '0'; }"),
        ("var errloginlockNum = '3';", "if (x) { var errloginlockNum = '3'; }"),
        ("var LoginTimes", "if (false) var LoginTimes"),
        ("var errloginlockNum", "while (false) var errloginlockNum"),
        # Written through a computed member.
        ("function tick()", "window['LoginTimes'] = '0';\nfunction tick()"),
        # Not a non-negative integer.
        ("var LoginTimes = '0';", "var LoginTimes = '-1';"),
        ("var errloginlockNum = '3';", "var errloginlockNum = 'three';"),
        ("var FailStat = '0';", "var FailStat = '2';"),
        # The countdown other than captured.
        ("LockLeftTime = LockLeftTime - 1;", "LockLeftTime = LockLeftTime - 2;"),
        ("LockLeftTime = LockLeftTime - 1;", "LockLeftTime--;"),
        ("LockLeftTime = LockLeftTime - 1;", ""),
        ("function showError", "LockLeftTime = 0;\nfunction showError"),
        (
            "function showError",
            "function more() { LockLeftTime = LockLeftTime - 1; }\nfunction showError",
        ),
    ],
)
def test_incoherent_lock_evidence(change: tuple[str, str]) -> None:
    """The lock evidence is only taken when nothing else can change it."""
    assert change[0] in PAGE
    info = analyze_login_page(PAGE.replace(*change))
    assert not info.lock_state_known
    assert not info.safety_margin


def test_countdown_outside_a_function_is_not_the_captured_one() -> None:
    page = PAGE.replace(
        "    LockLeftTime = LockLeftTime - 1;\n", "    show(LockLeftTime);\n"
    ).replace(
        "function showError", "LockLeftTime = LockLeftTime - 1;\nfunction showError"
    )
    assert not analyze_login_page(page).lock_state_known


@pytest.mark.parametrize(
    ("variables", "locked", "margin"),
    [
        ({}, False, True),
        ({"LoginTimes": "1"}, False, True),
        ({"LoginTimes": "2"}, False, False),
        ({"ModeCheckTimes": "2"}, False, False),
        ({"ModeCheckTimes": "3"}, True, False),
        ({"FailStat": "1"}, True, False),
        ({"LockLeftTime": "42"}, True, False),
        ({"errloginlockNum": "1"}, False, False),
        ({"errloginlockNum": "0"}, False, False),
    ],
)
def test_lock_state(variables: dict[str, str], locked: bool, margin: bool) -> None:
    page = PAGE
    for name, value in variables.items():
        page = set_var(page, name, value)
    info = analyze_login_page(page)
    assert info.lock_state_known
    assert info.locked is locked
    assert info.safety_margin is margin


def test_lock_remaining() -> None:
    info = analyze_login_page(set_var(PAGE, "LockLeftTime", "42"))
    assert info.lock_remaining == 42


def test_number_literals_count_too() -> None:
    page = PAGE.replace("var LoginTimes = '0';", "var LoginTimes = 1;")
    info = analyze_login_page(page)
    assert info.lock_state_known
    assert info.failed_attempts == 1


def test_not_a_login_page() -> None:
    info = analyze_login_page("<html><body>Hello</body></html>")
    assert info.entry is None
    assert info.issue is LoginPageIssue.NOT_A_LOGIN_FORM
    assert info.handler is None
    assert not info.lock_state_known


def test_unknown_model_still_reports_structure() -> None:
    """Credential-free inspection of an unknown model: facts, no entry."""
    info = analyze_login_page(set_var(PAGE, "ProductName", "HG8145V5"))
    assert info.entry is None
    assert info.issue is LoginPageIssue.UNKNOWN_MODEL
    assert info.product_name == "HG8145V5"
    assert info.handler is not None
    assert info.handler.definitions == 1
    assert info.lock_state_known


def test_second_entry_for_the_same_product() -> None:
    """Entries for other variants of a product are tried in turn."""
    other = dataclasses.replace(
        TEST_ENTRY,
        key="hn8010ts_other",
        login=dataclasses.replace(
            TEST_ENTRY.login,
            required_literals={
                **TEST_ENTRY.login.required_literals,
                "CfgMode": "OTHER",
            },
        ),
    )
    info = analyze_login_page(PAGE, (other, *TEST_REGISTRY))
    assert info.model == "hn8010ts_common5"
    page = PAGE.replace("'COMMON5'", "'OTHER'")
    assert analyze_login_page(page, (other, *TEST_REGISTRY)).model == "hn8010ts_other"
    assert (
        analyze_login_page(page, TEST_REGISTRY).issue is LoginPageIssue.PAGE_VARIABLES
    )


def test_maxlength_absent() -> None:
    page = PAGE.replace(' maxlength="31"', "").replace(' maxlength="127"', "")
    info = analyze_login_page(page)
    assert info.username_max_length is None
    assert info.password_max_length is None
