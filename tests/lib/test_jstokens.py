"""Tests for the tokenizer, handler fingerprints and variable facts."""

from __future__ import annotations

import pytest

from custom_components.huawei_ont_monitor.huawei_ont.jstokens import (
    JsSyntaxError,
    TokenKind,
    VariableFacts,
    canonical_tokens,
    fingerprint_tokens,
    function_defined_once,
    handler_fingerprint,
    page_scripts,
    tokenize,
    variable_facts,
)
from tests.registry import SYNTHETIC_HANDLER_SHA256, SYNTHETIC_HANDLER_TOKENS

from .fake_ont import fixture

LOGIN = fixture("hn8010ts_synthetic/login.html")

HANDLER = """
function Submit(x) {
  var form = new Form();
  form.add('Field', x);   // a comment
  /* another */
  if (x) { return false; }
  return true;
}
"""


def _page(script: str) -> str:
    return f"<html><script>{script}</script></html>"


def _texts(code: str) -> list[str]:
    return [token.text for token in tokenize(code)]


# -- Tokenizer -------------------------------------------------------------------


def test_tokens_keep_literals_exactly() -> None:
    """String, template and regex literals keep their source text, quotes included."""
    tokens = tokenize("a = 'x  y\\'z' + \"q\" + `t ${a + '}'} u` + /r[/]e/g;")
    assert [token.kind for token in tokens] == [
        TokenKind.NAME,
        TokenKind.PUNCT,
        TokenKind.STRING,
        TokenKind.PUNCT,
        TokenKind.STRING,
        TokenKind.PUNCT,
        TokenKind.TEMPLATE,
        TokenKind.PUNCT,
        TokenKind.REGEX,
        TokenKind.PUNCT,
    ]
    assert tokens[2].text == "'x  y\\'z'"
    assert tokens[6].text == "`t ${a + '}'} u`"
    assert tokens[8].text == "/r[/]e/g"


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("a+++b", ["a", "++", "+", "b"]),
        ("a + ++b", ["a", "+", "++", "b"]),
        ("x>>>=1", ["x", ">>>=", "1"]),
        ("a?.b ?? c", ["a", "?.", "b", "??", "c"]),
        ("a?.5:1", ["a", "?", ".5", ":", "1"]),
        ("x = a / b / c", ["x", "=", "a", "/", "b", "/", "c"]),
        ("f(/a/)", ["f", "(", "/a/", ")"]),
        ("return /x/.test(s)", ["return", "/x/", ".", "test", "(", "s", ")"]),
        ("n = 0x1F + 1.5e3 + .5", ["n", "=", "0x1F", "+", "1.5e3", "+", ".5"]),
        ("<!-- old\nx = 1\n--> end\ny", ["x", "=", "1", "y"]),
        ("a = 1 // c\nb", ["a", "=", "1", "b"]),
        ("$x = _y # z", ["$x", "=", "_y", "#", "z"]),
        ("café = 1", ["café", "=", "1"]),
    ],
)
def test_tokenize(code: str, expected: list[str]) -> None:
    """Maximal munch, regex versus division, numbers, Annex B comments."""
    assert _texts(code) == expected


@pytest.mark.parametrize(
    "code",
    [
        "a = 'open",
        'a = "line\nbreak"',
        "/* open",
        "a = `open",
        "a = `${ open",
        "a = `${ x // c }`",
        "x = /open",
        "a\\u0062 = 1",
        "1abc",
    ],
)
def test_tokenize_refuses(code: str) -> None:
    """What cannot be tokenized is refused, never guessed."""
    with pytest.raises(JsSyntaxError):
        tokenize(code)


def test_page_scripts_marks_unreadable_scripts() -> None:
    page = "<script>a = 1;</script><script>b = 'open</script>"
    scripts = page_scripts(page)
    assert scripts[0] is not None
    assert scripts[1] is None


def test_canonical_tokens_keep_only_significant_line_breaks() -> None:
    """Only line breaks that change the program (restricted productions) are kept."""
    assert canonical_tokens(tokenize("return\nx")) == ["return", "\n", "x"]
    assert canonical_tokens(tokenize("return x")) == ["return", "x"]
    assert canonical_tokens(tokenize("a\n++b")) == ["a", "\n", "++", "b"]
    assert canonical_tokens(tokenize("a = 1\n+ 2")) == ["a", "=", "1", "+", "2"]
    assert canonical_tokens(tokenize("throw /* x\n */ e")) == ["throw", "\n", "e"]


def test_fingerprint_encoding_is_unambiguous() -> None:
    """Token boundaries are part of the fingerprint."""
    assert fingerprint_tokens(["ab", "c"]) != fingerprint_tokens(["a", "bc"])
    assert fingerprint_tokens(["a"]) == fingerprint_tokens(["a"])


# -- Handler fingerprints --------------------------------------------------------


def test_fingerprint_ignores_formatting_and_comments() -> None:
    base = handler_fingerprint(_page(HANDLER), "Submit")
    assert base.definitions == 1
    assert base.redefinitions == 0
    assert base.sha256 is not None
    reformatted = (
        HANDLER.replace("\n", "\r\n  ").replace("// a comment", "").replace("  ", "\t")
    )
    assert handler_fingerprint(_page(reformatted), "Submit").sha256 == base.sha256
    commented = HANDLER.replace("var form", "/* added */ var form")
    assert handler_fingerprint(_page(commented), "Submit").sha256 == base.sha256


@pytest.mark.parametrize(
    "change",
    [
        ("'Field'", "'Field '"),  # whitespace inside a literal
        ("'Field'", '"Field"'),  # another quote is another literal
        ("'Field'", "'Fi' + 'eld'"),
        ("return true", "return\ntrue"),  # a line break that changes the program
        ("form.add", "form . add ( 'Extra' , x ) ; form.add"),  # a statement added
        (
            "if (x) { return false; }\n  return true;",
            "return true;\n  if (x) { return false; }",
        ),
    ],
)
def test_fingerprint_detects_changes(change: tuple[str, str]) -> None:
    """Literals byte for byte, statement order and added statements all count."""
    base = handler_fingerprint(_page(HANDLER), "Submit").sha256
    changed = HANDLER.replace(*change)
    assert handler_fingerprint(_page(changed), "Submit").sha256 != base


@pytest.mark.parametrize(
    ("extra", "definitions", "redefinitions"),
    [
        ("", 1, 0),
        ("function Submit() {}", 2, 0),
        ("Submit = function () {};", 1, 1),
        ("window.Submit = null;", 1, 1),
        ("var Submit;", 1, 1),
    ],
)
def test_fingerprint_needs_exactly_one_definition(
    extra: str, definitions: int, redefinitions: int
) -> None:
    facts = handler_fingerprint(_page(HANDLER + extra), "Submit")
    assert facts.definitions == definitions
    assert facts.redefinitions == redefinitions
    assert (facts.sha256 is None) is (definitions != 1)


def test_fingerprint_counts_definitions_in_every_script() -> None:
    page = _page(HANDLER) + "<script>function Submit() {}</script>"
    assert handler_fingerprint(page, "Submit").definitions == 2
    unreadable = _page(HANDLER) + "<script>var s = 'open</script>"
    assert handler_fingerprint(unreadable, "Submit").scripts_unreadable == 1
    assert handler_fingerprint(_page("x = 1;"), "Submit").definitions == 0


def test_synthetic_login_page_fingerprint() -> None:
    """The test registry entry pins the synthetic page's own handler."""
    facts = handler_fingerprint(LOGIN, "LoginSubmit")
    assert facts.sha256 == SYNTHETIC_HANDLER_SHA256
    assert facts.tokens == SYNTHETIC_HANDLER_TOKENS


# -- Variable facts --------------------------------------------------------------


def test_literal_needs_a_complete_initializer() -> None:
    page = _page(
        "var a = '0'; var b = '0' + x; var c = '1', d = 2; var e = -1; "
        "var f = g; var h; var i = '3'\nvar j = 4;"
    )
    facts = variable_facts(page, "abcdefhij")
    assert facts["a"].literal() is not None
    assert facts["a"].stable
    assert facts["b"].literal() is None  # the initializer goes on
    assert facts["c"].literal() is not None
    assert facts["d"].literal() is not None
    assert facts["e"].literal() is None  # an expression, not one literal
    assert facts["f"].literal() is None
    assert facts["h"].literal() is None
    assert facts["i"].literal() is None  # no semicolon: not taken as complete
    assert facts["j"].literal() is not None


@pytest.mark.parametrize(
    ("code", "kind", "member"),
    [
        ("n = 1;", "assign", False),
        ("n += 1;", "assign", False),
        ("n ??= 1;", "assign", False),
        ("n++;", "update", False),
        ("--n;", "update", False),
        ("window.n = 5;", "assign", True),
        ("window['n'] = 5;", "assign", True),
        ('self["n"] += 1;', "assign", True),
        ("window['n']++;", "update", True),
        ("++window['n'];", "update", True),
        ("function n() {}", "function", False),
        ("function f(a, n) { return n; }", "parameter", False),
        ("try { f(); } catch (n) {}", "catch", False),
        ("for (n in o) {}", "loop", False),
    ],
)
def test_writes(code: str, kind: str, member: bool) -> None:
    """Every way of writing a variable outside its declaration is found."""
    facts = variable_facts(_page(f"var n = '0'; {code}"), ["n"])["n"]
    assert [write.kind for write in facts.writes] == [kind]
    assert facts.writes[0].member is member
    assert not facts.stable


def test_reads_are_not_writes() -> None:
    code = "var n = '0'; if (n == 1 && n >= 2 || n != 3) { f(n, m.n); } x = n;"
    facts = variable_facts(_page(code), ["n"])["n"]
    assert facts.writes == ()
    assert facts.stable


def test_write_statement_and_place() -> None:
    code = "var n = '9'; function tick() { n = n - 1; } n = n - 1;"
    writes = variable_facts(_page(code), ["n"])["n"].writes
    assert [write.statement for write in writes] == [
        ("n", "=", "n", "-", "1", ";"),
        ("n", "=", "n", "-", "1", ";"),
    ]
    assert [write.in_function for write in writes] == [True, False]


def test_declarations_in_every_script_count() -> None:
    page = _page("var n = '0';") + "<script>var n = '1';</script>"
    facts = variable_facts(page, ["n"])["n"]
    assert len(facts.declarations) == 2
    assert facts.literal() is None
    unreadable = _page("var n = '0';") + "<script>x = 'open</script>"
    assert not variable_facts(unreadable, ["n"])["n"].stable


def test_computed_reads_are_not_writes() -> None:
    code = "var n = '0'; f(window['n']); x = o['n'] == 1; y = {'n': 2};"
    facts = variable_facts(_page(code), ["n"])["n"]
    assert facts.writes == ()
    assert facts.stable


@pytest.mark.parametrize(
    ("code", "page_level"),
    [
        ("var n = '0';", True),
        ("var a = 1, n = '0';", True),
        ("function f() { var n = '0'; }", False),
        ("if (x) { var n = '0'; }", False),
        ("(function () { var n = '0'; })();", False),
        ("for (var n = '0'; ; ) {}", False),
        ("var n = '0'; function f() { var n = '1'; }", False),  # two declarations
    ],
)
def test_page_level_declarations(code: str, page_level: bool) -> None:
    """Only a page-level statement of its script declares a page variable."""
    facts = variable_facts(_page(code), ["n"])["n"]
    assert facts.page_level is page_level


# -- The page's own variable (the live LED page) ---------------------------------


@pytest.mark.parametrize(
    ("code", "in_function"),
    [
        ("var n = '0';", [False]),
        ("if (x) { var n = '0'; }", [False]),
        ("function f() { var n = '0'; }", [True]),
        ("(function () { var n = '0'; })();", [True]),
        ("function f() { if (x) { let n = 1; } }", [True]),
        ("var n = '0'; function f() { var n = g('n', 'Enable'); }", [False, True]),
    ],
)
def test_declarations_in_functions(code: str, in_function: list[bool]) -> None:
    """A declaration inside a function body declares that function's variable."""
    facts = variable_facts(_page(code), ["n"])["n"]
    assert [d.in_function for d in facts.declarations] == in_function


def test_page_variable_leaves_out_a_function_redeclaration() -> None:
    """The live LED page: a page-level literal, and the submit function's own variable."""
    code = (
        "var n = '0';\n"
        "function submit() {\n"
        "  var n = box.checked ? '1' : '0';\n"
        "  if (n == '') { n = '1'; }\n"
        "  n++;\n"
        "  function inner() { n = '2'; }\n"
        "}"
    )
    facts = variable_facts(_page(code), ["n"])["n"]
    # The raw facts keep everything (the login page's evidence stays strict).
    assert len(facts.declarations) == 2
    assert not facts.stable
    assert [w.local for w in facts.writes] == [True, True, True]
    page = facts.page_variable()
    assert len(page.declarations) == 1
    assert page.writes == ()
    assert page.stable
    assert page.page_level


@pytest.mark.parametrize(
    ("code", "local"),
    [
        # The function declares the name for itself: its writes are its own.
        ("function f() { n = '1'; var n; }", [True]),  # hoisted
        ("function f() { if (x) { var n = 1; } n = '1'; }", [True]),
        ("function f() { let n = 1; n = '1'; }", [True]),
        ("function f(a, n) { n = '1'; }", [True, True]),  # the parameter, the write
        ("function f(n = 1) { n++; }", [True, True]),
        ("function f(...n) { n = []; }", [True, True]),
        # A function that does not declare it writes the page's variable.
        ("function f() { n = '1'; }", [False]),
        ("function f() { var m = 1; n = '1'; }", [False]),
        # A default value is a read (still counted as a parameter write: strict).
        ("function f(a = n) { n = '1'; }", [False, False]),
        ("function f() { function g() { var n; } n = '1'; }", [False]),
        # let/const in a nested block only: the rest of the function is not covered.
        ("function f() { if (x) { let n = 1; } n = '1'; }", [False]),
        # Members always reach the page's variable (window.n is the page's).
        ("function f() { var n; window.n = '1'; }", [False]),
        ("function f() { var n; window['n'] = '1'; }", [False]),
        ("function f() { var n; self['n']++; }", [False]),
    ],
)
def test_local_writes(code: str, local: list[bool]) -> None:
    facts = variable_facts(_page(f"var n = '0'; {code}"), ["n"])["n"]
    assert [write.local for write in facts.writes] == local
    page = facts.page_variable()
    assert page.stable is all(local)


# -- One scope's variable (the live line page) -----------------------------------


@pytest.mark.parametrize(
    ("code", "functions", "own"),
    [
        ("var n = '0';", [None], [True]),
        ("if (x) { var n = '0'; let n = 1; }", [None, None], [True, False]),
        ("function f() { var n = '0'; }", ["f"], [True]),
        ("function f() { if (x) { var n = 1; } }", ["f"], [True]),
        (
            "function f() { let n = 1; if (x) { const n = 2; } }",
            ["f", "f"],
            [True, False],
        ),
        ("function f() { function g() { var n = 1; } }", ["g"], [True]),
        ("function f() { (function () { var n = 1; })(); }", [None], [True]),
    ],
)
def test_declaration_scope(
    code: str, functions: list[str | None], own: list[bool]
) -> None:
    """Each declaration names the innermost function whose body holds it."""
    facts = variable_facts(_page(code), ["n"])["n"]
    assert [d.function for d in facts.declarations] == functions
    assert [d.own for d in facts.declarations] == own


@pytest.mark.parametrize(
    ("code", "functions"),
    [
        ("function f() { var n; n = 1; }", ["f"]),
        ("function f() { var n; function g() { n = 1; } }", ["f"]),
        ("function f() { var n; function g() { var n; n = 1; } }", ["g"]),
        ("function f(n) { n = 1; }", ["f", "f"]),
        ("function f() { var n; (function () { n = 1; })(); }", ["f"]),
        ("(function () { var n; n = 1; })();", [None]),
        # The page's: no function of the chain declares it, or a member.
        ("function f() { n = 1; }", [None]),
        ("function f() { var n; window.n = 1; }", [None]),
    ],
)
def test_write_scope(code: str, functions: list[str | None]) -> None:
    """Each local write names the function whose own variable it writes."""
    facts = variable_facts(_page(code), ["n"])["n"]
    assert [write.function for write in facts.writes] == functions


SCOPED = (
    "var n = 'page';\n"
    "n = 'page write';\n"
    "function shown() {\n"
    "  var n = 'shown';\n"
    "  function nested() { var n = 'nested'; n = 'nested write'; }\n"
    "}\n"
    "function other() { var n = 'other'; n = 'other write'; }\n"
)


def _literals(facts: VariableFacts) -> list[str]:
    return [d.initializer[0].text for d in facts.declarations]


def test_in_scope_keeps_one_scope() -> None:
    """Every other scope's declarations and writes are left out, not ambiguous."""
    facts = variable_facts(_page(SCOPED), ["n"])["n"]
    assert len(facts.declarations) == 4
    assert not facts.stable
    page = facts.in_scope(None)
    assert _literals(page) == ["'page'"]
    assert [write.statement[2] for write in page.writes] == ["'page write'"]
    assert page == facts.page_variable()
    shown = facts.in_scope("shown")
    assert _literals(shown) == ["'shown'"]
    assert shown.writes == ()
    assert shown.stable
    assert _literals(facts.in_scope("nested")) == ["'nested'"]
    assert len(facts.in_scope("nested").writes) == 1
    assert _literals(facts.in_scope("other")) == ["'other'"]
    assert facts.in_scope("absent") == VariableFacts()


@pytest.mark.parametrize(
    ("code", "defined"),
    [
        ("function f() {}", True),
        ("var x = 1;\nfunction f() { return f; }", True),
        ("", False),
        ("function f() {} function f() {}", False),
        ("function f() {} f = null;", False),
        ("function f() {} var f;", False),
        ("function f() {} function g(f) {}", False),
        ("function g() { function f() {} }", False),
        ("var g = function f() {};", False),
        ("if (x) function f() {}", False),
    ],
)
def test_function_defined_once(code: str, defined: bool) -> None:
    """A named function scope must be one page-level definition, never written."""
    assert function_defined_once(_page(code), "f") is defined


def test_function_defined_once_needs_every_script() -> None:
    page = _page("function f() {}") + "<script>var x = 'open</script>"
    assert not function_defined_once(page, "f")
