"""Tests for the JavaScript extraction helpers."""

from __future__ import annotations

import pytest

from custom_components.huawei_ont_monitor.huawei_ont.jsparse import (
    JsKind,
    JsRecord,
    JsValue,
    code_only,
    decode_js_string,
    extract_js_vars,
    extract_records,
    normalize_key,
    script_spans,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (r"\x2d18\x2e86", "-18.86"),
        (r"café", "café"),
        (r"\u{1F600}", "\U0001f600"),
        (r"a\'b\"c\\d", "a'b\"c\\d"),
        (r"line\nnext\ttab", "line\nnext\ttab"),
        ("con\\\ntinued", "continued"),
        (r"\q", "q"),
        (r"\u{110000}", ""),
        (r"\u0041", "A"),
        ("plain", "plain"),
    ],
)
def test_decode_js_string(raw: str, expected: str) -> None:
    """Escape sequences used by Huawei pages are decoded."""
    assert decode_js_string(raw) == expected


def test_normalize_key() -> None:
    """Keys are compared case and punctuation insensitively."""
    assert normalize_key("Rx_Optical-Power") == "rxopticalpower"


def test_extract_records_keeps_kinds() -> None:
    """Every argument keeps how it is written: string, number, null, ..."""
    page = """
    <script>
    function stOpticInfo(domain, LinkStatus) { this.domain = domain; }
    var opticInfos = new Array(new stOpticInfo("dom\\x2eain",
        "\\x206\\x2e35", -23.47, 3289, '--', null, undefined, true, 'a' + "b",
        foo(1, 2), [1, 2], /* c */ 'x'), null);
    // var old = new stOpticInfo("commented");
    </script>
    """
    records = extract_records(page)
    assert records == [
        JsRecord(
            type_name="stOpticInfo",
            values=(
                JsValue(JsKind.STRING, "dom.ain"),
                JsValue(JsKind.STRING, " 6.35"),
                JsValue(JsKind.NUMBER, "-23.47"),
                JsValue(JsKind.NUMBER, "3289"),
                JsValue(JsKind.STRING, "--"),
                JsValue(JsKind.NULL, None),
                JsValue(JsKind.NULL, None),
                JsValue(JsKind.BOOLEAN, "true"),
                JsValue(JsKind.STRING, "ab"),
                JsValue(JsKind.EXPRESSION, "foo(1, 2)"),
                JsValue(JsKind.EXPRESSION, "[1, 2]"),
                JsValue(JsKind.STRING, "x"),
            ),
            params=("domain", "LinkStatus"),
        )
    ]
    assert records[0].args[:3] == ("dom.ain", " 6.35", "-23.47")


def test_extract_records_error_paths() -> None:
    """Malformed input never raises; ignored constructors are skipped."""
    for page in (
        "new stX(",
        "new stX(1",
        "new stX(/* never closed",
        "new stX(foo(",
        "new stX('a' + 'b",
        "new stX(1 2;",
    ):
        assert extract_records(page) == [], page
    assert extract_records("new Array(1); new stEmpty();") == [
        JsRecord(type_name="stEmpty", values=())
    ]
    bad = extract_records("new stBad(1 2);")
    assert bad[0].values == (JsValue(JsKind.EXPRESSION, "1 2"),)
    assert extract_records("new stX(nullish, 1)")[0].values == (
        JsValue(JsKind.EXPRESSION, "nullish"),
        JsValue(JsKind.NUMBER, "1"),
    )


def test_extract_js_vars() -> None:
    """Literal variable assignments in code are extracted, first one wins."""
    page = """
    var LoginTimes = '1';
    var LockLeftTime = 45;
    let Language = "english";
    const Flag = true;
    var Computed = foo(1);
    var LoginTimes = '2';
    // var Commented = 'x';
    var Broken = 'oops
    """
    assert extract_js_vars(page) == {
        "LoginTimes": "1",
        "LockLeftTime": "45",
        "Language": "english",
        "Flag": "true",
    }


def test_code_only_keeps_positions() -> None:
    """Markup, strings and comments are blanked without moving code."""
    page = "<p>x = 1</p><script>var a = 'b'; // c\n/* d */ a = 2;</script>"
    code = code_only(page)
    assert len(code) == len(page)
    assert "x = 1" not in code
    assert "var a = ' ';" in code
    assert "a = 2;" in code
    assert "c" not in code.split("a = 2")[0].split("' ';")[1]
    assert code_only("var s = 'unterminated") == "var s = '            "
    assert "keep" in code_only("<script>var s = 'keep';</script>", strings=False)


@pytest.mark.parametrize(
    ("script", "hidden", "visible"),
    [
        # A regular expression with quotes and a backtick is no string.
        ("var r = /^[`'\"]+$/; var after = 1;", "`", "var after = 1;"),
        ("x = a.match(/msie ([\\d.]+)/)[1]; y = 2;", "msie", "y = 2;"),
        ("if (ok) return /[/]x'/.test(s); z = 3;", "x'", "z = 3;"),
        ("r = /a/gi; w = 4;", "a/gi", "w = 4;"),
    ],
)
def test_code_only_regex_literals(script: str, hidden: str, visible: str) -> None:
    """Regex literals are blanked like strings; the code after them stays code."""
    code = code_only(script)
    assert hidden not in code
    assert visible in code
    assert visible in code_only(script, strings=False)
    assert hidden.split("'", maxsplit=1)[0] in code_only(script, strings=False)


@pytest.mark.parametrize(
    "script",
    ["a = b / c; d = 'x/y';", "n = (1 + 2) / 3; m = 4 / 2;", "q = x[1] / y;"],
)
def test_code_only_division_is_not_a_regex(script: str) -> None:
    """A slash after a value divides."""
    code = code_only(script, strings=False)
    assert code == script


def test_code_only_unterminated_regex() -> None:
    """A slash that starts no complete regex on its line is kept as code."""
    assert code_only("x = /abc\ny = 1;") == "x = /abc\ny = 1;"


def test_script_spans() -> None:
    """The bodies of the page's script elements."""
    page = "<p>a</p><script>one</script><script src='x'></script><SCRIPT>two</SCRIPT>"
    assert [page[start:end] for start, end in script_spans(page)] == ["one", "", "two"]
