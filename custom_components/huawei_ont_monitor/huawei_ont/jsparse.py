r"""Extraction of the data Huawei ONT web pages embed as JavaScript.

The web GUI renders values server-side into small JavaScript snippets instead
of HTML, for example::

    var opticInfos = new Array(
        new stOpticInfo("InternetGatewayDevice\x2eX\x5fHW\x5fDEBUG\x2eAMP\x2eOptic",
                        "ok", "\x206\x2e35", "\x2d23\x2e37", "3289", "57", "20",
                        "\x2d\x2d", "\x2d\x2d", ...),
        null);

(the HN8010Ts writes every argument as a string literal, escaping every
character but letters and digits, the decimal point included).

Nothing here executes JavaScript. The scanner understands literals (strings
with their escapes, numbers, ``null``/``undefined``/``true``/``false``) and
string concatenation with ``+``, and keeps the **kind** of every value as it
is written in the page (a string ``"-23.47"`` and a number ``-23.47`` are
different things to the parsers). Anything else is an ``expression``.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from enum import StrEnum
import re

__all__ = [
    "JsKind",
    "JsRecord",
    "JsValue",
    "code_only",
    "decode_js_string",
    "extract_js_vars",
    "extract_records",
    "normalize_key",
    "script_spans",
]

_IDENT = r"[A-Za-z_$][\w$]*"
_ESCAPE_RE = re.compile(
    r"\\(x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|u[0-9a-fA-F]{4}|\r\n|.)", re.DOTALL
)
_SIMPLE_ESCAPES = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
}
_LINE_CONTINUATIONS = {"\n", "\r", "\r\n", "\u2028", "\u2029"}
_FUNCTION_RE = re.compile(rf"\bfunction\s+({_IDENT})\s*\(([^)]*)\)")
_NEW_CALL_RE = re.compile(rf"\bnew\s+({_IDENT})\s*\(")
_VAR_RE = re.compile(rf"\b(?:var|let|const)\s+({_IDENT})\s*=\s*")
_NUMBER_LITERAL_RE = re.compile(r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]")
_IGNORED_CONSTRUCTORS = frozenset(
    {"Array", "Date", "Object", "RegExp", "Image", "Option", "Error", "Function"}
)
_WHITESPACE = " \t\r\n\f\v\u00a0\ufeff"
_SCRIPT_BODY_RE = re.compile(
    r"(<script\b[^>]*>)(.*?)(</script\s*>)", re.IGNORECASE | re.DOTALL
)
# A "/" after one of these (or a keyword below) starts a regular expression
# literal; after a value (an identifier, a number, ")" or "]") it divides.
_REGEX_AFTER = frozenset("(,=:[!&|?{};+-*%<>~^")
_REGEX_AFTER_WORDS = frozenset(
    {"return", "typeof", "case", "do", "else", "in", "new", "delete", "void", "throw"}
)
_WORD_AT_END_RE = re.compile(r"[\w$]+$")


class _ScanError(ValueError):
    """Raised internally when the scanner cannot make sense of the input."""


class JsKind(StrEnum):
    """How a value is written in the page."""

    STRING = "string"
    NUMBER = "number"
    NULL = "null"
    BOOLEAN = "boolean"
    EXPRESSION = "expression"


@dataclass(frozen=True, slots=True)
class JsValue:
    """One value as written in the page: its kind and its decoded text."""

    kind: JsKind
    text: str | None
    """Decoded string, number as written, ``true``/``false``, the raw
    expression, or ``None`` for ``null``/``undefined``."""


@dataclass(frozen=True, slots=True)
class JsRecord:
    """One ``new stXxx(...)`` call: the constructor name and its arguments."""

    type_name: str
    values: tuple[JsValue, ...]
    params: tuple[str, ...] = ()
    """Parameter names of ``function stXxx(...)`` if the page declares it."""

    @property
    def args(self) -> tuple[str | None, ...]:
        """Return the decoded arguments."""
        return tuple(value.text for value in self.values)


def normalize_key(name: str) -> str:
    """Normalize a field or variable name for tolerant comparisons."""
    return _NON_ALNUM_RE.sub("", name.lower())


def decode_js_string(raw: str) -> str:
    """Decode the escape sequences of a JavaScript string literal body."""

    def _replace(match: re.Match[str]) -> str:
        escape = match.group(1)
        if escape in _LINE_CONTINUATIONS:
            return ""
        if escape[0] == "x" and len(escape) == 3:
            return chr(int(escape[1:], 16))
        if escape[0] == "u" and len(escape) > 1:
            digits = escape[2:-1] if escape[1] == "{" else escape[1:]
            code = int(digits, 16)
            return chr(code) if code <= 0x10FFFF else ""
        return _SIMPLE_ESCAPES.get(escape, escape)

    return _ESCAPE_RE.sub(_replace, raw)


def _skip_ws(text: str, pos: int) -> int:
    length = len(text)
    while pos < length:
        char = text[pos]
        if char in _WHITESPACE:
            pos += 1
        elif text.startswith("/*", pos):
            end = text.find("*/", pos + 2)
            if end < 0:
                raise _ScanError("unterminated comment")
            pos = end + 2
        else:
            break
    return pos


def _read_string(text: str, pos: int) -> tuple[str, int]:
    quote = text[pos]
    start = pos + 1
    pos = start
    length = len(text)
    while pos < length:
        char = text[pos]
        if char == "\\":
            pos += 2
            continue
        if char == quote:
            return decode_js_string(text[start:pos]), pos + 1
        if char == "\n" and quote != "`":
            break
        pos += 1
    raise _ScanError("unterminated string literal")


def _read_raw_expression(text: str, pos: int) -> tuple[str, int]:
    """Consume an expression we do not understand up to the next ``,`` or ``)``."""
    depth = 0
    start = pos
    length = len(text)
    while pos < length:
        char = text[pos]
        if char in "\"'`":
            _, pos = _read_string(text, pos)
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char in ",;" and depth == 0:
            break
        pos += 1
    if pos >= length:
        raise _ScanError("unterminated expression")
    return text[start:pos].strip(), pos


def _read_value(text: str, pos: int) -> tuple[JsValue, int]:
    """Read one value starting at ``pos`` (whitespace already skipped)."""
    if pos >= len(text):
        raise _ScanError("unexpected end of input")
    char = text[pos]
    if char in "\"'`":
        value, pos = _read_string(text, pos)
        # Simple concatenation: "a" + "b" + 'c'
        while True:
            look = _skip_ws(text, pos)
            if look < len(text) and text[look] == "+":
                nxt = _skip_ws(text, look + 1)
                if nxt < len(text) and text[nxt] in "\"'`":
                    part, pos = _read_string(text, nxt)
                    value += part
                    continue
            return JsValue(JsKind.STRING, value), pos
    number = _NUMBER_LITERAL_RE.match(text, pos)
    if number is not None:
        after = number.end()
        look = _skip_ws(text, after)
        if look < len(text) and text[look] in ",);]":
            return JsValue(JsKind.NUMBER, number.group()), after
    for keyword, kind, result in (
        ("null", JsKind.NULL, None),
        ("undefined", JsKind.NULL, None),
        ("true", JsKind.BOOLEAN, "true"),
        ("false", JsKind.BOOLEAN, "false"),
    ):
        if text.startswith(keyword, pos):
            end = pos + len(keyword)
            if end >= len(text) or not (text[end].isalnum() or text[end] in "_$"):
                return JsValue(kind, result), end
    raw, end = _read_raw_expression(text, pos)
    return JsValue(JsKind.EXPRESSION, raw), end


def _read_call_args(text: str, pos: int) -> tuple[list[JsValue], int]:
    """Read a comma separated list; ``pos`` is just after the ``(``."""
    args: list[JsValue] = []
    pos = _skip_ws(text, pos)
    if pos < len(text) and text[pos] == ")":
        return args, pos + 1
    while True:
        pos = _skip_ws(text, pos)
        value, pos = _read_value(text, pos)
        args.append(value)
        pos = _skip_ws(text, pos)
        if pos >= len(text):
            raise _ScanError("unterminated list")
        if text[pos] == ",":
            pos += 1
            continue
        if text[pos] == ")":
            return args, pos + 1
        raise _ScanError(f"unexpected character {text[pos]!r} in list")


def _blank(text: str) -> str:
    return "".join(char if char == "\n" else " " for char in text)


def _regex_allowed(recent: str) -> bool:
    """Return whether a ``/`` after ``recent`` starts a regular expression."""
    if not recent or recent[-1] in _REGEX_AFTER:
        return True
    word = _WORD_AT_END_RE.search(recent)
    return word is not None and word.group() in _REGEX_AFTER_WORDS


def _regex_end(script: str, pos: int) -> int | None:
    """Return the end (after the flags) of the regex literal at ``pos``, if any."""
    in_class = False
    index = pos + 1
    length = len(script)
    while index < length:
        char = script[index]
        if char == "\\":
            index += 2
            continue
        if char == "\n":
            return None
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "/":
            index += 1
            while index < length and script[index].isalpha():
                index += 1
            return index
        index += 1
    return None


def _code_of_script(script: str, *, strings: bool = True) -> str:
    """Blank out comments (and string and regex literal bodies), keeping positions."""
    out: list[str] = []
    pos = 0
    length = len(script)
    recent = ""  # the last significant code characters; a literal counts as "0"
    while pos < length:
        char = script[pos]
        if char in "\"'`":
            end = pos + 1
            while end < length and script[end] != char:
                if script[end] == "\\":
                    end += 1
                elif script[end] == "\n" and char != "`":
                    break
                end += 1
            closed = end < length and script[end] == char
            body = script[pos + 1 : min(end, length)]
            out.append(char + (_blank(body) if strings else body))
            if closed:
                out.append(char)
                end += 1
            pos = min(end, length)
            recent = (recent + "0")[-16:]
            continue
        if script.startswith("//", pos):
            end = script.find("\n", pos)
            end = length if end < 0 else end
            out.append(_blank(script[pos:end]))
            pos = end
            continue
        if script.startswith("/*", pos):
            end = script.find("*/", pos + 2)
            end = length if end < 0 else end + 2
            out.append(_blank(script[pos:end]))
            pos = end
            continue
        if char == "/" and _regex_allowed(recent):
            regex_end = _regex_end(script, pos)
            if regex_end is not None:
                literal = script[pos:regex_end]
                out.append(_blank(literal) if strings else literal)
                pos = regex_end
                recent = (recent + "0")[-16:]
                continue
        out.append(char)
        if not char.isspace():
            recent = (recent + char)[-16:]
        pos += 1
    return "".join(out)


def script_spans(page: str) -> list[tuple[int, int]]:
    """Return the ``(start, end)`` offsets of every ``<script>`` element's body."""
    return [match.span(2) for match in _SCRIPT_BODY_RE.finditer(page)]


def code_only(page: str, *, strings: bool = True) -> str:
    """Return ``page`` with everything but JavaScript code blanked out.

    Markup outside ``<script>`` elements, comments and (unless ``strings`` is
    false) the bodies of string and regular expression literals become
    spaces, so positions stay valid. A text without ``<script>`` elements is
    treated as plain JavaScript.
    """
    if not _SCRIPT_BODY_RE.search(page):
        return _code_of_script(page, strings=strings)
    out: list[str] = []
    last = 0
    for match in _SCRIPT_BODY_RE.finditer(page):
        out.append(_blank(page[last : match.start(2)]))
        out.append(_code_of_script(match.group(2), strings=strings))
        last = match.end(2)
    out.append(_blank(page[last:]))
    return "".join(out)


def _function_params(code: str) -> dict[str, tuple[str, ...]]:
    result: dict[str, tuple[str, ...]] = {}
    for match in _FUNCTION_RE.finditer(code):
        params = tuple(
            param.strip() for param in match.group(2).split(",") if param.strip()
        )
        result.setdefault(match.group(1), params)
    return result


def _calls(code: str) -> Iterator[tuple[str, list[JsValue]]]:
    for match in _NEW_CALL_RE.finditer(code):
        name = match.group(1)
        if name in _IGNORED_CONSTRUCTORS:
            continue
        try:
            args, _ = _read_call_args(code, match.end())
        except _ScanError:
            continue
        yield name, args


def extract_records(page: str) -> list[JsRecord]:
    """Return every ``new stXxx(...)`` call in the page's code (not its comments)."""
    code = code_only(page, strings=False)
    signatures = _function_params(code)
    return [
        JsRecord(type_name=name, values=tuple(args), params=signatures.get(name, ()))
        for name, args in _calls(code)
    ]


def extract_js_vars(page: str) -> dict[str, str | None]:
    """Return ``{name: value}`` for ``var name = <literal>;`` in the page's code.

    The first declaration of a name wins. Values that are not literals are
    skipped.
    """
    code = code_only(page, strings=False)
    result: dict[str, str | None] = {}
    for match in _VAR_RE.finditer(code):
        name = match.group(1)
        if name in result:
            continue
        try:
            value, _ = _read_value(code, _skip_ws(code, match.end()))
        except _ScanError:
            continue
        if value.kind is not JsKind.EXPRESSION:
            result[name] = value.text
    return result
