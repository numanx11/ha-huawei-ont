r"""Tokens of a login page's inline JavaScript, and facts derived from them.

Nothing here executes JavaScript. The tokenizer splits code into names,
numbers, string, template and regular expression literals and punctuators;
comments and whitespace are dropped. Literals keep their source text exactly
(quotes and escapes included), so two programs only compare equal when every
literal is byte for byte the same.

Line breaks change a JavaScript program only through automatic semicolon
insertion at restricted productions (after ``return``, ``break``,
``continue``, ``throw``, ``yield`` and ``async``, and before a postfix ``++``
or ``--``). Exactly those line breaks are kept, as ``"\\n"`` tokens; any other
reformatting leaves the token sequence unchanged.

On top of the tokens:

* :func:`handler_fingerprint`: the SHA-256 of one named function's tokens,
  which identifies a verified submit handler without keeping its code;
* :func:`variable_facts`: how the page's code declares and writes one
  variable (declarations with their complete initializers, whether they are
  page-level statements and which function's body holds them, assignments,
  updates, writes through a computed member such as
  ``window['name'] = ...``, shadowing parameters, and which writes go to a
  function's own variable of that name), so that page variables are only
  trusted as evidence when nothing else can change them;
  :meth:`VariableFacts.in_scope` keeps one scope's variable (the page's, or
  a named function's own);
* :func:`function_defined_once`: whether a named function is defined
  exactly once, as a page-level statement, and never written otherwise, so
  that its name identifies one scope.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
import re

from .jsparse import decode_js_string
from .loginmarkup import LoginMarkup

__all__ = [
    "Fingerprint",
    "JsSyntaxError",
    "JsToken",
    "TokenKind",
    "VariableFacts",
    "Write",
    "canonical_tokens",
    "fingerprint_tokens",
    "function_defined_once",
    "handler_fingerprint",
    "page_scripts",
    "tokenize",
    "variable_facts",
]


class JsSyntaxError(ValueError):
    """The code cannot be tokenized (an unterminated literal or comment...)."""


class TokenKind(StrEnum):
    """What a token is."""

    NAME = "name"
    NUMBER = "number"
    STRING = "string"
    TEMPLATE = "template"
    REGEX = "regex"
    PUNCT = "punct"


@dataclass(frozen=True, slots=True)
class JsToken:
    """One token: its kind, its exact source text and whether a line break precedes it."""

    kind: TokenKind
    text: str
    newline_before: bool = False


_LINE_TERMINATORS = "\n\r\u2028\u2029"
_SPACES = (
    " \t\v\f\u00a0\ufeff\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u202f\u205f\u3000"
)
_NAME_RE = re.compile(r"[^\W\d]|\$")
_NAME_REST_RE = re.compile(r"[\w$‌‍]*")
_NUMBER_RE = re.compile(
    r"0[xX][0-9A-Fa-f_]+n?|0[oO][0-7_]+n?|0[bB][01_]+n?"
    r"|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:[eE][+-]?\d[\d_]*)?n?"
)
_PUNCTUATORS = sorted(
    (
        ">>>=",
        "...",
        "===",
        "!==",
        "**=",
        "<<=",
        ">>=",
        ">>>",
        "&&=",
        "||=",
        "??=",
        "=>",
        "==",
        "!=",
        "<=",
        ">=",
        "&&",
        "||",
        "??",
        "?.",
        "++",
        "--",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "&=",
        "|=",
        "^=",
        "**",
        "<<",
        ">>",
    ),
    key=len,
    reverse=True,
)
# After these keywords a "/" starts a regular expression literal.
_REGEX_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "case",
        "do",
        "else",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "throw",
        "instanceof",
        "yield",
        "await",
    }
)
# A line break after these keywords ends the statement (restricted productions).
_RESTRICTED = frozenset({"return", "break", "continue", "throw", "yield", "async"})
ASSIGNMENT_OPERATORS = frozenset(
    {
        "=",
        "+=",
        "-=",
        "*=",
        "/=",
        "%=",
        "**=",
        "<<=",
        ">>=",
        ">>>=",
        "&=",
        "|=",
        "^=",
        "&&=",
        "||=",
        "??=",
    }
)
_DECLARATION_KEYWORDS = frozenset({"var", "let", "const"})
# Keywords (also contextual ones) that never end an expression: after them a
# line break does not end the statement for the analysis.
_NEVER_ENDS_EXPRESSION = frozenset(
    {
        "async",
        "await",
        "break",
        "case",
        "catch",
        "class",
        "const",
        "continue",
        "debugger",
        "default",
        "delete",
        "do",
        "else",
        "enum",
        "export",
        "extends",
        "finally",
        "for",
        "function",
        "get",
        "if",
        "import",
        "in",
        "instanceof",
        "let",
        "new",
        "of",
        "return",
        "set",
        "static",
        "super",
        "switch",
        "throw",
        "try",
        "typeof",
        "var",
        "void",
        "while",
        "with",
        "yield",
    }
)
# Statements whose parenthesized head may be followed by an unbraced body
# ("await": "for await (...)").
_CONTROL_HEADS = frozenset({"if", "while", "for", "with", "await"})
_OPENING = {"(": ")", "[": "]", "{": "}"}
_CLOSING = frozenset(_OPENING.values())
NEWLINE_TOKEN = "\n"  # noqa: S105 (not a secret)


class _Scanner:
    def __init__(self, code: str) -> None:
        self.code = code
        self.pos = 0
        self.tokens: list[JsToken] = []
        self.newline = False
        self.line_start = True

    def _skip_line(self) -> None:
        while self.pos < len(self.code) and self.code[self.pos] not in (
            _LINE_TERMINATORS
        ):
            self.pos += 1

    def _skip_trivia(self) -> None:
        code = self.code
        while self.pos < len(code):
            char = code[self.pos]
            if char in _LINE_TERMINATORS:
                self.newline = True
                self.line_start = True
                self.pos += 1
            elif char in _SPACES or (char.isspace() and char not in "\x1c\x1d\x1e\x1f"):
                self.pos += 1
            elif (
                code.startswith("//", self.pos)
                or code.startswith("<!--", self.pos)
                or (code.startswith("-->", self.pos) and self.line_start)
            ):
                self._skip_line()
            elif code.startswith("/*", self.pos):
                end = code.find("*/", self.pos + 2)
                if end < 0:
                    raise JsSyntaxError("unterminated comment")
                if any(char in _LINE_TERMINATORS for char in code[self.pos : end]):
                    self.newline = True
                    self.line_start = True
                self.pos = end + 2
            else:
                return

    def _emit(self, kind: TokenKind, end: int) -> None:
        self.tokens.append(JsToken(kind, self.code[self.pos : end], self.newline))
        self.pos = end
        self.newline = False
        self.line_start = False

    def _string_end(self, pos: int) -> int:
        quote = self.code[pos]
        index = pos + 1
        while index < len(self.code):
            char = self.code[index]
            if char == "\\":
                index += 2
                continue
            if char == quote:
                return index + 1
            if char in "\n\r":
                break
            index += 1
        raise JsSyntaxError("unterminated string literal")

    def _template_end(self, pos: int) -> int:
        index = pos + 1
        code = self.code
        while index < len(code):
            char = code[index]
            if char == "\\":
                index += 2
                continue
            if char == "`":
                return index + 1
            if code.startswith("${", index):
                index = self._substitution_end(index + 2)
                continue
            index += 1
        raise JsSyntaxError("unterminated template literal")

    def _substitution_end(self, pos: int) -> int:
        """Return the position after the ``}`` that closes a ``${`` substitution."""
        depth = 0
        index = pos
        code = self.code
        while index < len(code):
            char = code[index]
            if char in "'\"":
                index = self._string_end(index)
                continue
            if char == "`":
                index = self._template_end(index)
                continue
            if code.startswith("//", index) or code.startswith("/*", index):
                raise JsSyntaxError("comment inside a template substitution")
            if char == "{":
                depth += 1
            elif char == "}":
                if depth == 0:
                    return index + 1
                depth -= 1
            index += 1
        raise JsSyntaxError("unterminated template substitution")

    def _regex_end(self, pos: int) -> int:
        in_class = False
        index = pos + 1
        code = self.code
        while index < len(code):
            char = code[index]
            if char == "\\":
                index += 2
                continue
            if char in _LINE_TERMINATORS:
                break
            if in_class:
                in_class = char != "]"
            elif char == "[":
                in_class = True
            elif char == "/":
                index += 1
                while index < len(code) and (
                    code[index].isalnum() or code[index] in "_$"
                ):
                    index += 1
                return index
            index += 1
        raise JsSyntaxError("unterminated regular expression literal")

    def _regex_allowed(self) -> bool:
        if not self.tokens:
            return True
        last = self.tokens[-1]
        if last.kind is TokenKind.PUNCT:
            return last.text not in (")", "]")
        if last.kind is TokenKind.NAME:
            return last.text in _REGEX_KEYWORDS
        return False

    def run(self) -> list[JsToken]:
        code = self.code
        while True:
            self._skip_trivia()
            if self.pos >= len(code):
                return self.tokens
            char = code[self.pos]
            if char in "'\"":
                self._emit(TokenKind.STRING, self._string_end(self.pos))
            elif char == "`":
                self._emit(TokenKind.TEMPLATE, self._template_end(self.pos))
            elif char == "\\":
                raise JsSyntaxError("escape outside a literal")
            elif (number := _NUMBER_RE.match(code, self.pos)) is not None and (
                char.isdigit() or (char == "." and number.end() > self.pos + 1)
            ):
                end = number.end()
                if end < len(code) and (code[end].isalnum() or code[end] in "_$"):
                    raise JsSyntaxError("invalid number")
                self._emit(TokenKind.NUMBER, end)
            elif _NAME_RE.match(char):
                rest = _NAME_REST_RE.match(code, self.pos + 1)
                end = rest.end() if rest else self.pos + 1
                self._emit(TokenKind.NAME, end)
            elif char == "/" and self._regex_allowed():
                self._emit(TokenKind.REGEX, self._regex_end(self.pos))
            else:
                for punctuator in _PUNCTUATORS:
                    if code.startswith(punctuator, self.pos) and not (
                        punctuator == "?."
                        and self.pos + 2 < len(code)
                        and code[self.pos + 2].isdigit()
                    ):
                        self._emit(TokenKind.PUNCT, self.pos + len(punctuator))
                        break
                else:
                    self._emit(TokenKind.PUNCT, self.pos + 1)


def tokenize(code: str) -> list[JsToken]:
    """Return the tokens of ``code``; raise :class:`JsSyntaxError` if impossible."""
    return _Scanner(code).run()


def page_scripts(page: str | LoginMarkup) -> list[list[JsToken] | None]:
    """Return the tokens of each inline ``<script>`` that may run (``None``: not analyzable)."""
    scripts: list[list[JsToken] | None] = []
    markup = LoginMarkup(page) if isinstance(page, str) else page
    for script in markup.scripts:
        if script is None:
            scripts.append(None)
            continue
        try:
            scripts.append(tokenize(script))
        except JsSyntaxError:
            scripts.append(None)
    return scripts


def canonical_tokens(tokens: Iterable[JsToken]) -> list[str]:
    """Return the token texts, with the line breaks that can change the program."""
    out: list[str] = []
    previous: JsToken | None = None
    for token in tokens:
        if (
            token.newline_before
            and previous is not None
            and (
                token.text in ("++", "--")
                or (previous.kind is TokenKind.NAME and previous.text in _RESTRICTED)
            )
        ):
            out.append(NEWLINE_TOKEN)
        out.append(token.text)
        previous = token
    return out


def fingerprint_tokens(texts: Sequence[str]) -> str:
    """Return the SHA-256 (hex) of a token sequence, encoded as a compact JSON array."""
    encoded = json.dumps(list(texts), ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("ascii")).hexdigest()


def _matching(tokens: Sequence[JsToken], index: int) -> int | None:
    """Return the index of the bracket closing the one at ``index``."""
    opening = tokens[index].text
    closing = _OPENING[opening]
    depth = 0
    for position in range(index, len(tokens)):
        token = tokens[position]
        if token.kind is not TokenKind.PUNCT:
            continue
        if token.text in _OPENING:
            depth += 1
        elif token.text in _CLOSING:
            depth -= 1
            if depth == 0:
                return position if token.text == closing else None
    return None


@dataclass(frozen=True, slots=True)
class _Function:
    name: str | None
    keyword: int
    params: tuple[int, int]
    """Indices of the parameter list's parentheses."""
    body: tuple[int, int]
    """Indices of the body's braces."""


def _functions(tokens: Sequence[JsToken]) -> list[_Function]:
    """Return every ``function`` with a parameter list and a body."""
    found: list[_Function] = []
    for index, token in enumerate(tokens):
        if token.kind is not TokenKind.NAME or token.text != "function":
            continue
        cursor = index + 1
        if cursor < len(tokens) and tokens[cursor].text == "*":
            cursor += 1
        name: str | None = None
        if cursor < len(tokens) and tokens[cursor].kind is TokenKind.NAME:
            name = tokens[cursor].text
            cursor += 1
        if cursor >= len(tokens) or tokens[cursor].text != "(":
            continue
        close = _matching(tokens, cursor)
        if close is None or close + 1 >= len(tokens) or tokens[close + 1].text != "{":
            continue
        end = _matching(tokens, close + 1)
        if end is None:
            continue
        found.append(_Function(name, index, (cursor, close), (close + 1, end)))
    return found


@dataclass(frozen=True, slots=True)
class Fingerprint:
    """A named function of the page: how often it is defined, and its fingerprint."""

    definitions: int
    """``function <name>(...)`` definitions in the page's inline scripts."""

    redefinitions: int
    """Other writes of the name (assignments, ``var <name>``...)."""

    scripts_unreadable: int
    """Inline scripts that could not be tokenized (they are not analyzed)."""

    tokens: int | None = None
    """Token count of the only definition (``None`` unless exactly one)."""

    sha256: str | None = None
    """Fingerprint of the only definition (``None`` unless exactly one)."""

    script: int | None = None
    """Index of the inline script that defines it."""


def function_defined_once(page: str | LoginMarkup, name: str) -> bool:
    """Return whether the page defines the function ``name`` once and never writes it.

    Exactly one ``function <name>(...) {...}`` that starts a page-level
    statement, no other declaration, definition or write of the name (a
    nested function of that name counts as one), and every inline script
    readable: the same rule as for a login page's submit handler (see
    :func:`handler_fingerprint`). Only then does the name identify one
    function scope (see :meth:`VariableFacts.in_scope`).
    """
    fingerprint = handler_fingerprint(page, name)
    return (
        fingerprint.definitions == 1
        and fingerprint.redefinitions == 0
        and fingerprint.scripts_unreadable == 0
    )


def handler_fingerprint(page: str | LoginMarkup, name: str) -> Fingerprint:
    """Return the fingerprint of the function ``name`` defined in the page's scripts.

    The fingerprint is the SHA-256 of :func:`canonical_tokens` of the
    definition, from the ``function`` keyword to its closing brace. It is
    only computed when the page defines the function exactly once, and never
    assigns or declares the name otherwise.
    """
    scripts = page_scripts(page)
    definitions: list[tuple[int, Sequence[JsToken], _Function]] = []
    redefinitions = 0
    for number, tokens in enumerate(scripts):
        if tokens is None:
            continue
        functions = _functions(tokens)
        depths = _depths(tokens)
        page_definitions = [
            function
            for function in functions
            if function.name == name
            and _page_statement(tokens, depths, function.keyword)
        ]
        definitions.extend((number, tokens, function) for function in page_definitions)
        facts = _facts(tokens, name, functions)
        # Each page-level definition is already counted as a function write.
        redefinitions += (
            len(facts.declarations) + len(facts.writes) - len(page_definitions)
        )
    unreadable = sum(1 for tokens in scripts if tokens is None)
    if len(definitions) != 1:
        return Fingerprint(len(definitions), redefinitions, unreadable)
    number, defining, function = definitions[0]
    texts = canonical_tokens(defining[function.keyword : function.body[1] + 1])
    return Fingerprint(
        1, redefinitions, unreadable, len(texts), fingerprint_tokens(texts), number
    )


# -- Variables -----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Write:
    """One place where the code writes a variable, other than its declaration."""

    kind: str
    """``assign``, ``update`` (``++``/``--``), ``function``, ``parameter``,
    ``catch`` or ``loop`` (``for (x in/of ...)``)."""

    statement: tuple[str, ...]
    """For ``assign``: the tokens from the name to the ``;`` that ends the
    statement (empty if it does not end with one)."""

    member: bool
    """Whether the name is written as a property (``x.name = ...``)."""

    in_function: bool
    """Whether the write is inside a function body."""

    local: bool = False
    """Whether the write is to a function's own variable of that name, never
    the page's: a plain (not member) write inside a function that declares the
    name itself (``var`` anywhere in its body, ``let``/``const`` directly in
    its body, or a parameter), or that parameter itself."""

    function: str | None = None
    """For a :attr:`local` write: the name of the function whose own variable
    it writes, the innermost enclosing one that declares the name itself
    (``None`` for an anonymous function, and for every other write)."""


@dataclass(frozen=True, slots=True)
class Declaration:
    """One ``var``/``let``/``const`` declaration of a variable."""

    initializer: tuple[JsToken, ...]
    """The initializer's tokens (empty without ``=``)."""

    complete: bool
    """Whether the initializer ends with ``;`` or ``,`` (no other tokens follow)."""

    top_level: bool = False
    """Whether the declaration is a page-level statement of its script: not
    inside any function, block, condition or expression."""

    in_function: bool = False
    """Whether the declaration is inside a function body: it declares a
    variable of that function, never the page's."""

    function: str | None = None
    """The name of the innermost function whose body holds the declaration
    (``None`` outside functions and in an anonymous function): the scope it
    belongs to (see :meth:`VariableFacts.in_scope`)."""

    own: bool = True
    """Whether it declares its scope's own variable: ``var`` (anywhere in the
    scope, also in a block or a loop head) or ``let``/``const`` directly in
    the scope. ``let``/``const`` in a nested block declare a variable of that
    block only."""


@dataclass(frozen=True, slots=True)
class VariableFacts:
    """How the page's inline scripts declare and write one variable."""

    declarations: tuple[Declaration, ...] = ()
    writes: tuple[Write, ...] = ()
    scripts_unreadable: int = 0

    def literal(self) -> JsToken | None:
        """Return the literal of the only declaration, if it is exactly one literal.

        The initializer must be a single string or number token (optionally
        a negative number), complete (ended by ``;`` or ``,``).
        """
        if len(self.declarations) != 1:
            return None
        declaration = self.declarations[0]
        if not declaration.complete or len(declaration.initializer) != 1:
            return None
        token = declaration.initializer[0]
        if token.kind in (TokenKind.STRING, TokenKind.NUMBER):
            return token
        return None

    @property
    def stable(self) -> bool:
        """Declared once with a complete literal and never written otherwise."""
        return (
            self.scripts_unreadable == 0
            and self.literal() is not None
            and not self.writes
        )

    @property
    def page_level(self) -> bool:
        """Declared exactly once, as a page-level statement (see :class:`Declaration`)."""
        return len(self.declarations) == 1 and self.declarations[0].top_level

    def in_scope(self, function: str | None) -> VariableFacts:
        """Return the facts about one scope's variable of that name.

        ``None`` is the page's own variable: the declarations outside every
        function body and the writes that reach it (all but those to a
        function's own variable of that name, see :attr:`Write.local`;
        member and computed-member writes always count). A name is the
        function of that name's own variable: the declarations its body
        holds outside nested functions (:attr:`Declaration.function`) and the
        writes to its own variable (from its body or a nested function that
        does not declare the name itself, and its parameter of that name).
        Every other scope's declarations and writes are left out: they
        cannot change this variable.

        The name must identify one function (see
        :func:`function_defined_once`); these facts do not check that.
        """
        if function is None:
            return VariableFacts(
                tuple(d for d in self.declarations if not d.in_function),
                tuple(write for write in self.writes if not write.local),
                self.scripts_unreadable,
            )
        return VariableFacts(
            tuple(
                d for d in self.declarations if d.in_function and d.function == function
            ),
            tuple(
                write
                for write in self.writes
                if write.local and write.function == function
            ),
            self.scripts_unreadable,
        )

    def page_variable(self) -> VariableFacts:
        """Return the facts about the page's own variable (``in_scope(None)``)."""
        return self.in_scope(None)


def _in_any(index: int, spans: Iterable[tuple[int, int]]) -> bool:
    return any(start < index < end for start, end in spans)


def _statement(tokens: Sequence[JsToken], start: int) -> tuple[str, ...]:
    """Return the tokens from ``start`` to the ``;`` that ends the statement."""
    depth = 0
    for index in range(start, len(tokens)):
        token = tokens[index]
        if token.kind is TokenKind.PUNCT:
            if token.text in _OPENING:
                depth += 1
            elif token.text in _CLOSING:
                depth -= 1
                if depth < 0:
                    return ()
            elif token.text == ";" and depth == 0:
                return tuple(t.text for t in tokens[start : index + 1])
    return ()


def _depths(tokens: Sequence[JsToken]) -> list[int]:
    """Return, for each token, how many brackets are open before it."""
    depths: list[int] = []
    depth = 0
    for token in tokens:
        if token.kind is TokenKind.PUNCT and token.text in _CLOSING:
            depth = max(depth - 1, 0)
        depths.append(depth)
        if token.kind is TokenKind.PUNCT and token.text in _OPENING:
            depth += 1
    return depths


def _page_statement(
    tokens: Sequence[JsToken], depths: Sequence[int], index: int
) -> bool:
    """Return whether ``tokens[index]`` starts a statement of the page itself.

    At bracket depth zero: first in its script, after ``;`` or ``}``, or after
    a line break that ends a complete expression (automatic semicolon
    insertion): a number, a string, a name that is not a keyword, ``]``, or
    the ``)`` of anything but an ``if``/``while``/``for``/``with`` head. Never
    an unbraced control body or a part of an expression.
    """
    if depths[index] != 0:
        return False
    if index == 0 or tokens[index - 1].text in (";", "}"):
        return True
    previous = tokens[index - 1]
    if not tokens[index].newline_before:
        return False
    if previous.kind in (TokenKind.NUMBER, TokenKind.STRING):
        return True
    if previous.kind is TokenKind.NAME:
        return previous.text not in _NEVER_ENDS_EXPRESSION
    if previous.kind is not TokenKind.PUNCT or previous.text not in (")", "]"):
        return False
    if previous.text == "]":
        return True
    opening = next((p for p in range(index - 2, -1, -1) if depths[p] == 0), None)
    return (
        opening is not None
        and tokens[opening].text == "("
        and (opening == 0 or tokens[opening - 1].text not in _CONTROL_HEADS)
    )


def _innermost(functions: Iterable[_Function], index: int) -> _Function | None:
    """Return the innermost function whose body contains ``tokens[index]``."""
    inner: _Function | None = None
    for function in functions:
        start, end = function.body
        if start < index < end and (inner is None or start > inner.body[0]):
            inner = function
    return inner


def _parameter_owners(
    tokens: Sequence[JsToken],
    depths: Sequence[int],
    functions: Sequence[_Function],
    name: str,
) -> dict[int, _Function]:
    """Return ``{index: function}`` for each parameter named ``name``.

    A parameter is a name directly in the parameter list (not in a default
    value or a pattern): after ``(``, ``,`` or ``...`` and before ``,``,
    ``)`` or ``=``.
    """
    owners: dict[int, _Function] = {}
    for function in functions:
        start, end = function.params
        for index in range(start + 1, end):
            token = tokens[index]
            if (
                token.kind is TokenKind.NAME
                and token.text == name
                and depths[index] == depths[start] + 1
                and tokens[index - 1].text in ("(", ",", "...")
                and tokens[index + 1].text in (",", ")", "=")
            ):
                owners[index] = function
    return owners


def _declarations(
    tokens: Sequence[JsToken],
    name: str,
    functions: Sequence[_Function],
    depths: Sequence[int],
) -> tuple[list[Declaration], set[int], list[_Function]]:
    """Return the declarations of ``name`` and where they are.

    Also the indices of their name tokens and the functions that declare
    ``name`` for themselves (``var`` anywhere in the body, outside nested
    functions, or ``let``/``const`` directly in the body).
    """
    found: list[Declaration] = []
    positions: set[int] = set()
    scopes: list[_Function] = []
    for index, token in enumerate(tokens):
        if token.kind is not TokenKind.NAME or token.text not in _DECLARATION_KEYWORDS:
            continue
        cursor = index + 1
        while cursor < len(tokens) and tokens[cursor].kind is TokenKind.NAME:
            declared = cursor
            cursor += 1
            initializer: list[JsToken] = []
            complete = False
            if cursor < len(tokens) and tokens[cursor].text == "=":
                cursor += 1
                depth = 0
                while cursor < len(tokens):
                    current = tokens[cursor]
                    if current.kind is TokenKind.PUNCT:
                        if current.text in _OPENING:
                            depth += 1
                        elif current.text in _CLOSING:
                            depth -= 1
                            if depth < 0:
                                break
                        elif current.text in ";," and depth == 0:
                            complete = True
                            break
                    initializer.append(current)
                    cursor += 1
            elif cursor < len(tokens) and tokens[cursor].text in ";,":
                complete = True
            if tokens[declared].text == name:
                owner = _innermost(functions, index)
                level = 0 if owner is None else depths[owner.body[0]] + 1
                own = token.text == "var" or depths[index] == level
                found.append(
                    Declaration(
                        tuple(initializer),
                        complete,
                        _page_statement(tokens, depths, index),
                        in_function=owner is not None,
                        function=None if owner is None else owner.name,
                        own=own,
                    )
                )
                positions.add(declared)
                if owner is not None and own:
                    scopes.append(owner)
            if cursor < len(tokens) and tokens[cursor].text == ",":
                cursor += 1
                continue
            break
    return found, positions, scopes


def _facts(
    tokens: Sequence[JsToken], name: str, functions: Sequence[_Function]
) -> VariableFacts:
    depths = _depths(tokens)
    declarations, declared, scopes = _declarations(tokens, name, functions, depths)
    owners = _parameter_owners(tokens, depths, functions, name)
    scopes.extend(owners.values())
    parameters = {
        index
        for function in functions
        for index in range(function.params[0] + 1, function.params[1])
    }
    bodies = [function.body for function in functions]
    writes: list[Write] = []
    for index, token in enumerate(tokens):
        if token.kind is TokenKind.STRING:
            if (write := _computed_write(tokens, index, name, bodies)) is not None:
                writes.append(write)
            continue
        if token.kind is not TokenKind.NAME or token.text != name or index in declared:
            continue
        previous = tokens[index - 1].text if index else ""
        following = tokens[index + 1].text if index + 1 < len(tokens) else ""
        member = previous in (".", "?.")
        in_function = _in_any(index, bodies)
        kind: str | None = None
        statement: tuple[str, ...] = ()
        if following in ASSIGNMENT_OPERATORS:
            kind = "assign"
            statement = _statement(tokens, index)
        elif following in ("++", "--") or previous in ("++", "--"):
            kind = "update"
        elif previous == "function":
            kind = "function"
        elif index in parameters:
            kind = "parameter"
        elif previous == "(" and index >= 2 and tokens[index - 2].text == "catch":
            kind = "catch"
        elif (
            following in ("in", "of")
            and previous == "("
            and index >= 2
            and tokens[index - 2].text == "for"
        ):
            kind = "loop"
        if kind is not None:
            # The variable written: the parameter's function, else (a plain
            # write) the innermost enclosing function that declares the name
            # itself; members and everything else reach the page's.
            binding = owners.get(index) or (
                None if member else _innermost(scopes, index)
            )
            writes.append(
                Write(
                    kind,
                    statement,
                    member,
                    in_function,
                    binding is not None,
                    None if binding is None else binding.name,
                )
            )
    return VariableFacts(tuple(declarations), tuple(writes))


def _computed_write(
    tokens: Sequence[JsToken],
    index: int,
    name: str,
    bodies: Sequence[tuple[int, int]],
) -> Write | None:
    """Return the write of ``<object>['name'] = ...`` (or ``++``/``--``) at ``index``."""
    if not (
        0 < index < len(tokens) - 1
        and tokens[index - 1].text == "["
        and tokens[index + 1].text == "]"
        and decode_js_string(tokens[index].text[1:-1]) == name
    ):
        return None
    following = tokens[index + 2].text if index + 2 < len(tokens) else ""
    before = tokens[index - 3].text if index >= 3 else ""
    if following in ASSIGNMENT_OPERATORS:
        kind = "assign"
    elif following in ("++", "--") or before in ("++", "--"):
        kind = "update"
    else:
        return None
    return Write(kind, (), True, _in_any(index, bodies))


def variable_facts(
    page: str | LoginMarkup, names: Iterable[str]
) -> dict[str, VariableFacts]:
    """Return how the page's inline scripts declare and write each of ``names``."""
    wanted = list(dict.fromkeys(names))
    declarations: dict[str, list[Declaration]] = {name: [] for name in wanted}
    writes: dict[str, list[Write]] = {name: [] for name in wanted}
    unreadable = 0
    for tokens in page_scripts(page):
        if tokens is None:
            unreadable += 1
            continue
        functions = _functions(tokens)
        for name in wanted:
            facts = _facts(tokens, name, functions)
            declarations[name].extend(facts.declarations)
            writes[name].extend(facts.writes)
    return {
        name: VariableFacts(tuple(declarations[name]), tuple(writes[name]), unreadable)
        for name in wanted
    }
