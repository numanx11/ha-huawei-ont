"""Read the login controls and inline classic scripts from the login document."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from html.parser import HTMLParser

# The JavaScript MIME type essences of the HTML standard: a script element
# whose type string is one of them (ASCII case-insensitive) runs as a classic
# script.
_JAVASCRIPT_TYPES = frozenset(
    {
        "application/ecmascript",
        "application/javascript",
        "application/x-ecmascript",
        "application/x-javascript",
        "text/ecmascript",
        "text/javascript",
        "text/javascript1.0",
        "text/javascript1.1",
        "text/javascript1.2",
        "text/javascript1.3",
        "text/javascript1.4",
        "text/javascript1.5",
        "text/jscript",
        "text/livescript",
        "text/x-ecmascript",
        "text/x-javascript",
    }
)
# Foreign content: its elements are in the document (their IDs count) and an
# SVG script runs, but neither is analyzed.
_FOREIGN = frozenset({"svg", "math"})


class _Script(Enum):
    CLASSIC = "classic"
    """Runs as a classic script: its text is analyzed."""

    INERT = "inert"
    """Never runs its own text (an external script or a data block)."""

    UNKNOWN = "unknown"
    """May run but cannot be analyzed (a module, legacy attributes...)."""


def _script_kind(attrs: list[tuple[str, str | None]]) -> _Script:
    """Classify a ``<script>`` start tag the way a browser decides to run it.

    Code that may run is never skipped: what cannot be analyzed counts as an
    unreadable script, so the page's facts stay incomplete (and the login
    page matches no entry).
    """
    values = {key: value or "" for key, value in attrs}
    if "src" in values:
        return _Script.INERT
    if len(values) != len(attrs) or {"for", "event", "nomodule"} & values.keys():
        return _Script.UNKNOWN
    kind, language = values.get("type"), values.get("language")
    if kind == "" or (kind is None and not language):
        type_string = "text/javascript"
    elif kind is not None:
        type_string = kind.strip(" \t\n\f\r").lower()
    else:
        type_string = f"text/{language}".lower()
    if type_string in _JAVASCRIPT_TYPES:
        return _Script.CLASSIC
    if type_string == "module" or type_string.split(";", 1)[0].strip() in (
        _JAVASCRIPT_TYPES
    ):
        return _Script.UNKNOWN
    return _Script.INERT


@dataclass(frozen=True, slots=True)
class LoginInput:
    """An enabled input and its enclosing form (zero for a formless page)."""

    attrs: dict[str, str]
    form: int


class LoginMarkup(HTMLParser):
    """Collect controls by exact ID and scripts that can declare page globals."""

    _INACTIVE = frozenset(
        [
            "template",
            "noscript",
            "textarea",
            "title",
            "style",
            "iframe",
            "xmp",
            "noembed",
            "noframes",
            "plaintext",
            "svg",
            "math",
        ]
    )
    _VOID = frozenset(
        [
            "area",
            "base",
            "br",
            "col",
            "embed",
            "hr",
            "img",
            "input",
            "link",
            "meta",
            "param",
            "source",
            "track",
            "wbr",
        ]
    )

    def __init__(self, page: str) -> None:
        """Parse one complete response, retaining no executable objects."""
        super().__init__()
        self.scripts: list[str | None] = []
        """Each script that may run, in order (``None``: it cannot be analyzed)."""
        self._controls: dict[str, LoginInput | None] = {}
        self._form = 0
        self._form_count = 0
        self._inactive: list[str] = []
        self._disabled: list[str] = []
        self._script: list[str] | None = None
        self.feed(page)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Register actual elements and mark the start of an inline script."""
        if self._inactive:
            if tag in self._INACTIVE:
                self._inactive.append(tag)
            if _FOREIGN & set(self._inactive):
                # In the document, but never a usable control or analyzed code.
                for key, value in attrs:
                    if key == "id" and value:
                        self._controls[value] = None
                if tag == "script":
                    self.scripts.append(None)
            return
        if tag in self._INACTIVE:
            self._inactive.append(tag)
            # Its children are inert, but the container itself has a document ID.
            for key, value in attrs:
                if key == "id" and value:
                    self._controls[value] = None
            return
        if tag == "input":
            # The password field repeats this autofill hint. It plays no part
            # in identifying an input, its form owner or its event binding.
            attrs = [(key, value) for key, value in attrs if key != "autocomplete"]
        attributes = {key: value or "" for key, value in attrs}
        unique = len(attributes) == len(attrs)
        if tag == "form":
            self._form_count += 1
            self._form = self._form_count
        if tag == "script":
            kind = _script_kind(attrs)
            if kind is _Script.CLASSIC:
                self._script = []
            elif kind is _Script.UNKNOWN:
                self.scripts.append(None)
        disabled = (
            "hidden" in attributes
            or "inert" in attributes
            or (tag == "fieldset" and "disabled" in attributes)
        )
        if tag not in self._VOID and (disabled or tag in self._disabled):
            self._disabled.append(tag)
        for key, value in attrs:
            if key == "id" and value:
                usable = (
                    tag == "input"
                    and unique
                    and value not in self._controls
                    and not self._disabled
                    and not disabled
                    and not ({"disabled", "form"} & attributes.keys())
                )
                self._controls[value] = (
                    LoginInput(attributes, self._form) if usable else None
                )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """A trailing slash on an HTML template or container does not close it."""
        self.handle_starttag(tag, attrs)
        if tag == "script":
            # HTML treats <script/> as an open raw-text element.
            self.set_cdata_mode(tag)

    def handle_data(self, data: str) -> None:
        """Keep the original text of an executable script."""
        if self._script is not None:
            self._script.append(data)

    def handle_endtag(self, tag: str) -> None:
        """Finish a script or leave an inactive subtree."""
        if self._inactive:
            if self._inactive[-1] == tag:
                self._inactive.pop()
        elif tag == "script" and self._script is not None:
            self.scripts.append("".join(self._script))
            self._script = None
        else:
            if tag == "form":
                self._form = 0
            if self._disabled and self._disabled[-1] == tag:
                self._disabled.pop()

    def control(self, element_id: str, kind: str | None = None) -> LoginInput | None:
        """Return the unique enabled input with the requested ID and type."""
        control = self._controls.get(element_id)
        if (
            control is not None
            and kind is not None
            # A missing or empty type is a text input.
            and (control.attrs.get("type") or "text").lower() != kind
        ):
            return None
        return control
