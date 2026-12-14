"""Redaction of identifying data in raw ONT pages.

Used by the developer CLI so that users can share the pages of their ONT as
test fixtures. Redaction is deliberately aggressive: a false positive costs a
little fidelity in a fixture, a false negative publishes somebody's serial
number. Replacement values keep the original shape (length, separators) so
parsers still see realistic input, and come from documentation ranges
(RFC 5737 / RFC 3849 / RFC 7042).

Contributors must still review the output before publishing it: free text
fields (for example an ISP specific description) cannot be recognized
generically; ``extra`` lets the caller redact such strings explicitly.
"""

from __future__ import annotations

import base64
import binascii
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
import html
import ipaddress
import re
from typing import TypeGuard
from urllib.parse import quote, quote_plus

from .jsparse import extract_js_vars, extract_records, normalize_key
from .registry import entries

__all__ = ["RedactionResult", "is_sensitive_name", "redact_page"]

# Addresses that identify nobody and that parsers or readers may rely on.
_KEEP_IPV4 = frozenset(
    {"192.168.100.1", "0.0.0.0", "127.0.0.1", "255.255.255.255"}  # noqa: S104
)

_HEX_ESCAPE = r"\\x[0-9a-fA-F]{2}"
_DOT = r"(?:\.|\\x2[eE])"
_IPV4_RE = re.compile(
    rf"(?<![\w.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:{_DOT}(?:25[0-5]|2[0-4]\d|1?\d?\d)){{3}}(?![\w.]|\\x2[eE])"
)
_MAC_SEP = r"(?::|-|\\x3[aA]|\\x2[dD])"
_MAC_RE = re.compile(
    rf"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{{2}}{_MAC_SEP}){{5}}[0-9A-Fa-f]{{2}}(?![0-9A-Fa-f])"
)
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}(?::|\\x3[aA])){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
# Vendor-specific PON serial numbers: 4 letter vendor id + 8 hex digits
# (HWTC1234ABCD), and the same as 16 hex digits (48575443 + 8 hex digits).
_PON_SN_RE = re.compile(r"\b([A-Z]{4})(-?)([0-9A-Fa-f]{8})\b")
_PON_SN_HEX_RE = re.compile(r"\b([0-9A-Fa-f]{8})([0-9A-Fa-f]{8})\b")
_LONG_HEX_RE = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{20,}(?![0-9A-Za-z])")
_TOKEN_ASSIGN_RE = re.compile(
    r"((?:X_HW_Token|onttoken|hwonttoken|token|sid|csrf\w*|randcode|rid)[\"']?\s*"
    r"(?:=|:|value\s*=)\s*[\"']?)"
    r"([0-9A-Za-z+/=_-]{6,})",
    re.IGNORECASE,
)
# Tokens handed out by a function that returns a literal (or an array of them).
_TOKEN_RETURN_RE = re.compile(
    r"""(function\s*[\w$]*\s*\(\s*\)\s*\{\s*return\s*\[?\s*['"])([^'"]{6,})(['"])"""
)
_SENSITIVE_PARTS = (
    "alias",
    "description",
    "remark",
    "location",
    "contact",
    "customer",
    "subscriber",
    "serial",
    "mac",
    "loid",
    "password",
    "passwd",
    "pwd",
    "psk",
    "token",
    "ssid",
    "username",
    "userid",
    "account",
    "ipaddr",
    "ipv4",
    "ipv6",
    "gateway",
    "dns",
    "secret",
    "wpakey",
    "wepkey",
    "presharedkey",
    "deviceid",
    "equipmentid",
    "regid",
)
_SENSITIVE_EXACT = frozenset({"sn", "ip", "key", "user", "ponsn", "esn", "imei"})
_DOC_MAC_PAIRS = ("00", "00", "5E", "00", "53")
_HARMLESS_VALUES = frozenset(
    {
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "enable",
        "enabled",
        "disable",
        "disabled",
        "yes",
        "no",
        "on",
        "off",
        "n/a",
        "---",
    }
)


def is_sensitive_name(name: str) -> bool:
    """Return ``True`` if a field or variable name suggests identifying data."""
    key = normalize_key(name)
    if not key:
        return False
    if key in _SENSITIVE_EXACT or key.endswith("sn") or key.startswith("sn"):
        return True
    return any(part in key for part in _SENSITIVE_PARTS)


@dataclass(slots=True)
class RedactionResult:
    """A redacted page and how many replacements of each kind were made."""

    text: str
    counts: Counter[str] = field(default_factory=Counter)


def _js_escaped(value: str) -> str:
    r"""Return ``value`` the way Huawei pages escape it (``\xHH`` for symbols)."""
    return "".join(
        char if char.isalnum() else f"\\x{ord(char):02x}"
        for char in value
        if ord(char) < 0x100
    )


def _variants(value: str) -> set[str]:
    """Return the ways a page or a login request may spell ``value``."""
    encoded = value.encode()
    variants = {
        value,
        _js_escaped(value),
        html.escape(value),
        quote(value, safe=""),
        quote_plus(value, safe=""),
        base64.b64encode(encoded).decode("ascii"),
        base64.b64encode(encoded).decode("ascii").rstrip("="),
        binascii.hexlify(encoded).decode("ascii"),
    }
    return {variant for variant in variants if len(variant) >= 3}


def _shape_preserving_mask(value: str) -> str:
    """Replace letters and digits by ``X``/``0`` keeping separators and length."""
    return "".join(
        "0" if char.isdigit() else "X" if char.isalpha() else char for char in value
    )


class _Redactor:
    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self._ipv4_map: dict[str, str] = {}
        self._ipv6_map: dict[str, str] = {}
        self._mac_map: dict[str, int] = {}

    def sub(
        self,
        kind: str,
        pattern: re.Pattern[str],
        replace: Callable[[re.Match[str]], str],
        text: str,
    ) -> str:
        def _wrapped(match: re.Match[str]) -> str:
            replacement = replace(match)
            if replacement != match.group(0):
                self.counts[kind] += 1
            return replacement

        return pattern.sub(_wrapped, text)

    def literal(self, kind: str, value: str, replacement: str, text: str) -> str:
        variants = _variants(value)
        for variant in sorted(variants, key=len, reverse=True):
            if variant and variant in text:
                self.counts[kind] += text.count(variant)
                text = text.replace(variant, replacement)
        return text

    def ipv4(self, match: re.Match[str]) -> str:
        raw = match.group(0)
        plain = re.sub(r"\\x2[eE]", ".", raw)
        if plain in _KEEP_IPV4 or _is_netmask(plain):
            return raw
        if plain not in self._ipv4_map:
            self._ipv4_map[plain] = f"192.0.2.{len(self._ipv4_map) % 254 + 1}"
        replacement = self._ipv4_map[plain]
        return replacement if "." in raw else replacement.replace(".", "\\x2e")

    def ipv6(self, match: re.Match[str]) -> str:
        raw = match.group(0)
        plain = re.sub(r"\\x3[aA]", ":", raw)
        try:
            address = ipaddress.IPv6Address(plain)
        except ValueError:
            return raw
        if address.is_loopback or address.is_unspecified:
            return raw
        if plain not in self._ipv6_map:
            self._ipv6_map[plain] = f"2001:db8::{len(self._ipv6_map) + 1:x}"
        replacement = self._ipv6_map[plain]
        return replacement if ":" in raw else replacement.replace(":", "\\x3a")

    def mac(self, match: re.Match[str]) -> str:
        raw = match.group(0)
        pairs = re.findall(r"[0-9A-Fa-f]{2}", re.sub(_MAC_SEP, " ", raw))
        if len(pairs) != 6:
            return raw
        if all(pair == "00" for pair in pairs) or all(
            pair.upper() == "FF" for pair in pairs
        ):
            return raw
        key = "".join(pairs).upper()
        index = self._mac_map.setdefault(key, len(self._mac_map) + 1) % 256
        replacement_pairs = [*_DOC_MAC_PAIRS, f"{index:02X}"]
        separators = re.findall(_MAC_SEP, raw)
        out = replacement_pairs[0]
        for separator, pair in zip(separators, replacement_pairs[1:], strict=False):
            out += separator + pair
        return out


def _is_netmask(address: str) -> bool:
    try:
        value = int(ipaddress.IPv4Address(address))
    except ValueError:
        return False
    inverted = ~value & 0xFFFFFFFF
    return value != 0 and (inverted & (inverted + 1)) == 0


def _pon_sn(match: re.Match[str]) -> str:
    vendor, dash, _ = match.groups()
    if vendor.upper() != vendor or not vendor.isalpha():
        return match.group(0)
    return f"{vendor}{dash}00000000"


def _pon_sn_hex(match: re.Match[str]) -> str:
    vendor_hex = match.group(1)
    try:
        vendor = bytes.fromhex(vendor_hex).decode("ascii")
    except (UnicodeDecodeError, ValueError):
        return match.group(0)
    if len(vendor) == 4 and vendor.isalpha() and vendor.isupper():
        return f"{vendor_hex}00000000"
    return match.group(0)


def _token(match: re.Match[str]) -> str:
    if len(match.group(2)) < 6:
        return match.group(0)
    return match.group(1) + "0" * len(match.group(2))


def _sensitive_positions() -> dict[str, frozenset[int]]:
    """Return the identifying record arguments of every verified entry's pages."""
    positions: dict[str, frozenset[int]] = {}
    for entry in entries():
        for record, indices in entry.layout.sensitive_positions.items():
            positions[record] = positions.get(record, frozenset()) | indices
    return positions


def _is_redactable_value(value: str | None) -> TypeGuard[str]:
    """Return ``True`` for values worth redacting everywhere in the page."""
    if not value or len(value) < 3 or value.lower() in _HARMLESS_VALUES:
        return False
    return not (value.isdigit() and len(value) <= 3)


def redact_page(text: str, *, extra: Iterable[str] = ()) -> RedactionResult:
    """Redact identifying data from one page.

    ``extra`` are literal strings to redact as well (credentials the caller
    used, an ISP name, ...). Strings shorter than three characters are ignored
    to avoid mangling the page.
    """
    redactor = _Redactor()

    for secret in sorted({item for item in extra if len(item) >= 3}, key=len)[::-1]:
        text = redactor.literal("extra", secret, "REDACTED", text)

    # Collect identifying field values before patterns rewrite the page, then
    # let the shape-aware patterns go first (they keep a serial number's
    # vendor prefix and a MAC's separators), and mask what they left.
    sensitive_values: set[str] = set()
    public_values: set[str] = set()
    positional: set[str] = set()
    named_values: list[tuple[str, str | None]] = list(extract_js_vars(text).items())
    sensitive_positions = _sensitive_positions()
    for record in extract_records(text):
        positions = sensitive_positions.get(record.type_name, frozenset())
        for index, value in enumerate(record.args):
            if index in positions and _is_redactable_value(value):
                positional.add(value)
            name = record.params[index] if index < len(record.params) else ""
            named_values.append((name, value))
    for name, value in named_values:
        if not _is_redactable_value(value):
            continue
        if is_sensitive_name(name):
            sensitive_values.add(value)
        else:
            public_values.add(value)
    # An alias that merely repeats the model name stays readable; values at
    # identifying positions of the known records never do.
    sensitive_values = (sensitive_values - public_values) | positional

    text = redactor.sub("token", _TOKEN_ASSIGN_RE, _token, text)
    text = redactor.sub(
        "token",
        _TOKEN_RETURN_RE,
        lambda match: match.group(1) + "0" * len(match.group(2)) + match.group(3),
        text,
    )
    text = redactor.sub("serial", _PON_SN_RE, _pon_sn, text)
    text = redactor.sub("serial", _PON_SN_HEX_RE, _pon_sn_hex, text)
    text = redactor.sub("mac", _MAC_RE, redactor.mac, text)
    text = redactor.sub("ipv6", _IPV6_RE, redactor.ipv6, text)
    text = redactor.sub("ipv4", _IPV4_RE, redactor.ipv4, text)
    for sensitive in sorted(sensitive_values, key=len, reverse=True):
        text = redactor.literal(
            "field", sensitive, _shape_preserving_mask(sensitive), text
        )
    text = redactor.sub(
        "hex", _LONG_HEX_RE, lambda match: "0" * len(match.group(0)), text
    )
    return RedactionResult(text=text, counts=redactor.counts)
