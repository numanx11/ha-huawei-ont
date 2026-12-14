"""HTTPS certificate pinning helpers.

ONTs ship self-signed certificates, so a trusted chain cannot be expected.
Instead the owner confirms the SHA-256 fingerprint of the certificate once
(for example against the browser's certificate viewer) and every later HTTPS
connection is checked against it with ``aiohttp.Fingerprint``, before any
request is sent on the connection.
"""

from __future__ import annotations

import asyncio
from contextlib import suppress
import hashlib
import re
import ssl

from yarl import URL

from .client import normalize_url
from .exceptions import HuaweiOntConnectionError

__all__ = ["certificate_fingerprint", "format_fingerprint", "normalize_fingerprint"]

_HEX_RE = re.compile(r"[0-9a-f]{64}")
_TIMEOUT = 10.0


def normalize_fingerprint(value: str) -> str:
    """Return a SHA-256 fingerprint as 64 lowercase hex digits.

    Accepts the usual notations (``AB:CD:...``, spaces, an optional
    ``sha256`` prefix). Raises :class:`ValueError` for anything else.
    """
    text = value.strip().lower()
    for prefix in ("sha-256", "sha256"):
        if text.startswith(prefix):
            text = text[len(prefix) :].lstrip(" :=")
    text = re.sub(r"[\s:]", "", text)
    if not _HEX_RE.fullmatch(text):
        raise ValueError("A SHA-256 fingerprint has 64 hexadecimal digits")
    return text


def format_fingerprint(fingerprint: str) -> str:
    """Return ``AB:CD:...`` for display."""
    text = normalize_fingerprint(fingerprint).upper()
    return ":".join(text[index : index + 2] for index in range(0, len(text), 2))


def _no_verify_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def certificate_fingerprint(
    url: str, *, ssl_context: ssl.SSLContext | None = None
) -> str:
    """Return the SHA-256 fingerprint of the certificate an HTTPS address presents.

    Only a TLS handshake takes place: no HTTP request, no credentials. The
    result is not trustworthy by itself; show it to the owner to compare
    with an independent view before pinning it.
    """
    parsed = URL(normalize_url(url))
    if parsed.scheme != "https" or parsed.host is None:
        raise ValueError("Only https:// addresses have a certificate")
    context = ssl_context or _no_verify_context()
    try:
        async with asyncio.timeout(_TIMEOUT):
            _, writer = await asyncio.open_connection(
                parsed.host, parsed.port, ssl=context
            )
    except (OSError, TimeoutError, ssl.SSLError):
        raise HuaweiOntConnectionError("Could not read the ONT's certificate") from None
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
    finally:
        writer.close()
        with suppress(OSError, ssl.SSLError):
            await writer.wait_closed()
    if not der:
        raise HuaweiOntConnectionError("The ONT presented no certificate")
    return hashlib.sha256(der).hexdigest()
