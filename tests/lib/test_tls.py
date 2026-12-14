"""Tests for the certificate pinning helpers."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

from aiohttp import web
from aiohttp.test_utils import TestServer
import pytest

from custom_components.huawei_ont_monitor.huawei_ont import (
    HuaweiOntConnectionError,
    certificate_fingerprint,
    format_fingerprint,
    normalize_fingerprint,
)

from .conftest import Certificate

HEX = "ab" * 32


@pytest.mark.parametrize(
    "value",
    [
        HEX,
        HEX.upper(),
        ":".join(["AB"] * 32),
        " ".join(["ab"] * 32),
        f"SHA256:{HEX}",
        f"sha-256 = {HEX}",
    ],
)
def test_normalize_fingerprint(value: str) -> None:
    """The usual notations are accepted."""
    assert normalize_fingerprint(value) == HEX


@pytest.mark.parametrize("value", ["", "ab", "zz" * 32, HEX + "ab", "md5:" + HEX])
def test_normalize_fingerprint_invalid(value: str) -> None:
    """Anything but 64 hex digits is refused."""
    with pytest.raises(ValueError, match="64 hexadecimal"):
        normalize_fingerprint(value)


def test_format_fingerprint() -> None:
    """Fingerprints are shown in the browser notation."""
    assert format_fingerprint(HEX) == ":".join(["AB"] * 32)


async def test_certificate_fingerprint(
    https_server: TestServer, certificate: Certificate
) -> None:
    """The fingerprint of the presented certificate is read by a TLS handshake."""
    url = str(https_server.make_url("/"))
    assert await certificate_fingerprint(url) == certificate.fingerprint


async def test_certificate_fingerprint_errors(
    aiohttp_server: object, socket_enabled: None
) -> None:
    """Plain HTTP has no certificate; an unreachable or plain server is an error."""
    with pytest.raises(ValueError, match="https"):
        await certificate_fingerprint("http://192.0.2.1")
    server = TestServer(web.Application())
    await server.start_server()
    port = server.port
    try:
        with pytest.raises(HuaweiOntConnectionError, match="certificate"):
            await certificate_fingerprint(f"https://127.0.0.1:{port}")
    finally:
        await server.close()
    with pytest.raises(HuaweiOntConnectionError, match="certificate"):
        await certificate_fingerprint(f"https://127.0.0.1:{port}")


async def test_certificate_fingerprint_without_certificate() -> None:
    """A TLS session without a peer certificate is an error."""
    writer = MagicMock()
    writer.get_extra_info.return_value = None
    writer.wait_closed = MagicMock(side_effect=_done)

    async def _open(*_: object, **__: object) -> tuple[object, MagicMock]:
        return object(), writer

    with (
        patch("asyncio.open_connection", _open),
        pytest.raises(HuaweiOntConnectionError, match="no certificate"),
    ):
        await certificate_fingerprint("https://192.0.2.1")
    writer.close.assert_called_once()


async def _done() -> None:
    return None
