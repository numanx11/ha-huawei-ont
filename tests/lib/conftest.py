"""Fixtures for the client library tests."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address
from pathlib import Path
import ssl

import aiohttp
from aiohttp.test_utils import TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
import pytest

from custom_components.huawei_ont_monitor.huawei_ont import HuaweiOntClient

from .fake_ont import PASSWORD, USERNAME, FakeOnt

type ClientFactory = Callable[..., Awaitable[HuaweiOntClient]]


@dataclass(frozen=True)
class Certificate:
    """A self-signed test certificate."""

    cert: Path
    key: Path
    fingerprint: str


@pytest.fixture(autouse=True)
def _allow_local_sockets(socket_enabled: None) -> None:
    """Let the client talk to the fake ONT on 127.0.0.1 (other hosts stay blocked)."""


@pytest.fixture
def ont() -> FakeOnt:
    """Return the state of a fake ONT."""
    return FakeOnt()


@pytest.fixture
async def session() -> AsyncGenerator[aiohttp.ClientSession]:
    """Return a client session that does not store cookies."""
    async with aiohttp.ClientSession(cookie_jar=aiohttp.DummyCookieJar()) as session:
        yield session


@pytest.fixture
async def server(
    ont: FakeOnt, aiohttp_server: Callable[..., Awaitable[TestServer]]
) -> TestServer:
    """Start the fake ONT."""
    return await aiohttp_server(ont.app())


@pytest.fixture
def make_client(server: TestServer, session: aiohttp.ClientSession) -> ClientFactory:
    """Return a factory for clients of the fake ONT, without pacing delays."""

    async def _make(**kwargs: object) -> HuaweiOntClient:
        options: dict[str, object] = {
            "session": session,
            "login_delay": 0,
            "request_interval": 0,
            **kwargs,
        }
        username = str(options.pop("username", USERNAME))
        password = str(options.pop("password", PASSWORD))
        return HuaweiOntClient(
            str(server.make_url("/")),
            username,
            password,
            **options,  # type: ignore[arg-type]
        )

    return _make


@pytest.fixture
async def client(make_client: ClientFactory) -> HuaweiOntClient:
    """Return a client of the fake ONT."""
    return await make_client()


@pytest.fixture(scope="session")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Certificate:
    """Return a self-signed certificate for 127.0.0.1 and its SHA-256 fingerprint."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ont.invalid")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("tls")
    cert_file = directory / "cert.pem"
    key_file = directory / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return Certificate(cert_file, key_file, cert.fingerprint(hashes.SHA256()).hex())


@pytest.fixture
async def https_server(
    ont: FakeOnt,
    aiohttp_server: Callable[..., Awaitable[TestServer]],
    certificate: Certificate,
) -> TestServer:
    """Start the fake ONT behind HTTPS with the self-signed certificate."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(certificate.cert, certificate.key)
    return await aiohttp_server(ont.app(), ssl=context)
