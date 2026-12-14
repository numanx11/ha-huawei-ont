"""Async client for the local web interface of Huawei GPON / XGS-PON ONTs.

This package has no Home Assistant dependency. It lives inside the Home
Assistant integration so that HACS ships it, and is laid out to be published
on its own later::

    import aiohttp
    from huawei_ont import HuaweiOntClient

    connector = aiohttp.TCPConnector(force_close=True)
    async with aiohttp.ClientSession(
        connector=connector, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        client = HuaweiOntClient("http://192.168.100.1", "user", "password", session=session)
        # Logs in only on a page that matches a verified registry entry.
        data = await client.fetch_data()
        print(data.optical.rx_power, data.pon_state)
"""

from .client import HuaweiOntClient, LoginGuard, normalize_url, validate_page_path
from .exceptions import (
    HuaweiOntAccountLockedError,
    HuaweiOntActionUnavailableError,
    HuaweiOntAnswerLostError,
    HuaweiOntAuthenticationError,
    HuaweiOntCertificateError,
    HuaweiOntConnectionError,
    HuaweiOntCredentialFormatError,
    HuaweiOntEarlierFailuresError,
    HuaweiOntError,
    HuaweiOntIdentityMismatchError,
    HuaweiOntLastAttemptError,
    HuaweiOntLockPolicyError,
    HuaweiOntLoginBlockedError,
    HuaweiOntLoginOutcomeUnknownError,
    HuaweiOntLoginPageChangedError,
    HuaweiOntParseError,
    HuaweiOntRestartPendingError,
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnreachableError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
    HuaweiOntWrongDeviceError,
)
from .loginpage import LoginPageInfo, analyze_login_page
from .models import (
    ActionOutcome,
    ActionResult,
    CredentialIssue,
    DeviceInfo,
    Duplex,
    LanPortInfo,
    LineInfo,
    LoginPageIssue,
    LoginProfile,
    LogoutOutcome,
    OntData,
    OpticalInfo,
    PonMode,
    PonState,
    RestartCheck,
    RestartOutcome,
    SystemInfo,
)
from .registry import (
    ActionSpec,
    LoginSpec,
    ModelEntry,
    PageLayout,
    TokenSource,
    entries,
    entry_for,
    verified_products,
)
from .tls import certificate_fingerprint, format_fingerprint, normalize_fingerprint

__version__ = "0.1.0"

__all__ = [
    "ActionOutcome",
    "ActionResult",
    "ActionSpec",
    "CredentialIssue",
    "DeviceInfo",
    "Duplex",
    "HuaweiOntAccountLockedError",
    "HuaweiOntActionUnavailableError",
    "HuaweiOntAnswerLostError",
    "HuaweiOntAuthenticationError",
    "HuaweiOntCertificateError",
    "HuaweiOntClient",
    "HuaweiOntConnectionError",
    "HuaweiOntCredentialFormatError",
    "HuaweiOntEarlierFailuresError",
    "HuaweiOntError",
    "HuaweiOntIdentityMismatchError",
    "HuaweiOntLastAttemptError",
    "HuaweiOntLockPolicyError",
    "HuaweiOntLoginBlockedError",
    "HuaweiOntLoginOutcomeUnknownError",
    "HuaweiOntLoginPageChangedError",
    "HuaweiOntParseError",
    "HuaweiOntRestartPendingError",
    "HuaweiOntSessionLostError",
    "HuaweiOntSessionNotOwnedError",
    "HuaweiOntUnreachableError",
    "HuaweiOntUnsupportedError",
    "HuaweiOntUnverifiedLoginError",
    "HuaweiOntWrongDeviceError",
    "LanPortInfo",
    "LineInfo",
    "LoginGuard",
    "LoginPageInfo",
    "LoginPageIssue",
    "LoginProfile",
    "LoginSpec",
    "LogoutOutcome",
    "ModelEntry",
    "OntData",
    "OpticalInfo",
    "PageLayout",
    "PonMode",
    "PonState",
    "RestartCheck",
    "RestartOutcome",
    "SystemInfo",
    "TokenSource",
    "__version__",
    "analyze_login_page",
    "certificate_fingerprint",
    "entries",
    "entry_for",
    "format_fingerprint",
    "normalize_fingerprint",
    "normalize_url",
    "validate_page_path",
    "verified_products",
]
