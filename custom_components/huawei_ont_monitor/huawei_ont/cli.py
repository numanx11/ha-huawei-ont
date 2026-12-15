"""Developer command line tool: describe an ONT's web interface safely.

Usage::

    python -m huawei_ont inspect --url http://192.168.100.1
    python -m huawei_ont dump --url http://192.168.100.1 --username <user> --allow-http
    python -m huawei_ont parse <directory written by dump --save-pages>

``inspect`` sends no credentials: it reads the login page and says whether it
matches a verified registry entry (which model and variant, or why not) and
what its lock evidence says. Its output has a ``login_page`` part in fixed
categories, safe to share, and a ``local_only`` part with the exact counters,
for your own checks. Over HTTPS it needs ``--fingerprint`` and stops before
reading anything when the certificate does not match; with an ``http://``
address ``--fingerprint`` is an error.

``dump`` logs in once, only on a page that matches a verified entry and after
the same credential-free checks the client always makes. It reads the pages a
reading reads (status pages and the switches' state pages, never an action's
form or the restart page; plus any ``--page``), logs out, reports whether the attempt
is settled **before** writing anything, and writes ``summary.json`` into a new
private directory: a structural description in fixed categories (record
types, argument counts, value kinds, what the parsers found) with no value,
text or counter from the device. This is the file to share. ``--save-pages``
additionally keeps redacted copies of the pages, under neutral names, for
your own review.

Exit status: 0 done (settled: logout confirmed); 1 nothing was sent, or the
ONT proved a rejection; 2 usage error (nothing was sent); 3 credentials were
sent and the attempt is not settled (the answer was not recognized, or the
logout was not confirmed): check the ONT's web interface before any other
login.

The tool is independent of Home Assistant: it does not know about the
integration's login pause or its lock. Disable polling of the ONT's entry in
Home Assistant (or stop Home Assistant) before running ``dump``, and never run
it while Home Assistant reports that logins to the ONT are paused.
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
import getpass
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

import aiohttp
from yarl import URL

from . import __version__
from .client import HuaweiOntClient, normalize_url, validate_page_path
from .const import DEFAULT_URL
from .exceptions import (
    HuaweiOntAccountLockedError,
    HuaweiOntActionUnavailableError,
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
    HuaweiOntSessionLostError,
    HuaweiOntSessionNotOwnedError,
    HuaweiOntUnsupportedError,
    HuaweiOntUnverifiedLoginError,
)
from .jsparse import JsKind, JsValue, extract_records
from .loginpage import LoginPageInfo, analyze_login_page
from .models import (
    CredentialIssue,
    DeviceInfo,
    Duplex,
    LoginPageIssue,
    LoginProfile,
    LogoutOutcome,
    OpticalInfo,
    PonMode,
    PonState,
)
from .parsers import (
    PLACEHOLDER,
    parse_device_page,
    parse_lan_port,
    parse_line_page,
    parse_optical_page,
    parse_pon_state,
    parse_setting,
    parse_system,
)
from .redact import redact_page
from .registry import ActionSpec, ModelEntry, PageLayout, entries, known_records
from .safe import KNOWN_MODELS, known_model
from .tls import normalize_fingerprint

__all__ = ["canonical_json", "main", "summarize"]

LOGIN_PAGE_FILE = "login.html"
SUMMARY_FILE = "summary.json"
README_FILE = "README.txt"
PAGES_README = """\
Pages saved by `python -m huawei_ont dump --save-pages`.

Serial numbers (also the optical module's), MAC and IP addresses, tokens,
the device page's free text and the credentials typed on the command line
(also base64, URL and hex encoded) were replaced automatically. Redaction is
best effort. These files are for your own review: they are the vendor's
pages. Share summary.json; do not publish the pages. If a maintainer asks
for a part of a page, copy only that part after checking it by hand for
anything that identifies you or your ISP account.
"""
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_UNSETTLED = 3
# Credentials shorter than this cannot be redacted reliably from saved pages.
MIN_REDACTABLE = 3

SETTLED = "settled"
UNSETTLED = "unsettled"
NOTHING_SENT = "nothing_sent"
SETTLEMENTS = (SETTLED, UNSETTLED, NOTHING_SENT)
DEVICE_PAGE_ID = "device_page"
OPTICAL_PAGE_ID = "optical_page"
LINE_PAGE_ID = "line_page"

_HEX_RE = re.compile(r"[0-9A-Fa-f]{8,}")
_NUMERIC_TEXT_RE = re.compile(r" *-?\d+(?:\.\d+)?")
_PAGE_ID_RE = re.compile(r"(?:custom|other)_[1-9]\d{0,2}")

# Exception categories, most specific first (fixed strings, never messages).
_ERROR_CATEGORIES: tuple[tuple[type[HuaweiOntError], str], ...] = (
    (HuaweiOntEarlierFailuresError, "earlier_failures"),
    (HuaweiOntLastAttemptError, "last_attempt"),
    (HuaweiOntLockPolicyError, "lock_policy"),
    (HuaweiOntAccountLockedError, "account_locked"),
    (HuaweiOntLoginPageChangedError, "login_page_changed"),
    (HuaweiOntUnverifiedLoginError, "unverified_model"),
    (HuaweiOntCredentialFormatError, "credential_format"),
    (HuaweiOntIdentityMismatchError, "identity_mismatch"),
    (HuaweiOntLoginBlockedError, "login_blocked"),
    (HuaweiOntAuthenticationError, "invalid_auth"),
    (HuaweiOntLoginOutcomeUnknownError, "outcome_unknown"),
    (HuaweiOntSessionNotOwnedError, "session_not_owned"),
    (HuaweiOntSessionLostError, "session_lost"),
    (HuaweiOntCertificateError, "certificate"),
    (HuaweiOntConnectionError, "connection"),
    (HuaweiOntParseError, "parse_error"),
    (HuaweiOntUnsupportedError, "unsupported"),
    (HuaweiOntError, "error"),
)
_READINGS = ("rx_power", "tx_power", "temperature", "supply_voltage", "bias_current")
_SYSTEM = ("cpu_usage", "memory_usage", "cpu_temperature")
_VALUE_CLASSES = frozenset(
    {
        "boolean",
        "empty",
        "expression",
        "hex",
        "null",
        "number",
        "numeric_text",
        "placeholder",
        "text",
    }
)
_HANDLER_STATES = frozenset({"verified", "absent", "duplicated", "redefined", "other"})
_TOKEN_SHAPES = frozenset(
    {
        "verified",
        "logged_out_page",
        "not_http_200",
        "not_text_html",
        "empty",
        "bom_hex48",
        "hex48_no_bom",
        "bom_hex48_uppercase",
        "bom_hex_other_length",
        "hex_other_length_no_bom",
        "several_boms",
        "hex_with_whitespace",
        "markup",
        "other",
    }
)


def _vocabulary() -> frozenset[str]:
    """Every string a shareable output may contain (besides page IDs)."""
    return frozenset(
        {
            __version__,
            "absent",
            "present",
            "other",
            DEVICE_PAGE_ID,
            OPTICAL_PAGE_ID,
            LINE_PAGE_ID,
            *_switch_page_ids(),
            *SETTLEMENTS,
            *KNOWN_MODELS,
            *known_records(),
            *(entry.key for entry in entries()),
            *_VALUE_CLASSES,
            *_HANDLER_STATES,
            *_TOKEN_SHAPES,
            *_READINGS,
            *_SYSTEM,
            "link_time",
            "pon_mode",
            "line_pon_state",
            *PonMode,
            *Duplex,
            *LoginProfile,
            *LoginPageIssue,
            *LogoutOutcome,
            *CredentialIssue,
            *PonState,
            *(category for _, category in _ERROR_CATEGORIES),
        }
    )


def error_category(error: BaseException | None) -> str | None:
    """Return the fixed category of a library error (``None`` for none)."""
    if error is None:
        return None
    for error_type, category in _ERROR_CATEGORIES:
        if isinstance(error, error_type):
            return category
    return "other"


def _value_class(value: JsValue) -> str:
    """Describe a value without revealing it."""
    if value.kind is not JsKind.STRING:
        return str(value.kind)
    text = value.text or ""
    if not text:
        return "empty"
    if text == PLACEHOLDER:
        return "placeholder"
    if _NUMERIC_TEXT_RE.fullmatch(text):
        return "numeric_text"
    if _HEX_RE.fullmatch(text):
        return "hex"
    return "text"


def _records(page: str) -> list[dict[str, Any]]:
    """Describe the records: known types by name, others as ``other``."""
    known = known_records()
    return [
        {
            "type": record.type_name if record.type_name in known else "other",
            "arguments": len(record.values),
            "values": [_value_class(value) for value in record.values],
        }
        for record in extract_records(page)
    ]


def _presence(value: object) -> str:
    return "absent" if value is None else "present"


def _device(device: DeviceInfo, values: bool) -> dict[str, Any]:
    if values:
        return {
            "model": device.model,
            "hardware_version": device.hardware_version,
            "software_version": device.software_version,
            "serial_number": "REDACTED" if device.serial_number else None,
        }
    return {
        "model": known_model(device.model),
        "hardware_version": _presence(device.hardware_version),
        "software_version": _presence(device.software_version),
        "serial_number": _presence(device.serial_number),
    }


def _optical(optical: OpticalInfo, values: bool) -> dict[str, Any]:
    readings = {name: getattr(optical, name) for name in _READINGS}
    result: dict[str, Any] = (
        dict(readings)
        if values
        else {name: _presence(value) for name, value in readings.items()}
    )
    result["unexpected"] = sorted(optical.unexpected)
    return result


def _handler_state(info: LoginPageInfo) -> str:
    handler = info.handler
    if handler is None or handler.definitions == 0:
        return "absent"
    if handler.definitions > 1:
        return "duplicated"
    if handler.redefinitions:
        return "redefined"
    known = {entry.login.handler_sha256 for entry in entries()}
    return "verified" if handler.sha256 in known else "other"


def login_summary(info: LoginPageInfo) -> dict[str, Any]:
    """Describe a login page in fixed categories (shareable: no counter values)."""
    return {
        "model": info.model,
        "profile": info.profile,
        "issue": info.issue,
        "verified": info.verified,
        "product": known_model(info.product_name),
        "cfg_mode_present": info.cfg_mode is not None,
        "handler": _handler_state(info),
        "handler_tokens": info.handler.tokens if info.handler else None,
        "lock_state_known": info.lock_state_known,
        "locked": info.locked,
        "safety_margin": info.safety_margin,
    }


def login_counters(info: LoginPageInfo) -> dict[str, Any]:
    """Return the exact lock evidence of a login page (for local checks only)."""
    return {
        "failed_attempts": info.failed_attempts,
        "mode_check_failures": info.mode_check_failures,
        "max_attempts": info.max_attempts,
        "fail_stat": info.fail_stat,
        "lock_remaining": info.lock_remaining,
    }


def known_page_paths() -> tuple[str, ...]:
    """Return the pages a reading of every verified entry reads (each once, in order).

    The status pages and the switches' state pages; never an action's form
    or the restart action's page (it hands out the restart token).
    """
    paths: dict[str, None] = {}
    for entry in entries():
        for path in entry.poll_paths:
            paths.setdefault(path, None)
    return tuple(paths)


def _switch_page_ids() -> tuple[str, ...]:
    return tuple(
        f"{action.key}_page" for entry in entries() for action in entry.switches
    )


def _known_page_ids() -> dict[str, str]:
    ids: dict[str, str] = {}
    for entry in entries():
        layout = entry.layout
        ids.setdefault(layout.device_path, DEVICE_PAGE_ID)
        ids.setdefault(layout.optical_path, OPTICAL_PAGE_ID)
        for extra in (layout.line, layout.lan):
            if extra is not None:
                ids.setdefault(extra.path, LINE_PAGE_ID)
        for action in entry.switches:
            ids.setdefault(action.page_path, f"{action.key}_page")
    return ids


def page_ids(paths: Sequence[str]) -> dict[str, str]:
    """Map page paths to neutral IDs: the known pages by role, others ``custom_<n>``."""
    known = _known_page_ids()
    ids: dict[str, str] = {}
    custom = 0
    for path in paths:
        if path in ids:
            continue
        if path in known:
            ids[path] = known[path]
        else:
            custom += 1
            ids[path] = f"custom_{custom}"
    return ids


def _entry() -> ModelEntry:
    return entries()[0]


def _shown(value: object, values: bool) -> object:
    """Return a value as found (``values``) or only whether it was found."""
    if values or isinstance(value, PonMode | Duplex | PonState | bool):
        return value
    return _presence(value)


def _page(page: str, values: bool, entry: ModelEntry) -> dict[str, Any]:
    layout: PageLayout = entry.layout
    result: dict[str, Any] = {"records": _records(page)}
    try:
        result["device_info"] = _device(parse_device_page(page, layout), values)
    except HuaweiOntError as err:
        result["device_info"] = {"error": error_category(err)}
    try:
        result["optical_info"] = _optical(parse_optical_page(page, layout), values)
    except HuaweiOntError as err:
        result["optical_info"] = {"error": error_category(err)}
    result["pon_state"] = parse_pon_state(page, layout)
    if layout.system is not None:
        system, odd = parse_system(page, layout.system)
        result["system_info"] = {
            name: _shown(getattr(system, name), values) for name in _SYSTEM
        } | {"unexpected": sorted(odd)}
    if layout.line is not None:
        line, odd = parse_line_page(page, layout.line)
        result["line_info"] = {
            "pon_mode": line.pon_mode,
            "pon_state": line.pon_state,
            "link_time": _shown(line.link_time, values),
            "unexpected": sorted(odd),
        }
    if layout.lan is not None:
        port, odd = parse_lan_port(page, layout.lan)
        result["lan_port"] = (
            None
            if port is None
            else {
                "link_up": port.link_up,
                "speed": _shown(port.speed, values),
                "duplex": port.duplex,
                "unexpected": sorted(odd),
            }
        )
    result["settings"] = {
        action.key: parse_setting(page, action) for action in entry.switches
    }
    return result


def summarize(
    login_page: str | None,
    pages: Mapping[str, str],
    *,
    values: bool = False,
    entry: ModelEntry | None = None,
) -> dict[str, Any]:
    """Describe the pages: structure and what the parsers found.

    Without ``values`` the result contains no value read from the device
    (no counter either), only fixed categories, counts and presence flags
    (and a model from a fixed list), so it can be shared; ``pages`` should
    then be keyed by :func:`page_ids`. Pass the result to
    :func:`canonical_json`.
    """
    summary: dict[str, Any] = {"tool_version": __version__}
    info = analyze_login_page(login_page) if login_page is not None else None
    if info is not None:
        summary["login_page"] = login_summary(info)
        if values:
            summary["login_page"].update(login_counters(info))
    resolved = entry or (info.entry if info else None) or _entry()
    summary["pages"] = {
        name: _page(page, values, resolved) for name, page in pages.items()
    }
    return summary


def _canonical(value: Any, vocabulary: frozenset[str], *, key: bool = False) -> Any:
    """Return ``value`` with plain types, every string from the vocabulary."""
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, str):
        text = str(value)
        if key or text in vocabulary or _PAGE_ID_RE.fullmatch(text):
            return text
        return "other"
    if isinstance(value, Mapping):
        return {
            _canonical(name, vocabulary, key=True): _canonical(item, vocabulary)
            for name, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_canonical(item, vocabulary) for item in value]
    return "other"


def canonical_json(summary: Mapping[str, Any], *, values: bool = False) -> str:
    """Serialize a summary canonically (sorted keys, ASCII).

    Unless ``values``, every string value is from the tool's fixed vocabulary
    (anything else becomes ``other``). Keys are the tool's own names, or page
    IDs from :func:`page_ids`.
    """
    data = (
        json.loads(json.dumps(summary, default=str))
        if values
        else _canonical(summary, _vocabulary())
    )
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


class _Recorder:
    """A login guard that records what happened to the one submission."""

    def __init__(self) -> None:
        self.submitted = False
        self.finished = False

    async def before_submit(self) -> None:
        self.submitted = True

    async def before_write(self, action: ActionSpec) -> None:
        # The tool only reads: it never posts a write.
        raise HuaweiOntActionUnavailableError("The tool does not write")

    async def rejected(self, *, settle: bool = True) -> None:
        self.finished = self.finished or settle

    async def settled(self) -> None:
        self.finished = True


@dataclass
class _Collected:
    login_page: str | None = None
    pages: dict[str, str | None] | None = None
    error: HuaweiOntError | None = None
    entry: ModelEntry | None = None
    logout: LogoutOutcome | None = None
    logout_token_shape: str | None = None
    recorder: _Recorder = field(default_factory=_Recorder)

    @property
    def settlement(self) -> str:
        """Return whether credentials were sent and, if so, whether that settled."""
        if not self.recorder.submitted:
            return NOTHING_SENT
        return SETTLED if self.recorder.finished else UNSETTLED


def _connector(url: str, fingerprint: str | None) -> aiohttp.TCPConnector:
    if URL(url).scheme == "https":
        if fingerprint is None:
            raise ValueError("fingerprint required")
        return aiohttp.TCPConnector(
            force_close=True, ssl=aiohttp.Fingerprint(bytes.fromhex(fingerprint))
        )
    return aiohttp.TCPConnector(force_close=True)


async def _collect(
    args: argparse.Namespace,
    password: str,
    paths: list[str],
    result: _Collected | None = None,
) -> _Collected:
    """Log in once (after the client's checks of that login page) and read ``paths``.

    ``result`` is filled in as the run goes, so its recorder tells what
    happened to the submission even when the run is interrupted.
    """
    if result is None:
        result = _Collected()
    async with aiohttp.ClientSession(
        connector=_connector(args.url, args.fingerprint),
        cookie_jar=aiohttp.DummyCookieJar(),
    ) as session:
        client = HuaweiOntClient(
            args.url,
            args.username,
            password,
            session=session,
            login_guard=result.recorder,
        )
        try:
            result.pages = await client.fetch_pages(paths)
        except HuaweiOntError as err:
            result.error = err
        # The login page the login acted on (or was refused on).
        result.login_page = client.login_page_text
        result.entry = client.entry
        result.logout = client.last_logout
        result.logout_token_shape = client.last_logout_token_shape
    return result


def _file_name(page_id: str) -> str:
    """Return the neutral file name of a page ID."""
    return f"{page_id}.html"


def _private_directory(path: Path) -> None:
    """Create a new directory only the current user can read."""
    path.mkdir(mode=0o700, parents=False, exist_ok=False)


def _write_private(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def _report_settlement(collected: _Collected) -> None:
    """Say whether credentials were sent and settled (before anything is written)."""
    settlement = collected.settlement
    print(f"settlement: {settlement}", file=sys.stderr)
    if settlement == UNSETTLED:
        print(
            "warning: the login was sent but is not settled (its answer was not "
            "recognized, or the logout was not confirmed). The ONT may have "
            "counted a failed attempt or may keep the session open. Do not run "
            "dump again, and do not let Home Assistant log in, before checking "
            "the ONT without credentials (python -m huawei_ont inspect) and, once "
            "the session has expired, in its web interface.",
            file=sys.stderr,
        )


def _dump(args: argparse.Namespace, password: str, output: Path) -> int:
    paths = [*known_page_paths(), *args.page]
    collected = _Collected()
    failed = False
    try:
        try:
            collected = asyncio.run(_collect(args, password, paths, collected))
        finally:
            _report_settlement(collected)
        if collected.error is not None:
            print(f"error: {collected.error}", file=sys.stderr)
        if collected.login_page is not None:
            _write_output(args, password, output, paths, collected)
    except (KeyboardInterrupt, OSError, ValueError) as err:
        failed = True
        message = "output unavailable"
        if isinstance(err, KeyboardInterrupt):
            message = "interrupted"
        elif isinstance(err, OSError):
            message = f"the output could not be written ({err.strerror or 'OSError'})"
        with suppress(KeyboardInterrupt, OSError, ValueError):
            print(f"error: {message}", file=sys.stderr)
    for stream, original in (
        (sys.stdout, sys.__stdout__),
        (sys.stderr, sys.__stderr__),
    ):
        try:
            stream.flush()
        except (KeyboardInterrupt, ValueError):
            failed = True
        except OSError:
            failed = True
            # Python retries at shutdown and exits 120 if that flush fails.
            if original is not None and stream is original:
                with (
                    suppress(OSError, KeyboardInterrupt),
                    Path(os.devnull).open("wb") as sink,
                ):
                    os.dup2(sink.fileno(), original.fileno())
    if collected.settlement == UNSETTLED:
        return EXIT_UNSETTLED
    return EXIT_ERROR if failed or collected.error is not None else EXIT_OK


def _write_output(
    args: argparse.Namespace,
    password: str,
    output: Path,
    paths: list[str],
    collected: _Collected,
) -> None:
    """Write summary.json (and, if asked, the redacted pages) to ``output``."""
    fetched = collected.pages or {}
    ids = page_ids([*paths, *fetched])
    readable = {path: page for path, page in fetched.items() if page is not None}
    summary = summarize(
        collected.login_page,
        {ids[path]: page for path, page in readable.items()},
        entry=collected.entry,
    )
    summary["unreadable_pages"] = sorted(
        ids[path] for path, page in fetched.items() if page is None
    )
    summary["error"] = error_category(collected.error)
    summary["settlement"] = collected.settlement
    summary["logout"] = collected.logout
    summary["logout_token_shape"] = collected.logout_token_shape
    _private_directory(output)
    _write_private(output / SUMMARY_FILE, canonical_json(summary))
    for path in paths:
        state = "read" if path in readable else "not read"
        print(f"  {ids[path]}: {state}")
    if args.save_pages:
        secrets = [args.username, password, *args.redact]
        _write_private(output / README_FILE, PAGES_README)
        pages = {LOGIN_PAGE_FILE: collected.login_page or ""}
        pages.update({_file_name(ids[path]): page for path, page in readable.items()})
        for name, page in pages.items():
            _write_private(output / name, redact_page(page, extra=secrets).text)
        print(f"Saved {SUMMARY_FILE} and redacted pages (keep them local) to {output}/")
    else:
        print(f"Saved {SUMMARY_FILE} to {output}/ (structure only, no device values)")


async def _inspect_async(args: argparse.Namespace) -> dict[str, Any]:
    """Read the login page (pinned over HTTPS); nothing identifying is reported."""
    async with aiohttp.ClientSession(
        connector=_connector(args.url, args.fingerprint),
        cookie_jar=aiohttp.DummyCookieJar(),
    ) as session:
        client = HuaweiOntClient(args.url, "", "", session=session)
        info = await client.inspect_login_page()
    return {
        "tool_version": __version__,
        "login_page": login_summary(info),
        "local_only": login_counters(info),
    }


def _inspect(args: argparse.Namespace) -> int:
    try:
        report = asyncio.run(_inspect_async(args))
    except HuaweiOntError as err:
        print(f"error: {err}", file=sys.stderr)
        return EXIT_ERROR
    print(canonical_json(report), end="")
    return EXIT_OK


def _parse(args: argparse.Namespace) -> int:
    directory: Path = args.directory
    if not directory.is_dir():
        print(f"error: {directory} is not a directory", file=sys.stderr)
        return EXIT_USAGE
    login = directory / LOGIN_PAGE_FILE
    files = [
        file
        for file in sorted(directory.glob("*.html"))
        if file.name != LOGIN_PAGE_FILE
    ]
    pages: dict[str, str] = {}
    others = 0
    for file in files:
        name = file.name.removesuffix(".html")
        if args.values or _is_page_id(name):
            key = file.name if args.values else name
        else:
            others += 1
            key = f"other_{others}"
        pages[key] = file.read_text(encoding="utf-8")
    login_page = login.read_text(encoding="utf-8") if login.is_file() else None
    summary = summarize(login_page, pages, values=args.values)
    print(canonical_json(summary, values=args.values), end="")
    return EXIT_OK


def _is_page_id(name: str) -> bool:
    return name in (
        DEVICE_PAGE_ID,
        OPTICAL_PAGE_ID,
        LINE_PAGE_ID,
        *_switch_page_ids(),
    ) or bool(_PAGE_ID_RE.fullmatch(name))


def _url(value: str) -> str:
    try:
        return normalize_url(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError(str(err)) from err


def _page_path(value: str) -> str:
    try:
        validate_page_path(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError(str(err)) from err
    if "?" in value:
        raise argparse.ArgumentTypeError("A page must not contain a query (?...)")
    return value


def _fingerprint(value: str) -> str:
    try:
        return normalize_fingerprint(value)
    except ValueError as err:
        raise argparse.ArgumentTypeError(str(err)) from err


def _add_url_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", type=_url, default=DEFAULT_URL, help="%(default)s")
    parser.add_argument(
        "--fingerprint",
        type=_fingerprint,
        help=(
            "SHA-256 fingerprint of the ONT's HTTPS certificate, from your "
            "browser's certificate viewer (https:// only, and required there)"
        ),
    )


def build_parser() -> argparse.ArgumentParser:
    """Return the argument parser of the tool."""
    parser = argparse.ArgumentParser(
        prog="python -m huawei_ont",
        description="Describe a Huawei ONT web interface for troubleshooting.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    inspect = commands.add_parser(
        "inspect", help="read the login page only (no credentials are sent)"
    )
    _add_url_arguments(inspect)

    dump = commands.add_parser(
        "dump", help="log in once and write a structural summary of the pages"
    )
    _add_url_arguments(dump)
    dump.add_argument("--username", required=True, help="web login of the ONT")
    dump.add_argument(
        "--allow-http",
        action="store_true",
        help="allow sending the login over plain http:// (readable on the network)",
    )
    dump.add_argument(
        "--output",
        type=Path,
        help="new directory to create (default: ont-dump-<time>); must not exist",
    )
    dump.add_argument(
        "--page",
        type=_page_path,
        action="append",
        default=[],
        metavar="PATH",
        help="additional page to read, for example /html/ssmp/... (repeatable)",
    )
    dump.add_argument(
        "--save-pages",
        action="store_true",
        help="also keep redacted copies of the pages (for local review only)",
    )
    dump.add_argument(
        "--redact",
        action="append",
        default=[],
        metavar="TEXT",
        help="additional text to redact in saved pages (repeatable)",
    )

    parse = commands.add_parser(
        "parse", help="describe a directory written by dump --save-pages"
    )
    parse.add_argument("directory", type=Path)
    parse.add_argument(
        "--values",
        action="store_true",
        help="include the values and counters the parsers found (for local use)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line tool."""
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "parse":
        return _parse(args)
    https = URL(args.url).scheme == "https"
    if https and args.fingerprint is None:
        parser.error(
            "https:// needs --fingerprint: copy the SHA-256 fingerprint from your "
            "browser's certificate viewer for the same address"
        )
    if not https and args.fingerprint is not None:
        parser.error(
            "--fingerprint only applies to https:// addresses; an http:// "
            "connection has no certificate to check"
        )
    if args.command == "inspect":
        return _inspect(args)
    if not https and not args.allow_http:
        parser.error(
            "http:// sends the login readable on the network; pass --allow-http to "
            "accept that"
        )
    output: Path = args.output or Path(
        f"ont-dump-{datetime.now(tz=UTC).strftime('%Y%m%d-%H%M%S')}"
    )
    if output.exists() or output.is_symlink():
        parser.error(f"{output} exists: choose a new directory (nothing was sent)")
    if not output.parent.is_dir():
        parser.error(f"{output.parent} is not a directory (nothing was sent)")
    if args.save_pages and len(args.username) < MIN_REDACTABLE:
        parser.error(
            "--save-pages cannot reliably redact a username this short; run without "
            "it (nothing was sent)"
        )
    password = getpass.getpass("ONT password (not echoed): ")
    if args.save_pages and len(password) < MIN_REDACTABLE:
        print(
            "error: --save-pages cannot reliably redact a password this short; run "
            "without it (nothing was sent)",
            file=sys.stderr,
        )
        return EXIT_USAGE
    return _dump(args, password, output)
