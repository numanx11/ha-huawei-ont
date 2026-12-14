"""Check a privately saved login page against the shipped registry (offline).

Usage (Python 3.12+ with aiohttp, for example the project's virtual
environment)::

    .venv/bin/python -I scripts/check_capture.py <saved login page (.html)>
        [--logged-out <saved answer to a protected page without a session>]
        [--page <kind>=<saved page>]...

``<kind>`` is ``device`` (deviceinfocut.asp), ``optical`` (opticinfo.asp),
``line`` (smatontinfo.asp), ``status_leds`` (ledcfg.asp), ``power_saving``
(apmcfgcut.asp) or ``restart`` (ontmngt.asp): each page is checked against
what the registry entry reads from it (the device record, the PON state and
the load variables; the five optical readings; the line variables and the
port record; the switch's state variable; the hidden restart token),
printing only whether each value was found in the verified form, never the
value. A reading in another form names the kind of its literal (``string``,
``number``...). Each page variable is described in the scope the entry
reads it from (the page level or a named function, and then whether that
function is defined once at page level): its declarations in that scope and
in other scopes, and the writes to that scope's variable.

Meant for the owner of a device: it proves, without publishing anything,
that the real login page matches the verified registry entry (the submit
handler's fingerprint, the login button bound to it, the page variables that
select the verified path, the lock evidence and the captured first-run
baseline) and, with ``--logged-out``, that the device's answer without a
session matches the recorded logged-out structure (602 bytes; the media type
cannot be checked on a saved file). It reads the given files,
sends nothing anywhere and prints only
PASS/FAIL lines and structural facts: counts, yes/no values and fixed
categories. It never prints page text, values, tokens or the fingerprint it
computes. Exit status: 0 if every check passes, 1 otherwise, 2 on a usage
error.

The library is imported from this repository, without Home Assistant.
"""

from __future__ import annotations

from pathlib import Path
import sys

_LIBRARY = (
    Path(__file__).resolve().parents[1] / "custom_components" / "huawei_ont_monitor"
)
sys.path.insert(0, str(_LIBRARY))

try:
    from huawei_ont.exceptions import HuaweiOntParseError
    from huawei_ont.jsparse import extract_records
    from huawei_ont.jstokens import function_defined_once, page_scripts, variable_facts
    from huawei_ont.loginpage import analyze_login_page, submit_bound
    from huawei_ont.parsers import (
        has_device_record,
        logged_out_issue,
        parse_device_page,
        parse_lan_port,
        parse_line_page,
        parse_optical_page,
        parse_page_token,
        parse_pon_state,
        parse_setting,
        parse_system,
    )
    from huawei_ont.registry import REGISTRY, PageVariable
    from huawei_ont.safe import known_model
except ImportError:  # pragma: no cover - depends on the interpreter
    print(
        "error: needs Python 3.12+ with aiohttp (for example the project's "
        ".venv/bin/python)",
        file=sys.stderr,
    )
    sys.exit(2)

_EXIT_OK = 0
_EXIT_FAIL = 1
_EXIT_USAGE = 2


def _line(label: str, ok: bool, fact: str = "") -> bool:
    print(f"{'PASS' if ok else 'FAIL'}  {label}{f': {fact}' if fact else ''}")
    return ok


def check(page: str) -> bool:
    """Print the checks for ``page``; return whether all passed."""
    scripts = page_scripts(page)
    unreadable = sum(1 for tokens in scripts if tokens is None)
    info = analyze_login_page(page, REGISTRY)
    entry = REGISTRY[0]
    spec = entry.login
    handler = info.handler
    results = [
        _line(
            "inline scripts tokenized",
            unreadable == 0,
            f"{len(scripts) - unreadable} of {len(scripts)}",
        ),
        _line(
            "product",
            info.product_name == entry.product,
            known_model(info.product_name) or "absent",
        ),
        _line(
            "submit handler defined once, never redefined",
            handler is not None
            and handler.definitions == 1
            and handler.redefinitions == 0,
            (
                f"{handler.definitions} definition(s), "
                f"{handler.redefinitions} other write(s)"
                if handler
                else "absent"
            ),
        ),
        _line(
            "submit handler token count",
            handler is not None and handler.tokens == spec.handler_tokens,
            (
                f"{handler.tokens} (verified: {spec.handler_tokens})"
                if handler and handler.tokens is not None
                else "not computed"
            ),
        ),
        _line(
            "submit handler fingerprint",
            handler is not None and handler.sha256 == spec.handler_sha256,
            "matches"
            if handler and handler.sha256 == spec.handler_sha256
            else "differs",
        ),
        _line(
            "login button bound to the submit handler",
            submit_bound(page, spec),
            "yes" if submit_bound(page, spec) else "no",
        ),
        _line(
            "registry entry",
            info.entry is not None and info.entry.key == entry.key,
            info.model or f"none ({info.issue})",
        ),
        _line(
            "lock evidence coherent (captured countdown only)",
            info.lock_state_known,
            "yes" if info.lock_state_known else "no",
        ),
        _line(
            "no lock, a failed attempt would not lock the account",
            info.safety_margin,
            "yes" if info.safety_margin else "no",
        ),
        _line(
            "lockout threshold is the captured first-run baseline",
            info.max_attempts == spec.lock.captured_threshold,
            "yes" if info.max_attempts == spec.lock.captured_threshold else "no",
        ),
        _line(
            "both failure counters zero (needed for a first enrollment)",
            info.failed_attempts == 0 and info.mode_check_failures == 0,
            "yes"
            if info.failed_attempts == 0 and info.mode_check_failures == 0
            else "no",
        ),
    ]
    print(
        "info  input maxlength: user "
        f"{'set' if info.username_max_length is not None else 'not set'}, "
        f"password {'set' if info.password_max_length is not None else 'not set'}"
    )
    ok = all(results)
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return ok


def check_logged_out(body: bytes) -> bool:
    """Print the logged-out signature check for ``body``; return whether it passed.

    A saved file has no media type: the check assumes the recorded one and
    says so.
    """
    signature = REGISTRY[0].login.logged_out
    issue = logged_out_issue(signature.status, signature.content_type, body, signature)
    print("info  logged-out answer: media type not checked (saved file)")
    return _line(
        "answer without a session matches the recorded logged-out structure",
        issue is None,
        f"{len(body)} bytes" + (f", differs in: {issue}" if issue else ""),
    )


_PAGE_KINDS = ("device", "optical", "line", "status_leds", "power_saving", "restart")


def _scopes(label: str, page: str, variables: tuple[PageVariable, ...]) -> None:
    """Print, per variable, what the scope the entry reads it from holds.

    Only counts, yes/no and the registry's own names, never page text.
    """
    facts = variable_facts(page, (variable.name for variable in variables))
    for variable in variables:
        every = facts[variable.name]
        function = variable.scope.function
        scoped = every.in_scope(function)
        defined = (
            ""
            if function is None
            else ", defined once at page level: "
            + ("yes" if function_defined_once(page, function) else "no")
        )
        others = len(every.declarations) - len(scoped.declarations)
        print(
            f"info  {label}: {variable.name} ({variable.scope}{defined}): "
            f"{len(scoped.declarations)} declaration(s) in that scope, "
            f"{others} in other scopes; "
            f"{len(scoped.writes)} write(s) to that scope's variable"
        )


def _check_device(page: str) -> list[bool]:
    layout = REGISTRY[0].layout
    results = [_line("device page: device record", has_device_record(page, layout))]
    if results[0]:
        device = parse_device_page(page, layout)
        results.extend(
            _line(f"device page: {name}", getattr(device, name) is not None)
            for name in (
                "serial_number",
                "hardware_version",
                "software_version",
                "model",
            )
        )
    results.append(
        _line("device page: pon_state", parse_pon_state(page, layout) is not None)
    )
    if layout.system is not None:
        _, odd = parse_system(page, layout.system)
        results.extend(
            _line(f"device page: {name}", name not in odd)
            for name in ("cpu_usage", "memory_usage", "cpu_temperature")
        )
        system = layout.system
        _scopes(
            "device page",
            page,
            (system.cpu_usage, system.memory_usage, system.cpu_temperature),
        )
    return results


def _check_optical(page: str) -> list[bool]:
    layout = REGISTRY[0].layout
    try:
        optical = parse_optical_page(page, layout)
    except HuaweiOntParseError:
        return [_line("optical page: optical record", False)]
    (record,) = [r for r in extract_records(page) if r.type_name == layout.optic_record]
    results = [_line("optical page: optical record", True)]
    for reading in layout.readings:
        value = getattr(optical, reading.name)
        if value is not None:
            results.append(_line(f"optical page: {reading.name}", True))
        elif reading.name in optical.unexpected:
            kind = record.values[reading.index].kind
            results.append(
                _line(f"optical page: {reading.name}", False, f"another form ({kind})")
            )
        else:
            results.append(
                _line(f"optical page: {reading.name}", False, "no value (placeholder)")
            )
    return results


def check_page(kind: str, page: str) -> bool:
    """Print what the entry reads from a status or action page; return if all found."""
    entry = REGISTRY[0]
    layout = entry.layout
    results: list[bool] = []
    if kind == "device":
        results.extend(_check_device(page))
    elif kind == "optical":
        results.extend(_check_optical(page))
    elif kind == "line" and layout.line is not None and layout.lan is not None:
        _scopes(
            "line page",
            page,
            (layout.line.pon_mode, layout.line.pon_status, layout.line.link_time),
        )
        _, odd = parse_line_page(page, layout.line)
        results.extend(
            _line(f"line page: {name}", name not in odd)
            for name in ("pon_mode", "line_pon_state", "link_time")
        )
        port, odd = parse_lan_port(page, layout.lan)
        results.append(_line("line page: port record", port is not None))
        if port is not None:
            results.extend(
                _line(f"line page: port {name}", f"lan_{name}" not in odd)
                for name in ("link", "speed", "duplex")
            )
    else:
        action = entry.action(kind)
        if action is not None and action.ends_session:
            results.append(
                _line(
                    "restart page: hidden token in the verified form",
                    parse_page_token(page, action) is not None,
                )
            )
        elif action is not None:
            if action.state_variable is not None:
                _scopes(f"{kind} page", page, (action.state_variable,))
            results.append(
                _line(
                    f"{kind} page: state variable in the verified form",
                    parse_setting(page, action) is not None,
                )
            )
    return bool(results) and all(results)


def _read(path: Path) -> str:
    raw = path.read_bytes()
    try:
        page = raw.removeprefix(b"\xef\xbb\xbf").decode("utf-8")
    except UnicodeDecodeError:
        print("info  decoding: not utf-8 (read as latin-1)")
        return raw.decode("latin-1")
    print("info  decoding: utf-8")
    return page


def _usage() -> int:
    print(
        "usage: check_capture.py <saved login page (.html)> "
        "[--logged-out <saved logged-out answer>] "
        f"[--page {{{','.join(_PAGE_KINDS)}}}=<saved page>]...",
        file=sys.stderr,
    )
    return _EXIT_USAGE


def main(argv: list[str]) -> int:
    """Run the checks on the files named in ``argv``."""
    if not argv or len(argv) % 2 != 1:
        return _usage()
    logged_out: Path | None = None
    pages: list[tuple[str, Path]] = []
    for option, value in zip(argv[1::2], argv[2::2], strict=True):
        if option == "--logged-out" and logged_out is None:
            logged_out = Path(value)
        elif option == "--page" and value.partition("=")[0] in _PAGE_KINDS:
            kind, _, name = value.partition("=")
            pages.append((kind, Path(name)))
        else:
            return _usage()
    path = Path(argv[0])
    files = [path, *([logged_out] if logged_out else []), *(f for _, f in pages)]
    if not all(file.is_file() for file in files):
        print("error: not a file", file=sys.stderr)
        return _EXIT_USAGE
    ok = check(_read(path))
    if logged_out is not None:
        ok = check_logged_out(logged_out.read_bytes()) and ok
    for kind, file in pages:
        ok = check_page(kind, _read(file)) and ok
    if len(files) > 1:
        print("RESULT (all files): PASS" if ok else "RESULT (all files): FAIL")
    return _EXIT_OK if ok else _EXIT_FAIL


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
