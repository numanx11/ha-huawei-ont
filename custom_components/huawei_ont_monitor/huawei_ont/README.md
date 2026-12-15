# huawei-ont

Async Python client for the local web interface of Huawei GPON / XGS-PON ONTs
(optical network terminals): optical power, transceiver temperature, voltage,
bias current, PON registration state and device identity, the PON link time,
line protocol and Ethernet port, the ONT's CPU load and temperature, and the
declared write actions of a verified model (status LEDs, power saving,
restart on the HN8010Ts).

It is the library behind the
[Huawei ONT Home Assistant integration](https://github.com/numanx11/ha-huawei-ont)
and lives inside it so that the integration can be installed from the
Marketplace (HACS). It has **no Home Assistant dependency** and is laid out to be
published on its own later; it is not on PyPI yet.

```bash
pip install "huawei-ont @ git+https://github.com/numanx11/ha-huawei-ont"
```

## Usage

```python
import asyncio

import aiohttp

from huawei_ont import HuaweiOntClient, HuaweiOntError


async def main() -> None:
    # A fresh connection per request (the login never rides on a reused
    # connection) and a cookie jar that stores nothing (the client sends the
    # ONT's session cookie itself). For HTTPS, pin the certificate:
    # aiohttp.TCPConnector(force_close=True, ssl=aiohttp.Fingerprint(sha256_bytes))
    connector = aiohttp.TCPConnector(force_close=True)
    async with aiohttp.ClientSession(
        connector=connector, cookie_jar=aiohttp.DummyCookieJar()
    ) as session:
        client = HuaweiOntClient(
            "http://192.168.100.1", "user", "password", session=session
        )
        try:
            data = await client.fetch_data()  # login, read, logout
        except HuaweiOntError as err:
            print(f"Could not read the ONT: {err}")
            return
        print(data.device.model, data.device.software_version)
        print(data.optical.rx_power, "dBm", data.pon_state, data.link_up)
        print("logout:", client.last_logout)  # LogoutOutcome


asyncio.run(main())
```

`fetch_data()` logs in, reads the entry's pages (device, optical, line page,
the switches' settings pages) and always logs out, because the ONT allows a
single administrator session. For other pages use the context manager, which
yields the resolved registry entry:

```python
async with client.logged_in_session() as entry:
    page = await client.get_page(entry.layout.optical_path)
```

`inspect_login_page()` reads and analyzes the login page without sending
credentials.

`perform(key, value=None, *, expected_serial)` runs one of the entry's
declared write actions as one owner action (login, the action's page, at most
one form POST exactly as the web interface sends it, a read-back, logout) and
returns an `ActionResult` (`ActionOutcome`: `confirmed`, `already_set`,
`not_applied`, `unconfirmed`, `restarting`). `expected_serial` is required:
the serial number of the ONT you mean, as you recorded it when you set it up
(the label, or an earlier `fetch_data()`), never one read just before the
write. Nothing is posted unless the logged-in ONT reports exactly it
(`HuaweiOntWrongDeviceError`), and without one nothing is sent at all:

```python
SERIAL = "48575443XXXXXXXX"  # your ONT's serial number, recorded at setup

result = await client.perform("status_leds", False, expected_serial=SERIAL)  # LEDs off
```

An `unconfirmed` outcome (the effect could not be read back, or the ONT
answered the restart instead of restarting) never settles the login guard,
even after a confirmed logout. Undeclared actions, values that do not fit and
a missing serial number raise `HuaweiOntActionUnavailableError` before
anything is sent. If the caller is cancelled before the form may leave,
nothing is posted; once it may have left, what it did is still recorded
(`action_pending`, `restart_pending`, and `last_result` once the read-back
established it, also when the caller is cancelled during the logout). An
answer too large to read still counts as an answer: the read-back decides.

A restart the ONT drops unanswered (the captured behavior) is `restarting`,
which proves nothing yet: no logout is sent (`last_logout` is `restarted`),
the guard stays unsettled, and the client sends no login until
`verify_restart()` reaches a final outcome (`HuaweiOntRestartPendingError`).
From the moment the form may leave the restart is pending and owns the
session, also when the caller is cancelled (however often): the form's own
task decides, and logs the session out only when the ONT answered the form
(`unconfirmed`) or the form could not be sent.

Each `verify_restart()` call is one step (`RestartCheck`, with
`retry_after` for the next one). Nothing is sent for 40 seconds
(`restart_probe_delay`); then the device page is asked for with the
restart's own session, every 15 seconds (`restart_probe_interval`), and
nothing else. `waiting`: the ONT does not answer (remembered as
`seen_unreachable`), answers something else, or still serves that session
within the first three minutes (it may not have gone down yet).
`not_restarted`: that session still works after that or after an outage (it
is logged out, but only if its page shows the expected serial number;
otherwise `HuaweiOntWrongDeviceError` and nothing more is sent). Once the
session gets exactly the recorded "not logged in" page (`session_ended`):
`unverified` without a login unless the ONT was seen down before **and** the
caller pinned the endpoint (`endpoint_pinned=True`: HTTPS pinned to the
ONT's certificate; over plain HTTP another device could answer at the
address). Otherwise one verification login, not before three minutes
(`restart_login_delay`), covered by the restart's guard record (the guard is
not asked again; a proven rejection is reported with
`rejected(settle=False)`), checks the serial number and reads the ONT:
`confirmed` when the PON link time is shorter than the time since the form
was sent and was read before the deadline, `not_restarted` when the link
has been up since before it, `unverified` otherwise (no link time, or too
close to call), or ten minutes (`restart_timeout`) after the restart.
`settled` (separate from the outcome) says whether the guard was told: only
`confirmed` with a confirmed logout. A caller that stops verifying calls
`abandon_restart()`: nothing is sent, the outcome is `unverified`.

```python
result = await client.perform("restart", expected_serial=SERIAL)
if result.outcome is ActionOutcome.RESTARTING:
    while (check := await client.verify_restart()).outcome is RestartOutcome.WAITING:
        await asyncio.sleep(check.retry_after or 15)
    print(check.outcome, check.seen_unreachable, check.session_ended, check.settled)
```

### Supported devices

Support is the **registry** (`registry.py`): one immutable `ModelEntry` per
verified model and firmware variant, with its login procedure (`LoginSpec`),
the layout of its status pages (`PageLayout`) and its fixture set. The only
entry so far is the **HN8010Ts** (hardware 20D2.A, firmware V5R020C10S120,
`CfgMode` COMMON5, English), from an owner capture. A login page that matches
no entry gets no credentials: `HuaweiOntUnverifiedLoginError` for an unknown
model, `HuaweiOntLoginPageChangedError` for a known model whose page differs.
`analyze_login_page()` describes any login page without credentials.

### Login guard

Pass `login_guard=` (see `LoginGuard`) to record every credential submission
durably: `before_submit()` is awaited right before the login is sent (raise to
prevent it), and `before_write(action)` right before a write's form may leave
(raise to prevent it; record that a write, for example a restart, may be
applied). Then at most one of: `rejected()` when the ONT proved the
credentials wrong (record that, then clear the submission, so no crash loses
both), or `settled()` once the session was proven and its logout confirmed.
Neither is called for a lost or unrecognized answer, a login accepted without
a session cookie, a logout that was not sent or not confirmed, or a
cancellation, so the record stays and the caller can refuse further logins
until someone checks the ONT. The Home Assistant integration keeps this
record on disk until the owner confirms a repair issue.

### Identity checks

`expected_product=` and `expected_model=` take what the login page showed
when the ONT was first enrolled (`client.login_page.product_name` and
`.model`, the registry key); a login page that shows another model or
resolves to another entry is refused with `HuaweiOntIdentityMismatchError`
before any credential is sent. These checks identify the firmware, not the
physical device: over plain HTTP, the device's identity has to come from the
network path.

## Design

- **One registry entry, resolved before any credential.** The login page must
  match an entry: the product it declares; the login inputs and button
  found by `id` among the document's enabled elements (`loginmarkup.py`:
  an HTML parse in which comments, templates, `noscript` and other inert
  content do not count, and SVG or MathML elements count as other elements
  with that `id`; no `<form>` is needed, the reference page has none); the
  button (`loginbutton`, an `<input type="button">`) whose `onclick` is
  exactly `LoginSubmit(this.id)`; only scripts a browser runs are analyzed,
  and one that may run but cannot be analyzed (a module, a duplicated
  attribute, legacy `for`/`event`, an SVG script) leaves the page
  unverified; that handler defined once, as a page-level statement, never
  redefined, with the entry's fingerprint (`jstokens.py`: tokens with
  literals byte for byte, in order); the helpers the handler takes from
  external scripts not defined in the page; the variables that select the
  verified path (`CfgMode`, `DBAA1`, the login languages) declared once, as
  a page-level statement (after `;`, `}` or a line break that ends one; not
  in a function, block, unbraced `if`/`else`/loop body or expression), with
  the exact literal and never written (also not as
  `window['CfgMode'] = ...`); every assignment of the login language taking a
  verified source. The page's code is tokenized, never executed.
- **Strict lock evidence.** `LoginTimes`, `ModeCheckTimes`,
  `errloginlockNum` and `FailStat` declared once, as page-level statements,
  with a complete literal non-negative integer initializer and never written
  (no assignment, update, member or computed-member write or shadowing
  parameter); `LockLeftTime` likewise, except the captured countdown
  (`LockLeftTime = LockLeftTime - 1;` in a function). A lock is
  `HuaweiOntAccountLockedError`; unless both counters + 1 stay below the
  threshold, `HuaweiOntLastAttemptError`. With `first_enrollment=True` the
  page must also show the captured first-run baseline: both counters 0
  (`HuaweiOntEarlierFailuresError`) and the threshold exactly 3
  (`HuaweiOntLockPolicyError`). Nothing is sent in any of these cases.
- **Credentials the page would send.** Not empty, printable ASCII only
  (spaces kept as typed), not longer than the inputs' `maxlength`; else
  `HuaweiOntCredentialFormatError` before the token request.
- **Positive evidence before the POST.** The device page without a session
  must return HTTP 200 `text/html` with 602 bytes of UTF-8 matching the
  recorded XHTML denial structure. The signature checks the doctype, XHTML
  namespace, three metadata elements with their ordered attributes, title,
  redirect script tokens and empty body. The client keeps this response's
  original bytes for the logout check. The login
  token answer must be HTTP 200 `text/html`, exactly one UTF-8 byte order
  mark and exactly 48 lowercase hexadecimal digits (as the reference device
  hands them out); anything else sends no login.
- **One POST.** `UserName`, `PassWord` = base64 of the password, `Language`,
  `x.X_HW_Token`, in that order, with the cookie
  `Cookie=body:Language:english:id=-1`. HTTP clients do not replay a POST.
- **Proven outcomes only.** A single value of the `Cookie` cookie, of
  exactly the verified form (`sid=`, 64 lowercase hexadecimal digits,
  `:Language:english:id=1`), is owned as soon as the answer's headers arrive
  (any other value, or a session value together with another value of the
  same cookie, is never sent back: the outcome stays unknown), so a body that
  times out, is too large, an error status or a cancellation still gets the
  shielded logout. The login counts as successful once the ONT serves the
  device page (one `stDeviceInfo` record) to that session. A rejection is only
  reported when the failure counter went up by exactly one and the entry,
  threshold, second counter, `FailStat` and lock countdown are unchanged. Anything else is
  `HuaweiOntLoginOutcomeUnknownError`.
- **Logout, confirmed.** The web interface's own logout, with a token of the
  same strict format from `GetRandToken.asp` (otherwise nothing is posted:
  `LogoutOutcome.TOKEN_UNRECOGNIZED`, with the answer's shape category in
  `last_logout_token_shape`). Confirmed (`LogoutOutcome.CONFIRMED`) only when
  the session had been proven and the device page then gets, with the old
  session cookie, exactly the bytes received without a cookie before login.
  An intervening response that changes the session cookie prevents confirmation. `login()` called
  on its own logs out a session it owns before it raises, like
  `logged_in_session()`.
- **Origin containment.** Every request goes through one method that checks
  the path is an absolute path on the ONT and the target keeps the configured
  scheme, host and port before any header, cookie or form is attached.
  Redirects are never followed; one to another origin is an error. Bodies over
  1 MiB are not read.
- **Parsers bound to the layout.** The entry's `PageLayout` names the records,
  argument counts, positions, units and scales. Every string literal is
  decoded (`\xNN`, `\uNNNN`, `\u{...}`, `\\`...) before it is read; the
  HN8010Ts writes every optical argument as such a string, the decimal point
  escaped too (`"\x2d23\x2e37"`), read as a plain ASCII decimal. A value in
  another representation is `None` and listed in `OpticalInfo.unexpected` (or
  `OntData.unexpected` for the line page, the port, the device's load and the
  switches); the `--` placeholder is `None`. Each page variable is read in
  the scope its entry names (`PageVariable`: the page level, or a function
  defined once at page level and never redefined): exactly one declaration
  in that scope, with a complete string literal, and no write to that
  scope's variable. Other scopes' declarations and writes are other
  variables of the same name and do not count: the LED page's submit
  function declares `EnableLedSwitch` for itself, and the line page declares
  a generic `ontPonMode` at page level while the protocol it shows is
  declared in `GetAccessMode` (and `LinkTime` only in `GetLinkTime`). The OLT
  records, the optical module's serial number and the manufacture information
  are never read. The line page, the port and the settings pages are
  optional: a page the ONT does not serve leaves its values `None`.
- **Write actions, declared only.** See `perform()` above: the expected serial
  number (required) before anything is posted, the guard's `before_write()`
  right before the form may leave (raise to prevent it), at most one POST of
  exactly the GUI's form, a read-back; an effect that cannot be confirmed
  keeps the guard's record. A restart is only settled by `verify_restart()`.
- **Pacing.** The client waits `login_delay` (1 s) before the login and
  `request_interval` (0.5 s) between requests.
- **Safe errors.** Exception messages are fixed strings: no credentials,
  tokens, cookies, serial numbers, addresses or page content.

## Exceptions

| Exception | Meaning | Retry? |
|---|---|---|
| `HuaweiOntAuthenticationError` | Credentials rejected, proven by the failure counter (`attempts_remaining`, `locked`, `retry_after` if known) | No: fix the credentials |
| `HuaweiOntAccountLockedError` | Logins blocked (`retry_after` seconds if known); nothing was sent | After the lock |
| `HuaweiOntLastAttemptError` | One more failure would lock the account; nothing was sent | After a person checked the account |
| `HuaweiOntEarlierFailuresError` | First enrollment: the failure counters are not both 0; nothing was sent | After the ONT reset them |
| `HuaweiOntLockPolicyError` | First enrollment: the lockout threshold is not the captured 3; nothing was sent | No: report the page (`inspect`) |
| `HuaweiOntLoginOutcomeUnknownError` | The login was sent; its outcome is unknown (it may have counted, or left a session) | **Not before a person checked the ONT** |
| `HuaweiOntLoginPageChangedError` | A known model whose login page does not match its entry; nothing was sent | After the new page is verified |
| `HuaweiOntUnverifiedLoginError` | A model without a verified registry entry; nothing was sent | No |
| `HuaweiOntCredentialFormatError` | Credentials the page would refuse (empty, too long, not printable ASCII; `issue`); nothing was sent | After fixing them |
| `HuaweiOntIdentityMismatchError` | The login page shows another model than expected; nothing was sent | After checking the address |
| `HuaweiOntLoginBlockedError` | The login guard refused; nothing was sent | When the guard allows |
| `HuaweiOntSessionLostError` | The session ended while reading | Yes |
| `HuaweiOntCertificateError` | HTTPS certificate does not match the pin / cannot be verified; nothing was sent | After checking the certificate |
| `HuaweiOntConnectionError` | Network error, timeout, HTTP 5xx, redirect elsewhere, oversized response | Yes |
| `HuaweiOntUnreachableError` | (a `HuaweiOntConnectionError`) No connection could be opened; nothing was sent | Yes |
| `HuaweiOntAnswerLostError` | (a `HuaweiOntConnectionError`) The request may have arrived, its answer did not | Depends on the request |
| `HuaweiOntWrongDeviceError` | An action's ONT does not report the expected serial number (`reported`); nothing was posted | After checking the address |
| `HuaweiOntActionUnavailableError` | An undeclared action, a value that does not fit, a write without the expected serial number, `verify_restart()` without a pending restart, or a page without the state or token in the verified form; nothing was posted | No |
| `HuaweiOntRestartPendingError` | A restart sent by this client awaits `verify_restart()`; no login was sent (a `HuaweiOntLoginBlockedError`) | After `verify_restart()` concluded |
| `HuaweiOntSessionNotOwnedError` | Login accepted without a session cookie (unsupported); a session may stay open | No |
| `HuaweiOntParseError` | A page lacks its record, or the record has another layout | Report it |
| `HuaweiOntUnsupportedError` | No coherent lock evidence, an unverified answer without a session or login token (nothing was sent), a missing page | Report it |

All derive from `HuaweiOntError`.

## Developer tool

```bash
python -m huawei_ont inspect --url http://192.168.100.1                 # no password
python -m huawei_ont dump --url http://192.168.100.1 --username <user> --allow-http
python -m huawei_ont parse <directory written by dump --save-pages>
```

`inspect` reads the login page only (over HTTPS pinned with `--fingerprint`;
a mismatch stops it before any request; `--fingerprint` with `http://` is an
error); its `login_page` part is shareable, its `local_only` part holds the
counters. `dump` logs in once, after the client's checks of the login page it
acts on, reports the settlement before writing anything, and writes a
canonical `summary.json` (no values or counters; every string from a fixed
vocabulary) into a new private directory; it exits with status 3 when the
login was sent but is not settled. `--save-pages` also keeps redacted pages,
under neutral names, for local review. The tool
is independent of the Home Assistant integration and does not see its lock or
login pause: disable the entry's polling first. See the integration's README
("Help support more models").
