# HN8010Ts offline wire tests

Run from the repository root, in the development environment of
[CONTRIBUTING.md](../../CONTRIBUTING.md#development).

```sh
python -m pytest -q tests/emulator
```

No case is marked xfail. Record a new gap with `finding(...)` (a strict xfail restricted to its wire or exit-code assertion): a strict XPASS makes the run fail once it is fixed; remove that mark after verifying the fix. Add `-rx` to see the findings.

## What the peer models

The reference is the owner's audit of the HN8010Ts, hardware 20D2.A, firmware V5R020C10S120. The peer imports no integration code, parser, profile or protocol constants. The wire facts it follows come from that audit, which is kept privately (it describes the vendor's pages); everything below is this project's own description of them.

| Recorded behavior | Emulator |
| --- | --- |
| Credential-free login page | Uses the repository's existing hand-authored login fixture for the script statements the client identifies. The peer fills in counters and CfgMode. No new vendor implementation is included. [Fixture provenance](../fixtures/README.md) |
| Login token and credential submission | BOM plus 48 lowercase hex digits. Ordered URL-encoded fields, pre-login cookie and synthetic root credentials. The 610-byte success response sends the raw `Set-cookie` header and the redirect to `index.asp`. |
| Protected pages | Requires the complete issued cookie, in the form `Cookie=sid=<64 lowercase hex>:Language:english:id=1`. Device, optical and smart pages carry the documented record types, argument representations, sizes and values (the device page also `cpuUsed`, `memUsed`, `CpuTemperature`). Every `stOpticInfo` and `stDeviceInfo` argument is a string literal whose characters other than letters and digits are `\xNN` escapes, the decimal point included (`"\x206\x2e35"`, `"\x2d23\x2e47"`, `"3289"`, `"20D2\x2eA"`), as seen on the first live install. The two OLT records precede the ONT record. The smart page declares `gponStatus` and a generic `ontPonMode` (`'gpon'`) at page level, the shown protocol inside `GetAccessMode()` and `LinkTime` only inside `GetLinkTime()`, as the device's page does (owner capture). LinkTime starts at 188739 seconds. The LED page declares `EnableLedSwitch` at page level and again inside a submit function (from the radio buttons), as the device's page does. |
| Denial and logout | A missing or invalid cookie yields the same 602-byte XHTML signature on protected pages and the session-token endpoint. Logout uses the session token, returns a 618-byte page, and invalidates the SID. The old cookie subsequently receives the denied page. The 821-byte logout landing page resets the browser cookie. |
| Owner writes | APM takes only `mode` and answers with the apmcfgcut page. LED takes a switch value and session token. ResetBoard takes the hidden management-page token. Reboot interrupts the response, drops the session, and restarts LinkTime on recovery. `Fault(lost=True)` drops a request before it is processed. |

**Reconstruction limit.** The audit specifies XHTML elements, a redirect and a byte count. It does not contain the original 602 bytes. The reconstruction matches those observations and uses synthetic whitespace. The client contract compares the old-SID response with the no-cookie bytes from the same session. The success, logout and session pages likewise use independent markup and padding. Two positive controls use different synthetic whitespace and return the same bytes before login and after logout. All identifiers and token values are synthetic.

**ASSUMED behavior**

- A rejected login returns the root waiting page, increments the failure count once and leaves the old session intact. The third failure starts a configurable lock timer, 60 seconds by default. Expiry clears the counter. Successful login also clears it.
- A second valid login replaces the first session by default. Set `busy="refuse"` to preserve the first session and refuse the newcomer without counting a failure. Both variants have wire tests.
- Login and session tokens rotate on issuance. The hidden reboot token is distinct. The LED token comes from GetRandToken. The emulator exposes the raw LED bit; the registry entry maps it (1 = off).
- A valid LED write returns an empty 200. Malformed write forms or query fields receive an error. Those response bodies were not captured (the APM answer was: its page).
- The link is down for 120 seconds by default. During this interval the peer closes incoming connections without sending headers. The test clock advances to recovery and through lock expiry without wall-clock sleeps.

## Running scenarios

`hn8010ts.py` exposes an aiohttp application as `HN8010Ts().app`. The pytest fixture sends real HTTP/1.1 bytes through anonymous Unix socket pairs. It opens no listener, performs no DNS lookup and records any attempted connection to another origin. The public CLI runs in a worker thread with the same transport and writes to a fresh child path. All integration imports and API adaptation are in `adapter.py`.

`test_wire_scenarios.py` drives enrollment, reload, restart, polling, public client reads and CLI dumps. `test_wire_actions.py` drives the line, LAN port and system readings and the owner actions through Home Assistant's own switch and button services: one action is at most one login, one write POST, a confirmed state and a confirmed logout; the restart is one login, one reset POST, no logout, the hold kept, no request at all during the quiet time, then the device-page probe with the old SID and one verification session. Restart unloads the HA entry, discards the in-memory integration runtime and sets up the entry again against the HA test store. The tests count credential submissions from the peer's arrival log. Each entry records method, path, ordered field names, cookie presence and exact matches against the active and last-issued cookies. Field values and cookie contents stay out of the log.

`test_peer_contract.py` uses a plain HTTP caller to check the emulator itself, including the write endpoints, header spelling, page sizes, lock timer, admin-session policies and reboot recovery.

The peer classifies device-page GETs from request headers and session state. Device-page faults require a phase. Other endpoints take a one-shot fault by path.

| Phase | Peer evidence |
| --- | --- |
| `pre_login` | The request has no Cookie header. The response supplies the denial baseline before token acquisition. |
| `session_proof` | The first device-page read with the newly issued, active SID. A subsequent authenticated optical read shows the client accepted the proof. The CLI may also fetch the device page as dump data. |
| `post_logout` | The caller presents the SID used in its logout POST. The peer records whether the SID still authorizes a read. |

Each logout-signature scenario checks the unfaulted baseline, session proof, authenticated optical read and logout before evaluating the fault on the old-SID probe. It checks logout confirmation, the hold on both sides of a runtime restart, and the total credential submissions after another poll. The log identifies which request received the fault. The endpoint processes the request before changing the response, so a dropped login reply can leave a session open.

```python
ont.inject(LOGIN, Fault(drop="before_headers"))
ont.inject(LOGIN, Fault(drop="after_headers"))
ont.inject(COUNT, Fault(body=BOM + b"a" * 47))
ont.inject(DEVICE, Fault(body=MAINTENANCE), phase="post_logout")
ont.inject(OPTIC, Fault(delay=0.25))
```

Use `body=b""` for an empty reply. `bypass=<body>` answers 200 without processing the request (a write the ONT ignores, a restart it answers). Other fault options replace the media type, supply multiple Set-cookie fields, return a redirect or trigger a reboot. Set `cfg_mode`, edit `login_markup`, or set `failed` and `counter_overrides` to change preflight evidence.

## Regressions from the live install

## Round-13 results

The restart scenarios follow the round-8 cross-review. The reference timeline is now on the wire: nothing for 40 seconds, then a probe of the restart's SID every 15 seconds (refused while the peer is down, two minutes by default), no login before three minutes. `test_wire_actions.py` adds or changes:

- **Plain HTTP** (`owner`): seen down, then the SID gets the logged-out baseline, then the pause ends with `login_paused_restart` and no login. After the owner confirms, a poll reads the new LinkTime.
- **Pinned** (`pinned_owner`): the same probes, then one settled session at three minutes whose LinkTime is shorter than the time since the reset. A reboot slower than three minutes is logged into only once the SID is seen ended.
- **Session expiry with PON recovery**: a lost reset, an expired cookie and a new `link_since`, while the peer stays up. The SID gets the logged-out page without an outage: unverified, no login.
- **Another device at the address**: the new `HN8010Ts.device_page` attribute serves another serial number for the still-valid SID. No token request and no logout follow; the entry halts with `wrong_device`, and the hold stays with its issue.
- **Double cancellation while the reset is in flight**: `Fault(delay=1)` on the frozen test clock. No token or logout POST follows the reset, the pause starts at once and the check runs as usual.
- **Home Assistant stalls past the deadline**: no timer runs. The next poll ends the pause and shows the issue without sending anything; after the owner confirms, the next poll logs in (the client no longer refuses with `restarting`).
- **Library over the wire**: the pinned client goes waiting → down → ended → confirmed with one login. The unpinned client ends unverified without one.

`RestartEvidence` in the adapter adds `verification_login` and `settled` to the restart check. The HA test clock is frozen, so a fault `delay` only elapses when the test advances the clock.

**102 passed, 0 xfailed.**

## Round-10 results

The first live install (Home Assistant 2026.12.2, 2026-12-14) found two gaps
that the synthetic peer had hidden, because it wrote the pages the way the
parser expected rather than the way the device does:

- **Value representation.** The device writes every `stOpticInfo` and
  `stDeviceInfo` argument as an escaped string literal; the peer wrote most
  optical readings as number literals, so the Rx power, module temperature,
  supply voltage and bias current showed *unknown* live while every test
  passed. The LED page also declares its state variable twice (at page level
  and inside the submit function). The peer now writes both forms as the
  device does (see `js_string()`); `test_peer_contract.py` pins them, and
  `test_device_readings_and_cookie` and the LED switch tests fail on the
  earlier parser.
- **Declaration scope.** The line page declares a generic `ontPonMode`
  default at page level and the shown protocol inside `GetAccessMode()`, and
  `LinkTime` only inside `GetLinkTime()`. Reading page variables only at page
  level showed the line protocol as GPON and "PON link up since" *unknown*.
  The peer now has the device's scopes; `test_peer_contract.py` pins them,
  and `test_poll_reads_each_new_page_once`,
  `test_pon_link_since_is_stable_between_polls`,
  `test_library_switch_and_readings` and the restart verifications fail on
  the earlier parser.

Earlier strict xfails of this suite (token case, the exact "not logged in"
signature before the login and after the logout, the complete session cookie,
the first-run counters, the dump tool's exit status on an output failure) are
all fixed; their scenarios stay in the suite as ordinary tests.
