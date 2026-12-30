# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- **README:** the installation now starts from the Marketplace (HACS)
  catalog, where the integration is listed since 2026-12-28: an "Open in Home
  Assistant" button (My Home Assistant `marketplace_repository` link) or a
  search for "Huawei ONT". Adding it as a custom repository is kept as the
  fallback. New HACS Default and latest-release badges.

## [0.2.0] - 2026-12-15

The **Restart** button is verified live on the HN8010Ts (over plain
`http://`): the ONT restarted and its PON link was up again 63 seconds after
the press. The button stays disabled by default, because a press drops the
internet connection without a confirmation. Over plain `http://` every
restart ends with a repair issue that you confirm after checking the ONT;
polling resumes after that.

### Added

- **Restart checked on the device.** The restart form is dropped unanswered
  by the ONT, which alone proves nothing: the login's pause record is marked
  on disk as that entry's restart before the form may leave, no logout is
  sent, and every login stays blocked (also across restarts of Home
  Assistant) until the restart is proven. After 40 quiet seconds only the
  entry that sent it checks it, without a password: the restart's own
  session is probed every 15 seconds. A restart is verified only from
  evidence seen in this order within ten minutes: that session served the
  restart page right before the form, then the ONT stopped answering, then
  that session got exactly the "not logged in" page, then one login (only
  for an `https://` address pinned to the ONT's certificate, not before
  three minutes) showed the enrolled serial number and a PON link time
  shorter than the time since the form. Over plain `http://` no password is
  sent after a restart, so the owner confirms it. Anything else keeps the
  pause with a "restart not verified" repair issue; the form is never sent
  again by itself. A cancellation after the form may have left still records
  the restart (or the unconfirmed switch change); one before posts nothing.

## [0.1.0] - 2026-12-14

First public release. Verified live on an **HN8010Ts** (hardware 20D2.A,
firmware V5R020C10S120, `CfgMode` COMMON5, English) in Home Assistant
2026.12.2: every reading, the status LED switch and the power-saving switch.
The **Restart** button is disabled by default; it has not been verified live
yet (planned for 0.2.0).

### Added

- **Optical and line readings**, polled every 5 minutes with one login, the
  status pages of that session and a logout:
  - sensors: Rx and Tx optical power (dBm), optical module temperature,
    supply voltage, laser bias current, PON registration state (O1–O7), PON
    link up since (timestamp), line protocol (GPON or Symmetric 10G-GPON),
    LAN port speed and duplex, CPU temperature, CPU usage and memory usage;
  - binary sensors: PON link (on only in O5) and LAN port link.

  A value is reported only when it is written exactly the way the verified
  firmware writes it (escaped JavaScript string literals, each page variable
  read in the scope its registry entry names); anything else is *unknown*,
  never a made-up zero, and diagnostics say which value looked unexpected.
- **Owner actions on the verified model:** a **Status LEDs** switch, a
  **Power saving** switch and a **Restart** button (disabled by default).
  Each is one login, a read of its page, at most one form exactly as the web
  interface posts it, a read-back that confirms the new state, and the
  logout, only after the ONT reported the serial number the entry was set up
  with. Only actions the model's registry entry declares exist; a factory
  reset or configuration restore is never offered. An effect that cannot be
  confirmed shows the switch as *unknown* and pauses logins with a repair
  issue.
- **Restart verified on the device:** the ONT drops the restart request
  unanswered, which alone proves nothing. The pause record on disk is marked
  as that entry's restart before the form may leave, nothing is sent to any
  ONT for three minutes, then only that entry checks it with the restart's
  own session; logins resume by themselves only when the ONT proved the
  restart (that session ended, and the PON link came up after the restart or,
  without a link time, the ONT was seen down and back).
  Anything else keeps the pause with a "restart not verified" repair issue;
  the form is never sent again by itself.
- **Config flow** with URL (default `http://192.168.100.1`), username and
  password, and exactly two transports: plain HTTP with an explicit
  acknowledgement, or HTTPS pinned to an owner-confirmed SHA-256 certificate
  fingerprint. Adding an ONT logs in once, shows that reading at once and
  uses the ONT's serial number as unique ID. Re-authentication and
  reconfiguration flows (the new address must lead to the same ONT). Setting
  up an entry, also after a restart, never logs in.
- **Diagnostics** built from a closed list of typed values: readings,
  registry entry and login procedure, fixed error categories, logout
  outcomes, switch states, the last action's outcome. No address, serial
  number, version, fingerprint, token or device text.
- **Client library `huawei_ont`** (no Home Assistant dependency, installable
  from this repository) and the developer tool `python -m huawei_ont`:
  `inspect` sends no password and separates shareable categories from local
  counters; `dump` logs in once on a verified model and writes a structural
  summary only (exit status 3 when the login is not settled); `parse`
  analyzes saved pages offline. `scripts/check_capture.py` checks a privately
  saved login page offline against the shipped entry.
- Neutral brand icon in `brand/` (no vendor logo), English translations,
  repair issues for every condition that needs the owner.

### Safety design

- **Registry of verified models.** Support is one entry per verified model
  and firmware variant: its login procedure, the SHA-256 fingerprint of the
  login page's submit handler (no vendor code is shipped), the page
  variables that select the verified path, the token formats, the device's
  "not logged in" page and the layout of its status pages. A login page that
  matches no entry gets **no password**; it can still be inspected without
  one.
- **Checks before every login, without credentials:** the registry entry
  recorded at enrollment, coherent lock evidence, no running lock, a margin
  of one more failure before the lockout according to the page's counters,
  credentials the page itself would accept, the device's exact "not logged
  in" answer without a session, and a login token of exactly the known
  format. Adding an ONT also needs the first-run baseline (no earlier failed
  login, lockout threshold 3).
- **Lockout safety:** one credential submission per login; credentials the
  ONT proved wrong (its failure counter up by exactly one, nothing else
  changed) are never used again, also after a restart, until new ones are
  entered; a running lock is waited for.
- **Durable login pause:** every login is recorded on disk before the
  password is sent, and the record is removed only after a proven rejection
  or a confirmed logout (the session then gets the device's "not logged in"
  page). Otherwise (lost or unrecognized answer, unconfirmed logout or
  change, Home Assistant stopping mid-login, an unreadable record) no login
  is sent to any ONT until the owner confirms the repair issue; there is no
  timer.
- **One lock for every ONT**, shared by polls, actions and config flows:
  Home Assistant never holds two sessions on an ONT. Terminal conditions
  (another ONT at the address, a changed login page, no serial number,
  sessions without cookie) stop the entry, across restarts, until it is
  reconfigured.
- **Same origin only:** every request goes to the configured scheme, host
  and port; redirects elsewhere are refused; responses are size-limited; the
  session cookie is used only in its exact recorded form.
- **Privacy:** logs, error messages and diagnostics contain no credentials,
  tokens, cookies, serial numbers, addresses or page content.

### Known limitations

- Only the HN8010Ts (`CfgMode` COMMON5, English) has a verified entry; any
  other model or firmware variant gets no password.
- The ONT allows a single administrator session: a poll can end your own
  web-interface session; disable polling while you use the web interface.
- The restart is not verified live yet; its button is disabled by default.

[Unreleased]: https://github.com/numanx11/ha-huawei-ont/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/numanx11/ha-huawei-ont/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/numanx11/ha-huawei-ont/releases/tag/v0.1.0
