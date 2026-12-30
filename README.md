# Huawei ONT for Home Assistant

[![GitHub release](https://img.shields.io/github/v/release/numanx11/ha-huawei-ont)](https://github.com/numanx11/ha-huawei-ont/releases/latest)
[![HACS Default](https://img.shields.io/badge/HACS-Default-41BDF5.svg)](https://hacs.xyz)
[![Validate](https://github.com/numanx11/ha-huawei-ont/actions/workflows/validate.yml/badge.svg)](https://github.com/numanx11/ha-huawei-ont/actions/workflows/validate.yml)
[![CI](https://github.com/numanx11/ha-huawei-ont/actions/workflows/ci.yml/badge.svg)](https://github.com/numanx11/ha-huawei-ont/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Optical monitoring of **Huawei fiber ONTs** (GPON and XGS-PON optical network
terminals) in Home Assistant: received and transmitted **optical power in dBm**,
transceiver **temperature**, **supply voltage**, laser **bias current** and the
**PON registration state** (O1–O7), plus **since when the PON link is up**, the
**line protocol**, the **LAN port's speed and link**, and the ONT's **CPU
temperature and load**, read locally from the ONT's own web interface. On the
verified model you can also switch the **status LEDs** and **power saving**,
and **restart** the ONT (that button is disabled by default). No cloud, no
Telnet, no firmware changes.

**Tested hardware:** HN8010Ts, HW 20D2.A, firmware V5R020C10S120 — verified
live (Home Assistant 2026.12.2).

Use it to get an alert **before** a fiber link degrades: a dirty connector, a
bent patch cord or an aging laser shows up as falling Rx power or rising bias
current long before the connection drops.

> **Unofficial.** This project is not affiliated with, endorsed or supported by
> Huawei. "Huawei", "EchoLife" and "OptiXstar" are trademarks of their owner and
> are used here only to say which devices the integration works with.

- [How it works](#how-it-works)
- [Supported devices](#supported-devices)
- [Installation](#installation)
- [Configuration](#configuration)
- [Entities](#entities)
- [Examples](#examples)
- [Data updates](#data-updates)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Privacy and security](#privacy-and-security)
- [Help support more models](#help-support-more-models)
- [Removal](#removal)

## How it works

Huawei ONTs have a small administration web interface, usually at
`http://192.168.100.1`, with a login printed on the label. Every five minutes
the integration:

1. opens the login page **without credentials** and resolves its **verified
   registry entry**: the model and firmware variant whose login page it
   matches (the submit handler identified by a fingerprint, the page
   variables that select the verified path, the lock evidence), which must be
   the one recorded when the ONT was added. It then checks that the page's
   failed-login counters and lockout threshold are coherent, that the account
   is not locked, that **one more failed attempt would still not lock it**
   according to those counters, and that the username and password are what
   the page itself would accept;
2. checks, still without credentials, that the ONT's answer to a protected
   page without a session matches the recorded "not logged in" structure
   (HTTP 200, `text/html`, 602 bytes, with the expected markup and redirect), and that the login token
   has exactly the known format (a byte order mark and 48 lowercase
   hexadecimal digits);
3. records the attempt on disk, then sends the login **once** (one POST, with
   the form fields, cookie and token the page's procedure uses);
4. reads the device information page (which proves the login worked), the
   optical information page, the line status page (PON link time, line
   protocol, LAN port) and the two settings pages (status LEDs, power
   saving);
5. logs out the way the web interface does, with a logout token of the same
   known format, and checks that the device page then gets, for that
   session, exactly the bytes received in step 2. A response that changes the
   session cookie leaves logout unconfirmed.

The record of step 3 is only removed when the attempt is known to have left
nothing behind: the ONT proved a rejection (step 1's counter up by exactly
one, nothing else changed), or the logout was confirmed by step 5. In any
other case (the answer was lost or not recognized, the logout token had
another format, the logout was not confirmed, Home Assistant stopped
mid-login) **no login is sent to any ONT until you check the ONT and confirm
the repair issue**; there is no timer. See
[Known limitations](#known-limitations).

Adding, re-authenticating or reconfiguring an ONT logs in once to check the
settings. Setting up an entry (also after a restart) never logs in: the first
login after a restart is the first poll.

The ONT has to be reachable from Home Assistant. In bridge mode (the ONT only
converts fiber to Ethernet and your own router dials the connection) the
management address `192.168.100.1` is usually reachable from the LAN only if
your router routes it; see [Troubleshooting](#cannot-connect).

## Supported devices

| Model | PON | Hardware | Firmware | Status |
|---|---|---|---|---|
| HN8010Ts | XGS-PON | 20D2.A | V5R020C10S120 (`CfgMode` COMMON5, English) | **Verified live**: every reading, the status LED and power-saving switches, and the restart (button disabled by default). |

Support is a **registry entry** per verified model and firmware variant
(`huawei_ont/registry.py`): its login procedure, the fingerprint of its login
page's submit handler, the page variables that select that procedure, the
token formats, its "not logged in" page, and the layout of its status pages.
The HN8010Ts entry was built from an owner capture of this device and has run
live in Home Assistant 2026.12.2 since 2026-12-14: every reading, the status
LEDs switch and the power-saving switch work. The restart was verified live
on 2026-12-15, over plain `http://`; its button stays disabled by default (see
[Changing the ONT](#changing-the-ont-switches-and-restart)).

**Any other model or variant is not supported**: the integration reads the
login page, reports what it found, and **sends no password** (the form shows
"no verified entry"). A different firmware of the HN8010Ts works only if its
login page still matches the entry exactly; otherwise no password is sent
either. If you have another model, run the password-free `inspect` tool and
[open an issue](#help-support-more-models) with its `login_page` part; a
model is only added after its pages have been checked against an owner
capture.

**Not supported:**

- firmwares whose login page takes another path (for example asks for a
  verification code, as some ISP customizations do);
- firmwares that accept the login without a session cookie (sessions that
  cannot be told apart from a browser's are not used);
- ONTs that only offer Telnet/SSH, and non-Huawei ONTs;
- any change to the ONT other than the three declared actions of the
  verified entry (status LEDs, power saving, restart); in particular never a
  factory reset or a configuration restore.

## Installation

Home Assistant **2026.12.2** or newer is required (the release the tests run
on).

### Marketplace (HACS)

[![Open your Home Assistant instance and open this repository in the Marketplace.](https://my.home-assistant.io/badges/marketplace_repository.svg)](https://my.home-assistant.io/redirect/marketplace_repository/?owner=numanx11&repository=ha-huawei-ont&category=integration)

Since Home Assistant 2026.11, HACS is built into Home Assistant as the
**Marketplace**; a separately installed HACS is taken over by it. The
integration is in the Marketplace's default catalog:

1. Open the integration with the button above, or open **Settings →
   Marketplace** (the old HACS address `/hacs` leads there too) and search for
   **Huawei ONT**. The first time, read and accept the Marketplace's warning.
2. Open **Huawei ONT (GPON / XGS-PON optical monitoring)** and install it
   (**Install** in the Marketplace, **Download** in older HACS wording).
3. Restart Home Assistant: the repair *Restart required for …* under
   **Settings → Repairs** has a **Restart** button.

Menu names can differ between Home Assistant and HACS versions. Updates then
show up as an update entity like any other Marketplace content.

#### Fallback: add it as a custom repository

If the search does not find the integration (for example while your
Marketplace has not refreshed its catalog yet), add the repository yourself:

1. Custom repositories need a GitHub account connected to the Marketplace (the
   connection only reads public information). If the Marketplace asks for
   one: **Settings → Devices & services → Marketplace → ⋮ → Reconfigure**
   (*Connect GitHub*), open the GitHub page it shows and enter the code.
2. In the Marketplace, open the **⋮** menu (top right) → **Custom
   repositories**, enter `https://github.com/numanx11/ha-huawei-ont` and pick
   the type (category) **Integration**.
3. Continue with steps 2 and 3 above. What matters here is the repository
   URL and the type *Integration*.

### Manual

1. Download the `huawei_ont_monitor.zip` asset of the
   [latest release](https://github.com/numanx11/ha-huawei-ont/releases/latest).
2. Unpack it into `config/custom_components/huawei_ont_monitor/`, so that
   `config/custom_components/huawei_ont_monitor/manifest.json` exists (the
   archive holds the contents of that directory, without a top-level folder).
3. Restart Home Assistant.

## Configuration

[![Open your Home Assistant instance and start setting up a new integration.](https://my.home-assistant.io/badges/config_flow_start.svg)](https://my.home-assistant.io/redirect/config_flow_start/?domain=huawei_ont_monitor)

Or go to **Settings → Devices & services → Add integration → Huawei ONT**.

| Field | Description |
|---|---|
| URL | Address of the ONT's web interface. Default `http://192.168.100.1`. Use `https://` if your ONT offers it. |
| Username | The web login, usually printed on the ONT's label. |
| Password | The matching password. **Three wrong attempts lock the account for a while**, so double check before submitting. Home Assistant never sends a password when one more failure would lock the account. |
| Allow plain HTTP | Required for `http://` addresses. The ONT's own login page sends the password base64 encoded, which anyone on the network path can read. Over plain HTTP nothing can prove that the device answering is your ONT before the password is sent: **that guarantee has to come from the network path**. Tick it only for a direct, exclusive link to the ONT (for example a dedicated interface, VLAN or network namespace that only the ONT can use). |
| Certificate fingerprint (SHA-256) | Required for `https://` addresses. Leave it empty the first time: the form then shows the fingerprint the ONT presents. Compare it with the one your browser shows for the same address (padlock → certificate → SHA-256 fingerprint) and paste it if it matches. Every later connection is checked against it before anything is sent. |

A typical setup (the verified HN8010Ts): URL `http://192.168.100.1`, the
username and password of the ONT's web interface, and **Allow plain HTTP**
ticked after reading its warning (leave the certificate fingerprint empty).

There are exactly two ways to reach the ONT: plain HTTP that you accepted, or
HTTPS pinned to the fingerprint you confirmed. (Checking the certificate
against public certificate authorities alone is not offered: ONT certificates
are self-signed, and a pin is the stronger check.) A first pin is only as good
as the comparison: the browser and Home Assistant may both reach the wrong
device if the network itself is compromised. The checks of the login page
(model, registry entry) tell the integration which firmware answers, not
which physical device: another ONT of the same model at the same address
would pass them. Over HTTP the identity of the device comes from the network
path alone; the serial number read after the login protects the stored
readings, not the password.

Setup checks everything it can without the password first, then logs in once,
reads the serial number (which identifies the ONT; the same ONT cannot be added
twice) and shows that reading at once, so adding an ONT costs a single login.
Adding an ONT needs the login page to show the first-run state of the
verified capture: no earlier failed login (both failure counters at zero) and
the lockout threshold of three. Otherwise nothing is sent.
It also records the model and registry entry the login page matched; a later
login page that shows something else, or no longer matches the entry, gets
no password. An entry without that record (from an earlier version) is not
polled until you reconfigure it.

Later you can:

- change the address, login or certificate settings with **Reconfigure**. The
  stored password is reused only for the same address and certificate
  settings; for anything else enter it again. The new address must lead to
  the same ONT (same serial number);
- enter new credentials when Home Assistant asks for them: when the ONT proves
  the login wrong (its failed-login counter went up), Home Assistant stops
  using those credentials for good (also after a restart or a manual update)
  and starts a re-authentication flow, so the account is not locked.

## Entities

All entities belong to one device per ONT, named after its model (for example
*Huawei HN8010Ts*), with the serial number, hardware and firmware versions and a
link to the web interface.

| Entity | Unit | Category | Enabled | Description |
|---|---|---|---|---|
| Rx optical power | dBm | – | yes | Optical power received from the OLT. |
| Tx optical power | dBm | – | yes | Optical power transmitted by the ONT's laser. |
| PON link | on/off | – | yes | Connectivity: on in state O5 (registered, carrying traffic), off in any other state; unknown when the ONT does not report its state. |
| PON registration state | – | diagnostic | yes | ONU activation state: Initial (O1), Standby (O2), Serial number (O3), Ranging (O4), Operation (O5), Intermittent loss of signal (O6), Emergency stop (O7). |
| Optical module temperature | °C | diagnostic | yes | Transceiver temperature. |
| Optical module supply voltage | V | diagnostic | yes | Transceiver supply voltage. |
| Laser bias current | mA | diagnostic | yes | Laser bias current; it rises as a laser ages. |
| PON link up since | timestamp | – | yes | When the PON link came up: the line page's link time before the moment it was read. While Home Assistant runs, it changes only when the PON re-registers (a fiber or OLT outage, a restart); a poll without the value shows it *unknown* without forgetting it. After a reload of the entry or a restart of Home Assistant the first poll computes it afresh, so it may differ by a second or so from the value shown before. Unknown outside O5. |
| LAN port link | on/off | – | yes | Connectivity of the ONT's Ethernet port: *on* for the status code the capture showed for a link that is up; any other code is *unknown* (no code for a link that is down is recorded yet, so none is shown as *off*). |
| LAN port speed | Mbit/s | – | yes | Negotiated speed of the Ethernet port (10, 100, 1000, 2500, 5000 or 10000); unknown unless the link is up, or for a code outside that table (only the speed is then unknown). |
| Line protocol | – | diagnostic | yes | GPON, or Symmetric 10G-GPON (XGS-PON). |
| LAN port duplex | – | diagnostic | yes | Full or half duplex; unknown while the link is down. |
| CPU temperature | °C | diagnostic | yes | The ONT's own CPU temperature. |
| CPU usage | % | diagnostic | yes | The ONT's CPU load. |
| Memory usage | % | diagnostic | yes | The ONT's memory use. |
| Status LEDs | on/off | configuration | yes | Switches the ONT's status LEDs on or off. |
| Power saving | on/off | configuration | yes | The ONT's power saving mode (APM). |
| Restart | button | configuration | no | Restarts the ONT. **The internet connection drops for about two minutes.** Disabled by default: a press drops everyone's connection without a confirmation. See below before you enable it. |

The line page values, the LAN port and the CPU values come from pages of the
same session (one more page per poll: the line page also carries the port);
a value that is missing or written another way is *unknown*, it never fails the
poll. The PON state of the device page is cross-checked with the line page's:
if they disagree, the state is *unknown* for that poll.

### Changing the ONT: switches and restart

Each switch change or restart is **one owner action**, under the same lock and
the same durable login pause as a poll: the login (after every check a poll
makes), a read of the setting's page, **at most one form, exactly as the
web interface posts it**, a read of the page again to confirm the new state,
and the logout. Before anything is posted, the ONT must report the serial
number the entry was set up with. A switch that already shows the requested
state posts nothing. If the ONT does not apply a change you get an error and
the switch shows the actual state; if the change was sent but its effect
cannot be confirmed (the page cannot be read back, or the action was
cancelled after the form may have left), the switch shows *unknown* and
**logins pause with a repair issue** as for an unsettled login: check the
setting in the web interface, then confirm the issue.

**Restart:** the ONT drops the restart request unanswered and restarts (the
captured behavior: its Ethernet link drops about 20 seconds after the form,
and the PON link is up again within about two minutes); the internet
connection is down for about two minutes. An unanswered request alone proves
nothing (it may have been lost while the ONT kept running, with Home
Assistant's session still open), so:

1. Before the form may leave, the login's pause record on disk is marked as
   this entry's restart (if that cannot be written, nothing is posted). It
   blocks every login, to every ONT, until the restart is proven, also
   across restarts of Home Assistant. From then on the restart owns the
   session: no logout is sent, also when the action is cancelled (however
   often) while the form is on its way.
2. For 40 seconds nothing at all is sent to any ONT: no poll, no action, no
   config flow, not even a config flow's certificate probe. Entities are
   unavailable.
3. Then only the entry that sent the restart checks it, without a password:
   every 15 seconds it asks for the device page with the restart's own
   session (which served the restart page right before the form left), and
   nothing else.
   - No connection or no answer: the ONT is down; checked again.
   - The device page: that session still works. Unless the page shows the
     enrolled serial number, nothing more is sent to that address. Within
     the first three minutes it is checked again (the ONT may not have gone
     down yet); after that, or after the ONT was seen down, the ONT did not
     restart: that session is logged out and the check ends.
   - Exactly the ONT's "not logged in" page: the session ended. If the ONT
     was not seen down before, the check ends there (the session may simply
     have expired; a PON re-registration alone is no restart either).
4. Only for an `https://` address pinned to the ONT's certificate does one
   login follow, not before three minutes after the form (the PON link is up
   again by then): the restart is **verified** when the ONT reports the
   enrolled serial number and a PON link time shorter than the time since
   the form was sent, read within ten minutes. Only then, and only with a
   clean logout, do logins resume by themselves. **Over plain `http://` no
   password is sent after a restart**: another device could answer at the
   address, and the "not logged in" page does not tell them apart. So a
   restart that went as expected ends with the repair issue too, and
   diagnostics show that the ONT was seen down and the old session ended.
5. Anything else (the ONT did not restart, the check found no proof, the ten
   minutes ran out, Home Assistant restarted, was too busy or reloaded the
   entry meanwhile) keeps the pause, with a repair issue **"A restart of the
   ONT … was not verified"**: check the ONT and confirm it. However the
   check ends, it ends the same way: it stops at once, sends nothing more,
   and the issue shows. The restart form is never sent again by itself.

An ONT that answers the restart form instead of dropping it is an
unconfirmed change: logins pause with the same repair issue. Diagnostics
report the check's outcome and, separately, whether the ONT was seen not
answering, whether the old session ended, whether the PON re-registered
(a re-registration alone is no proof of a restart: a fiber outage does it
too), whether the login was sent, what its logout achieved and whether the
attempt was settled.

The **Restart** button is **disabled by default**, because Home Assistant
asks for no confirmation before a press drops the internet connection. Enable
it under the device's entities if you want it. It is unavailable while an ONT restarts, while logins are paused and
once the entry stopped (a press would be refused then); it stays available
after an ordinary failed poll, when a restart is wanted most. There is no
confirmation for a press, an automation or a `button.press` action either. If
you put it on a dashboard, ask for one there:

```yaml
type: button
entity: button.huawei_hn8010ts_restart
tap_action:
  action: perform-action
  perform_action: button.press
  target:
    entity_id: button.huawei_hn8010ts_restart
  confirmation:
    text: Restart the ONT? The internet connection drops for about two minutes.
```

Only actions the model's verified registry entry declares exist, and only
for an ONT identified by its serial number (an entry set up without one gets
no switches and no restart button); factory reset and configuration restore
are never offered. While a restart is being checked, the pause applies to
the whole integration (two addresses may reach the same ONT): polls, actions
and config flows (adding, re-authenticating, reconfiguring an ONT) send
nothing at all until it ends, also across a reload of an entry; only the
entry that sent the restart sends its check. A login pause (from a restart or
any unsettled login) blocks every login and action; a config flow's
certificate probe of an `https://` address, which sends no credentials, is
still made then (under the same lock, so never while an action runs).

The values come from the ONT's own optical record (never the OLT's record on the
same page) and the PON state from the device page. A value is only reported
when it is written the way the device writes it (the optical readings as
text with escaped characters, for example `"\x2d23\x2e37"` for −23.37 dBm,
read as a plain decimal); the `--` placeholder or anything else makes the
entity *unknown* (diagnostics then say which value looked unexpected).
When the ONT cannot be read, entities are *unavailable*, also after a restart
until the first poll. The integration never reports made-up zeros.

### What the values mean

Typical figures (check your ISP's and the OLT's actual budget):

| Value | GPON | XGS-PON |
|---|---|---|
| Rx power, usual range | −8 to −27 dBm | −8 to −28 dBm |
| Tx power, usual range | +0.5 to +5 dBm | +2 to +7 dBm |

The closer Rx power gets to the receiver's sensitivity (around −28 dBm for
class B+/N1 optics), the less margin is left. Watch the trend rather than a
single value.

## Examples

Alert when the received power stays low for 15 minutes:

```yaml
automation:
  - alias: "Fiber: low received optical power"
    triggers:
      - trigger: numeric_state
        entity_id: sensor.huawei_hn8010ts_rx_optical_power
        below: -26
        for:
          minutes: 15
    actions:
      - action: notify.notify
        data:
          title: "Fiber link margin is low"
          message: >-
            Rx optical power is {{ states('sensor.huawei_hn8010ts_rx_optical_power') }} dBm
            (alert threshold -26 dBm). Check connectors and patch cords.
```

Alert when the ONT loses its PON registration:

```yaml
automation:
  - alias: "Fiber: PON link down"
    triggers:
      - trigger: state
        entity_id: binary_sensor.huawei_hn8010ts_pon_link
        to: "off"
        for:
          minutes: 2
    actions:
      - action: notify.notify
        data:
          message: >-
            The ONT left the operation state:
            {{ states('sensor.huawei_hn8010ts_pon_registration_state') }}.
```

Entity IDs depend on your device name; check yours under **Settings → Devices &
services → Huawei ONT**. Long-term statistics are recorded for the optical
power, temperature, voltage and bias sensors, so a statistics graph card over
weeks shows slow degradation.

## Data updates

The integration polls every **5 minutes**. Each poll is a full login, five page
reads (device, optical, line, and the two settings pages for the switches) in
the same session and a logout, with a read of the device page before (without
a session) and after (to confirm the logout), because:

- the ONT allows a **single administrator session**: staying logged in would
  lock you out of the web interface, and every login takes over or is refused
  while someone else is logged in;
- the account **locks after a few failed logins**, so fewer logins mean fewer
  chances for trouble;
- each login is written to the ONT's log;
- optical readings change slowly; three samples per 15 minutes are enough for
  the alerts above.

Each poll sends, in this order: the login page, the device page without a
session (it must get the "not logged in" page), the login token request, the
login, the device, optical, line, status-LED and power-saving pages, the
logout token request, the logout, and the device page once more (it must get
the "not logged in" page again). A poll never reads the restart page and never
posts a form besides the login and logout. The check after a restart is the
device page with the restart's session (see "Changing the ONT"), then, only
for a pinned `https://` address and only after the ONT was seen down and that
session ended, one poll as above.

Polls, setup checks and reconfiguration never overlap: they share one lock
(for every ONT, because two addresses may reach the same one), so Home
Assistant never holds two sessions on an ONT at once. A poll that waited for
the lock checks the entry again once it has it: if a flow changed the entry,
or the ONT rejected its credentials meanwhile, it sends nothing. Home
Assistant's lock covers only Home Assistant: other administrators, browsers
and the developer tool are outside it.

The interval is not configurable (Home Assistant's rule for polling
integrations). To poll on your own schedule, disable polling for the entry
(**⋮ → System options → Enable polling**) and call the
`homeassistant.update_entity` action from an automation.

## Known limitations

- **One administrator at a time.** While you are logged in to the ONT's web
  interface, a poll may log you out (on firmwares where a new login wins) or be
  refused. A refusal that the ONT does not explain is treated like a lost
  answer (next point). Disable polling while you use the web interface.
- **Other clients are outside the lock.** The counters the integration checks
  before a login are read a moment before the login is sent; a browser or
  another tool failing a login in between changes them unseen. A failure
  counter that went up by exactly one is taken as this login's rejection only
  if nothing else on the page changed; it can still be another client's
  failure at the same moment. Avoid other logins while the integration
  polls.
- **Login pause after an unsettled login.** Every login is recorded on disk
  before the password is sent. The record is removed only when the ONT proved
  a rejection or confirmed the logout. When the answer to a login is lost
  (timeout, dropped connection, Home Assistant restarting mid-login) or not
  recognized, or the logout is not confirmed, the ONT may have counted a
  failed attempt or may still hold a session, so **no login is sent to any ONT
  until you confirm the repair issue** (**Settings → Repairs**). There is no
  timer: Home Assistant never retries such a login by itself. The pause
  survives restarts and applies to polling, adding, re-authentication and
  reconfiguration alike; an unreadable or corrupt record pauses too (it is
  replaced on disk by a pause at once). A login whose pages were read before
  the logout failed still shows its reading: **readings and a pause can
  appear together**, and a reading is no evidence of a clean logout (the
  diagnostics say what the logout achieved). Before confirming, check the ONT
  without a password (`python -m huawei_ont inspect` shows its failed-login
  counters), wait until a session that may be left open has expired, and only
  if the counters leave a margin log in to the web interface yourself and log
  out. Only the repair's confirmation, for that very pause, resumes logins;
  ignoring or dismissing the issue does not.
- **Lockout.** After a few failed logins (three on the HN8010Ts) the ONT locks
  the account for a while. The integration checks the lock before sending
  credentials and only logs in while **the page's failure counters plus one
  stay below the threshold** (with three, at most two failures in a row, then
  it stops). That protects the last attempt as far as the counters it just
  read show; a failure by another client in between is not seen (previous
  points). It never retries rejected credentials: once the ONT proves them
  wrong (when Home Assistant polls, re-authenticates or reconfigures with
  them), the rejection of exactly those credentials is written to disk
  together with the end of that attempt's pause, and they are not used again
  (also after restarts, and also not as the stored password of a
  reconfiguration) until you enter new ones. It waits for a running lock to expire. A rejection is
  only taken as proven when the failure counter went up by exactly one and
  nothing else on the login page changed; anything else is an unsettled
  login.
- **Stopped entries.** Another ONT at the address (different serial number), an
  ONT that no longer reports its serial number, a login page that shows a
  different model or no longer shows the verified login procedure unchanged
  (for example after a firmware update), a firmware that gives no session
  cookie, or an entry without the record of what its login page matched at
  enrollment stops the entry for good, also across restarts, with a repair
  issue and no further login. **Reconfigure** the entry to resume (it checks the
  login page, the model and the serial number again); if the ONT was replaced,
  delete the entry and add the new one. A changed login procedure needs an
  updated integration first.
- **Firmware differences.** The integration reads exactly the records the
  capture of the HN8010Ts showed, at their positions. Another firmware that
  moves or rewrites a value makes it *unknown* (and diagnostics say so); a
  record with another layout is a read error. See below.
- **Credentials the login page would refuse** are refused before anything is
  sent: an empty username or password (the page itself refuses both), more
  characters than the page's input fields accept, and characters outside
  printable ASCII (how the page's helpers encode them is not verified).
  Spaces are kept exactly as typed.
- **One entry per ONT.** The integration identifies an ONT by the host of its
  URL and by its serial number. Two addresses for the same ONT (an IP address
  and a host name) are not recognized as the same before login; the lock and
  the login pause are shared by all ONTs, so they can never overlap or bypass
  a pause, and the second entry is refused after its one login by the serial
  number. An ONT that does not report its serial number can only be added as
  the only ONT, and nothing else can be added next to it. Such an entry is
  checked before every login by the model and login procedure its login page
  shows, not by serial number.
- **The developer tool is independent.** `python -m huawei_ont` does not know
  about Home Assistant's lock or login pause. Disable polling of the entry (or
  stop Home Assistant) before running `dump`, and never run it while Home
  Assistant reports paused logins.
- **Old TLS.** Some ONTs only offer outdated TLS versions or ciphers that
  current Python refuses; use `http://` with the acknowledgement on such
  devices.
- **The actions are verified on one device only.** The three actions follow
  the forms the owner of the reference device used in its web interface
  (recorded), and all three have been verified live from Home Assistant on
  that device: the two switches, and one restart over plain `http://` (the
  ONT was seen down, the old session ended, and the PON link was up again 63
  seconds after the press; the owner then confirmed the repair issue). The
  automatic confirmation, for an `https://` address pinned to the ONT's
  certificate, has only been tested against the emulator. Assumptions the
  switches still rely on, and what happens if one is wrong on another
  firmware:
  - *The answer to the status-LED form*: not relied on; the read-back of the
    LED page decides (confirmed, not applied, or *unknown* with a login
    pause).
  - *The source of the status-LED form's token* (taken from the same token
    request as the logout, which worked live): a token the ONT does not
    accept makes it ignore or refuse the form, so the read-back shows the old
    state and the change is reported as **not applied**; a token answer that
    is not in the verified format posts nothing.

  For the restart: *the format of the restart page's hidden token* (accepted:
  16 to 128 letters and digits, which fits the reference device). A value of another form
  posts nothing (`action_unavailable`); a value of that form that the ONT
  does not accept should make it answer the form instead of restarting,
  which is an unconfirmed change with a login pause. There is no read-back
  of a token.
- **LAN port codes.** They come from the port page; the integration reads the
  same record from the line page. Only the status code for a link that is up
  is recorded.
- **Restart.** Restarting the ONT drops the internet connection for about two
  minutes, also for everyone else on it. A restart request whose connection
  drops for another reason (a network glitch) is not taken as a restart: it
  is only verified on the device (see above), otherwise logins stay paused
  with a repair issue. A connection that cannot be opened sends nothing and
  is not a restart; any answer from the ONT, even a partial one (or one too
  large to read), is an unconfirmed change. Over plain `http://` a restart
  is never verified by Home Assistant alone (no password goes to the address
  after a restart): confirm the repair issue after checking the ONT. The
  check's timing rests on the reference device (down from about 20 seconds
  after the form, back within two minutes); an ONT that comes back before
  the first check at 40 seconds is not seen down, so its restart is not
  verified either.

## Troubleshooting

### Cannot connect

- Open the URL from a browser on a machine in the same network as Home
  Assistant. In bridge mode your router must route `192.168.100.0/24` towards
  the ONT's port; many routers do this out of the box, some need a static route
  or an extra address on the WAN interface.
- If the ONT redirects to `https://`, enter the `https://` address and confirm
  its certificate fingerprint.

### Invalid authentication or account locked

- Use the login printed on the label (or the one your ISP gave you).
- After a lockout, wait a few minutes before trying again: the ONT accepts no
  login until the lock expires (Home Assistant waits for it automatically).
- If the error says one more failed login would lock the account, **do not log
  in to test it**: that attempt could be the one that locks it. Check the
  counters without a password (`python -m huawei_ont inspect`, its
  `local_only` part) and wait until the ONT has reset them (a successful login
  resets them, so does the ONT's own timeout on many firmwares); Home
  Assistant tries again at the next update and checks the counters first.

### You get logged out of the web interface, or a poll fails while you use it

The ONT allows a **single administrator session**. Every poll logs in for a
few seconds and logs out again, so it can end your own session in the web
interface (or be refused while you are logged in). Before using the web
interface, disable polling of the entry (**⋮ → System options → Enable
polling**) and turn it back on when you have logged out. A refusal the ONT
does not explain pauses logins (next section).

### "Logins to the ONTs are paused"

See the login pause in [Known limitations](#known-limitations). It only ends
when you confirm the repair issue (**Settings → Repairs**), after checking the
ONT without a password (`python -m huawei_ont inspect`) and waiting until a
session that may still be open has expired. Ignoring or dismissing the issue
does not resume logins, and there is no timer.

### The entry stopped

See "Stopped entries" in [Known limitations](#known-limitations): reconfigure
the entry, or delete it if the ONT was replaced.

### Certificate does not match

The ONT presents a different HTTPS certificate than the pinned one (a factory
reset or firmware update can create a new one). Nothing was sent. Check the
new fingerprint in your browser and enter it with **Reconfigure** (together
with the password).

### Unsupported model or firmware

The ONT answered, but its login page matches no verified registry entry (another
model, firmware or configuration), or its answer without a session or its
login token has another format, or its status pages look different. When one
of the checks before the login is the reason, **no password is sent**. Please
open an issue with **only the `login_page` part** of the output of
`python -m huawei_ont inspect` ([below](#help-support-more-models)), which
needs no password. Keep its `local_only` part (your exact failed-login
counters) to yourself.

### Debug logs and diagnostics

- Enable debug logging on the integration's page, reproduce the problem, then
  disable it again to download the log. The integration's own log lines
  contain no addresses, credentials, tokens or page content.
- **Download diagnostics** from the device page if you want to attach them to a
  bug report (optional). Diagnostics contain only a fixed list of typed values:
  the readings, the registry entry and login procedure, fixed error
  categories, the transport mode and settings as yes/no, what the logout of
  the enrollment login and of the last poll achieved (and the category of the
  logout token's format, never the token), which readings were written in
  an unexpected way, the switch states, and the last action with a fixed
  outcome; the model only if it is one of a fixed list (otherwise
  "other"), versions and the serial number only as "reported" flags. No address, serial number (neither the ONT's nor its
  optical module's), version, certificate fingerprint, MAC address or device
  text is included.

## Privacy and security

- Everything stays local: the integration only talks to the ONT's address, and
  refuses any request or redirect to another scheme, host or port.
- The username and password are stored in Home Assistant's configuration
  storage, like every other integration's credentials. The password is only
  sent to the address (and certificate) it was entered for.
- Plain HTTP must be accepted explicitly, and then the identity of the ONT
  rests on the network path (use a direct, exclusive link); HTTPS is pinned to
  a certificate fingerprint you confirmed.
- Logs, error messages and diagnostics contain no credentials, tokens,
  cookies, serial numbers or addresses; entry titles and device names use a
  model name only if it is a known one.
- Polls only read status pages. The ONT's configuration only changes when you
  use one of the three declared actions (status LEDs, power saving, restart);
  nothing else is ever posted.

## Help support more models

The client library ships with a small developer tool. It needs Python 3.12+
and does not need Home Assistant:

```bash
python3 -m venv ont-venv
. ont-venv/bin/activate
pip install "huawei-ont @ git+https://github.com/numanx11/ha-huawei-ont"
python -m huawei_ont inspect --url http://192.168.100.1
```

1. **`inspect` sends no password.** It reads the login page and tells whether
   it matches a verified registry entry (or why not: unknown model, changed
   procedure, other page variables), on which model (from a fixed list), and
   whether its lock evidence is coherent. Start here. Its `login_page` part
   contains only fixed categories, counts and yes/no values and is safe to
   share; its `local_only` part has the exact failed-login counters, for your
   own checks. For `https://` pass `--fingerprint <SHA-256>` from your
   browser's certificate viewer: on a mismatch it stops with an error before
   reading anything (`--fingerprint` with an `http://` address is an error).
2. On a model with a verified entry, `dump` logs in once (after the same
   checks Home Assistant makes, on the very login page it uses) and writes
   `summary.json` into a **new** private directory: a **structural**
   description of the pages in fixed categories (record types, argument
   counts, how each value is written, what the parsers found, whether the
   attempt is settled) with no values, text or counters from your device:

   ```bash
   python -m huawei_ont dump --url http://192.168.100.1 --username <login> --allow-http
   ```

   The password is asked for without echo. For `https://` use
   `--fingerprint <SHA-256>` instead of `--allow-http`. Log out of the ONT's
   web interface first. The tool does not know about Home Assistant's login
   pause: disable polling of the entry first. It reports the settlement
   (`settled`, `unsettled`, `nothing_sent`) before it writes anything, and
   exits with status 3 when the login was sent but is not settled (its answer
   was not recognized, or the logout was not confirmed): then check the ONT
   without a password before any other login. On any other model `dump`
   sends no password.
3. `--save-pages` additionally keeps redacted copies of the pages, under
   neutral names, for your own review (redaction is best effort; it refuses
   credentials too short to redact). Keep them local: they are the vendor's
   pages. A maintainer may ask for a specific structural fact instead.
4. Never share credentials, cookies, tokens or browser HAR files.

See [CONTRIBUTING.md](CONTRIBUTING.md) for details.

## Removal

1. **Settings → Devices & services → Huawei ONT → ⋮ → Delete** for each ONT.
2. Uninstall it from its page in the Marketplace (**Settings →
   Marketplace**; *Remove* in older HACS wording), or delete
   `config/custom_components/huawei_ont_monitor/` for a manual install.
3. Restart Home Assistant.

The integration logs out after every poll, and a logout it could not confirm
pauses logins with a repair issue. If such a pause was showing when you
removed the integration, the ONT may still hold that session until its own
timeout; it does not keep anything else from the integration.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). The client library lives in
[`custom_components/huawei_ont_monitor/huawei_ont/`](custom_components/huawei_ont_monitor/huawei_ont/)
and has no Home Assistant dependency.

## License

[MIT](LICENSE).
