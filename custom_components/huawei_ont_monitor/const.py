"""Constants for the Huawei ONT integration."""

from __future__ import annotations

from datetime import timedelta
import logging
from typing import Final

from .huawei_ont.const import RESTART_PROBE_DELAY, RESTART_VERIFY_TIMEOUT

DOMAIN: Final = "huawei_ont_monitor"
LOGGER = logging.getLogger(__package__)

MANUFACTURER: Final = "Huawei"
DEFAULT_URL: Final = "http://192.168.100.1"

CONF_ALLOW_HTTP: Final = "allow_http"
CONF_FINGERPRINT: Final = "certificate_fingerprint"
# What the login page showed at enrollment, before any credential: later
# logins are refused (nothing sent) when the page shows another product or
# registry entry. An entry without this evidence is not polled until an
# attended reconfiguration records it.
CONF_PRODUCT: Final = "product"
CONF_MODEL: Final = "model"
CONF_LOGIN_PROFILE: Final = "login_profile"
# A terminal condition found while polling (another ONT at the address, an
# unverifiable identity, a session that cannot be owned, a login page that no
# longer shows the verified procedure, rejected credentials). Stored in the
# entry; setup fails without any login until the entry is reconfigured (or,
# for rejected credentials, re-authenticated).
CONF_HALTED: Final = "halted"
# The ONT proved the stored credentials wrong (its failure counter went up):
# no login with them, also after a restart, until re-authentication (or a
# reconfiguration) enters new ones.
HALT_CREDENTIALS_REJECTED: Final = "credentials_rejected"
# The entry lacks the enrollment evidence (product and registry entry): no
# login until an attended reconfiguration records it.
HALT_ENROLLMENT_INCOMPLETE: Final = "enrollment_incomplete"
# Reasons that come with a repair issue (fixed by reconfiguring the entry).
HALT_REASONS: Final = frozenset(
    {
        "wrong_device",
        "identity_unverified",
        "session_not_owned",
        "login_page_changed",
        HALT_ENROLLMENT_INCOMPLETE,
    }
)

# Every poll is a full web login, five page reads in that session (device,
# optical, line, and the two switches' settings pages) and a logout. The ONT
# allows a single administrator session, locks the account after a few failed
# logins and records every login in its log, while the optical readings change
# slowly. Five minutes keeps the session free for people using the web GUI and
# still gives three samples for a 15 minute "low Rx power" alert. Users who
# need another cadence can disable polling for the entry and call the
# homeassistant.update_entity action from an automation. Setting up an entry
# never logs in: the first login is the first poll (or update_entity).
SCAN_INTERVAL: Final = timedelta(minutes=5)

# Extra wait after the lock time the ONT reports, so the first attempt after a
# lockout does not race the ONT's own timer.
LOCKOUT_MARGIN: Final = 15

# After the restart action the ONT is down for about two minutes (the PON
# re-registers). While the restart pause runs nothing is sent to any ONT but
# the steps of the owner's verification, which follow the library's own
# timeline: nothing for RESTART_PAUSE (the library's probe delay), then
# credential-free probes of the restart's session, then at most one
# verification login (only over pinned HTTPS), each step when the library
# says (RESTART_RETRY when it does not), until the library's verification
# deadline. RESTART_TIMEOUT ends the pause in any case (a little after that
# deadline); without a verified restart its login hold stays, with a repair
# issue.
RESTART_PAUSE: Final = timedelta(seconds=RESTART_PROBE_DELAY)
RESTART_RETRY: Final = timedelta(seconds=15)
RESTART_TIMEOUT: Final = timedelta(seconds=RESTART_VERIFY_TIMEOUT + 60)

# "PON link up since" is the line page's link time before the moment the page
# arrived, so it moves by a second or so from poll to poll (whole seconds,
# request latency, clock drift). It only changes when it moves by more than
# this from the last valid poll's computation: when the PON re-registered.
LINK_SINCE_TOLERANCE: Final = timedelta(seconds=10)

# Every login is recorded on disk before the credentials are sent, and the
# record stays until the attempt is known to have left nothing on the ONT.
# While it stays, no login is sent to any ONT until the owner confirms the
# repair issue (no timer: see runtime.py). The same record keeps the entries
# whose credentials the ONT proved wrong, written together with the clearing
# of that attempt's hold.
STORAGE_KEY: Final = f"{DOMAIN}.login_hold"
STORAGE_VERSION: Final = 1
# The earlier format (one record per address, with a time limit). Migrated
# once at load: any record it still holds is a hold.
LEGACY_STORAGE_KEY: Final = f"{DOMAIN}.login_holds"
LEGACY_STORAGE_VERSION: Final = 1
ISSUE_LOGIN_PAUSED: Final = "login_paused"

# A reading validated by a config flow is shown by the entry setup that
# follows it; an older one is not shown as current.
HANDOFF_MAX_AGE: Final = 120.0
