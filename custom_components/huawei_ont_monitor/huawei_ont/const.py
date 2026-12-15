"""Transport constants of the client (protocol details live in ``registry.py``)."""

from __future__ import annotations

from typing import Final

DEFAULT_URL: Final = "http://192.168.100.1"
DEFAULT_TIMEOUT: Final = 20.0

# Pacing: a login posted right after the token request, or requests arriving
# back to back, are answered with the login page by some firmwares.
LOGIN_DELAY: Final = 1.0
REQUEST_INTERVAL: Final = 0.5

# Real pages are tens of kilobytes. Anything larger is not an ONT page and is
# not read into memory (the limit applies after decompression).
MAX_RESPONSE_BYTES: Final = 1024 * 1024

# Where the unauthenticated login page is served.
LOGIN_PAGE_PATHS: Final = ("/", "/login.asp")

# Session cookies longer than this are not taken for the device's.
MAX_COOKIE_LENGTH: Final = 256

# The restart's timeline (the reference device drops its Ethernet link about
# 20 seconds after the restart form, and is registered on the PON again
# within about two minutes):
#
# * nothing is sent for RESTART_PROBE_DELAY seconds;
# * then the restart's own session is probed (one credential-free request)
#   every RESTART_PROBE_INTERVAL seconds, to see the ONT down and then that
#   session ended;
# * the one verification login (only on a pinned endpoint) is not sent
#   before RESTART_LOGIN_DELAY seconds, when the PON link is up again;
# * after RESTART_VERIFY_TIMEOUT seconds the verification gives up (the
#   attempt stays unsettled).
RESTART_PROBE_DELAY: Final = 40.0
RESTART_PROBE_INTERVAL: Final = 15.0
RESTART_LOGIN_DELAY: Final = 180.0
RESTART_VERIFY_TIMEOUT: Final = 600.0
