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

# After a restart nothing is sent for this many seconds (the reference device
# is down for about two minutes); then verify_restart() checks it.
RESTART_QUIET: Final = 180.0

# A restart is verified within this many seconds of being sent; after that
# verify_restart() gives up (the attempt stays unsettled). The reference
# device is down for about two minutes.
RESTART_VERIFY_TIMEOUT: Final = 600.0
