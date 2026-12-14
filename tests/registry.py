"""The registry the tests use: the HN8010Ts entry bound to the synthetic login page.

The shipped entry identifies the reference device's own submit handler by its
fingerprint. The tests' login page (``fixtures/hn8010ts_synthetic/login.html``)
has a handler written for this project instead, so the test entry is the
shipped one with that handler's fingerprint. Everything else (the protocol,
the page layout, the fixture set) is the shipped entry's.
"""

from __future__ import annotations

import dataclasses

from custom_components.huawei_ont_monitor.huawei_ont.registry import (
    HN8010TS_COMMON5,
    ModelEntry,
)

SYNTHETIC_HANDLER_SHA256 = (
    "ca4e7b5d2545869a89fb5ec1b73bf6c45a4c4d73c2ee5b6067bd6719fa9a5f07"
)
SYNTHETIC_HANDLER_TOKENS = 156

TEST_ENTRY: ModelEntry = dataclasses.replace(
    HN8010TS_COMMON5,
    login=dataclasses.replace(
        HN8010TS_COMMON5.login,
        handler_sha256=SYNTHETIC_HANDLER_SHA256,
        handler_tokens=SYNTHETIC_HANDLER_TOKENS,
    ),
)
TEST_REGISTRY: tuple[ModelEntry, ...] = (TEST_ENTRY,)
