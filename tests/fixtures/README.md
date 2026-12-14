# Test fixtures

**Every page in this directory is SYNTHETIC**: written by hand for this
project's tests, not copied from a device, and without any of the vendor's
code. Values (serial numbers, tokens, readings, versions, text) are made up.

| File | Models after | Notes |
|---|---|---|
| `hn8010ts_synthetic/login.html` | the login page of the reference device | the protocol's variable names, element IDs, form fields and paths, with a submit handler and page code written for this project; the tests bind it through its own fingerprint (`tests/registry.py`) |
| `hn8010ts_synthetic/deviceinfocut.html` | `deviceinfocut.asp` | `stDeviceInfo` with 11 arguments (string literals with `\xNN` escapes, such as `"20D2\x2eA"`), `ONTInfo` with 3, and the `cpuUsed`, `memUsed`, `CpuTemperature` string variables, as captured |
| `hn8010ts_synthetic/opticinfo.html` | `opticinfo.asp` | `stOpticInfo` with 16 arguments, **every one a string literal** whose characters other than letters and digits are `\xNN` escapes, the decimal point included (Tx `"\x205\x2e12"`, Rx `"\x2d21\x2e73"`, voltage in mV `"3297"`, temperature `"48"`, bias `"9"`, unused readings `"\x2d\x2d"`), as on the reference device (first live install, 2026-12-14); two `stOLTOpticInfo` records (their value kinds as captured earlier) |
| `hn8010ts_synthetic/opticinfo_no_signal.html` | **hypothetical** | the `--` placeholder (`"\x2d\x2d"`) in every reading; how the device writes readings without light was not captured |
| `hn8010ts_synthetic/smatontinfo.html` | `smatontinfo.asp` | the string variables in the scopes of the reference device's page (owner capture): `gponStatus` at page level; `ontPonMode` at page level as a generic default (`'gpon'`) **and** inside the function `GetAccessMode` (the protocol the web interface shows); `LinkTime` **only** inside the function `GetLinkTime`; a 4-argument `GEInfo` record. The function names are the protocol's; their bodies are written for this project |
| `hn8010ts_synthetic/ledcfg.html` | `ledcfg.asp` | the `EnableLedSwitch` string variable, declared at page level (the state) and declared again inside the submit function from the radio buttons (an expression, written for this project), as on the reference device, and the `LedSwitchEnable` radio buttons |
| `hn8010ts_synthetic/apmcfgcut.html` | `apmcfgcut.asp` | the `EnableMode` string variable and the `PowerSaveEnable` checkbox |
| `hn8010ts_synthetic/ontmngt.html` | `ontmngt.asp` | the hidden `onttoken` input (the format of its value was not recorded) |
| `common/not_logged_in.html` | the answer to a protected request without a session | written from the observed structure (an XHTML 1.0 Transitional page of 602 bytes titled `Waiting...`, with the recorded `<meta>` elements, whose only script sends the browser to `/`, with an empty body); not a copy. **Exactly 602 bytes and without the first-line label** (the client requires exactly the recorded size and markup, without comments): its synthetic whitespace is inside the empty body. It is the one fixture whose provenance is stated only here |
| `common/waiting_*.html` | `login.cgi` answers | structure from public captures of other Huawei ONTs; the reference device's `login.cgi` answers were not captured |

## Reference device and provenance

The layouts and the login protocol come from an owner-attended capture of
the reference device on 2026-12-13: HN8010Ts, hardware 20D2.A, firmware
V5R020C10S120, `CfgMode` COMMON5, English, plain HTTP. The capture itself (the
vendor's pages) is not part of this repository.

The shipped registry entry (`huawei_ont/registry.py`) identifies the
reference device's submit handler only by a SHA-256 fingerprint of its
tokens (see `CONTRIBUTING.md`, "Fingerprints instead of code"); neither the
library nor the fixtures contain vendor statements. The tests use a copy of
that entry whose fingerprint is the synthetic login page's own handler
(`tests/registry.py`); a test checks that the shipped entry refuses the
synthetic page. The owner checks the real page privately with
`scripts/check_capture.py`.

New fixtures are written the same way, from structural facts (for example
`summary.json` of `python -m huawei_ont dump`), and labeled synthetic in
their first line (except where the exact bytes are the contract, as for
`common/not_logged_in.html`; say so in the table above). Pages copied from devices are not accepted (see
`CONTRIBUTING.md`, "Fixtures").
