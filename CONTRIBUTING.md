# Contributing

Thanks for helping! Bug reports, pages from other models and pull requests are
all welcome.

## Reporting a bug

Open a [bug report](https://github.com/numanx11/ha-huawei-ont/issues/new?template=bug_report.yml).
Diagnostics (device page → ⋮ → Download diagnostics) are optional; they contain
only a fixed list of typed values (readings, the login procedure, error
categories), no addresses, serial numbers or device text. Never attach page
dumps or log files you have not read.

## Supporting another model or firmware

Support is a **registry entry** (`huawei_ont/registry.py`): one immutable
`ModelEntry` per verified model and firmware variant. It ties together:

- `login` (`LoginSpec`): what the login page must look like before any
  credential is sent (the product it declares; the SHA-256 fingerprint and
  token count of its submit handler; the helpers that must come from the
  page's external scripts; the page variables that select the verified path,
  each with its exact literal; how the login language may be assigned; the
  lock variables and the captured countdown), what the login sends (token
  path and format, form fields, cookie, password encoding), the logout (token
  path and format, logout path and field) and the device's "not logged in"
  page (`LoggedOutSignature`);
- `layout` (`PageLayout`): the status pages, their record names, argument
  counts, positions, units, scales and the arguments that identify a device;
  optionally the device page's load variables (`SystemVariables`), the line
  page (`LinePage`) and the Ethernet port record (`LanPortRecord`). Every
  page variable read (also a switch's `state_variable`) is a `PageVariable`:
  its name and the scope whose declaration is read (`PAGE_LEVEL`, or
  `VariableScope("<function>")` for a variable a named function declares for
  itself). Take the scope from the page the web interface uses: a page may
  declare a generic default at page level and the shown value in a function;
- `fixtures`: the directory of its synthetic test pages under
  `tests/fixtures/`;
- `actions`: its write actions (`ActionSpec`, see below); only declared
  actions exist.

The client resolves the entry once, from the login page and before any
credential, and passes that entry through the login, the parsing and the
logout. Only a page that matches an entry gets credentials. Any other page can
still be inspected without credentials (`inspect`), and its structure
analyzed offline (`parse`). A second variant of a model can reuse the same
`PageLayout` or `LoginSpec` (`dataclasses.replace`); the display-name list in
`huawei_ont/safe.py` is independent of permission to log in.

### Fingerprints instead of code

The registry never contains the vendor's code. The submit handler is
identified by `jstokens.handler_fingerprint`: the SHA-256 of a compact JSON
array of the handler's tokens, from `function` to its closing brace.
Comments and whitespace are dropped; string, template and regular expression
literals keep their exact source text; statement order is kept; line breaks
are kept only where they change a JavaScript program (after `return`,
`break`, `continue`, `throw`, `yield`, `async`, and before a postfix `++` or
`--`). Reformatting does not change it; any change to a literal, a statement
or its order does. It detects firmware changes; it is not a defense against a
page crafted to imitate it (over plain HTTP the identity of the device comes
from the network path).

To check a privately saved login page against the shipped entry, offline:

```bash
.venv/bin/python -I scripts/check_capture.py <saved login page> \
    [--logged-out <saved answer to a protected page without a session>] \
    [--page device=<deviceinfocut> --page optical=<opticinfo> \
     --page line=<smatontinfo> --page status_leds=<ledcfg> \
     --page power_saving=<apmcfgcut> --page restart=<ontmngt>]
```

It prints only PASS/FAIL lines and structural facts (counts, yes/no, fixed
categories), never page text, values or the computed fingerprint. Besides
the fingerprint it checks that the login button (`loginbutton`) calls exactly
the submit handler, the first-run baseline (counters 0/0, threshold 3) and,
with `--logged-out`, that the saved answer matches the recorded 602-byte
denial structure (on a mismatch it names the part that differs, such as `size` or
`meta`). With `--page`, it says for each value the entry reads from that
page whether it was found in the verified form (an optical reading in
another form names its literal's kind, such as `number`) and, for each page
variable, the scope the entry reads (and whether that function is defined
once at page level), its declarations there and in other scopes, and the
writes to that scope's variable. Run it again on
the saved pages after any change to these checks or the parsers, before an
attended login.

### Proposing a model

1. Run `python -m huawei_ont inspect --url <address>` (see the README). It
   sends no password and says whether the login page matches an entry, which
   model it declares (from a fixed list), why it does not match
   (`unknown_model`, `procedure_changed`, `page_variables`), and whether the
   lock evidence is coherent.
2. Open a "Support for a new model or firmware" issue with the model, the
   firmware version and the `login_page` part of the `inspect` output (keep
   the `local_only` counters to yourself).
3. A maintainer then asks the owner, in an attended session, for **structural
   facts only**: the handler's fingerprint and token count (computed locally
   with the library), the variables that select the path and their values
   where they are not identifying, the token answers' shapes
   (`parsers.token_shape`), the "not logged in" page's structure, and the
   status pages' records (`dump`'s `summary.json`, or `parse` on locally saved
   pages). **Never** post credentials, cookies, tokens, browser HAR files or
   the pages themselves: they are the vendor's code and can identify you.
4. The new entry gets its own synthetic fixtures, written independently for
   the tests (see "Fixtures"), and a test registry entry bound to them (see
   `tests/registry.py`). Its first live login is an owner-attended
   enrollment.

On a model with a verified entry and a firmware whose pages differ,
`python -m huawei_ont dump ...` logs in once and writes `summary.json`
(structure only). **Log out of the web interface first, and disable polling
of the Home Assistant entry** (the tool does not see Home Assistant's lock or
login pause). If it reports `settlement: unsettled` (exit status 3), do not
log in again before checking the ONT without a password.

### Write actions

A registry entry declares its `actions` (`ActionSpec`): a key, a Home
Assistant platform (`switch` or `button`), the page that shows the current
state (a `switch`'s `state_variable` and the literal for on and off) or holds
the token, the form path with the web interface's query string, the value
field, where the form's token comes from (`TokenSource`: none, the session
token path, or a hidden input of the page with its `token_pattern`), whether
the action ends the session (`ends_session`, a restart), the evidence it was
recorded with and what was **not** recorded (`assumed`). Only declared actions
exist: `HuaweiOntClient.perform()` refuses any other key before sending
anything, and the integration only creates the entities its entry declares.

An action is one owner action under the same lock and durable login hold as a
reading: the login with every check, the expected serial number, a read of the
page, at most one POST of exactly the GUI's form, a read-back that confirms
the new state, the logout. A switch that already shows the requested state
posts nothing. An effect that cannot be confirmed keeps the login hold even
after a confirmed logout. A restart is never answered: the dropped request is
its success and ends the session.

The HN8010Ts entry declares the status LEDs, power saving and the restart,
from the owner's recorded writes. Each new action needs its own
owner-attended recording first (the form and its token, the device's answer,
how the effect is confirmed). **Never declare a factory reset, a
configuration restore or a backup restore.**

### Fixtures

Test fixtures in `tests/fixtures/` are written by hand for this project, with
made-up values, and labeled as synthetic in their first line. They follow the
structure the code needs (variable names, element IDs, form fields, paths,
record layouts), never the vendor's code: the synthetic login page's submit
handler is this project's own, bound to the tests through its own
fingerprint (`tests/registry.py`). Do not add pages copied from a device,
and do not copy vendor statements into fixtures or the library.

## Development

Requirements: Python 3.14 (what the current Home Assistant needs) and
[uv](https://docs.astral.sh/uv/) or pip.

```bash
uv venv --python 3.14
. .venv/bin/activate
uv pip install -r requirements_dev.txt -e .
pre-commit install
```

Checks (the same as CI):

```bash
ruff check .
ruff format --check .
mypy
pytest --cov
```

Layout:

| Path | Content |
|---|---|
| `custom_components/huawei_ont_monitor/` | The Home Assistant integration |
| `custom_components/huawei_ont_monitor/huawei_ont/` | The client library (no Home Assistant imports, relative imports only) |
| `tests/lib/` | Library tests, with a fake ONT web server (`fake_ont.py`) |
| `tests/fixtures/` | Pages; all **synthetic**, see its README |
| `tests/registry.py` | The registry entry the tests use (bound to the synthetic login page) |
| `scripts/check_capture.py` | Offline check of a privately saved login page against the shipped entry |
| `tests/test_*.py` | Integration tests |

Guidelines:

- Keep the library free of Home Assistant imports and use relative imports
  inside it; it is meant to be published on its own.
- Never put credentials, tokens, cookies, serial numbers, addresses or page
  content in exception messages or logs.
- Never retry a rejected login automatically and never send a login when the
  page's counters say one more failure would lock the account. Any login that
  is not proven settled (a proven rejection, recorded before the hold is
  cleared, or a confirmed logout) keeps the durable login hold, which only
  the owner's repair confirmation clears. Setting up an entry never logs in.
- Model support is data (`huawei_ont/registry.py`). An entry is only added,
  and a procedure only changed, with an owner capture of a real device.
  There is no code path that guesses a procedure or sends credentials to a
  login page that matches no entry.
- Every request goes through `HuaweiOntClient._request`, which checks the
  origin before attaching anything; do not add another path to the network.
- Diagnostics are an allowlist: add a field on purpose, typed, never in bulk.
- Keep coverage at 95% or more; the config flow at 100%.
- Snapshot tests use syrupy: `pytest --snapshot-update` after intended changes.

## Releases

1. Update `CHANGELOG.md` and the version in
   `custom_components/huawei_ont_monitor/manifest.json`, `pyproject.toml` and
   `custom_components/huawei_ont_monitor/huawei_ont/__init__.py`.
2. Make sure `requirements_test.txt` pins the Home Assistant release that
   `hacs.json` declares as the minimum (CI checks it).
3. Publish a GitHub release whose tag is `v<version>`. The release workflow
   checks that the versions match and attaches `huawei_ont_monitor.zip`, which
   includes the license (`custom_components/huawei_ont_monitor/LICENSE`, a copy
   of the root `LICENSE` that CI keeps identical). The archive is for manual
   installs: `hacs.json` deliberately has no `zip_release`, because the
   Marketplace installs a ZIP release only through the GitHub API, never from
   its catalog. It installs the tagged
   `custom_components/huawei_ont_monitor/` directory instead, license
   included.
