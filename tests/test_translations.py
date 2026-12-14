"""Every translation key the code uses exists in translations/en.json."""

from __future__ import annotations

import json
from pathlib import Path
import re

from custom_components.huawei_ont_monitor.const import HALT_REASONS

COMPONENT = Path(__file__).parent.parent / "custom_components" / "huawei_ont_monitor"
STRINGS = json.loads((COMPONENT / "translations" / "en.json").read_text())


def _source(name: str) -> str:
    return (COMPONENT / name).read_text(encoding="utf-8")


def _found(pattern: str, *files: str) -> set[str]:
    return {match for name in files for match in re.findall(pattern, _source(name))}


def test_exception_keys() -> None:
    """Keys raised by setup and polling are translated."""
    used = _found(r'translation_key="([a-z_]+)"', "__init__.py", "coordinator.py")
    used |= HALT_REASONS
    assert used <= set(STRINGS["exceptions"]), used - set(STRINGS["exceptions"])


def test_config_flow_keys() -> None:
    """Form errors and abort reasons of the config flow are translated."""
    errors = _found(r'"(?:base)": "([a-z_]+)"', "config_flow.py")
    errors |= _found(r'CONF_[A-Z_]+: "([a-z_]+)"', "config_flow.py")
    errors |= {"invalid_auth_locked"}
    assert errors <= set(STRINGS["config"]["error"]), errors - set(
        STRINGS["config"]["error"]
    )
    aborts = _found(r'AbortFlow\("([a-z_]+)"\)', "config_flow.py")
    aborts |= _found(r'reason="([a-z_]+)"', "config_flow.py")
    assert aborts <= set(STRINGS["config"]["abort"]), aborts - set(
        STRINGS["config"]["abort"]
    )


def test_issue_keys() -> None:
    """Every issue the integration raises has its texts, fix flows included."""
    issues = STRINGS["issues"]
    for key in (*HALT_REASONS, "halted"):
        assert {"title", "description"} <= set(issues[key])
    for key in ("login_paused", "login_paused_unreadable", "login_paused_restart"):
        flow = issues[key]["fix_flow"]
        assert "confirm" in flow["step"]
        assert "hold_changed" in flow["abort"]
