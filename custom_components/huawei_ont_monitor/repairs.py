"""Repair flow that resumes logins after the owner checked the ONT.

The only way to clear a login hold: the owner confirms the repair issue of
that very hold. Dismissing or ignoring the issue changes nothing, and a
confirmation of an older hold clears nothing. Success is only reported once
the removal of the hold is read back from disk.
"""

from __future__ import annotations

from typing import Any, override

from homeassistant.components.repairs import (
    ConfirmRepairFlow,
    RepairsFlow,
    RepairsFlowResult,
)
from homeassistant.core import HomeAssistant

from .runtime import LoginHoldNotClearedError, async_get_runtime


class ResumeLoginsFlow(ConfirmRepairFlow):
    """Clear one login hold on the owner's confirmation."""

    def __init__(self, hold_id: str | None) -> None:
        """Initialize the flow for the hold ``hold_id``."""
        super().__init__()
        self._hold_id = hold_id

    @override
    async def async_step_confirm(
        self, user_input: dict[str, str] | None = None
    ) -> RepairsFlowResult:
        """Clear the hold once the owner confirms they checked the ONT."""
        if user_input is None:
            return await super().async_step_confirm()
        runtime = await async_get_runtime(self.hass)
        if self._hold_id is None:
            return self.async_abort(reason="hold_changed")
        try:
            cleared = await runtime.async_acknowledge(self._hold_id)
        except LoginHoldNotClearedError:
            return self.async_abort(reason="hold_not_cleared")
        if not cleared:
            return self.async_abort(reason="hold_changed")
        return self.async_create_entry(data={})


async def async_create_fix_flow(
    hass: HomeAssistant, issue_id: str, data: dict[str, Any] | None
) -> RepairsFlow:
    """Create the flow of a login-hold issue."""
    hold_id = data.get("hold_id") if data else None
    return ResumeLoginsFlow(hold_id if isinstance(hold_id, str) else None)
