"""Shareable forms of device strings.

Model and version strings come from the device as free text. Where an output
meant for sharing (diagnostics, the dump tool's summary) mentions them, only
fixed values appear: a model from :data:`KNOWN_MODELS` (anything else is
``"other"``) and presence flags for versions. A value from the device itself
never reaches a shared file.
"""

from __future__ import annotations

__all__ = ["KNOWN_MODELS", "known_model"]

KNOWN_MODELS = (
    "EG8010H",
    "EG8145V5",
    "HG8010H",
    "HG8145V5",
    "HG8145X6",
    "HG8245H",
    "HG8245Q",
    "HG8245W5",
    "HG8546M",
    "HN8010Ts",
    "HN8145X6",
    "HN8245X6",
    "MA5671",
)
"""Model names that may appear in shared outputs (see the README)."""

_BY_KEY = {model.lower(): model for model in KNOWN_MODELS}


def known_model(value: str | None) -> str | None:
    """Return the canonical name of a known model, ``"other"``, or ``None``."""
    if value is None:
        return None
    return _BY_KEY.get(value.strip().lower(), "other")
