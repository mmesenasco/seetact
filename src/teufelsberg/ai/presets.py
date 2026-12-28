# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Provider presets (ADR 0033) and inference locations (ADR 0047, amended 2026-12-04).

A preset is shipped configuration that fills a new AI connection. Where a provider lets
the customer choose where inference runs, the preset lists each location it offers, with
the endpoint or request parameter that selects it and its price factor; the connection
form offers only those.
"""

from __future__ import annotations

import re
from functools import cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, model_validator

from teufelsberg import yamlload
from teufelsberg.i18n import N_

PRESETS_FILE = Path(__file__).parent / "data" / "presets.yaml"

ProviderKind = Literal["openai_compatible", "anthropic"]

Location = Literal["local", "europe", "us", "global"]
LOCATION_LABELS: dict[str, str] = {
    "local": N_("On your network"),
    # EU and EFTA: a provider's European region may include Switzerland, which is in EFTA
    # but not in the EU or the EEA. The preset's ``geography`` says exactly what it promises.
    "europe": N_("Europe (EU/EFTA)"),
    "us": N_("United States"),
    "global": N_("Global"),
}
# The locations the stricter policy of ADR 0009 treats as European: everything else,
# "global" included (the provider commits to no location), counts as outside Europe.
IN_EUROPE: frozenset[str] = frozenset({"local", "europe"})

LocationCheck = Literal["confirmed", "unverified", "mismatch"]
_REPORTED = re.compile(r"^[a-z][a-z0-9_-]{0,19}$")


class PresetModel(BaseModel):
    """A model the preset suggests. No price: prices change too often to ship."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(min_length=1, max_length=100)
    title: str = Field(min_length=1, max_length=80)


class PresetLocation(BaseModel):
    """One place a provider can run inference, and how to ask for it."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    location: Location
    base_url: HttpUrl
    inference_geo: str | None = Field(default=None, pattern=r"^[a-z]{2,10}$")  # Anthropic
    price_factor: float = Field(default=1.0, ge=1.0, le=3.0)  # regional surcharge
    # What the provider promises about this location, in its own terms (shown in the UI).
    geography: str | None = Field(default=None, max_length=200)
    # A machine of yours (Ollama): base_url is only the default, the person gives theirs.
    address_editable: bool = False


class Preset(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(pattern=r"^[a-z0-9_-]{1,40}$")
    title: str = Field(min_length=1, max_length=80)
    kind: ProviderKind
    locations: tuple[PresetLocation, ...] = Field(min_length=1, max_length=4)
    default_location: Location
    key_required: bool
    default_model: str | None = None
    models: tuple[PresetModel, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> Preset:
        offered = [p.location for p in self.locations]
        if len(set(offered)) != len(offered):
            raise ValueError("each location once")
        if self.default_location not in offered:
            raise ValueError("the default location must be one the preset offers")
        for place in self.locations:
            if place.base_url.scheme != "https" and place.location != "local":
                raise ValueError("only a local connection may use plain HTTP")
            if place.address_editable and place.location != "local":
                raise ValueError("only a local connection may take its own address")
            if place.inference_geo is not None and self.kind != "anthropic":
                raise ValueError("inference_geo is an Anthropic request parameter")
        ids = [m.id for m in self.models]
        if self.default_model is not None and self.default_model not in ids:
            raise ValueError("the default model must be one of the preset's models")
        return self

    def at(self, location: str) -> PresetLocation:
        for place in self.locations:
            if place.location == location:
                return place
        raise KeyError(location)


@cache
def presets() -> dict[str, Preset]:
    raw = yamlload.safe_load(PRESETS_FILE.read_text(encoding="utf-8"))
    items = [Preset.model_validate(item) for item in raw]
    return {p.id: p for p in items}


def reported_location(value: object) -> str | None:
    """What a provider says about where it ran inference, as a short safe token or None."""
    if not isinstance(value, str):
        return None
    token = value.strip().lower()
    return token if _REPORTED.match(token) else "other"


def check_location(requested: str, reported: str | None) -> LocationCheck:
    """Whether the provider's own report matches the location that was asked for.

    No report is ``unverified`` (the endpoint is then the only evidence). ``global`` asks
    for no particular place, so any report satisfies it. A mismatch keeps the answer but
    the triage carries a warning (ADR 0047, amended 2026-12-04).
    """
    if reported is None:
        return "unverified"
    if requested == "global" or reported == requested:
        return "confirmed"
    return "mismatch"


def regional_offers(preset: str | None, location: str) -> tuple[PresetLocation, ...]:
    """The regional locations a connection's provider offers but the connection does not
    use: only when it runs on the global endpoint, where the provider commits to nothing.
    Empty for a custom connection."""
    found = presets().get(preset or "")
    if found is None or location != "global":
        return ()
    return tuple(p for p in found.locations if p.location in ("europe", "us"))


_NAME_HINTS: dict[str, Location] = {"eu": "europe", "europe": "europe", "us": "us", "usa": "us"}


def name_location(name: str) -> Location | None:
    """The region a connection's name suggests (``mistral-eu`` → europe), from whole
    words only, so that ``museum`` says nothing; None when it names none or several."""
    found = {_NAME_HINTS[w] for w in re.split(r"[^a-z0-9]+", name.lower()) if w in _NAME_HINTS}
    return found.pop() if len(found) == 1 else None


LOCATION_ORDER: tuple[Location, ...] = ("local", "europe", "us", "global")


def normalize_locations(values: list[str] | tuple[str, ...]) -> list[str]:
    """A site's allowed inference locations (ADR 0047, amended 2026-12-13): known names,
    each once, in a fixed order. Empty means no limit."""
    unknown = [v for v in values if v not in LOCATION_ORDER]
    if unknown:
        raise ValueError(
            f"unknown location {unknown[0][:20]!r}: choose from {', '.join(LOCATION_ORDER)}"
        )
    return [loc for loc in LOCATION_ORDER if loc in values]
