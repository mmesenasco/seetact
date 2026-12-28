# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What an AI connection is (ADR 0047): settings, address checks and costs.

A connection is either made from a preset, which fixes the provider's address and its
locations, or custom (any OpenAI-compatible or Anthropic endpoint), where the person
declares the location. The budget counts tokens; prices are the person's, optional.
:func:`resolve` turns the settings a person gives into the full description the clients
and the budget use.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from teufelsberg.ai.presets import IN_EUROPE, Location, ProviderKind, presets

Currency = Literal["EUR", "USD"]
NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
MODEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,99}$")
MAX_MONTHLY_TOKENS = 10_000_000_000
MAX_PRICE = 1_000.0  # per million tokens

# Roles of ADR 0009. The investigation (ADR 0060) uses the triage's models when it has
# none of its own; each role takes an ordered list of
# models, so several models per role (and voting between three or more) can follow
# without changing how assignments are stored.
ROLES: tuple[str, ...] = (
    "triage",
    "validator",
    "investigation",
    "response",
    "verify",
    "reporting",
)
MAX_MODELS_PER_ROLE = 5


class AiError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class ConnectionSpec(BaseModel):
    """What a person sets for a connection, without its key.

    With ``preset``: the address and the locations come from the preset; ``location``
    picks one it offers. Without: ``kind``, ``base_url``, ``location`` (declared) and
    ``model`` are needed. The budget counts tokens; prices are optional and, when given,
    come with their currency and only produce an estimated cost.
    """

    model_config = ConfigDict(extra="forbid")
    preset: str | None = None
    kind: ProviderKind | None = None
    location: Location | None = None
    base_url: str | None = Field(default=None, max_length=300)
    model: str | None = None
    monthly_tokens: int = Field(gt=0, le=MAX_MONTHLY_TOKENS)
    input_price: float | None = Field(default=None, ge=0, le=MAX_PRICE)
    output_price: float | None = Field(default=None, ge=0, le=MAX_PRICE)
    currency: Currency | None = None
    timeout_s: int | None = Field(default=None, ge=5, le=600)

    @field_validator("model")
    @classmethod
    def _model(cls, value: str | None) -> str | None:
        if value is not None and not MODEL.match(value):
            raise ValueError("a model id: letters, digits and . _ : / @ -")
        return value

    @model_validator(mode="after")
    def _prices_together(self) -> ConnectionSpec:
        given = [
            self.input_price is not None,
            self.output_price is not None,
            self.currency is not None,
        ]
        if any(given) and not all(given):
            raise ValueError("input_price, output_price and currency go together, or none")
        return self


@dataclass(frozen=True)
class Prices:
    """What the person pays per million tokens: list prices, before any regional
    surcharge, which the location adds."""

    input: float
    output: float
    currency: Currency


@dataclass(frozen=True)
class Resolved:
    """A connection with every value filled in."""

    preset: str | None
    kind: ProviderKind
    location: Location
    declared: bool  # the person declared the location; nothing selects or checks it
    geography: str | None  # what the provider promises about the location, its own terms
    base_url: str
    inference_geo: str | None
    model: str
    monthly_tokens: int
    prices: Prices | None
    price_factor: float
    timeout_s: int | None

    @property
    def in_europe(self) -> bool:
        return self.location in IN_EUROPE

    def cost(self, input_tokens: int, output_tokens: int) -> float | None:
        """An estimate of what a call cost, regional surcharge included; None without
        prices."""
        if self.prices is None:
            return None
        base = input_tokens * self.prices.input + output_tokens * self.prices.output
        return round(base / 1_000_000 * self.price_factor, 6)


def check_ai_url(url: str, location: str) -> str:
    """An endpoint a connection may use: HTTPS, except on your network; never link-local
    or a cloud metadata address; loopback and private addresses only on your network."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("https", "http"):
        raise AiError(422, "base_url: an https:// address")
    if parts.scheme == "http" and location != "local":
        raise AiError(422, "base_url: plain HTTP only for a connection on your network")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise AiError(422, "base_url: no user, query or fragment")
    host = (parts.hostname or "").lower()
    if not host:
        raise AiError(422, "base_url: a host is needed")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if address.is_link_local or address.is_unspecified or address.is_multicast:
            raise AiError(422, "base_url: not a link-local, unspecified or multicast address")
        if (address.is_loopback or address.is_private) and location != "local":
            raise AiError(
                422, "base_url: a private address is only for a connection on your network"
            )
    elif (host == "localhost" or host.endswith(".localhost")) and location != "local":
        raise AiError(422, "base_url: localhost is only for a connection on your network")
    return f"{parts.scheme}://{parts.netloc}{parts.path}".rstrip("/")


def _prices(spec: ConnectionSpec) -> Prices | None:
    if spec.input_price is None or spec.output_price is None or spec.currency is None:
        return None
    return Prices(spec.input_price, spec.output_price, spec.currency)


def resolve(spec: ConnectionSpec) -> Resolved:
    """Fill a connection from its preset, or check a custom one is complete."""
    if spec.preset is not None:
        preset = presets().get(spec.preset)
        if preset is None:
            raise AiError(422, f"preset: no such preset: {spec.preset}")
        if spec.kind is not None:
            raise AiError(422, "kind: set by the preset")
        location = spec.location or preset.default_location
        try:
            place = preset.at(location)
        except KeyError:
            offered = ", ".join(p.location for p in preset.locations)
            raise AiError(
                422, f"location: {preset.title} offers {offered}, not {location}"
            ) from None
        if spec.base_url is not None and not place.address_editable:
            raise AiError(422, "base_url: set by the preset")
        model = spec.model or preset.default_model
        if model is None:
            raise AiError(422, "model: this preset needs a model")
        return Resolved(
            preset=preset.id,
            kind=preset.kind,
            location=place.location,
            declared=False,
            geography=place.geography,
            base_url=check_ai_url(spec.base_url or str(place.base_url), place.location),
            inference_geo=place.inference_geo,
            model=model,
            monthly_tokens=spec.monthly_tokens,
            prices=_prices(spec),
            price_factor=place.price_factor,
            timeout_s=spec.timeout_s,
        )
    missing = [f for f in ("kind", "base_url", "location", "model") if getattr(spec, f) is None]
    if missing:
        raise AiError(422, f"{', '.join(missing)}: needed for a custom connection")
    kind, base_url, where, custom_model = spec.kind, spec.base_url, spec.location, spec.model
    if kind is None or base_url is None or where is None or custom_model is None:
        raise AiError(422, "incomplete custom connection")  # pragma: no cover - checked above
    return Resolved(
        preset=None,
        kind=kind,
        location=where,
        declared=True,
        geography=None,
        base_url=check_ai_url(base_url, where),
        inference_geo=None,
        model=custom_model,
        monthly_tokens=spec.monthly_tokens,
        prices=_prices(spec),
        price_factor=1.0,
        timeout_s=spec.timeout_s,
    )


class RoleModel(BaseModel):
    """One model serving a role: a connection and, optionally, a model other than the
    connection's default."""

    model_config = ConfigDict(extra="forbid")
    connection: str
    model: str | None = None

    @field_validator("model")
    @classmethod
    def _model(cls, value: str | None) -> str | None:
        if value is not None and not MODEL.match(value):
            raise ValueError("a model id: letters, digits and . _ : / @ -")
        return value
