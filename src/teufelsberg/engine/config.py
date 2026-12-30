# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Engine configuration (ADR 0022): validated, hashed into ``config_version``."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from importlib.resources import files
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from teufelsberg import yamlload
from teufelsberg.config import ConfigError, parse_duration

Dimension = Literal["risk", "evidence"]
Letter = Literal["A", "B", "C", "D", "E", "F"]
Level = Annotated[int, Field(ge=1, le=5)]
Seconds = Annotated[int, Field(ge=1)]
# How the count of ADR 0076 works, part of ``config_version``: any change to it, or to
# where ``reach`` places an event, is a new computation.
COUNT_VERSION = "reach-2"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _duration(value: Any) -> Any:
    return parse_duration(value) if isinstance(value, (int, str)) else value


class SourceClass(_Model):
    dimension: Dimension
    reliability: Letter
    half_life: Seconds
    cap: float = Field(gt=0, le=100)
    critical: bool = False

    @field_validator("half_life", mode="before")
    @classmethod
    def _seconds(cls, value: Any) -> Any:
        return _duration(value)


class TriggerWhen(_Model):
    category: str | None = None
    type_prefix: str | None = None
    attributes: dict[str, str | int | bool] = Field(default_factory=dict, max_length=8)

    @model_validator(mode="after")
    def _something(self) -> TriggerWhen:
        if self.category is None and self.type_prefix is None and not self.attributes:
            raise ValueError("a trigger must match on something")
        return self


class Trigger(_Model):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,79}$")
    when: TriggerWhen
    min_level: Level
    dimension: Dimension
    hold: Seconds
    skip_scanners: bool = False

    @field_validator("hold", mode="before")
    @classmethod
    def _seconds(cls, value: Any) -> Any:
        return _duration(value)


class Relevance(_Model):
    default: float = Field(default=1.0, gt=0, le=1.3)
    by_category: dict[str, Annotated[float, Field(gt=0, le=1.3)]] = Field(default_factory=dict)


class Bands(_Model):
    risk: tuple[float, float]
    evidence: tuple[float, float, float]

    @model_validator(mode="after")
    def _ascending(self) -> Bands:
        for name, edges in (("risk", self.risk), ("evidence", self.evidence)):
            if list(edges) != sorted(edges) or len(set(edges)) != len(edges):
                raise ValueError(f"{name} bands must be strictly ascending")
        return self


class Corroboration(_Model):
    min_sources: int = Field(default=2, ge=1)
    min_points: float = Field(default=5, ge=0)


class Entities(_Model):
    bonus_per_entity: float = Field(default=5, ge=0)
    bonus_max: float = Field(default=20, ge=0)
    min_entity_points: float = Field(default=25, ge=0)


class Hysteresis(_Model):
    margin: float = Field(default=0.2, ge=0, lt=1)
    dwell: dict[Literal[2, 3, 4], Seconds]

    @field_validator("dwell", mode="before")
    @classmethod
    def _durations(cls, value: Any) -> Any:
        if isinstance(value, dict):
            return {int(k): _duration(v) for k, v in value.items()}
        return value

    @model_validator(mode="after")
    def _complete(self) -> Hysteresis:
        if set(self.dwell) != {2, 3, 4}:
            raise ValueError("dwell needs levels 2, 3 and 4")
        return self


class Population(_Model):
    min: Seconds
    max: Seconds
    cap: Level = 3

    @field_validator("min", "max", mode="before")
    @classmethod
    def _seconds(cls, value: Any) -> Any:
        return _duration(value)

    @model_validator(mode="after")
    def _order(self) -> Population:
        if self.max < self.min:
            raise ValueError("max must not be shorter than min")
        return self


SCHEMA_VERSIONS = frozenset({1})  # normalized-field catalogue versions this build knows


class EngineConfig(_Model):
    version: Literal[1]
    schema_version: int
    reliability: dict[Letter, Annotated[float, Field(ge=0, le=1)]]
    credibility_default: float = Field(gt=0, le=1)
    classes: dict[str, SourceClass]
    floor: float = Field(gt=0)
    relevance: Relevance
    severity_by_category: dict[str, Annotated[int, Field(ge=0, le=100)]] = Field(
        default_factory=dict
    )
    bands: Bands
    matrix: tuple[
        tuple[Level, Level, Level],
        tuple[Level, Level, Level],
        tuple[Level, Level, Level],
        tuple[Level, Level, Level],
    ]
    # How Evidence is counted: ``reach`` (ADR 0076), or ``sources``, each source's own
    # share as in ADR 0022
    count: Literal["reach", "sources"] = "reach"
    corroboration: Corroboration
    entities: Entities
    triggers: list[Trigger] = Field(max_length=200)
    late_tactics: frozenset[str]
    late_tactic_hold: Seconds
    silent_sensor_level: Level
    scanner_allowlist: list[str] = Field(default_factory=list)
    hysteresis: Hysteresis
    population: Population
    tick_late_after: Seconds

    @field_validator("late_tactic_hold", "tick_late_after", mode="before")
    @classmethod
    def _seconds(cls, value: Any) -> Any:
        return _duration(value)

    @field_validator("schema_version")
    @classmethod
    def _schema(cls, value: int) -> int:
        if value not in SCHEMA_VERSIONS:
            raise ValueError(f"unknown field catalogue version {value}")
        return value

    @field_validator("reliability")
    @classmethod
    def _letters(cls, value: dict[str, float]) -> dict[str, float]:
        if set(value) != {"A", "B", "C", "D", "E", "F"}:
            raise ValueError("reliability needs the letters A to F")
        return value

    @field_validator("scanner_allowlist")
    @classmethod
    def _networks(cls, value: list[str]) -> list[str]:
        for net in value:
            ipaddress.ip_network(net, strict=False)
        return value

    @model_validator(mode="after")
    def _consistent(self) -> EngineConfig:
        for required in ("generic", "correlation"):
            if required not in self.classes:
                raise ValueError(f"classes must include {required!r}")
        ids = [t.id for t in self.triggers]
        if len(ids) != len(set(ids)):
            raise ValueError("trigger ids must be unique")
        return self

    @property
    def version_hash(self) -> str:
        """Part of ``config_version``: any change to the model is a new computation."""
        model = self.model_dump(mode="json")
        # A log recorded before the choice existed keeps its version, and its replay.
        if model.pop("count") == "reach":
            model["count"] = COUNT_VERSION
        doc = json.dumps(model, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(doc.encode()).hexdigest()[:16]

    def scanners(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(n, strict=False) for n in self.scanner_allowlist]


def _one_line(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors(include_input=False, include_url=False):
        where = ".".join(str(p) for p in err["loc"]) or "engine"
        parts.append(f"{where}: {str(err['msg']).removeprefix('Value error, ')}")
    return "; ".join(parts).replace("\n", " ")


def parse_engine_config(data: Any, origin: str = "engine") -> EngineConfig:
    try:
        return EngineConfig.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(f"{origin}: {_one_line(exc)}") from exc


def load_engine_config(path: Path | None = None) -> EngineConfig:
    """The shipped defaults, or ``path`` (``engine.rules_file``) in their place."""
    if path is None:
        text = files("teufelsberg.engine").joinpath("default.yaml").read_text(encoding="utf-8")
        return parse_engine_config(yamlload.safe_load(text), "engine defaults")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"engine.rules_file: cannot read {path}: {type(exc).__name__}") from exc
    try:
        data = yamlload.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"engine.rules_file: not valid YAML ({type(exc).__name__})") from exc
    return parse_engine_config(data, "engine.rules_file")
