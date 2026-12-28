# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The sentinel's own configuration (ADR 0065): a YAML file of its own, named by
``SEETACT_SENTINEL_CONFIG``, and secrets only in files. seetact's settings and the UI
never reach it, so an administrator account taken over cannot change its channels."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from teufelsberg import yamlload

CONFIG_ENV = "SEETACT_SENTINEL_CONFIG"
DEFAULT_PATH = Path("/etc/seetact-sentinel/config.yaml")


class SentinelConfigError(ValueError):
    pass


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Channel(_Model):
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    # narrow channels (SMS, radio): at most one message per kind in this many seconds,
    # the rest counted and summarized ("+12 more"); a critical alert is never held
    min_interval_s: int = Field(default=0, ge=0, le=86400)
    # a channel to the watcher: it carries the beacon only, never alerts
    only_beacons: bool = False


class WebhookChannel(_Channel):
    """A signed webhook: JSON ``teufelsberg.sentinel/1``, the webhook channel's headers."""

    kind: Literal["webhook"] = "webhook"
    url: str = Field(max_length=2000)
    secret_file: Path
    allow_http: bool = False
    timeout_s: float = Field(default=10.0, gt=0, le=60)

    @field_validator("url")
    @classmethod
    def _url(cls, value: str) -> str:
        if not re.match(r"^https?://[^\s/@]+(/[^\s]*)?$", value):
            raise ValueError("the URL must be absolute, without spaces or user:password@")
        return value


class ExecChannel(_Channel):
    """A program of yours, run with fixed arguments and no shell: the alert as JSON on
    stdin, its short form in ``SEETACT_SHORT``. Exit 0 means delivered."""

    kind: Literal["exec"]
    command: list[str] = Field(min_length=1, max_length=20)
    timeout_s: float = Field(default=30.0, gt=0, le=300)

    @field_validator("command")
    @classmethod
    def _command(cls, value: list[str]) -> list[str]:
        if not value[0].startswith("/"):
            raise ValueError("the program must be named by its absolute path")
        for arg in value:
            if not arg or len(arg) > 500 or "\x00" in arg:
                raise ValueError("each argument: 1 to 500 characters")
        return value


class SpoolChannel(_Channel):
    """Files in a folder a container of yours empties: each alert one JSON file, written
    atomically. Files still there after ``stale_after_s`` mean the channel is down."""

    kind: Literal["spool"]
    directory: Path
    stale_after_s: int = Field(default=300, ge=30, le=86400)


SentinelChannel = Annotated[
    WebhookChannel | ExecChannel | SpoolChannel, Field(discriminator="kind")
]


class Escalation(_Model):
    """Alerts go to the first channel; when it has not delivered within ``after_s``, to
    the next one, and so on."""

    after_s: int = Field(default=300, ge=30, le=86400)


class TrapSettings(_Model):
    """The trap (ADR 0065): a listener that nothing legitimate calls, where decoy source
    credentials point. Every request is answered 401 and raises a critical alert."""

    listen_port: int = Field(default=8443, ge=1, le=65535)
    # serve HTTPS with these (a certificate for the name the decoys use); else plain HTTP,
    # behind your reverse proxy
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None
    per_minute: int = Field(default=60, ge=1, le=1000)  # requests looked at; more are 429

    @model_validator(mode="after")
    def _pair(self) -> TrapSettings:
        if (self.tls_cert_file is None) != (self.tls_key_file is None):
            raise ValueError("trap: give both tls_cert_file and tls_key_file, or neither")
        return self


class BeaconSettings(_Model):
    """The beacon the watcher expects (ADR 0065): a signed line every ``every_s``, on the
    named channels, with a secret only the sentinel and the watcher share."""

    every_s: int = Field(default=300, ge=60, le=86400)
    secret_file: Path
    channels: list[str] = Field(min_length=1, max_length=10)


class _HasChannels(_Model):
    channels: list[SentinelChannel] = Field(min_length=1, max_length=10)

    @field_validator("channels", mode="before")
    @classmethod
    def _webhook_by_default(cls, value: object) -> object:
        """``kind`` may be left out for a webhook, as before other kinds existed."""
        if isinstance(value, list):
            return [
                {**v, "kind": "webhook"} if isinstance(v, dict) and "kind" not in v else v
                for v in value
            ]
        return value

    @field_validator("channels")
    @classmethod
    def _channels(cls, value: list[SentinelChannel]) -> list[SentinelChannel]:
        names = [c.name for c in value]
        if len(names) != len(set(names)):
            raise ValueError("channel names must be unique")
        if all(c.only_beacons for c in value):
            raise ValueError("at least one channel must carry alerts (only_beacons: false)")
        for c in value:
            if isinstance(c, WebhookChannel) and c.url.startswith("http://") and not c.allow_http:
                raise ValueError(
                    f"channel {c.name}: the URL must use https (set allow_http for an "
                    "internal receiver)"
                )
        return value


class SentinelSettings(_HasChannels):
    listen_host: str = "0.0.0.0"  # noqa: S104 - a service in its own container
    listen_port: int = Field(default=8090, ge=1, le=65535)
    secret_file: Path  # shared with seetact: verifies its heartbeats
    state_dir: Path = Path("/var/lib/seetact-sentinel")
    silence_after_s: int = Field(default=180, ge=30, le=3600)
    # an "all is well" message on the channels, with a running number; off by default
    report_every_h: int | None = Field(default=None, ge=1, le=168)
    # a test message to every channel on this schedule; off by default
    test_every_h: int | None = Field(default=None, ge=1, le=168)
    # without it, every alert goes to every channel at once
    escalation: Escalation | None = None
    trap: TrapSettings | None = None  # off unless set
    watcher: BeaconSettings | None = None  # the beacon for a watcher; off unless set

    @model_validator(mode="after")
    def _beacon_channels(self) -> SentinelSettings:
        if self.watcher is not None:
            names = {c.name for c in self.channels}
            unknown = sorted(set(self.watcher.channels) - names)
            if unknown:
                raise ValueError(f"watcher.channels: no channel {unknown[0]}")
        return self


WATCHER_ENV = "SEETACT_WATCHER_CONFIG"
WATCHER_PATH = Path("/etc/seetact-watcher/config.yaml")


class WatcherSettings(_HasChannels):
    """The watcher (ADR 0065): far from the sentinel, it expects the sentinel's beacon and
    raises an alarm on its own channels when the beacon stops."""

    listen_host: str = "0.0.0.0"  # noqa: S104 - a service in its own container
    listen_port: int = Field(default=8091, ge=1, le=65535)
    secret_file: Path  # the beacon's secret, shared with the sentinel only
    state_dir: Path = Path("/var/lib/seetact-watcher")
    silence_after_s: int = Field(default=900, ge=120, le=7 * 86400)
    # a folder where a bridge of yours drops beacons it received another way (radio, SMS)
    inbox: Path | None = None
    test_every_h: int | None = Field(default=None, ge=1, le=168)
    escalation: Escalation | None = None


def read_secret(path: Path, what: str) -> bytes:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise SentinelConfigError(f"cannot read the {what} file {path}: {exc.strerror}") from exc
    if len(value) < 16:
        raise SentinelConfigError(f"the {what} file {path} must hold at least 16 characters")
    return value.encode("utf-8")


def load(path: Path | None = None, environ: Mapping[str, str] | None = None) -> SentinelSettings:
    env = os.environ if environ is None else environ
    if path is None:
        path = Path(env[CONFIG_ENV]) if env.get(CONFIG_ENV) else DEFAULT_PATH
    return _valid(SentinelSettings, _read(path))


def load_watcher(
    path: Path | None = None, environ: Mapping[str, str] | None = None
) -> WatcherSettings:
    env = os.environ if environ is None else environ
    if path is None:
        path = Path(env[WATCHER_ENV]) if env.get(WATCHER_ENV) else WATCHER_PATH
    return _valid(WatcherSettings, _read(path))


def _valid[T: BaseModel](model: type[T], data: dict[str, object]) -> T:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        err = exc.errors()[0]
        where = ".".join(str(x) for x in err["loc"])
        raise SentinelConfigError(f"{where}: {err['msg']}") from exc


def _read(path: Path) -> dict[str, object]:
    try:
        data = yamlload.safe_load(path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise SentinelConfigError(f"cannot read the sentinel configuration {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise SentinelConfigError(f"the sentinel configuration {path} must contain a mapping")
    return data
