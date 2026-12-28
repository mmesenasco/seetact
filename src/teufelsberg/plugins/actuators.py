# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Actuator plugins (ADR 0006, 0007, 0072): the plugins that carry out approved actions.

An actuator declares which actions of the catalogue (``teufelsberg.actions``) it carries
out, with each action's default and maximum duration. The core resolves the target,
checks it again, decides whether the action runs (approval, kill switch, caps) and keeps
the timer of the undo; the plugin only talks to the system it acts on.

Like collectors (ADR 0014), an actuator sees the core only through its context: its
options, its secrets and a log. It never reads the database or the vault.

- ``execute`` is idempotent: the request carries a key (the proposal's id) and the core
  may call it again with the same key after a restart.
- ``undo`` reverts what ``execute`` returned, from its reference.
- ``check`` touches nothing: it says whether the actuator can reach its system and
  log in.

A failure is an ``ActuatorError`` with a snake_case code: the code enters the evidence,
the message is third-party text and is only logged, redacted.
"""

from __future__ import annotations

import abc
from collections.abc import Mapping
from dataclasses import dataclass
from importlib.metadata import entry_points
from typing import Any, ClassVar, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from teufelsberg.plugins.api import NoOptions, PluginLog, SetupStep, error_code

GROUP = "teufelsberg.actuators"
Scope = Literal["ip", "range", "account", "host"]
_extra: dict[str, type[ActuatorPlugin]] = {}


@dataclass(frozen=True)
class ActionLimits:
    """How long an action lasts: the default, and the most a person may choose."""

    default_s: int
    max_s: int


class ActionRequest(BaseModel):
    """What to do: built by the core from an approved proposal, never by a model."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    key: str = Field(min_length=1, max_length=64)  # idempotency: the proposal's id
    action: str = Field(min_length=1, max_length=32)
    scope: Scope
    value: str = Field(min_length=1, max_length=255)  # an address, a range, ...
    duration_s: int = Field(ge=60, le=30 * 86400)
    reason: str = Field(max_length=200)  # seetact's words, no personal data


class ActionResult(BaseModel):
    """What the system answered: the reference ``undo`` needs (a decision id)."""

    model_config = ConfigDict(extra="forbid")

    ref: str | None = Field(default=None, max_length=200)


class CheckResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ok: bool
    code: str | None = None  # snake_case, when not ok


class ActuatorError(Exception):
    """The system refused or could not be reached; ``code`` is what the evidence keeps."""

    def __init__(self, message: str, *, code: str = "actuator_error") -> None:
        super().__init__(message)
        self.code = error_code(code, "actuator_error")


# what a connection error says, by its cause: a code a person can act on, never the
# address or the text itself (the text may carry a host name or an address)
_CAUSES = (
    (
        (
            "name or service not known",
            "nodename nor servname",
            "name resolution",
            "getaddrinfo",
            "no address associated",
        ),
        "dns_failed",
    ),
    (("connection refused", "errno 111", "actively refused"), "connection_refused"),
    (("ssl", "certificate", "tls"), "tls_failed"),
    (("no route to host", "network is unreachable", "host is unreachable"), "no_route"),
)


def unreachable_code(exc: BaseException) -> str:
    """The cause of a failed connection as a code: ``dns_failed``, ``connection_refused``,
    ``tls_failed``, ``no_route``, else ``unreachable``. Reads the error and its causes."""
    seen: list[str] = []
    current: BaseException | None = exc
    while current is not None and len(seen) < 5:
        seen.append(str(current).lower())
        current = current.__cause__ or current.__context__
    text = " ".join(seen)
    for words, code in _CAUSES:
        if any(w in text for w in words):
            return code
    return "unreachable"


class ActuatorContext(Protocol):
    """What an actuator may use (ADR 0014): its options, its secrets, a log."""

    @property
    def actuator_name(self) -> str: ...

    @property
    def options(self) -> Mapping[str, Any]: ...

    @property
    def log(self) -> PluginLog: ...

    def secret(self, option: str) -> str:
        """The value of a file option: a file in the YAML, or the credential stored
        through the API or the UI (ADR 0020)."""
        ...


class ActuatorPlugin(abc.ABC):
    name: ClassVar[str]
    version: ClassVar[str] = "1"
    title: ClassVar[str] = ""
    summary: ClassVar[str] = ""
    # the catalogue actions it carries out, with their durations
    actions: ClassVar[Mapping[str, ActionLimits]]
    options_model: ClassVar[type[BaseModel]] = NoOptions

    @abc.abstractmethod
    async def execute(self, ctx: ActuatorContext, request: ActionRequest) -> ActionResult:
        """Carry out the action; raise ``ActuatorError`` when it did not happen."""

    @abc.abstractmethod
    async def undo(self, ctx: ActuatorContext, request: ActionRequest, ref: str | None) -> None:
        """Revert it; an action already gone counts as reverted."""

    @abc.abstractmethod
    async def check(self, ctx: ActuatorContext) -> CheckResult:
        """Reach the system and log in, writing nothing."""

    def setup(self, options: Mapping[str, Any]) -> list[SetupStep]:
        """Steps a person follows on the other system (a dedicated machine, ...)."""
        return []


def _check(name: str, plugin: type[ActuatorPlugin]) -> None:
    from teufelsberg.actions import CATALOGUE

    unknown = sorted(set(plugin.actions) - set(CATALOGUE))
    if unknown:
        raise ValueError(f"{name!r}: not catalogue actions: {', '.join(unknown)}")
    for action, limits in plugin.actions.items():
        if CATALOGUE[action].family != "external":
            raise ValueError(f"{name!r}: {action} is seetact's own, not an actuator's")
        if not 60 <= limits.default_s <= limits.max_s <= 30 * 86400:
            raise ValueError(f"{name!r}: {action}: durations out of bounds")


def register_actuator(name: str, plugin: type[ActuatorPlugin]) -> None:
    """Register an actuator class in-process (tests and embedded use)."""
    _check(name, plugin)
    _extra[name] = plugin


def unregister_actuator(name: str) -> None:
    _extra.pop(name, None)


def available_actuators() -> dict[str, type[ActuatorPlugin]]:
    found: dict[str, type[ActuatorPlugin]] = {}
    for ep in entry_points(group=GROUP):
        cls = ep.load()
        if not (isinstance(cls, type) and issubclass(cls, ActuatorPlugin)):
            raise TypeError(f"entry point {ep.name!r} is not an ActuatorPlugin")
        _check(ep.name, cls)
        found[ep.name] = cls
    found.update(_extra)
    return found
