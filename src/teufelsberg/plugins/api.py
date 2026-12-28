# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The plugin API (ADR 0014): the only part of Teufelsberg a plugin may import.

A collector turns what a source sends (push) or what it fetches (pull) into
normalized :class:`EventIn` objects and hands them to the core through its
:class:`PluginContext`. It never touches the database, the vault, evidence or
other plugins. This interface is designed to be exposed over the network later
for out-of-process third-party plugins without changing its semantics.
"""

from __future__ import annotations

import abc
import ipaddress
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Annotated, Any, ClassVar, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator

MAX_ATTRIBUTES_BYTES = 16 * 1024
# Controlled vocabulary (data-model.md); a plugin may add its own via ``extra_categories``.
CORE_CATEGORIES: frozenset[str] = frozenset(
    {"authentication", "network", "malware", "vulnerability", "honeypot", "system"}
)
MAX_PERSONAL = 4
_PERSONAL_NAME = re.compile(r"^[a-z][a-z0-9_]{0,30}$")


# The ATT&CK enterprise tactics, in kill-chain order (attributes.attack_tactic).
ATTACK_TACTICS = (
    "reconnaissance",
    "resource-development",
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)


class EventIn(BaseModel):
    """A normalized event as produced by a collector (field names follow a minimal OCSF subset)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    category: str = Field(min_length=1, max_length=40)
    type: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,79}$")
    observed_at: datetime
    severity: int = Field(default=0, ge=0, le=100)
    actor: str | None = Field(default=None, max_length=255)
    target: str | None = Field(default=None, max_length=255)
    # The address the actor reached, when the source reports it (a firewall's or IDS's
    # destination). The core keeps the external one of actor and destination as the
    # event's ``peer`` (ADR 0040). Anything that is not an IP address is dropped.
    destination: str | None = Field(default=None, max_length=64)
    attributes: dict[str, Any] = Field(default_factory=dict)
    # Personal values other than the actor (e.g. an attempted username). The core stores
    # only a keyed pseudonym per value, as ``attributes["<name>_pseudonym"]``; the clear
    # value never reaches the database. Plugins never see the key (ADR 0014).
    personal: dict[str, str] = Field(default_factory=dict, max_length=MAX_PERSONAL)
    # Accounts the response acts on (ADR 0034): ``account``, ``upn``, ``mailbox``. The core
    # stores each in the vault and keeps only a token, ``attributes["<name>_ref"]``, which
    # people holding the ``identity`` scope can resolve while retention allows.
    identity: dict[str, str] = Field(default_factory=dict, max_length=MAX_PERSONAL)

    @field_validator("personal", "identity")
    @classmethod
    def _personal(cls, value: dict[str, str]) -> dict[str, str]:
        for name, item in value.items():
            if not _PERSONAL_NAME.match(name) or not item or len(item) > 256:
                raise ValueError("names are snake_case, values 1 to 256 characters")
        return value

    @field_validator("destination")
    @classmethod
    def _destination(cls, value: str | None) -> str | None:
        if value is None:
            return None
        try:
            return ipaddress.ip_address(value.strip().strip("[]")).compressed
        except ValueError:
            return None

    @field_validator("observed_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("observed_at must include a timezone")
        return value


_HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9_-]{1,63})*$")
_MAC = re.compile(r"^[0-9a-f]{12}$")


def clean_hostname(value: Any) -> str | None:
    """A device name as a source reports it (DHCP: chosen by the client), or None.

    Only DNS-label characters, at most 253: anything else is dropped, never repaired."""
    if value is None:
        return None
    text = str(value).strip().rstrip(".").lower()
    if not text or len(text) > 253 or not _HOSTNAME.match(text):
        return None
    return text


def clean_mac(value: Any) -> str | None:
    """A unicast MAC address as ``aa:bb:cc:dd:ee:ff``, or None (``-``, ``.`` and ``:`` forms)."""
    if value is None:
        return None
    digits = re.sub(r"[-.:]", "", str(value).strip()).lower()
    if not _MAC.match(digits) or digits in ("000000000000", "ffffffffffff"):
        return None
    if int(digits[:2], 16) & 1:  # multicast
        return None
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


class ObservationIn(BaseModel):
    """A device seen on the network (ADR 0035): it updates the inventory, never the level.

    Not an event: the core keeps no copy of it, only the asset it describes."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: Literal["dhcp_lease", "arp"]
    observed_at: datetime
    ip: str
    mac: str | None = None
    hostname: str | None = None

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        ip = ipaddress.ip_address(value.strip())
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
            raise ValueError("not a device address")
        return ip.compressed

    @field_validator("mac")
    @classmethod
    def _mac(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = clean_mac(value)
        if cleaned is None:
            raise ValueError("not a unicast MAC address")
        return cleaned

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = clean_hostname(value)
        if cleaned is None:
            raise ValueError("not a host name")
        return cleaned

    @field_validator("observed_at")
    @classmethod
    def _aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("observed_at must include a timezone")
        return value


Parsed = EventIn | ObservationIn


_IP_CANDIDATE = re.compile(r"[0-9A-Fa-f.:]{3,45}")
_IPV4_INSIDE = re.compile(r"(?<![0-9.])\d{1,3}(?:\.\d{1,3}){3}(?![0-9]|\.\d)")


def _ipv4_or_keep(match: re.Match[str]) -> str:
    try:
        ipaddress.IPv4Address(match.group(0))
    except ValueError:
        return match.group(0)
    return "<ip>"


_ERROR_CODE = re.compile(r"^[a-z][a-z0-9_]{0,39}$")

# Event types are compared exactly by exceptions (ADR 0038) and correlation rules
# (ADR 0019): lower case, words joined by underscores, parts joined by dots.
EVENT_TYPE = re.compile(r"^[a-z0-9]+(?:_[a-z0-9]+)*(?:\.[a-z0-9]+(?:_[a-z0-9]+)*)+$")
_NOT_WORD = re.compile(r"[^a-z0-9]+")


_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
CVE_IN_TEXT = re.compile(r"\bCVE[-_](\d{4})[-_](\d{4,7})\b", re.IGNORECASE)


def normalize_cve(value: Any) -> str | None:
    """``CVE-2021-44228`` from the forms sources use (``cve_2021_44228``, padded), or
    None for anything else: the value reaches rules and the inventory lookup."""
    if not isinstance(value, str):
        return None
    text = value.strip().upper().replace("_", "-")
    return text if _CVE.match(text) else None


def type_part(value: Any, default: str) -> str:
    """One part of an event type from a vendor's value: ``waf-signature`` and
    ``HA device failed`` become ``waf_signature`` and ``ha_device_failed``.

    Only for values from a small, fixed set (an event subtype, a log description).
    Never for a signature, virus or rule name: those go to attributes, or every
    signature becomes a type of its own."""
    text = _NOT_WORD.sub("_", str(value or "").lower()).strip("_")[:40].rstrip("_")
    return text or default


def redact_ips(value: str) -> str:
    """Replace IPv4/IPv6 literals with ``<ip>``; look-alikes such as clock times are kept."""

    def repl(match: re.Match[str]) -> str:
        text = match.group(0)
        for candidate in (text, text.strip(".:")):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            return text.replace(candidate, "<ip>")
        # An IPv4 address glued to something else, e.g. "192.0.2.10:443".
        return _IPV4_INSIDE.sub(_ipv4_or_keep, text)

    return _IP_CANDIDATE.sub(repl, value)


def error_code(code: str, default: str) -> str:
    """A short ``snake_case`` identifier, or ``default``: codes may enter the evidence chain."""
    return code if _ERROR_CODE.match(code) else default


class PayloadError(ValueError):
    """The payload is not what the collector expects; the core rejects it with 422.

    Only ``code`` (a short ``snake_case`` identifier) goes into the evidence chain.
    The message is for the operational log, where it is truncated and IP-redacted:
    it may quote attacker-controlled input, so never rely on it being stored.
    """

    def __init__(self, message: str, *, code: str = "invalid_payload") -> None:
        super().__init__(message)
        self.code = error_code(code, "invalid_payload")


class PluginLog(Protocol):
    def info(self, event: str, **kw: Any) -> Any: ...
    def warning(self, event: str, **kw: Any) -> Any: ...
    def error(self, event: str, **kw: Any) -> Any: ...


class PluginContext(Protocol):
    """What the core offers a plugin. Nothing else is reachable."""

    @property
    def source_name(self) -> str: ...

    @property
    def options(self) -> Mapping[str, Any]: ...

    @property
    def log(self) -> PluginLog: ...

    def secret(self, option: str) -> str:
        """The secret of a file option (e.g. ``bouncer_key_file``): read from the file it
        names, or, when it is ``@stored``, from the encrypted credential store."""
        ...

    async def submit(self, events: Sequence[EventIn]) -> None:
        """Pull collectors: hand over fetched events (push ones return them from parse_push)."""
        ...

    async def heartbeat(self) -> None:
        """The source is alive even if it has nothing to report (feeds freshness)."""
        ...

    async def report_error(
        self,
        message: str,
        *,
        code: str = "plugin_error",
        status: int | None = None,
        retry_after_s: float | None = None,
    ) -> None:
        """Mark the source as failing. ``code`` (``snake_case``) is recorded as evidence;
        ``message`` is shown to operators, IP-redacted and truncated, never chained.
        ``status`` is the HTTP status the tool answered with, so the page can say what it
        means. ``rate_limited`` (the tool asks to wait, ``retry_after_s`` when it says how
        long) does not mark the source as failing: it stays as it is, and goes stale only
        if no read succeeds within its expected interval."""
        ...

    async def load_state(self) -> dict[str, Any]:
        """This source's saved state, ``{}`` when none (ADR 0014 amendment)."""
        ...

    async def save_state(self, state: Mapping[str, Any]) -> None:
        """Replace this source's state: JSON, at most ``MAX_STATE_BYTES``, no IP address
        (state is not a place for personal data). Raises ValueError otherwise. Meant for
        cursors: how far a pull collector has read, so a restart neither skips nor
        repeats."""
        ...

    async def pause(self, seconds: float) -> bool:
        """Wait between iterations of ``run``; True at once when the app is stopping.

        Loop with ``while True: ...; if await ctx.pause(interval): return`` so a stop
        lets the current iteration finish instead of cutting it mid-write. A task
        still running after the grace period is cancelled.
        """
        ...


MAX_STATE_BYTES = 4096


def check_state(state: Mapping[str, Any]) -> dict[str, Any]:
    """A plugin's state as it will be stored, or ValueError."""
    try:
        text = json.dumps(dict(state), sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError("plugin state must be JSON") from exc
    if len(text.encode()) > MAX_STATE_BYTES:
        raise ValueError(f"plugin state is too large (more than {MAX_STATE_BYTES} bytes)")
    if redact_ips(text) != text:
        raise ValueError("plugin state must not hold an address (personal data)")
    loaded: dict[str, Any] = json.loads(text)
    return loaded


FILE_REF_KEY = "x-teufelsberg-file"

# An option that names a file to read (e.g. a key file). Accepted from the YAML only;
# the API refuses it, so an API token can never make a plugin read a file (ADR 0020).
FileRef = Annotated[
    str, Field(min_length=1, max_length=4096, json_schema_extra={FILE_REF_KEY: True})
]


# A file that is data, not a secret: an offline copy of a catalogue for a site without
# internet. Still YAML-only like any FileRef; the wizard and the credentials panel leave it
# out, because it is set in the configuration file, not pasted and stored encrypted.
OFFLINE_KEY = "x-teufelsberg-offline"
OfflineFileRef = Annotated[
    str,
    Field(min_length=1, max_length=4096, json_schema_extra={FILE_REF_KEY: True, OFFLINE_KEY: True}),
]

# An option with a default that the wizard still shows among the needed ones, instead of
# under "Advanced options": ``Field(..., json_schema_extra=MAIN)``.
MAIN_KEY = "x-teufelsberg-main"
MAIN: dict[str, Any] = {MAIN_KEY: True}

# A choice the wizard asks in words, one radio button per value with what it means:
# ``Field(..., json_schema_extra={**MAIN, **choices_in_words({"a": (N_("..."), N_("..."))})})``.
CHOICES_KEY = "x-teufelsberg-choices"


def choices_in_words(choices: dict[str, tuple[str, str]]) -> dict[str, Any]:
    """Each value of a choice with a label (a few words, no full stop) and one sentence
    on what it leads to; both marked with ``N_`` so the page translates them."""
    return {
        CHOICES_KEY: {v: {"label": label, "help": help_} for v, (label, help_) in choices.items()}
    }


class NoOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")


def file_options(model: type[BaseModel]) -> set[str]:
    """Names of the options declared as ``FileRef`` (also inside ``FileRef | None``)."""
    found = set()
    for name, schema in model.model_json_schema().get("properties", {}).items():
        if any(v.get(FILE_REF_KEY) for v in [schema, *schema.get("anyOf", [])]):
            found.add(name)
    return found


def credential_options(model: type[BaseModel]) -> set[str]:
    """The file options that hold a secret: every ``FileRef`` but the offline copies."""
    props = model.model_json_schema().get("properties", {})
    return {
        name
        for name in file_options(model)
        if not any(v.get(OFFLINE_KEY) for v in [props[name], *props[name].get("anyOf", [])])
    }


class SetupStep(BaseModel):
    """One step to connect a tool to Teufelsberg, ready to paste. The token, when
    given, is already embedded: the user never handles it alone."""

    model_config = ConfigDict(frozen=True)
    title: str
    kind: Literal["file_snippet", "command", "note"]
    content: str
    filename: str | None = None


ADDRESS_PLACEHOLDER = "http://<seetact-address>"


def endpoint_url(public_url: str | None, source: str) -> str:
    """The push URL tools use; a visible placeholder when ``server.public_url`` is unset."""
    return f"{(public_url or ADDRESS_PLACEHOLDER).rstrip('/')}/ingest/{source}"


NO_OPTIONS: Mapping[str, Any] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class SyslogMessage:
    """One syslog message as the core's listener read it (ADR 0032).

    Every field is attacker-controlled text. ``format`` says which header was
    recognised: ``rfc5424``, ``rfc3164`` or ``none`` (no header, only a body, as
    some firewalls send). ``timestamp`` is the device's own time, display only.
    """

    message: str
    format: Literal["rfc5424", "rfc3164", "none"] = "none"
    facility: int | None = None
    severity: int | None = None
    timestamp: str | None = None
    hostname: str | None = None
    app_name: str | None = None
    procid: str | None = None
    msgid: str | None = None
    structured_data: str | None = None
    truncated: bool = False


class CollectorPlugin(abc.ABC):
    """Base class for collectors. Instances must be stateless across sources."""

    name: ClassVar[str]
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull", "syslog"]] = "push"
    extra_categories: ClassVar[frozenset[str]] = frozenset()
    default_store_raw: ClassVar[bool] = True
    # Typed options (``extra="forbid"``): validated at startup and by the API; the JSON
    # schema drives UI forms. Declare file references with ``FileRef``.
    options_model: ClassVar[type[BaseModel]] = NoOptions
    # What kind of source this is for the alert level (ADR 0022): deception, ids,
    # endpoint, identity, firewall, edge-detection, vulnerability-feed, ioc-feed,
    # exposure, metrics or generic. The engine weighs classes, never products.
    source_class: ClassVar[str] = "generic"
    # The target is a host name the requester chose (an HTTP Host header, a TLS SNI):
    # the core keeps it as the target only when the site recognises it (ADR 0022).
    targets_from_requests: ClassVar[bool] = False
    # The normalized attributes (engine MODEL_ATTRIBUTES) this plugin can set, so the
    # rules page can tell which correlation rules no source can feed. ``None``: any of
    # them, because the sender decides (generic syslog, webhook).
    # ``user`` is derived by the core from usernames a plugin hands over (``personal``,
    # ``identity``): declare it when the plugin does.
    normalized_attributes: ClassVar[frozenset[str] | None] = frozenset()
    # The ATT&CK tactics (``ATTACK_TACTICS``) this plugin can name in
    # ``attributes.attack_tactic``. The live display tells a tactic nobody watches from
    # a quiet one; leave it empty when the sender decides (generic syslog, webhook).
    reported_tactics: ClassVar[frozenset[str]] = frozenset()
    # The product a device plugin's senders run, as the vulnerability catalogues name it
    # (vendor, product; ADR 0061): fixed per plugin, never read from log text. None for
    # plugins that are not one device family (syslog, webhook, Suricata on any host).
    device_product: ClassVar[tuple[str, str] | None] = None
    # Shown when a person picks a tool to connect: plain names, no markup.
    title: ClassVar[str] = ""
    # the product's name where space is short (the live display's feed): at most 16
    # characters; empty when the title is already that short
    short_title: ClassVar[str] = ""
    summary: ClassVar[str] = ""
    # one short line (at most 60 characters, no full stop) for the list of tools; the
    # summary is shown behind its (i)
    tagline: ClassVar[str] = ""

    @abc.abstractmethod
    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        """Maximum silence before the source counts as stale, unless configured."""

    def liveness_signal(self, options: Mapping[str, Any]) -> bool:
        """Whether seetact checks the tool on its own with these options (ADR 0050): a
        sign of life that does not depend on events, such as CrowdSec's LAPI."""
        return False

    def parse_push(self, body: bytes, options: Mapping[str, Any] = NO_OPTIONS) -> list[EventIn]:
        """Push collectors: parse one authenticated request body, with the source's
        validated options (e.g. a mapping). Raise PayloadError if invalid."""
        raise PayloadError(f"{self.name} does not accept pushed data")

    def parse_syslog(
        self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS
    ) -> Sequence[Parsed]:
        """Syslog collectors (ADR 0032): turn one message into security events.

        Return an empty list for a message that is not a security event (traffic,
        routine system messages): the core counts it as *filtered*. Raise
        PayloadError for a message that should have been one but cannot be read.
        A message that names a device (a DHCP lease) may return an
        :class:`ObservationIn`: it updates the inventory only and still counts as
        filtered (ADR 0035).
        """
        raise PayloadError(f"{self.name} does not read syslog")

    def unread(self, message: SyslogMessage, options: Mapping[str, Any] = NO_OPTIONS) -> bool:
        """Whether a message ``parse_syslog`` returned nothing for is one the plugin does
        not understand, rather than one it knows and leaves out. The core counts it as
        *not recognised*, by program name only.

        For plugins that read free text, where a new release can change the wording of a
        sign-in message. A format with fields says what a message is: there, what is left
        out was left out on purpose, which is the default."""
        return False

    def setup(self, url: str, token: str, options: Mapping[str, Any]) -> list[SetupStep]:
        """Ready-to-paste steps that connect the tool (push plugins). Override per tool;
        the default shows a generic authenticated request."""
        return [
            SetupStep(
                title="Send events to seetact",
                kind="command",
                content=(
                    f"curl -X POST {url} \\\n"
                    f'  -H "Authorization: Bearer {token}" \\\n'
                    '  -H "Content-Type: application/json" \\\n'
                    "  --data @events.json"
                ),
            )
        ]

    async def run(self, ctx: PluginContext) -> None:  # noqa: B027 - optional hook
        """Optional background task (polling, liveness probes). Return, or loop and wait with
        ``ctx.pause`` between iterations, returning when it says the app is stopping."""
