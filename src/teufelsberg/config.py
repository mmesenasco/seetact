# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Settings: defaults < YAML file < environment < secret files.

Environment variables use the prefix ``SEETACT_`` and ``__`` for nesting,
e.g. ``SEETACT_AUTH__SESSION_IDLE_MINUTES=20``. Any variable ending in
``_FILE`` reads the value from that file (Docker/Kubernetes secrets), e.g.
``SEETACT_SECRETS__VAULT_KEY_FILE=/run/secrets/vault_key``.

The codename prefix ``TEUFELSBERG_`` is still read through 0.x (ADR 0042): both can
be mixed, a setting given different values under the two stops the start, and the old
names in use are reported. From 1.0 an old name stops the start.

The first admin's password is accepted **only** from a file
(``SEETACT_ADMIN_PASSWORD_FILE``) or the interactive CLI, never from a
plain environment variable, which would leak through ``docker inspect``.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

import yaml
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    PrivateAttr,
    SecretStr,
    ValidationError,
    field_validator,
    model_validator,
)

from teufelsberg import __version__, yamlload
from teufelsberg.ai.presets import normalize_locations
from teufelsberg.ai.spec import NAME as AI_NAME
from teufelsberg.ai.spec import AiError, ConnectionSpec, resolve
from teufelsberg.hosts import DEFAULT_HOSTS, normalize_domains, normalize_public_addresses
from teufelsberg.plugins.api import clean_hostname, clean_mac

PREFIX = "SEETACT_"
LEGACY_PREFIX = "TEUFELSBERG_"  # the codename, read until 1.0 (ADR 0042)
DEFAULT_DATA_DIR = Path("/var/lib/teufelsberg")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ConfigError(Exception):
    """Invalid or unsafe configuration."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class DatabaseSettings(_Model):
    url: str | None = None  # default derived from data_dir (SQLite)
    auto_migrate: bool = True


_HOSTNAME = r"^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$"


class TlsSettings(_Model):
    """HTTPS served by seetact itself (ADR 0046), for an installation without a proxy.

    ``off``: plain HTTP, for a reverse proxy that does HTTPS. ``self-signed``: a
    certificate made at first start in the data directory. ``files``: your own
    certificate and key, read at start. HSTS only with ``files``, on request: with a
    self-signed certificate it would lock browsers out.
    """

    mode: Literal["off", "self-signed", "files"] = "off"
    cert_file: Path | None = None
    key_file: Path | None = None
    # names and addresses the self-signed certificate covers, besides localhost,
    # 127.0.0.1 and the host of server.public_url
    hostnames: list[str] = Field(default_factory=list, max_length=20)
    hsts: bool = False

    @field_validator("hostnames", mode="before")
    @classmethod
    def _comma_list(cls, value: object) -> object:
        """From the environment (SEETACT_SERVER__TLS__HOSTNAMES, the Swarm stack's
        TB_TLS_HOSTNAMES) the list arrives as one comma-separated string."""
        if isinstance(value, str):
            return [part for part in (p.strip() for p in value.split(",")) if part]
        return value

    @field_validator("hostnames")
    @classmethod
    def _names(cls, value: list[str]) -> list[str]:
        out = []
        for name in value:
            name = name.strip().lower()
            try:
                ipaddress.ip_address(name)
            except ValueError:
                if not re.match(_HOSTNAME, name) or len(name) > 253:
                    raise ValueError(f"not a host name or an address: {name!r}") from None
            out.append(name)
        return out

    @model_validator(mode="after")
    def _check(self) -> TlsSettings:
        if self.mode == "files":
            if self.cert_file is None or self.key_file is None:
                raise ValueError("server.tls.mode files needs cert_file and key_file")
        elif self.cert_file is not None or self.key_file is not None:
            raise ValueError("cert_file and key_file apply to server.tls.mode files only")
        if self.hsts and self.mode != "files":
            raise ValueError(
                "hsts needs server.tls.mode files: with a self-signed certificate it would "
                "stop browsers from accepting the certificate"
            )
        return self


class ServerSettings(_Model):
    host: str = "0.0.0.0"  # noqa: S104 - container default; bind is set by the operator
    port: int = Field(default=8080, ge=1, le=65535)
    forwarded_allow_ips: str = "127.0.0.1"
    # How tools reach Teufelsberg (e.g. http://192.0.2.50:8099): used in the setup
    # snippets of `source connect`. Teufelsberg cannot guess it behind a proxy.
    public_url: str | None = Field(default=None, pattern=r"^https?://[^\s/]+(/[^\s]*)?$")
    tls: TlsSettings = TlsSettings()


class GroupRole(_Model):
    """A provider group that gives a role, on every site or on one (ADR 0062, 0063)."""

    group: str = Field(min_length=1, max_length=200)
    role: Literal["viewer", "analyst", "admin"]
    site: str | None = Field(default=None, max_length=100)


class OidcSettings(_Model):
    """Single sign-on with one OpenID Connect provider (ADR 0063). The client secret comes
    from ``SEETACT_AUTH__OIDC__CLIENT_SECRET_FILE`` or the environment, never the YAML."""

    issuer: str = Field(pattern=r"^https://[^\s]+$", max_length=500)
    client_id: str = Field(min_length=1, max_length=300)
    client_secret: SecretStr | None = None
    label: str = Field(default="single sign-on", min_length=1, max_length=60)
    scopes: str = Field(default="openid email profile", max_length=300)
    groups_claim: str = Field(default="groups", min_length=1, max_length=100)
    # create a person at their first sign-in when one of their groups gives a role
    create_people: bool = False
    group_roles: list[GroupRole] = Field(default_factory=list, max_length=200)

    @field_validator("scopes")
    @classmethod
    def _openid(cls, value: str) -> str:
        if "openid" not in value.split():
            raise ValueError("the scopes must include openid")
        return " ".join(value.split())


class AuthSettings(_Model):
    cookie_secure: bool = True
    session_idle_minutes: int = Field(default=30, ge=1)
    session_absolute_hours: int = Field(default=12, ge=1)
    login_window_minutes: int = Field(default=15, ge=1)
    login_max_failures_per_account: int = Field(default=5, ge=1)
    login_max_failures_per_ip: int = Field(default=20, ge=1)
    # who must sign in with a second factor (ADR 0063): nobody, people with an
    # administrator role on any site, or everyone
    second_factor_required: Literal["nobody", "admins", "everyone"] = "nobody"
    # who must sign in with a security key (ADR 0066): for them an app code is not
    # enough; a recovery code still opens the account when the key is lost
    security_key_required: Literal["nobody", "admins", "everyone"] = "nobody"
    # single sign-on set in the configuration file; Settings, Access sets it otherwise
    oidc: OidcSettings | None = None
    # sign-in with a password (ADR 0063, point 4): on by default. Set here, Settings,
    # Access shows it read-only; off lets only emergency (break-glass) accounts use one
    local_sign_in: bool = True


class SecretsSettings(_Model):
    vault_key: SecretStr | None = None  # hex, 32 bytes; generated in data_dir if absent
    # the key split in three (ADR 0069): share A here, a second share at start
    vault_share: SecretStr | None = None
    vault_recovery_share: SecretStr | None = None  # share C (or B), for one start

    @model_validator(mode="after")
    def _one_way(self) -> SecretsSettings:
        if self.vault_key is not None and self.vault_share is not None:
            raise ValueError(
                "secrets: set the vault key or its share, not both (after `seetact vault "
                "split`, remove SEETACT_SECRETS__VAULT_KEY_FILE)"
            )
        if self.vault_recovery_share is not None and self.vault_share is None:
            raise ValueError(
                "secrets.vault_recovery_share needs secrets.vault_share "
                "(SEETACT_SECRETS__VAULT_SHARE_FILE)"
            )
        return self


def normalise_name(value: str) -> str:
    """Inventory names are matched case-insensitively with collapsed spaces."""
    return " ".join(value.split()).lower()


InventoryName = Annotated[str, Field(min_length=1, max_length=200)]


class ProductName(_Model):
    vendor: InventoryName
    product: InventoryName

    @field_validator("vendor", "product")
    @classmethod
    def _normalise(cls, value: str) -> str:
        cleaned = normalise_name(value)
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned


MAX_BINDINGS = 64
MAX_IDENTIFIERS = 8


class InventoryItemSettings(ProductName):
    """A declared product, for KEV matching. ``aliases`` are other names the
    KEV catalogue may use for it; ``addresses`` and ``hostnames`` bind it to the
    assets it runs on (ADR 0035)."""

    version: str | None = Field(default=None, min_length=1, max_length=100)
    aliases: list[ProductName] = Field(default_factory=list, max_length=16)
    exposed: bool = False  # reachable from the internet: KEV matches weigh as exposed
    addresses: list[IPAddress] = Field(default_factory=list, max_length=MAX_BINDINGS)
    hostnames: list[str] = Field(default_factory=list, max_length=MAX_BINDINGS)
    # CPEs of the product, without version (ADR 0051): KEV matches through NVD
    cpes: list[str] = Field(default_factory=list, max_length=MAX_IDENTIFIERS)
    # PURLs of the product, without version (ADR 0051): CSAF advisories that give them
    purls: list[str] = Field(default_factory=list, max_length=MAX_IDENTIFIERS)

    @field_validator("purls")
    @classmethod
    def _purls(cls, value: list[str]) -> list[str]:
        from teufelsberg.purl import PurlError, product_purl

        out = set()
        for text in value:
            try:
                out.add(product_purl(text))
            except PurlError as exc:
                raise ValueError(f"{text[:80]!r}: {exc}") from None
        return sorted(out)

    @field_validator("cpes")
    @classmethod
    def _cpes(cls, value: list[str]) -> list[str]:
        from teufelsberg.cpe import CpeError, product_cpe

        out = set()
        for text in value:
            try:
                out.add(product_cpe(text).formatted())
            except CpeError as exc:
                raise ValueError(f"{text[:80]!r}: {exc}") from None
        return sorted(out)

    @field_validator("hostnames")
    @classmethod
    def _hostnames(cls, value: list[str]) -> list[str]:
        cleaned = []
        for name in value:
            host = clean_hostname(name)
            if host is None:
                raise ValueError(f"{name!r} is not a host name")
            cleaned.append(host)
        return sorted(set(cleaned))

    @field_validator("addresses")
    @classmethod
    def _addresses(cls, value: list[IPAddress]) -> list[IPAddress]:
        return sorted(set(value), key=lambda ip: (ip.version, int(ip)))

    def bindings(self) -> tuple[list[str], list[str]]:
        return [ip.compressed for ip in self.addresses], list(self.hostnames)


class SiteLocation(_Model):
    lat: float = Field(ge=-90, le=90)
    lon: float = Field(ge=-180, le=180)


# --- devices a person declares (ADR 0053) -------------------------------------------

DeviceCriticality = Literal["low", "normal", "high", "critical"]


def _name(value: Any) -> Any:
    if isinstance(value, str):
        value = " ".join(value.split())
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("name: no control characters")
    return value


def _ip(value: Any) -> str | None:
    if value is None or value == "":
        return None
    try:
        return ipaddress.ip_address(str(value).strip()).compressed
    except ValueError:
        raise ValueError("ip: not an IPv4 or IPv6 address") from None


def _mac(value: Any) -> str | None:
    if value is None or value == "":
        return None
    cleaned = clean_mac(value)
    if cleaned is None:
        raise ValueError("mac: not a unicast MAC address such as 00:11:22:33:44:55")
    return cleaned


def _hostname(value: Any) -> str | None:
    if value is None or value == "":
        return None
    cleaned = clean_hostname(value)
    if cleaned is None:
        raise ValueError("hostname: letters, digits, hyphens and dots only")
    return cleaned


MAX_OTHER_NAMES = 50


def _names(value: Any, field: str, *, addresses: bool) -> list[str]:
    """Host names (and addresses) as written for a device: one form each, none twice."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{field}: a list")
    out: list[str] = []
    for item in value:
        text = str(item).strip()
        try:
            address = ipaddress.ip_address(text).compressed
        except ValueError:
            cleaned = clean_hostname(text)
            if cleaned is None or cleaned in DEFAULT_HOSTS or cleaned == "localhost":
                raise ValueError(f"{field}: {text[:80]!r} is not a host name") from None
        else:
            if not addresses:
                raise ValueError(f"{field}: {text[:80]!r} is an address, not a site's name")
            cleaned = address
        if cleaned not in out:
            out.append(cleaned)
    if len(out) > MAX_OTHER_NAMES:
        raise ValueError(f"{field}: at most {MAX_OTHER_NAMES}")
    return out


def _other_names(value: Any) -> list[str]:
    return _names(value, "other_names", addresses=True)


def _serves(value: Any) -> list[str]:
    return _names(value, "serves", addresses=False)


class DeviceIn(BaseModel):
    """What a person declares about a device. Validated like observations (ADR 0035)."""

    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)
    ip: str | None = None
    hostname: str | None = None
    mac: str | None = None
    criticality: DeviceCriticality | None = None
    exposed: bool = False
    # the other host names and addresses it answers to: for a reverse proxy, the sites it
    # publishes; and the sites it serves from behind one
    other_names: list[str] = Field(default_factory=list)
    serves: list[str] = Field(default_factory=list)

    _clean_other_names = field_validator("other_names", mode="before")(_other_names)
    _clean_serves = field_validator("serves", mode="before")(_serves)
    _clean_name = field_validator("name", mode="before")(_name)
    _clean_ip = field_validator("ip", mode="before")(_ip)
    _clean_mac = field_validator("mac", mode="before")(_mac)
    _clean_hostname = field_validator("hostname", mode="before")(_hostname)

    @model_validator(mode="after")
    def _identified(self) -> DeviceIn:
        if self.ip is None and self.hostname is None and self.mac is None:
            raise ValueError("give an address, a host name or a MAC")
        return self


class DevicePatch(BaseModel):
    """A change: only the fields sent change; ``null`` clears an address, host name or MAC."""

    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=64)
    ip: str | None = None
    hostname: str | None = None
    mac: str | None = None
    exposed: bool | None = None
    other_names: list[str] | None = None
    serves: list[str] | None = None

    _clean_other_names = field_validator("other_names", mode="before")(_other_names)
    _clean_serves = field_validator("serves", mode="before")(_serves)
    _clean_name = field_validator("name", mode="before")(_name)
    _clean_ip = field_validator("ip", mode="before")(_ip)
    _clean_mac = field_validator("mac", mode="before")(_mac)
    _clean_hostname = field_validator("hostname", mode="before")(_hostname)


class SiteSettings(_Model):
    name: str = Field(min_length=1, max_length=100)
    # Where the site is on the live display's map (ADR 0041): a point, or else the
    # centre of its country (ISO 3166-1 alpha-2).
    location: SiteLocation | None = None
    country: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    internal_networks: list[IPNetwork] = Field(default_factory=list)
    protected_ranges: list[IPNetwork] = Field(default_factory=list)
    # Industrial networks (ADR 0027): their assets are in the OT zone, critical by default.
    ot_networks: list[IPNetwork] = Field(default_factory=list)
    # The site's own domains (ADR 0022, "Entities"): a host name a requester chose is a
    # target only under one of these or when the inventory knows it.
    domains: list[str] = Field(default_factory=list, max_length=50)
    # The site's own public addresses (ADR 0057): checked against the indicator lists,
    # and an event from one of them is the site's own, not an attack.
    public_addresses: list[str] = Field(default_factory=list, max_length=64)
    # Where AI inference may run for this site (ADR 0047, amended 2026-12-13): local,
    # europe, us, global; empty, the default, sets no limit.
    ai_allowed_locations: list[str] = Field(default_factory=list, max_length=4)
    inventory: list[InventoryItemSettings] = Field(default_factory=list, max_length=1000)
    # Devices declared in this file (ADR 0053): kept until they leave it, read-only in the UI.
    devices: list[DeviceIn] = Field(default_factory=list, max_length=1000)

    @field_validator("domains")
    @classmethod
    def _domains(cls, value: list[str]) -> list[str]:
        if any(not v.strip() for v in value):
            raise ValueError("an empty domain name")
        return normalize_domains(value)

    @field_validator("public_addresses")
    @classmethod
    def _public(cls, value: list[str]) -> list[str]:
        return normalize_public_addresses(value)

    @field_validator("ai_allowed_locations")
    @classmethod
    def _locations(cls, value: list[str]) -> list[str]:
        return normalize_locations(value)

    @field_validator("inventory")
    @classmethod
    def _unique(cls, value: list[InventoryItemSettings]) -> list[InventoryItemSettings]:
        seen: set[tuple[str, str]] = set()
        for item in value:
            key = (item.vendor, item.product)
            if key in seen:
                raise ValueError(f"{item.vendor} {item.product} is declared twice")
            seen.add(key)
        return value

    @model_validator(mode="after")
    def _devices(self) -> SiteSettings:
        names: set[str] = set()
        held: dict[str, str] = {}
        for d in self.devices:
            if d.name.casefold() in names:
                raise ValueError(f"device {d.name!r} is declared twice")
            names.add(d.name.casefold())
            if d.ip is not None:
                address = ipaddress.ip_address(d.ip)
                if not any(address in n for n in self.internal_networks):
                    raise ValueError(
                        f"device {d.name!r}: {d.ip} must be inside the internal networks"
                    )
            for value in (d.ip, d.mac):
                if value is not None:
                    if value in held:
                        raise ValueError(f"devices {held[value]!r} and {d.name!r} share {value}")
                    held[value] = d.name
        return self


_DURATION = re.compile(r"^(\d+)\s*([smhd]?)$")
_UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(value: int | str) -> int:
    """Seconds from an int or a string like "90s", "15m", "24h", "2d"."""
    if isinstance(value, int):
        return value
    match = _DURATION.match(value.strip().lower())
    if not match:
        raise ValueError(f"invalid duration {value!r} (use e.g. 300, 15m, 24h)")
    return int(match.group(1)) * _UNITS[match.group(2)]


class ScoringSettings(_Model):
    """How the alert-level engine weighs this source (ADR 0022). Unset: the defaults
    of the plugin's source class."""

    source_class: str | None = Field(default=None, pattern=r"^[a-z][a-z0-9-]{0,39}$")
    dimension: Literal["risk", "evidence"] | None = None
    reliability: Literal["A", "B", "C", "D", "E", "F"] | None = None
    critical: bool | None = None


_SHA256 = re.compile(r"^[0-9a-f]{64}$")


# Networks a sender can be on without crossing the internet: RFC 1918, CGNAT,
# loopback, link-local, IPv6 ULA. Everything else, documentation ranges included,
# counts as the internet, where only TLS with a client certificate is accepted.
_LOCAL_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "fc00::/7",
        "fe80::/10",
        "::1/128",
    )
)


def _local(net: IPNetwork) -> bool:
    return any(net.version == n.version and net.subnet_of(n) for n in _LOCAL_NETS)  # type: ignore[arg-type]


def public_senders(addresses: list[IPNetwork]) -> list[str]:
    """The sender networks outside the private ranges: they need TLS (ADR 0032)."""
    return [str(n) for n in addresses if not _local(n)]


PRIVATE_SENDER_RANGES = (
    "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7, link-local and loopback"
)
NOT_PRIVATE = (
    "{networks}: not a private network. A device identified by its address must be in "
    + PRIVATE_SENDER_RANGES
    + "; any other address, the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and "
    "203.0.113.0/24 included, must send over TLS with a client certificate (cert_sha256)"
)


def sender_conflicts(
    name: str, senders: SyslogSenders, others: dict[str, SyslogSenders]
) -> str | None:
    """Why ``senders`` cannot belong to source ``name``: another source already claims
    one of its addresses or certificates (a sender belongs to one source, ADR 0032)."""
    for other, theirs in sorted(others.items()):
        if other == name:
            continue
        for net in senders.addresses:
            for owned in theirs.addresses:
                if owned.version == net.version and owned.overlaps(net):
                    return f"{net} is already a sender of source {other}"
        for fp in senders.cert_sha256:
            if fp in theirs.cert_sha256:
                return f"this certificate is already a sender of source {other}"
    return None


class SyslogSenders(_Model):
    """Who may send to a syslog source (ADR 0032). At least one entry; no default."""

    addresses: list[IPNetwork] = Field(default_factory=list, max_length=100)
    cert_sha256: list[str] = Field(default_factory=list, max_length=20)  # mTLS fingerprints

    @field_validator("cert_sha256", mode="before")
    @classmethod
    def _fingerprints(cls, value: Any) -> Any:
        if not isinstance(value, list):
            return value
        out = []
        for v in value:
            fp = str(v).replace(":", "").strip().lower()
            if not _SHA256.match(fp):
                raise ValueError(
                    "a certificate fingerprint is the SHA-256 of the certificate (64 hex)"
                )
            out.append(fp)
        return out

    @model_validator(mode="after")
    def _check(self) -> SyslogSenders:
        if not self.addresses and not self.cert_sha256:
            raise ValueError(
                "name the devices allowed to send: their addresses (addresses), the "
                "fingerprints of their TLS client certificates (cert_sha256), or both"
            )
        public = public_senders(self.addresses)
        if public and not self.cert_sha256:
            raise ValueError(NOT_PRIVATE.format(networks=", ".join(public)))
        return self


class SyslogListenerSettings(_Model):
    """The core syslog listener (ADR 0032). Off unless a syslog source exists."""

    host: str = Field(default="0.0.0.0", max_length=100)  # noqa: S104 - a server listens
    tcp_port: int | None = Field(default=5514, ge=0, le=65535)  # 0: any free port (tests)
    udp_port: int | None = Field(default=None, ge=0, le=65535)  # spoofable: opt in
    tls_port: int | None = Field(default=None, ge=0, le=65535)
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None
    tls_client_ca_file: Path | None = None  # CA that signed the senders' certificates
    max_message_bytes: int = Field(default=64 * 1024, ge=1024, le=1024 * 1024)
    max_connections: int = Field(default=256, ge=1, le=10000)
    idle_timeout_s: int = Field(default=300, ge=10, le=86400)
    max_messages_per_min: int = Field(default=6000, ge=1)  # per sender; beyond: dropped, counted

    @model_validator(mode="after")
    def _check(self) -> SyslogListenerSettings:
        tls = (self.tls_cert_file, self.tls_key_file, self.tls_client_ca_file)
        if self.tls_port is not None and None in tls:
            raise ValueError("tls_port needs tls_cert_file, tls_key_file and tls_client_ca_file")
        tcp_like = [p for p in (self.tcp_port, self.tls_port) if p]
        if len(set(tcp_like)) != len(tcp_like):
            raise ValueError("tcp_port and tls_port must differ")
        return self


HEARTBEAT_MIN_S = 60
HEARTBEAT_MAX_S = 86400
HEARTBEAT_MISSED = 3  # missed heartbeats before a source is stale (ADR 0050)


class SourceSettings(_Model):
    """A configured connector instance (ADR 0006). Secrets are referenced by file, never inline."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    plugin: str = Field(min_length=1, max_length=100)
    site: str = "default"
    secret_file: Path | None = None  # shared secret for push ingestion
    enabled: bool = True  # false: paused ("disabled"), definition and tokens kept (ADR 0020)
    scoring: ScoringSettings = ScoringSettings()
    allowed_ips: list[IPNetwork] = Field(default_factory=list)
    expected_freshness_s: int | None = None  # None: plugin default
    # push sources: a heartbeat is expected this often; three missed make it stale (ADR 0050)
    heartbeat_interval_s: int | None = None
    # false: a person chose not to be warned that only events show this source is alive
    liveness_warning: bool = True
    store_raw: bool | None = None  # None: plugin default
    dedup_window_s: int = Field(default=300, ge=0, le=86400)
    soft_limit_per_min: int = Field(default=600, ge=1)  # events; above it events are aggregated
    hard_limit_per_min: int = Field(default=120, ge=1)  # requests; above it requests are refused
    max_body_bytes: int = Field(default=1024 * 1024, ge=1024, le=16 * 1024 * 1024)
    senders: SyslogSenders | None = None  # syslog sources only (ADR 0032)
    options: dict[str, Any] = Field(default_factory=dict)

    @field_validator("expected_freshness_s", "heartbeat_interval_s", mode="before")
    @classmethod
    def _duration(cls, value: Any) -> Any:
        return None if value is None else parse_duration(value)

    @field_validator("heartbeat_interval_s")
    @classmethod
    def _heartbeat_bounds(cls, value: int | None) -> int | None:
        if value is not None and not HEARTBEAT_MIN_S <= value <= HEARTBEAT_MAX_S:
            raise ValueError("heartbeat_interval_s: between 1 minute and 1 day")
        return value


class ActuatorSettings(_Model):
    """An actuator (ADR 0006, 0072): a plugin that carries out approved actions on one
    site. Off until enabled; its write credential is a file option, never inline."""

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    plugin: str = Field(min_length=1, max_length=100)
    site: str = "default"
    enabled: bool = False
    dry_run: bool = False  # record what would run, touch nothing
    options: dict[str, Any] = Field(default_factory=dict)


class ResponseSettings(_Model):
    """Actuators and the caps on what they run (ADR 0072, point 5)."""

    actuators: list[ActuatorSettings] = Field(default_factory=list, max_length=50)
    max_per_site_hour: int = Field(default=20, ge=1, le=1000)
    max_per_action_hour: int = Field(default=10, ge=1, le=1000)


class RetentionSettings(_Model):
    events_days: int = Field(default=30, ge=1)
    raw_days: int = Field(default=3, ge=0)
    signals_days: int = Field(default=7, ge=0)
    pseudonymize_after_days: int = Field(default=90, ge=1)
    evidence_days: int = Field(default=730, ge=1)
    system_log_days: int = Field(default=30, ge=1, le=365)  # seetact's own log (ADR 0067)

    @model_validator(mode="after")
    def _check(self) -> RetentionSettings:
        if self.pseudonymize_after_days > self.evidence_days:
            raise ValueError("pseudonymize_after_days must not exceed evidence_days")
        return self


class InventorySettings(_Model):
    # A copy of the IEEE MA-L registry (oui.csv or oui.txt) the operator downloaded:
    # MAC vendor names are shown only from it, nothing is shipped (ADR 0035).
    oui_file: Path | None = None


class LoggingSettings(_Model):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"


MIN_PASSWORD_LENGTH = 12  # shared with auth.passwords


class BootstrapSettings(_Model):
    admin_login: str | None = Field(default=None, min_length=1, max_length=100)
    admin_password: SecretStr | None = None

    @model_validator(mode="after")
    def _check(self) -> BootstrapSettings:
        # Checked here, so a bad value stops startup before any database work.
        if (self.admin_login is None) != (self.admin_password is None):
            raise ValueError(
                "SEETACT_ADMIN_LOGIN and SEETACT_ADMIN_PASSWORD_FILE must be set together"
            )
        if (
            self.admin_password
            and len(self.admin_password.get_secret_value()) < MIN_PASSWORD_LENGTH
        ):
            raise ValueError(
                f"the password in SEETACT_ADMIN_PASSWORD_FILE must be at least "
                f"{MIN_PASSWORD_LENGTH} characters"
            )
        return self


class GuidesSettings(_Model):
    """Response guides (ADR 0043): a directory whose ``*.yaml`` guides add to the shipped
    library or replace a shipped guide with the same id."""

    directory: Path | None = None


class EngineSettings(_Model):
    """The alert-level engine (ADR 0022). ``rules_file`` replaces the shipped
    defaults (``engine/default.yaml``) as a whole."""

    enabled: bool = True
    rules_file: Path | None = None
    correlation_rules: Path | None = None  # a directory of rules replacing the shipped library
    # The worst case of one site's correlator must fit (ADR 0019): checked at startup.
    correlation_memory_budget_mib: int = Field(default=1024, ge=16, le=65536)
    tick_s: int = Field(default=60, ge=5, le=600)
    lookback_s: int = Field(default=120, ge=10, le=3600)  # late commits still reach the engine
    snapshot_every_s: int = Field(default=900, ge=60, le=86400)


_EMAIL = re.compile(r"^[^@\s<>\"',;]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$")


def _email(value: str) -> str:
    if not _EMAIL.match(value):
        raise ValueError(f"{value!r} is not an email address")
    return value


ChangeKind = Literal["level", "confidence", "exception"]
CHANGE_KINDS: tuple[ChangeKind, ...] = ("level", "confidence", "exception")


class SmtpSettings(_Model):
    """An SMTP relay for email notifications (ADR 0028). The password comes from a file."""

    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.:\[\]-]+$")
    port: int = Field(default=587, ge=1, le=65535)
    security: Literal["starttls", "tls", "none"] = "starttls"
    username: str | None = Field(default=None, max_length=200)
    password_file: Path | None = None
    sender: str
    timeout_s: int = Field(default=20, ge=1, le=120)

    @field_validator("sender")
    @classmethod
    def _sender(cls, value: str) -> str:
        return _email(value)

    @model_validator(mode="after")
    def _check(self) -> SmtpSettings:
        if (self.username is None) != (self.password_file is None):
            raise ValueError("username and password_file must be set together")
        return self


class SyslogSettings(_Model):
    """A syslog receiver, usually a SIEM (ADR 0013): RFC 5424 over UDP, TCP or TLS.

    TCP and TLS frames use octet counting (RFC 6587). UDP has no delivery
    confirmation: a lost datagram is not retried, so prefer TCP or TLS.
    """

    host: str = Field(min_length=1, max_length=253, pattern=r"^[A-Za-z0-9.:\[\]-]+$")
    port: int | None = Field(default=None, ge=1, le=65535)  # 514, or 6514 for TLS
    transport: Literal["udp", "tcp", "tls"] = "tcp"
    format: Literal["cef", "json"] = "cef"
    facility: int = Field(default=13, ge=0, le=23)  # 13: log audit (RFC 5424)
    hostname: str | None = Field(default=None, max_length=255, pattern=r"^[!-~]+$")
    ca_file: Path | None = None  # TLS: a private CA; the system store otherwise

    @property
    def effective_port(self) -> int:
        return self.port or (6514 if self.transport == "tls" else 514)

    @model_validator(mode="after")
    def _check(self) -> SyslogSettings:
        if self.ca_file is not None and self.transport != "tls":
            raise ValueError("ca_file applies to the tls transport only")
        return self


class NotificationSettings(_Model):
    """A notification channel (ADR 0028): where level and confidence changes are sent.

    Credentials (the HMAC key, the SMTP password, and the Teams and Slack URLs,
    which are bearer secrets) are read from files.
    """

    name: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,62}$")
    kind: Literal["webhook", "teams", "slack", "email", "syslog"]
    sites: list[str] = Field(default_factory=list)  # empty: every site
    changes: list[ChangeKind] = Field(default_factory=lambda: list(CHANGE_KINDS), min_length=1)
    min_level: int = Field(default=1, ge=1, le=5)  # level changes touching this level or above
    include_personal_data: bool = False  # addresses and usernames (ADR 0012, 0028)
    digest: bool = False  # the weekly digest (ADR 0044); never on syslog
    url: str | None = Field(default=None, max_length=2000)  # webhook only
    url_file: Path | None = None
    secret_file: Path | None = None  # webhook: the HMAC key
    allow_http: bool = False  # webhook: plain HTTP to an internal receiver
    to: list[str] = Field(default_factory=list, max_length=20)  # email
    smtp: SmtpSettings | None = None  # email
    syslog: SyslogSettings | None = None  # syslog
    timeout_s: int = Field(default=10, ge=1, le=60)

    @field_validator("to")
    @classmethod
    def _recipients(cls, value: list[str]) -> list[str]:
        return [_email(v) for v in value]

    @model_validator(mode="after")
    def _check(self) -> NotificationSettings:
        if self.kind == "syslog":
            if self.digest:
                raise ValueError(
                    "a syslog channel takes no digest: a SIEM gets events, not summaries"
                )
            if self.syslog is None:
                raise ValueError("a syslog channel needs syslog (host, transport, format)")
            if self.url or self.url_file or self.secret_file or self.smtp or self.to:
                raise ValueError("a syslog channel takes no url, url_file, secret_file, smtp or to")
            return self
        if self.syslog is not None:
            raise ValueError(f"a {self.kind} channel takes no syslog")
        if self.kind == "email":
            if self.smtp is None or not self.to:
                raise ValueError("an email channel needs smtp and at least one address in to")
            if self.url or self.url_file or self.secret_file:
                raise ValueError("an email channel takes no url, url_file or secret_file")
            return self
        if self.smtp is not None or self.to:
            raise ValueError(f"a {self.kind} channel takes no smtp or to")
        if self.kind == "webhook":
            if (self.url is None) == (self.url_file is None):
                raise ValueError("a webhook channel needs exactly one of url and url_file")
            if self.secret_file is None:
                raise ValueError("a webhook channel needs secret_file (the HMAC key)")
        else:
            if self.url is not None:
                raise ValueError(
                    f"a {self.kind} URL is a credential: put it in a file and use url_file"
                )
            if self.url_file is None:
                raise ValueError(f"a {self.kind} channel needs url_file")
            if self.secret_file is not None or self.allow_http:
                raise ValueError(f"a {self.kind} channel takes no secret_file or allow_http")
        if self.url is not None:
            check_channel_url(self.url, allow_http=self.allow_http)
        return self


WEEKDAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")


class AiConnectionSettings(ConnectionSpec):
    """An AI connection in the configuration file (ADR 0047): read-only in the UI. The
    key comes from a file only, never from the YAML itself."""

    name: str
    key_file: Path | None = None

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        if not AI_NAME.match(value):
            raise ValueError("lower-case letters, digits, - and _, at most 63")
        return value

    @model_validator(mode="after")
    def _complete(self) -> AiConnectionSettings:
        try:
            resolve(ConnectionSpec.model_validate(self.model_dump(exclude={"name", "key_file"})))
        except AiError as exc:
            raise ValueError(str(exc)) from None
        return self


class AiSettings(_Model):
    connections: list[AiConnectionSettings] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def _unique(self) -> AiSettings:
        names = [c.name for c in self.connections]
        if len(names) != len(set(names)):
            raise ValueError("ai.connections: each name once")
        return self


class DigestSettings(_Model):
    """When the weekly digest goes out (ADR 0044): a weekday and an hour of each site's
    own time zone (UTC when the site profile sets none). Channels opt in with ``digest``."""

    weekday: Literal[
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"
    ] = "monday"
    hour: int = Field(default=8, ge=0, le=23)


def check_channel_url(url: str, *, allow_http: bool) -> str:
    """An absolute http(s) URL without credentials; plain HTTP only when allowed."""
    if not re.match(r"^https?://[^\s/@]+(/[^\s]*)?$", url):
        raise ValueError("the URL must be absolute, without spaces or user:password@")
    if url.startswith("http://") and not allow_http:
        raise ValueError("the URL must use https (set allow_http for an internal receiver)")
    return url


def private_host(host: str) -> bool:
    """A private or loopback address, or a name without dots (a service on the same
    container network): where plain HTTP to the sentinel is allowed (ADR 0065)."""
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", host))
    return addr.is_private or addr.is_loopback


class SentinelLinkSettings(_Model):
    """Where seetact sends its heartbeat (ADR 0065). The secret only from
    ``SEETACT_SENTINEL__SECRET_FILE`` (or the environment), never from this file."""

    url: str | None = Field(default=None, max_length=500)
    secret: SecretStr | None = None
    interval_s: int = Field(default=60, ge=15, le=300)

    @model_validator(mode="after")
    def _check(self) -> SentinelLinkSettings:
        if self.url is None:
            return self
        m = re.match(r"^(https?)://(\[[^\]]+\]|[^\s/:@]+)(:\d+)?(/[^\s]*)?$", self.url)
        if not m:
            raise ValueError("sentinel.url must be an absolute http(s) URL without credentials")
        if m.group(1) == "http" and not private_host(m.group(2)):
            raise ValueError(
                "sentinel.url: plain HTTP only to a private address or a service name; "
                "use https otherwise"
            )
        if self.secret is None or len(self.secret.get_secret_value()) < 16:
            raise ValueError(
                "sentinel.secret: set SEETACT_SENTINEL__SECRET_FILE to the secret shared with "
                "the sentinel (at least 16 characters)"
            )
        return self


class GeoIPSettings(_Model):
    """IP geolocation for the live display (ADR 0041) and the organisation of an address
    (ADR 0070): DB-IP Lite, downloaded monthly into the data directory, or files of your
    own (an offline copy, or MaxMind GeoLite2 under your own licence), which are then
    never replaced."""

    enabled: bool = True
    edition: Literal["city", "country"] = "city"
    file: Path | None = None
    # The organisation that announces an address (ADR 0070): DB-IP IP to ASN Lite, the
    # same monthly download, or a file of your own (``asn_file``), never replaced.
    organisation: bool = True
    asn_file: Path | None = None
    base_url: str = Field(default="https://download.db-ip.com/free/", max_length=500)
    check_interval_h: int = Field(default=24, ge=1, le=168)

    @field_validator("base_url")
    @classmethod
    def _https(cls, value: str) -> str:
        if not value.startswith("https://"):
            raise ValueError("geoip.base_url must use https")
        return value if value.endswith("/") else value + "/"


class NetworkContextSettings(_Model):
    """Network context of addresses (ADR 0070). ``reverse_dns: false`` for installations
    without outbound DNS: research scanners are then "unknown", never "not a scanner"."""

    reverse_dns: bool = True
    # the published ranges of CDN and reverse-proxy services (Cloudflare), read once a day
    proxy_ranges: bool = True


class Settings(_Model):
    # the TEUFELSBERG_ variables this process was started with (ADR 0042), names only
    _legacy_env: tuple[str, ...] = PrivateAttr(default=())

    @property
    def legacy_env(self) -> tuple[str, ...]:
        return self._legacy_env

    def note_legacy_env(self, names: tuple[str, ...]) -> None:
        self._legacy_env = tuple(names)

    @property
    def secure_cookies(self) -> bool:
        """Cookies carry ``Secure``: when asked to, and whenever seetact serves HTTPS
        itself (ADR 0049), so turning HTTPS on never leaves the session in clear."""
        return self.auth.cookie_secure or self.server.tls.mode != "off"

    data_dir: Path = DEFAULT_DATA_DIR
    database: DatabaseSettings = DatabaseSettings()
    server: ServerSettings = ServerSettings()
    auth: AuthSettings = AuthSettings()
    secrets: SecretsSettings = SecretsSettings()
    sites: list[SiteSettings] = Field(default_factory=lambda: [SiteSettings(name="default")])
    sources: list[SourceSettings] = Field(default_factory=list)
    retention: RetentionSettings = RetentionSettings()
    inventory: InventorySettings = InventorySettings()
    logging: LoggingSettings = LoggingSettings()
    bootstrap: BootstrapSettings = BootstrapSettings()
    engine: EngineSettings = EngineSettings()
    guides: GuidesSettings = GuidesSettings()
    notifications: list[NotificationSettings] = Field(default_factory=list, max_length=50)
    digest: DigestSettings = DigestSettings()
    ai: AiSettings = AiSettings()
    syslog: SyslogListenerSettings = SyslogListenerSettings()
    geoip: GeoIPSettings = GeoIPSettings()
    network_context: NetworkContextSettings = NetworkContextSettings()
    sentinel: SentinelLinkSettings = SentinelLinkSettings()
    response: ResponseSettings = ResponseSettings()

    def _check_syslog_senders(self) -> None:
        """A sender address or certificate belongs to exactly one source (ADR 0032)."""
        claimed: dict[str, SyslogSenders] = {}
        for s in self.sources:
            if s.senders is None:
                continue
            conflict = sender_conflicts(s.name, s.senders, claimed)
            if conflict:
                raise ValueError(f"source {s.name}: {conflict}")
            claimed[s.name] = s.senders
            if s.senders.cert_sha256 and self.syslog.tls_port is None:
                raise ValueError(
                    f"source {s.name} uses certificates but syslog.tls_port is not set"
                )

    @property
    def database_url(self) -> str:
        if self.database.url:
            return self.database.url
        return f"sqlite+aiosqlite:///{self.data_dir / 'teufelsberg.db'}"

    @model_validator(mode="after")
    def _unique_sites(self) -> Settings:
        names = [s.name for s in self.sites]
        if len(names) != len(set(names)):
            raise ValueError("site names must be unique")
        if not names:
            raise ValueError("at least one site is required")
        source_names = [s.name for s in self.sources]
        if len(source_names) != len(set(source_names)):
            raise ValueError("source names must be unique")
        unknown = sorted({s.site for s in self.sources} - set(names))
        if unknown:
            raise ValueError(f"sources refer to unknown sites: {', '.join(unknown)}")
        self._check_syslog_senders()
        channels = [n.name for n in self.notifications]
        if len(channels) != len(set(channels)):
            raise ValueError("notification names must be unique")
        unknown = sorted({s for n in self.notifications for s in n.sites} - set(names))
        if unknown:
            raise ValueError(f"notifications refer to unknown sites: {', '.join(unknown)}")
        actuators = [a.name for a in self.response.actuators]
        if len(actuators) != len(set(actuators)):
            raise ValueError("actuator names must be unique")
        unknown = sorted({a.site for a in self.response.actuators} - set(names))
        if unknown:
            raise ValueError(f"actuators refer to unknown sites: {', '.join(unknown)}")
        return self


def _set_path(target: dict[str, Any], path: list[str], value: Any) -> None:
    node = target
    for key in path[:-1]:
        child = node.get(key)
        if not isinstance(child, dict):
            child = {}
            node[key] = child
        node = child
    node[path[-1]] = value


def _one_line(exc: ValidationError) -> str:
    """``field.path: message; ...`` without the offending values, which may be secrets."""
    parts = []
    for err in exc.errors(include_input=False, include_url=False):
        where = ".".join(str(p) for p in err["loc"]) or "config"
        msg = str(err["msg"]).removeprefix("Value error, ")
        parts.append(f"{where}: {msg}")
    return "; ".join(parts).replace("\n", " ")


def _read_secret_file(var: str, filename: str) -> str:
    try:
        return Path(filename).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"{var}: cannot read secret file {filename!r}: {exc.strerror}") from exc


def legacy_env_names(environ: Mapping[str, str]) -> tuple[str, ...]:
    """The ``TEUFELSBERG_`` variables set, sorted; names only, never values."""
    return tuple(sorted(var for var in environ if var.startswith(LEGACY_PREFIX)))


def new_name(var: str) -> str:
    """The ``SEETACT_`` name of a ``TEUFELSBERG_`` variable."""
    return PREFIX + var.removeprefix(LEGACY_PREFIX)


def _one_prefix(environ: Mapping[str, str], prefix: str) -> dict[tuple[str, ...], tuple[str, str]]:
    """Each setting path this prefix sets: (variable, value), with files read."""
    plain: dict[tuple[str, ...], tuple[str, str]] = {}
    files: dict[tuple[str, ...], tuple[str, str]] = {}
    for var, value in environ.items():
        if not var.startswith(prefix) or var in (
            f"{prefix}CONFIG",
            f"{prefix}SENTINEL_CONFIG",
            f"{prefix}WATCHER_CONFIG",
        ):
            continue
        name = var[len(prefix) :]
        if name == "ADMIN_LOGIN":
            plain[("bootstrap", "admin_login")] = (var, value)
        elif name == "ADMIN_PASSWORD_FILE":
            files[("bootstrap", "admin_password")] = (var, _read_secret_file(var, value))
        elif name.endswith("_FILE"):
            path = tuple(name[: -len("_FILE")].lower().split("__"))
            files[path] = (var, _read_secret_file(var, value))
        else:
            plain[tuple(name.lower().split("__"))] = (var, value)
    return {**plain, **files}  # a file wins over a plain value of the same prefix


def _env_overlay(environ: Mapping[str, str]) -> dict[str, Any]:
    for prefix in (PREFIX, LEGACY_PREFIX):
        if f"{prefix}ADMIN_PASSWORD" in environ:
            raise ConfigError(
                f"{prefix}ADMIN_PASSWORD is not accepted (it would leak via docker inspect "
                "and shell history); use SEETACT_ADMIN_PASSWORD_FILE or `seetact create-admin`"
            )
    old = _one_prefix(environ, LEGACY_PREFIX)
    new = _one_prefix(environ, PREFIX)
    for path in sorted(old.keys() & new.keys()):
        if old[path][1] != new[path][1]:
            raise ConfigError(
                f"{'.'.join(path)} is set to different values by {new[path][0]} and "
                f"{old[path][0]}; keep only {new[path][0]} (ADR 0042)"
            )
    out: dict[str, Any] = {}
    for path, (_var, value) in {**old, **new}.items():
        _set_path(out, list(path), value)
    return out


def _config_path(environ: Mapping[str, str]) -> Path | None:
    new, old = environ.get(f"{PREFIX}CONFIG"), environ.get(f"{LEGACY_PREFIX}CONFIG")
    if new and old and new != old:
        raise ConfigError(
            f"the config file is set to different paths by {PREFIX}CONFIG and "
            f"{LEGACY_PREFIX}CONFIG; keep only {PREFIX}CONFIG (ADR 0042)"
        )
    chosen = new or old
    return Path(chosen) if chosen else None


def _refuse_legacy_from_one_point_zero(names: tuple[str, ...]) -> None:
    major = __version__.split(".", 1)[0]
    if names and major.isdigit() and int(major) >= 1:
        renamed = ", ".join(f"{n} -> {new_name(n)}" for n in names)
        raise ConfigError(
            f"the TEUFELSBERG_ variables are no longer read since 1.0; rename them: {renamed}"
        )


def _deep_merge(base: dict[str, Any], over: Mapping[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for key, value in over.items():
        if isinstance(value, Mapping) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_settings(
    config_path: Path | None = None, environ: Mapping[str, str] | None = None
) -> Settings:
    """Load settings from an optional YAML file and the environment."""
    env = os.environ if environ is None else environ
    legacy = legacy_env_names(env)
    _refuse_legacy_from_one_point_zero(legacy)
    if config_path is None:
        config_path = _config_path(env)
    data: dict[str, Any] = {}
    if config_path is not None:
        try:
            loaded = yamlload.safe_load(config_path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"cannot read config file {config_path}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError(f"config file {config_path} must contain a mapping")
        data = loaded
    data = _deep_merge(data, _env_overlay(env))
    try:
        settings = Settings.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_one_line(exc)) from exc
    settings.note_legacy_env(legacy)
    return settings
