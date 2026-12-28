# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Runtime settings (ADR 0031): a defined list of keys, editable from the API and UI.

Precedence is explicit: a key set in the YAML or the environment comes from there
and cannot be edited at runtime; otherwise the database value applies, else the
default. Every change is validated with the same model as the YAML, checked
against the key's bounds, and audited. Secrets and bootstrap settings are never
runtime settings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from typing import Any, Literal
from zoneinfo import available_timezones

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from teufelsberg.ai.presets import normalize_locations
from teufelsberg.config import DigestSettings, RetentionSettings, Settings, SiteSettings
from teufelsberg.db.models import Setting
from teufelsberg.hosts import normalize_domains, normalize_public_addresses
from teufelsberg.i18n import _

Origin = Literal["config", "runtime", "default"]


@dataclass(frozen=True)
class KeySpec:
    section: str
    field: str
    minimum: int
    maximum: int
    unit: str

    @property
    def key(self) -> str:
        return f"{self.section}.{self.field}"


KEYS: dict[str, KeySpec] = {
    s.key: s
    for s in (
        KeySpec("retention", "events_days", 1, 3650, "days"),
        KeySpec("retention", "raw_days", 0, 365, "days"),
        KeySpec("retention", "signals_days", 0, 365, "days"),
        KeySpec("retention", "pseudonymize_after_days", 1, 3650, "days"),
        KeySpec("retention", "evidence_days", 30, 3650, "days"),
        KeySpec("retention", "system_log_days", 1, 365, "days"),
    )
}


def describe_key(key: str) -> tuple[str, str]:
    """Label and plain-language effect of a key (never a compliance claim, ADR 0016)."""
    texts = {
        "retention.events_days": (
            _("Events"),
            _(
                "Normalised events and the engine inputs made from them are deleted after this "
                "many days."
            ),
        ),
        "retention.raw_days": (
            _("Raw data"),
            _("What the sources sent is deleted after this many days. 0 keeps none."),
        ),
        "retention.signals_days": (
            _("Signals"),
            _("Expired signals are deleted this many days after they expire."),
        ),
        "retention.pseudonymize_after_days": (
            _("Pseudonymisation"),
            _(
                "After this many days without being seen, addresses and usernames are erased from "
                "the vault: evidence keeps only tokens that no longer resolve."
            ),
        ),
        "retention.evidence_days": (
            _("Evidence"),
            _(
                "Audit entries and level and confidence changes older than this are deleted as a "
                "whole chain prefix; verification still covers what remains."
            ),
        ),
        "retention.system_log_days": (
            _("System log"),
            _(
                "seetact's own warnings and errors (Audit, System log) are deleted after this "
                "many days."
            ),
        ),
    }
    return texts[key]


DIGEST_KEY = "digest"  # when the weekly digest goes out (ADR 0045)


LOCAL_SIGN_IN_KEY = "auth.local_sign_in"
LOCAL_MODEL_KEY = "local_model.enabled"  # the local helper model (ADR 0064)


def domains_key(site: str) -> str:
    return f"sites.{site}.domains"


def public_addresses_key(site: str) -> str:
    return f"sites.{site}.public_addresses"


def ai_locations_key(site: str) -> str:
    return f"sites.{site}.ai_allowed_locations"


def profile_key(site: str) -> str:
    return f"sites.{site}.profile"


PROFILE_FIELDS = ("display_name", "address", "lat", "lon", "timezone")


def contacts_key(site: str) -> str:
    return f"sites.{site}.contacts"


# the roles a response guide names (ADR 0043); a guide never names a person
CONTACT_ROLES = ("internal_it", "msp", "csirt", "insurer", "management", "legal", "other")
MAX_CONTACTS = 10
_PHONE = re.compile(r"^\+?[0-9 ()./-]{4,40}$")
_EMAIL = re.compile(r"^[^@\s<>\"']+@[^@\s<>\"']+\.[^@\s<>\"']+$")


def contact_role_label(role: str) -> str:
    return {
        "internal_it": _("Internal IT"),
        "msp": _("Managed service provider"),
        "csirt": _("National CSIRT"),
        "insurer": _("Insurer"),
        "management": _("Management"),
        "legal": _("Legal"),
        "other": _("Other"),
    }[role]


class IncidentContact(BaseModel):
    """Whom to call, by role (ADR 0043). Personal data of staff and partners: kept in the
    runtime settings only, never in evidence, exports or logs."""

    model_config = ConfigDict(extra="forbid")
    role: Literal["internal_it", "msp", "csirt", "insurer", "management", "legal", "other"]
    name: str = Field(min_length=1, max_length=100)
    phone: str = Field(default="", max_length=40)
    email: str = Field(default="", max_length=254)
    hours: str = Field(default="", max_length=60)

    @field_validator("name", "hours")
    @classmethod
    def _one_line(cls, value: str) -> str:
        value = " ".join(value.split())
        if any(ord(ch) < 32 for ch in value):
            raise ValueError("plain text only")
        return value

    @field_validator("phone")
    @classmethod
    def _phone(cls, value: str) -> str:
        value = value.strip()
        if value and not _PHONE.match(value):
            raise ValueError("a phone number: digits, spaces and + ( ) . / - only")
        return value

    @field_validator("email")
    @classmethod
    def _email(cls, value: str) -> str:
        value = value.strip()
        if value and not _EMAIL.match(value):
            raise ValueError("an e-mail address such as name@example.com")
        return value

    @model_validator(mode="after")
    def _reachable(self) -> IncidentContact:
        if not self.phone and not self.email:
            raise ValueError("give a phone number or an e-mail address")
        return self


@cache
def time_zones() -> tuple[str, ...]:
    """IANA time zone names this system knows (the image ships Debian's tzdata)."""
    return tuple(sorted(available_timezones()))


class SiteProfile(BaseModel):
    """What a site is (ADR 0041 amendment): a name to show, a postal address kept as
    plain text, and the point the live display marks. No geocoding."""

    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(default="", max_length=100)
    address: str = Field(default="", max_length=500)
    lat: float | None = Field(default=None, ge=-90, le=90)
    lon: float | None = Field(default=None, ge=-180, le=180)
    # the site's local time on the live display; empty: UTC (the time base stays UTC)
    timezone: str = Field(default="", max_length=64)

    @field_validator("timezone")
    @classmethod
    def _zone(cls, value: str) -> str:
        if value and value not in time_zones():
            raise ValueError("unknown time zone; use an IANA name such as Europe/Rome")
        return value

    @field_validator("display_name")
    @classmethod
    def _one_line(cls, value: str) -> str:
        return " ".join(value.split())

    @field_validator("address")
    @classmethod
    def _lines(cls, value: str) -> str:
        lines = [" ".join(line.split()) for line in value.strip().splitlines()]
        if len(lines) > 6:
            raise ValueError("at most 6 lines")
        return "\n".join(lines)

    @model_validator(mode="after")
    def _both(self) -> SiteProfile:
        if (self.lat is None) != (self.lon is None):
            raise ValueError("give both latitude and longitude, or neither")
        return self


class SettingsError(ValueError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


class SettingsStore:
    def __init__(self, sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> None:
        self.sessionmaker = sessionmaker
        self.settings = settings
        self.runtime: dict[str, Any] = {}
        self.revisions: dict[str, int] = {}

    def _configured(self, spec: KeySpec) -> bool:
        if spec.section not in self.settings.model_fields_set:
            return False
        section = getattr(self.settings, spec.section)
        return spec.field in section.model_fields_set

    def origin(self, key: str) -> Origin:
        spec = KEYS[key]
        if self._configured(spec):
            return "config"
        return "runtime" if key in self.runtime else "default"

    def _known(self, key: str) -> bool:
        sites = {s.name for s in self.settings.sites}
        return (
            key in KEYS
            or key == DIGEST_KEY
            or key == "ai.roles"  # read by the AI store (ADR 0047)
            or key == LOCAL_SIGN_IN_KEY
            or key == LOCAL_MODEL_KEY
            or key
            in {domains_key(n) for n in sites}
            | {public_addresses_key(n) for n in sites}
            | {ai_locations_key(n) for n in sites}
            | {profile_key(n) for n in sites}
            | {contacts_key(n) for n in sites}
        )

    async def load(self) -> None:
        async with self.sessionmaker() as s:
            rows = (await s.scalars(select(Setting))).all()
        self.runtime = {r.key: r.value for r in rows if self._known(r.key)}
        self.revisions = {r.key: r.revision for r in rows if self._known(r.key)}

    # --- the weekly digest's schedule (ADR 0045) --------------------------------------

    def digest_origin(self) -> Origin:
        if "digest" in self.settings.model_fields_set and self.settings.digest.model_fields_set:
            return "config"
        return "runtime" if DIGEST_KEY in self.runtime else "default"

    def digest(self) -> DigestSettings:
        """The effective schedule: configuration file, then runtime value, then default."""
        if self.digest_origin() == "runtime":
            return DigestSettings.model_validate(self.runtime[DIGEST_KEY])
        return self.settings.digest

    def digest_revision(self) -> int:
        return self.revisions.get(DIGEST_KEY, 0)

    async def set_digest(
        self, value: dict[str, Any], revision: int, user_id: str
    ) -> dict[str, Any] | None:
        """Validate and store the schedule; returns the change for the audit entry, or
        None when nothing changed. ``revision`` must be the one last read (409)."""
        if self.digest_origin() == "config":
            raise SettingsError(409, "digest: set in the configuration file")
        try:
            new = DigestSettings.model_validate(value).model_dump()
        except ValidationError as exc:
            message = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
            raise SettingsError(422, message) from None
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, DIGEST_KEY)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The schedule was changed meanwhile; reload and try again.")
                )
            old = self.digest().model_dump()
            if old == new and row is not None:
                return None
            if row is None:
                s.add(
                    Setting(
                        key=DIGEST_KEY, value=new, revision=1, updated_at=now, updated_by=user_id
                    )
                )
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = new, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[DIGEST_KEY] = new
        self.revisions[DIGEST_KEY] = current
        return {"key": DIGEST_KEY, "old": old, "new": new}

    # --- sign-in with a password (ADR 0063, point 4) -----------------------------------

    def local_sign_in_origin(self) -> Origin:
        if "local_sign_in" in self.settings.auth.model_fields_set:
            return "config"
        return "runtime" if LOCAL_SIGN_IN_KEY in self.runtime else "default"

    def local_sign_in(self) -> bool:
        """Whether people sign in with a password: on unless turned off."""
        if self.local_sign_in_origin() == "runtime":
            return bool(self.runtime[LOCAL_SIGN_IN_KEY])
        return self.settings.auth.local_sign_in

    async def refresh_local_sign_in(self) -> None:
        """Read the switch again: ``seetact access local-sign-in on`` writes it from the host
        while the server runs."""
        async with self.sessionmaker() as s:
            row = await s.get(Setting, LOCAL_SIGN_IN_KEY)
        if row is not None:
            self.runtime[LOCAL_SIGN_IN_KEY] = row.value
            self.revisions[LOCAL_SIGN_IN_KEY] = row.revision

    def local_sign_in_revision(self) -> int:
        return self.revisions.get(LOCAL_SIGN_IN_KEY, 0)

    async def set_local_sign_in(self, value: bool, revision: int, user_id: str) -> bool:
        """Store the switch; True when it changed. ``revision`` must be the one last read."""
        if self.local_sign_in_origin() == "config":
            raise SettingsError(409, "auth.local_sign_in: set in the configuration file")
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, LOCAL_SIGN_IN_KEY)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The setting was changed meanwhile; reload and try again.")
                )
            if self.local_sign_in() == value and row is not None:
                return False
            if row is None:
                s.add(
                    Setting(
                        key=LOCAL_SIGN_IN_KEY,
                        value=value,
                        revision=1,
                        updated_at=now,
                        updated_by=user_id,
                    )
                )
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = value, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[LOCAL_SIGN_IN_KEY] = value
        self.revisions[LOCAL_SIGN_IN_KEY] = current
        return True

    # --- the local helper model (ADR 0064) --------------------------------------------

    def local_model(self) -> bool:
        """Whether a person turned the local helper model on: off unless they did."""
        return bool(self.runtime.get(LOCAL_MODEL_KEY, False))

    async def set_local_model(self, value: bool, user_id: str) -> bool:
        """Store the switch; True when it changed."""
        if self.local_model() == value:
            return False
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, LOCAL_MODEL_KEY)
            if row is None:
                row = Setting(
                    key=LOCAL_MODEL_KEY, value=value, revision=1, updated_at=now, updated_by=user_id
                )
                s.add(row)
            else:
                row.value, row.updated_at, row.updated_by = value, now, user_id
                row.revision += 1
            revision = row.revision
        self.runtime[LOCAL_MODEL_KEY] = value
        self.revisions[LOCAL_MODEL_KEY] = revision
        return True

    # --- per-site domains (ADR 0031, amended 2026-11-26) --------------------------------

    def _site(self, site: str) -> SiteSettings:
        found = next((s for s in self.settings.sites if s.name == site), None)
        if found is None:
            raise SettingsError(404, f"{site}: no such site")
        return found

    def domains_origin(self, site: str) -> Origin:
        if "domains" in self._site(site).model_fields_set:
            return "config"
        return "runtime" if domains_key(site) in self.runtime else "default"

    def domains(self, site: str) -> list[str]:
        """The effective domains: configuration file, then runtime value, then none."""
        cfg = self._site(site)
        if "domains" in cfg.model_fields_set:
            return list(cfg.domains)
        return list(self.runtime.get(domains_key(site)) or [])

    def domains_revision(self, site: str) -> int:
        return self.revisions.get(domains_key(site), 0)

    async def set_domains(
        self, site: str, values: list[str], revision: int, user_id: str
    ) -> dict[str, Any] | None:
        """Validate and store a site's domains; returns the change for the audit entry,
        or None when nothing changed. ``revision`` must be the one last read (409)."""
        if self.domains_origin(site) == "config":
            raise SettingsError(409, f"sites.{site}.domains: set in the configuration file")
        try:
            new = normalize_domains(values)
        except ValueError as exc:
            raise SettingsError(422, str(exc)) from None
        key = domains_key(site)
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, key)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The domains were changed meanwhile; reload and try again.")
                )
            old = self.domains(site)
            if old == new and row is not None:
                return None
            if row is None:
                s.add(Setting(key=key, value=new, revision=1, updated_at=now, updated_by=user_id))
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = new, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[key] = new
        self.revisions[key] = current
        return {"key": key, "old": old, "new": new}

    # --- per-site public addresses (ADR 0057) -------------------------------------------

    def public_addresses_origin(self, site: str) -> Origin:
        if "public_addresses" in self._site(site).model_fields_set:
            return "config"
        return "runtime" if public_addresses_key(site) in self.runtime else "default"

    def public_addresses(self, site: str) -> list[str]:
        """The effective addresses: configuration file, then runtime value, then none."""
        cfg = self._site(site)
        if "public_addresses" in cfg.model_fields_set:
            return list(cfg.public_addresses)
        stored = self.runtime.get(public_addresses_key(site)) or []
        try:  # a stored value is re-checked: a bad row never breaks the start
            return normalize_public_addresses(stored)
        except ValueError:
            return []

    def public_addresses_revision(self, site: str) -> int:
        return self.revisions.get(public_addresses_key(site), 0)

    async def set_public_addresses(
        self, site: str, values: list[str], revision: int, user_id: str
    ) -> dict[str, Any] | None:
        """Validate and store a site's public addresses; the change for the audit entry,
        or None when nothing changed. ``revision`` must be the one last read (409)."""
        if self.public_addresses_origin(site) == "config":
            raise SettingsError(
                409, f"sites.{site}.public_addresses: set in the configuration file"
            )
        try:
            new = normalize_public_addresses(values)
        except ValueError as exc:
            raise SettingsError(422, str(exc)) from None
        key = public_addresses_key(site)
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, key)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The public addresses were changed meanwhile; reload and try again.")
                )
            old = self.public_addresses(site)
            if old == new and row is not None:
                return None
            if row is None:
                s.add(Setting(key=key, value=new, revision=1, updated_at=now, updated_by=user_id))
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = new, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[key] = new
        self.revisions[key] = current
        return {"key": key, "old": old, "new": new}

    # --- per-site AI inference locations (ADR 0047, amended 2026-12-13) -----------------

    def ai_locations_origin(self, site: str) -> Origin:
        if "ai_allowed_locations" in self._site(site).model_fields_set:
            return "config"
        return "runtime" if ai_locations_key(site) in self.runtime else "default"

    def ai_allowed_locations(self, site: str) -> list[str]:
        """Where AI inference may run for the site; empty: anywhere."""
        cfg = self._site(site)
        if "ai_allowed_locations" in cfg.model_fields_set:
            return list(cfg.ai_allowed_locations)
        stored = self.runtime.get(ai_locations_key(site)) or []
        try:  # a stored value is re-checked: a bad row never breaks the start
            return normalize_locations([str(v) for v in stored])
        except ValueError:
            # unreadable: the strictest reading, so nothing leaves by mistake
            return ["local"]

    def ai_locations_revision(self, site: str) -> int:
        return self.revisions.get(ai_locations_key(site), 0)

    async def set_ai_allowed_locations(
        self, site: str, values: list[str], revision: int, user_id: str
    ) -> dict[str, Any] | None:
        """Validate and store where AI inference may run for a site; the change for the
        audit entry, or None when nothing changed. ``revision``: the one last read (409)."""
        if self.ai_locations_origin(site) == "config":
            raise SettingsError(
                409, f"sites.{site}.ai_allowed_locations: set in the configuration file"
            )
        try:
            new = normalize_locations(values)
        except ValueError as exc:
            raise SettingsError(422, str(exc)) from None
        key = ai_locations_key(site)
        now = datetime.now(UTC)
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, key)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The AI locations were changed meanwhile; reload and try again.")
                )
            old = self.ai_allowed_locations(site)
            if old == new and row is not None:
                return None
            if row is None:
                s.add(Setting(key=key, value=new, revision=1, updated_at=now, updated_by=user_id))
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = new, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[key] = new
        self.revisions[key] = current
        return {"key": key, "old": old, "new": new}

    # --- per-site profile (ADR 0041 amendment) ------------------------------------------

    def location_origin(self, site: str) -> Origin:
        if self._site(site).location is not None:
            return "config"
        stored = self.runtime.get(profile_key(site)) or {}
        return "runtime" if stored.get("lat") is not None else "default"

    def profile(self, site: str) -> SiteProfile:
        """The effective profile: stored values, with the YAML's ``location`` winning."""
        cfg = self._site(site)
        stored = SiteProfile.model_validate(self.runtime.get(profile_key(site)) or {})
        if cfg.location is not None:
            stored = stored.model_copy(update={"lat": cfg.location.lat, "lon": cfg.location.lon})
        return stored

    def profile_revision(self, site: str) -> int:
        return self.revisions.get(profile_key(site), 0)

    async def set_profile(
        self, site: str, values: dict[str, Any], revision: int, user_id: str
    ) -> dict[str, Any] | None:
        """Store a site's profile; returns the change for the audit entry (field names
        only: a home's address is its owner's), or None when nothing changed."""
        cfg = self._site(site)
        try:
            new = SiteProfile.model_validate(values)
        except ValidationError as exc:
            message = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
            raise SettingsError(422, message) from None
        current_profile = self.profile(site)
        if cfg.location is not None:
            if (new.lat, new.lon) not in ((None, None), (cfg.location.lat, cfg.location.lon)):
                raise SettingsError(
                    409, f"sites.{site}.location: set in the configuration file; change it there"
                )
            new = new.model_copy(update={"lat": None, "lon": None})  # the YAML keeps them
        key = profile_key(site)
        now = datetime.now(UTC)
        stored_before = SiteProfile.model_validate(self.runtime.get(key) or {})
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, key)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The site's details were changed meanwhile; reload and try again.")
                )
            if new == stored_before and row is not None:
                return None
            value = new.model_dump()
            if row is None:
                s.add(Setting(key=key, value=value, revision=1, updated_at=now, updated_by=user_id))
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = value, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[key] = new.model_dump()
        self.revisions[key] = current
        after = self.profile(site)
        fields = sorted(
            f for f in PROFILE_FIELDS if getattr(after, f) != getattr(current_profile, f)
        )
        return {"key": key, "fields": fields}

    # --- per-site incident contacts (ADR 0043) -------------------------------------------

    def contacts(self, site: str) -> list[IncidentContact]:
        self._site(site)
        stored = self.runtime.get(contacts_key(site)) or []
        return [IncidentContact.model_validate(c) for c in stored]

    def contacts_revision(self, site: str) -> int:
        return self.revisions.get(contacts_key(site), 0)

    async def set_contacts(
        self, site: str, values: list[dict[str, Any]], revision: int, user_id: str
    ) -> dict[str, Any] | None:
        """Store a site's contacts; returns the change for the audit entry (how many, never
        who), or None when nothing changed. ``revision`` must be the one last read (409)."""
        self._site(site)
        if len(values) > MAX_CONTACTS:
            raise SettingsError(422, f"at most {MAX_CONTACTS} contacts")
        try:
            new = [IncidentContact.model_validate(v) for v in values]
        except ValidationError as exc:
            message = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
            raise SettingsError(422, message) from None
        key = contacts_key(site)
        now = datetime.now(UTC)
        old = self.contacts(site)
        value = [c.model_dump() for c in new]
        async with self.sessionmaker.begin() as s:
            row = await s.get(Setting, key)
            current = row.revision if row is not None else 0
            if revision != current:
                raise SettingsError(
                    409, _("The contacts were changed meanwhile; reload and try again.")
                )
            if new == old and row is not None:
                return None
            if row is None:
                s.add(Setting(key=key, value=value, revision=1, updated_at=now, updated_by=user_id))
                current = 1
            else:
                row.value, row.updated_at, row.updated_by = value, now, user_id
                row.revision += 1
                current = row.revision
        self.runtime[key] = value
        self.revisions[key] = current
        return {"key": key, "before": len(old), "after": len(new)}

    def retention(self) -> RetentionSettings:
        """The effective retention: configuration, then runtime values, then defaults."""
        base = self.settings.retention
        values = base.model_dump()
        for key, spec in KEYS.items():
            if spec.section == "retention" and not self._configured(spec) and key in self.runtime:
                values[spec.field] = self.runtime[key]
        return RetentionSettings.model_validate(values)

    def value(self, key: str) -> Any:
        spec = KEYS[key]
        if spec.section == "retention":
            return getattr(self.retention(), spec.field)
        raise KeyError(key)  # pragma: no cover - only retention keys exist so far

    def public(self) -> list[dict[str, Any]]:
        out = []
        defaults = RetentionSettings()
        for key, spec in KEYS.items():
            label, effect = describe_key(key)
            out.append(
                {
                    "key": key,
                    "value": self.value(key),
                    "origin": self.origin(key),
                    "default": getattr(defaults, spec.field),
                    "minimum": spec.minimum,
                    "maximum": spec.maximum,
                    "unit": spec.unit,
                    "label": label,
                    "effect": effect,
                    "revision": self.revisions.get(key, 0),
                }
            )
        return out

    def proposed(self, changes: dict[str, Any]) -> RetentionSettings:
        """The effective retention after ``changes``; raises SettingsError when refused."""
        values = self.retention().model_dump()
        for key, value in changes.items():
            spec = KEYS.get(key)
            if spec is None:
                raise SettingsError(422, f"{key}: not a runtime setting")
            if self._configured(spec):
                raise SettingsError(409, f"{key}: set in the configuration file; change it there")
            if not isinstance(value, int) or isinstance(value, bool):
                raise SettingsError(422, f"{key}: a whole number of {spec.unit}")
            if not spec.minimum <= value <= spec.maximum:
                raise SettingsError(
                    422, f"{key}: between {spec.minimum} and {spec.maximum} {spec.unit}"
                )
            values[spec.field] = value
        try:
            return RetentionSettings.model_validate(values)
        except ValidationError as exc:
            message = "; ".join(e["msg"].removeprefix("Value error, ") for e in exc.errors())
            raise SettingsError(422, message) from None

    async def update(self, changes: dict[str, Any], user_id: str) -> list[dict[str, Any]]:
        """Apply validated changes; returns what changed (for the audit entry)."""
        self.proposed(changes)
        now = datetime.now(UTC)
        changed = []
        async with self.sessionmaker.begin() as s:
            for key, value in changes.items():
                old = self.value(key)
                if old == value and key in self.runtime:
                    continue
                row = await s.get(Setting, key)
                if row is None:
                    s.add(
                        Setting(
                            key=key, value=value, revision=1, updated_at=now, updated_by=user_id
                        )
                    )
                    revision = 1
                else:
                    row.value, row.updated_at, row.updated_by = value, now, user_id
                    row.revision += 1
                    revision = row.revision
                self.revisions[key] = revision
                changed.append({"key": key, "old": old, "new": value})
        for c in changed:
            self.runtime[c["key"]] = c["new"]
        return changed
