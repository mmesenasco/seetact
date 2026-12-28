# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Response guides (ADR 0043): what to do now, and whom to call.

A guide is fixed, plain text in three parts (first, contain, escalate). It applies to one
correlation rule, an event category, a level (from 2), or missing data; the most specific
wins. A step may hold only when the event carries a fact from a fixed list (``if:``); such
steps add care and never take a base step away, so a guide without facts still stands.
The shipped library lives in this package as YAML; an installation adds or replaces
guides by id in ``guides.directory``. A file that does not validate is reported and
skipped, and the shipped guide stays in use."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from teufelsberg import yamlload
from teufelsberg.i18n import N_, _
from teufelsberg.settings_store import contact_role_label

Role = Literal["internal_it", "msp", "csirt", "insurer", "management", "legal", "other"]
Category = Literal[
    "authentication", "network", "malware", "vulnerability", "honeypot", "system", "self"
]
MAX_STEPS = 6
MAX_CONDITIONAL = 4  # per part, on top of the base steps
Condition = Literal[
    "decoy_credential", "actor_inside", "actor_outside", "asset_ot", "asset_exposed"
]
# How the guide page names a condition when there is no event to test it against.
CONDITION_LABELS: dict[str, str] = {
    "decoy_credential": N_("If a decoy credential was used"),
    "actor_inside": N_("If the address is inside your network"),
    "actor_outside": N_("If the address is outside your network"),
    "asset_ot": N_("If the machine is industrial (OT)"),
    "asset_exposed": N_("If the machine is reachable from the internet"),
}
MAX_FILE_BYTES = 64 * 1024


def _plain(value: str) -> str:
    value = " ".join(value.split())
    if any(ord(ch) < 32 for ch in value):
        raise ValueError("plain text only")
    return value


Step = Field(min_length=1, max_length=300)


class AppliesTo(BaseModel):
    """Exactly one of: a correlation rule, an event category, a level, missing data."""

    model_config = ConfigDict(extra="forbid")
    rule: str | None = Field(default=None, pattern=r"^[a-z0-9_.-]{1,100}$")
    category: Category | None = None
    level: Literal[2, 3, 4, 5] | None = None
    data: Literal["missing"] | None = None

    @model_validator(mode="after")
    def _one(self) -> AppliesTo:
        given = [v for v in (self.rule, self.category, self.level, self.data) if v is not None]
        if len(given) != 1:
            raise ValueError("applies_to names exactly one of rule, category, level, data")
        return self


class Conditional(BaseModel):
    """A step shown only when the event carries the fact (ADR 0043, point 9)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    condition: Condition = Field(alias="if")
    text: str

    @field_validator("text")
    @classmethod
    def _text(cls, value: str) -> str:
        return _step(value)


StepItem = str | Conditional
PART_MAX = MAX_STEPS + MAX_CONDITIONAL


def _part(value: list[StepItem]) -> list[StepItem]:
    out: list[StepItem] = [v if isinstance(v, Conditional) else _step(v) for v in value]
    base = sum(1 for v in out if isinstance(v, str))
    if not 1 <= base <= MAX_STEPS:
        raise ValueError(f"1 to {MAX_STEPS} steps without a condition")
    if len(out) - base > MAX_CONDITIONAL:
        raise ValueError(f"at most {MAX_CONDITIONAL} steps with a condition")
    return out


def base_steps(part: list[StepItem]) -> list[str]:
    return [v for v in part if isinstance(v, str)]


def all_texts(part: list[StepItem]) -> list[str]:
    return [v.text if isinstance(v, Conditional) else v for v in part]


class Escalate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    when: list[StepItem] = Field(min_length=1, max_length=PART_MAX)
    call: list[Role] = Field(min_length=1, max_length=7)

    @field_validator("when")
    @classmethod
    def _steps(cls, value: list[StepItem]) -> list[StepItem]:
        return _part(value)

    @field_validator("call")
    @classmethod
    def _unique(cls, value: list[Role]) -> list[Role]:
        if len(set(value)) != len(value):
            raise ValueError("each role once")
        return value


def _step(value: str) -> str:
    value = _plain(value)
    if not value or len(value) > 300:
        raise ValueError("a step is 1 to 300 characters")
    return value


class Guide(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: str = Field(pattern=r"^guide\.[a-z0-9_.-]{1,100}$")
    applies_to: AppliesTo
    title: str = Field(min_length=1, max_length=120)
    summary: str = Field(min_length=1, max_length=400)
    first: list[StepItem] = Field(min_length=1, max_length=PART_MAX)
    contain: list[StepItem] = Field(min_length=1, max_length=PART_MAX)
    escalate: Escalate
    links: list[str] = Field(default_factory=list, max_length=5)
    shipped: bool = False  # set by the loader, never read from a file

    @field_validator("title", "summary")
    @classmethod
    def _text(cls, value: str) -> str:
        return _plain(value)

    @field_validator("first", "contain")
    @classmethod
    def _steps(cls, value: list[StepItem]) -> list[StepItem]:
        return _part(value)

    @model_validator(mode="after")
    def _conditions_need_an_event(self) -> Guide:
        """Level and missing-data guides are never shown for one event, so a condition in
        them could never be met."""
        parts = (self.first, self.contain, self.escalate.when)
        conditional = any(isinstance(v, Conditional) for part in parts for v in part)
        if conditional and self.applies_to.rule is None and self.applies_to.category is None:
            raise ValueError("only rule and category guides have steps with a condition")
        return self

    @field_validator("links")
    @classmethod
    def _https(cls, value: list[str]) -> list[str]:
        for link in value:
            unsafe = any(c in link for c in " <>\"'")
            if not link.startswith("https://") or len(link) > 500 or unsafe:
                raise ValueError("links are https:// addresses")
        return value


@dataclass
class GuideLibrary:
    guides: dict[str, Guide] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    def _index(self, key: str, value: Any) -> Guide | None:
        return next((g for g in self.guides.values() if getattr(g.applies_to, key) == value), None)

    def for_rule(self, rule_id: str) -> Guide | None:
        return self._index("rule", rule_id)

    def pick(
        self, *, rule: str | None = None, category: str | None = None, level: int | None = None
    ) -> Guide | None:
        """The most specific guide: the rule's, else the category's, else the level's (from
        2: level 1 is calm and carries none)."""
        if rule and (g := self._index("rule", rule)):
            return g
        if category and (g := self._index("category", category)):
            return g
        if level is not None and level >= 2:
            return self._index("level", min(level, 5))
        return None

    def missing_data(self) -> Guide | None:
        return self._index("data", "missing")

    def dangling(self, rule_ids: set[str]) -> list[str]:
        """Guides of rules that are not loaded: a renamed or removed rule leaves them orphan."""
        return sorted(
            g.id
            for g in self.guides.values()
            if g.applies_to.rule is not None and g.applies_to.rule not in rule_ids
        )


def _parse(name: str, text: str, shipped: bool) -> Guide:
    if len(text.encode("utf-8")) > MAX_FILE_BYTES:
        raise ValueError(f"{name}: larger than {MAX_FILE_BYTES // 1024} KiB")
    try:
        doc = yamlload.safe_load(text)
    except yaml.YAMLError as exc:
        raise ValueError(f"{name}: not valid YAML ({type(exc).__name__})") from None
    if not isinstance(doc, dict) or "shipped" in doc:
        raise ValueError(f"{name}: not a guide")
    try:
        guide = Guide.model_validate(doc)
    except ValidationError as exc:
        where = exc.errors()[0]
        loc = ".".join(str(p) for p in where["loc"])
        raise ValueError(f"{name}: {loc}: {where['msg'].removeprefix('Value error, ')}") from None
    return guide.model_copy(update={"shipped": shipped})


def load_guides(directory: Path | None = None) -> GuideLibrary:
    """The shipped library, then the installation's guides replacing them by id."""
    library = GuideLibrary()
    root = files("teufelsberg.guides")
    for p in sorted(root.iterdir(), key=lambda p: p.name):
        if p.name.endswith(".yaml"):
            guide = _parse(p.name, p.read_text("utf-8"), shipped=True)  # a broken ship fails
            library.guides[guide.id] = guide
    if directory is not None and directory.is_dir():
        for path in sorted(directory.glob("*.yaml")):
            try:
                guide = _parse(path.name, path.read_text("utf-8"), shipped=False)
            except (ValueError, OSError) as exc:
                library.problems.append(str(exc))
                continue
            library.guides[guide.id] = guide
    return library


def guide_view(
    guide: Guide, contacts: list[dict[str, Any]], facts: frozenset[str] | None = None
) -> dict[str, Any]:
    """A guide ready to show: shipped texts translated, the site's contacts for its roles.

    With the facts of an event, each part holds its base steps and, in place, the steps
    whose condition the event meets. Without an event (``facts`` None: the guide page, the
    level card, a notification) each part holds its base steps, and ``<part>_if`` lists the
    conditional steps with the label of their condition."""

    def t(text: str) -> str:
        return _(text) if guide.shipped else text

    def steps(part: list[StepItem]) -> list[str]:
        return [
            t(v.text) if isinstance(v, Conditional) else t(v)
            for v in part
            if not isinstance(v, Conditional) or (facts is not None and v.condition in facts)
        ]

    def labelled(part: list[StepItem]) -> list[dict[str, str]]:
        if facts is not None:
            return []
        return [
            {"condition": v.condition, "label": _(CONDITION_LABELS[v.condition]), "text": t(v.text)}
            for v in part
            if isinstance(v, Conditional)
        ]

    return {
        "id": guide.id,
        "title": t(guide.title),
        "summary": t(guide.summary),
        "first": steps(guide.first),
        "contain": steps(guide.contain),
        "when": steps(guide.escalate.when),
        "first_if": labelled(guide.first),
        "contain_if": labelled(guide.contain),
        "when_if": labelled(guide.escalate.when),
        "links": guide.links,
        "roles": [
            {
                "role": role,
                "label": contact_role_label(role),
                "contacts": [
                    {
                        **c,
                        "tel": "".join(
                            ch for ch in c.get("phone", "") if ch.isdigit() or ch == "+"
                        ),
                    }
                    for c in contacts
                    if c["role"] == role
                ],
            }
            for role in guide.escalate.call
        ],
    }


def event_facts(
    *,
    attributes: dict[str, Any],
    actor: str | None,
    actor_internal: bool,
    zone: str | None,
    exposed: bool,
) -> frozenset[str]:
    """The conditions an event meets, from its normalized fields only. A fact that is not
    known is not met: the base steps already hold without it."""
    facts: set[str] = set()
    if attributes.get("decoy_credential") is True:
        facts.add("decoy_credential")
    if actor:
        facts.add("actor_inside" if actor_internal else "actor_outside")
    if zone == "ot":
        facts.add("asset_ot")
    if exposed:
        facts.add("asset_exposed")
    return frozenset(facts)
