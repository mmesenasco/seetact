# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""NIS2 Art. 23 staged reporting, as a workflow (ADR 0008, 0016, 0073): the deadlines,
the fields of the three drafts, and how they are prefilled from the case report.

Directive (EU) 2022/2555, Art. 23(4): an early warning within 24 hours of becoming aware
of a significant incident; an incident notification within 72 hours; a final report not
later than one month after the notification. The fields here are the directive's, in a
generic form; national forms (in Italy, the CSIRT Italia portal) ask in their own way.
Whether an incident is significant is a person's decision, never computed here.
"""

from __future__ import annotations

import calendar
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.i18n import N_

KINDS = ("early_warning", "notification", "final_report")
TEXT_MAX = 4000
LINE_MAX = 200
CHOICES = ("unknown", "yes", "no")

KIND_TITLES = {
    "early_warning": N_("Early warning"),
    "notification": N_("Incident notification"),
    "final_report": N_("Final report"),
}
KIND_DUE = {
    "early_warning": N_("within 24 hours of becoming aware"),
    "notification": N_("within 72 hours of becoming aware"),
    "final_report": N_("within one month of the incident notification"),
}
CHOICE_TEXT = {"unknown": N_("Not known yet"), "yes": N_("Yes"), "no": N_("No")}


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    hint: str
    kind: str = "text"  # text | line | choice

    @property
    def limit(self) -> int:
        return LINE_MAX if self.kind == "line" else TEXT_MAX


COMMON = (
    Field("organisation", N_("Organisation"), N_("The entity that reports."), "line"),
    Field(
        "contact",
        N_("Contact"),
        N_("Who the CSIRT or authority can reach: a role, a phone, an address."),
        "line",
    ),
    Field(
        "reference",
        N_("Your reference"),
        N_("How you name this incident in your own records."),
        "line",
    ),
)
MALICIOUS = Field(
    "suspected_malicious",
    N_("Suspected unlawful or malicious act"),
    N_("Whether the incident is suspected of being caused by an unlawful or malicious act."),
    "choice",
)
CROSS_BORDER = Field(
    "cross_border",
    N_("Possible cross-border impact"),
    N_("Whether the incident could have an impact in other Member States."),
    "choice",
)
FIELDS: dict[str, tuple[Field, ...]] = {
    "early_warning": (
        *COMMON,
        Field(
            "summary", N_("What is known"), N_("A short description of the incident as known now.")
        ),
        MALICIOUS,
        CROSS_BORDER,
    ),
    "notification": (
        *COMMON,
        Field(
            "summary",
            N_("Update of the early warning"),
            N_("What changed since the early warning."),
        ),
        Field(
            "assessment",
            N_("Initial assessment"),
            N_("The severity and impact of the incident as assessed now."),
        ),
        Field(
            "indicators",
            N_("Indicators of compromise"),
            N_("Addresses, names or files that identify the attack, where available."),
        ),
        MALICIOUS,
        CROSS_BORDER,
    ),
    "final_report": (
        *COMMON,
        Field(
            "description",
            N_("Detailed description"),
            N_("The incident in detail, with its severity and impact."),
        ),
        Field(
            "root_cause",
            N_("Type of threat or root cause"),
            N_("What is likely to have triggered the incident."),
        ),
        Field(
            "mitigation",
            N_("Mitigation measures"),
            N_("The measures applied and those still in progress."),
        ),
        Field(
            "cross_border_impact",
            N_("Cross-border impact"),
            N_("Where applicable, the impact in other Member States."),
        ),
    ),
}

STAGE_DELAY = {"early_warning": timedelta(hours=24), "notification": timedelta(hours=72)}
NOTICE = {
    "early_warning": timedelta(hours=6),
    "notification": timedelta(hours=6),
    "final_report": timedelta(days=3),
}


def add_month(at: datetime) -> datetime:
    """The same day and time a month later, or the month's last day."""
    year, month = (at.year + 1, 1) if at.month == 12 else (at.year, at.month + 1)
    day = min(at.day, calendar.monthrange(year, month)[1])
    return at.replace(year=year, month=month, day=day)


def deadlines(clock_from: datetime, notification_submitted: datetime | None) -> dict[str, datetime]:
    """When each stage is due. The final report counts from the notification as a person
    recorded submitting it; until then from the notification's own deadline, the earlier
    of the two, so the reminder never comes late."""
    notification = clock_from + STAGE_DELAY["notification"]
    return {
        "early_warning": clock_from + STAGE_DELAY["early_warning"],
        "notification": notification,
        "final_report": add_month(notification_submitted or notification),
    }


def clean(kind: str, values: dict[str, Any]) -> dict[str, str]:
    """The fields of a draft as stored: known keys, trimmed, within their limits; a choice
    outside its values is "unknown". Raises ``ValueError`` naming a field too long."""
    out: dict[str, str] = {}
    for f in FIELDS[kind]:
        raw = values.get(f.key)
        if raw is None:
            continue
        text = str(raw).replace("\r\n", "\n").strip()
        if f.kind == "choice":
            out[f.key] = text if text in CHOICES else "unknown"
            continue
        if f.kind == "line":
            text = " ".join(text.split())
        if len(text) > f.limit:
            raise ValueError(f.key)
        out[f.key] = text
    return out


def prefill(kind: str, report: dict[str, Any], organisation: str) -> dict[str, str]:
    """A first version of a draft from the case report: its sections as a person (or a
    model, marked there) wrote them, and the outside actors of its kept episodes as
    indicators. Everything stays editable; nothing is sent."""
    sections = report.get("sections") or {}
    facts = report.get("facts") or {}
    case = facts.get("case") or {}
    happened = str(sections.get("what_happened") or "")
    impact = str(sections.get("impact") or "")
    done = str(sections.get("what_was_done") or "")
    actors = sorted(
        {
            str(ep["actor"])
            for ep in facts.get("episodes") or []
            if ep.get("kept") and ep.get("actor") and not ep.get("actor_internal")
        }
    )
    values = {
        "organisation": organisation,
        "contact": "",
        "reference": str(case.get("title") or ""),
        "summary": happened,
        "assessment": impact,
        "indicators": "\n".join(actors),
        "description": "\n\n".join(x for x in (happened, impact) if x),
        "root_cause": "",
        "mitigation": done,
        "cross_border_impact": "",
        "suspected_malicious": "unknown",
        "cross_border": "unknown",
    }
    keys = {f.key for f in FIELDS[kind]}
    out = {}
    for f in FIELDS[kind]:
        if f.key in keys:
            out[f.key] = values.get(f.key, "")[: f.limit]
    return out
