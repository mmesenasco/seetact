# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The tables of the regulatory workflow (ADR 0073). They are on the core's ``Base`` and in
the one migration chain; without this package they stay empty.

A row about a case names it by ``case_id`` without a foreign key, so the core can delete
a case (retention) without knowing this module: the module's own loop then removes the
rows whose case is gone.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import JSON, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from teufelsberg.db.models import ID, Base, new_id


class ComplianceSite(Base):
    """Whether a site uses the regulatory workflow, and with which country's references."""

    __tablename__ = "compliance_site"
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), primary_key=True)
    enabled: Mapped[bool] = mapped_column(default=False)
    country: Mapped[str] = mapped_column(String(2), default="it")
    revision: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime]
    updated_by: Mapped[str] = mapped_column(String(36))


class ComplianceCase(Base):
    """A person's mark that a case is potentially significant, and where its clocks run
    from: when the organisation became aware, or the mark when that is not recorded."""

    __tablename__ = "compliance_case"
    case_id: Mapped[str] = mapped_column(ID, primary_key=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    significant: Mapped[bool] = mapped_column(default=False)
    clock_from: Mapped[datetime | None]
    clock_basis: Mapped[str | None] = mapped_column(String(16))  # became_aware | marked
    marked_by: Mapped[str | None] = mapped_column(String(36))
    marked_at: Mapped[datetime | None]
    revision: Mapped[int] = mapped_column(Integer, default=0)


class ComplianceDraft(Base):
    """One of the three drafts of a case, as a person last saved it, and when a person
    recorded submitting it outside seetact. seetact never submits it."""

    __tablename__ = "compliance_draft"
    __table_args__ = (UniqueConstraint("case_id", "kind"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ID, index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    kind: Mapped[str] = mapped_column(String(20))  # early_warning | notification | final_report
    fields: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    revision: Mapped[int] = mapped_column(Integer, default=0)
    updated_by: Mapped[str] = mapped_column(String(36))
    updated_at: Mapped[datetime]
    submitted_at: Mapped[datetime | None]
    submitted_by: Mapped[str | None] = mapped_column(String(36))


class ComplianceReminder(Base):
    """A reminder sent, once per case and key (``early_warning.due_soon``…)."""

    __tablename__ = "compliance_reminder"
    __table_args__ = (UniqueConstraint("case_id", "key"),)
    id: Mapped[str] = mapped_column(ID, primary_key=True, default=new_id)
    case_id: Mapped[str] = mapped_column(ID, index=True)
    site_id: Mapped[str] = mapped_column(ForeignKey("site.id"), index=True)
    key: Mapped[str] = mapped_column(String(40))
    sent_at: Mapped[datetime]
