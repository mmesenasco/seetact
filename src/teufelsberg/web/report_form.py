# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The sections of a case report as a form: in the *Close* step of the case and on the
report's own page. Both save the same way: only what the person changed, so a draft a
model finished meanwhile never costs them their words.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from fastapi import HTTPException

from teufelsberg import case_report, case_report_api
from teufelsberg.auth.scopes import Principal
from teufelsberg.i18n import N_, _
from teufelsberg.runtime import Runtime

SECTION_TITLES = {
    "what_happened": N_("What happened"),
    "impact": N_("Impact"),
    "what_was_done": N_("What was done"),
    "open_points": N_("Open points"),
}
SECTION_HINTS = {
    "what_happened": N_("The story in a few sentences: who, what, when, and how it was seen."),
    "impact": N_("What was affected or at risk: services, data, people, time lost."),
    "what_was_done": N_("The actions taken and by whom, and whether they worked."),
    "open_points": N_("What is still to do or to decide, and who does it."),
}
ERRORS = {
    "stale": N_(
        "Someone else changed the same section of the report meanwhile: it is shown as it "
        "is now. Write yours again."
    ),
    "final": N_("The report is final: reopen it to change it."),
    "long": N_("A section of the report is too long."),
    "draft": N_(
        "No draft was asked: the report is final, a draft is already being written, or no "
        "AI model is set for the role reporting."
    ),
}


def sections_view(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "key": k,
            "title": _(SECTION_TITLES[k]),
            "hint": _(SECTION_HINTS[k]),
            "text": report["sections"].get(k, ""),
            "seen": case_report.digest(report["sections"].get(k, "")),
            "ai": k in report.get("ai_sections", []),
        }
        for k in case_report.SECTIONS
    ]


async def save(
    runtime: Runtime, principal: Principal, case_id: str, form: Mapping[str, Any]
) -> str | None:
    """Save what the person changed; the code of an error, or None. Nothing is written
    when nothing changed."""
    # who may read the case is checked before anything else, whatever the form holds
    await case_report_api.sections_for(runtime, principal, case_id)
    texts = {k: str(form[k]) for k in case_report.SECTIONS if k in form}
    if not texts:
        return None
    if any(len(t) > case_report.SECTION_MAX + t.count("\r") for t in texts.values()):
        return "long"
    seen = {k: str(form.get(f"{k}_seen") or "") for k in texts}
    for _attempt in range(2):  # a model's draft may land between the read and the write
        row = await case_report.load(runtime, case_id)
        revision = row.revision if row is not None else 0
        if str(form.get("revision") or "") == str(revision):
            # a form without fingerprints says which revision it showed instead
            for k in texts:
                current = ((row.sections if row is not None else None) or {}).get(k) or ""
                seen[k] = seen[k] or case_report.digest(str(current))
        changed, conflicts = case_report.merge(row, texts, seen)
        if changed and row is not None and row.state == "final":
            return "final"
        if changed:
            body = case_report_api.ReportIn(revision=revision, sections=changed)
            try:
                await case_report_api.save_report(runtime, principal, case_id, body)
            except HTTPException as exc:
                if exc.status_code == 409:
                    continue
                raise
        return "stale" if conflicts else None
    return "stale"
