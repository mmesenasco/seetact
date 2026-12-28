# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The four steps of a case in words (ADR 0075): what each one asks, how it ended and who
ended it. Everything here is read from the case; no step is stored.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from teufelsberg import cases
from teufelsberg.audit_view import ACTION_TEXT
from teufelsberg.i18n import N_, _, ngettext

Clock = Callable[[str | None], str | None]

OUTCOME_HELP = {
    "harmless_activity": N_("The activity was real, and expected or of no consequence"),
    "attempt_blocked": N_("A real attempt that did not get through"),
    "incident_resolved": N_("An incident that was handled"),
    "false_alarm": N_("What was reported did not happen, or was read wrongly"),
    "duplicate": N_("Another case holds the same situation"),
}
EXPECTED_LABELS = {"yes": N_("Yes"), "no": N_("No"), "unknown": N_("Don't know")}
# system actors of the audit chain are seetact, whichever part of it acted
SEETACT = "seetact"


def _by(entry: Mapping[str, Any] | None, clock: Clock) -> str:
    if entry is None:
        return ""
    return _("{who}, {at}").format(who=entry["by"] or SEETACT, at=clock(entry["at"]))


def _change(case: Mapping[str, Any], *after: str) -> Mapping[str, Any] | None:
    """The newest change of the case to one of these states."""
    return next(
        (
            h
            for h in case["history"]
            if h["action"] == "case.state_changed" and h["details"].get("after") in after
        ),
        None,
    )


def _sentence(text: str, entry: Mapping[str, Any] | None, clock: Clock) -> str:
    who = _by(entry, clock)
    return f"{text}. {who}." if who else f"{text}."


def _outcome(case: Mapping[str, Any]) -> str:
    known = case["outcome"] in cases.OUTCOMES
    return _(cases.OUTCOMES[case["outcome"]]) if known else _("Outcome not recorded")


def _assess(case: Mapping[str, Any], clock: Clock) -> str:
    if case["state"] == "draft":
        return ""
    if case["state"] == "discarded":
        text = _("Not an incident: {outcome}").format(outcome=_outcome(case))
        return _sentence(text, _change(case, "discarded"), clock)
    opened = next(
        (
            h
            for h in reversed(case["history"])
            if h["action"] == "case.created"
            or (h["action"] == "case.state_changed" and h["details"].get("before") == "draft")
        ),
        None,
    )
    decided = _change(case, "open") if case["origin"] == "level" else opened
    return _sentence(_("It is an incident"), decided or opened, clock)


def _contain(case: Mapping[str, Any], clock: Clock) -> tuple[str, bool]:
    waiting = sum(1 for p in case["proposals"] if p["state"] == "proposed")
    in_place = sum(
        1 for p in case["proposals"] if p["execution"] and p["execution"]["state"] == "succeeded"
    )
    parts = []
    if waiting:
        parts.append(
            ngettext(
                "{n} action waits for your decision", "{n} actions wait for your decision", waiting
            ).format(n=waiting)
            + "."
        )
    if in_place:
        parts.append(
            ngettext("{n} action in place", "{n} actions in place", in_place).format(n=in_place)
            + "."
        )
    if case["state"] in ("contained", "closed") and case["containment"]:
        done = _("Nothing to contain") if case["containment"] == cases.NOTHING else _("Contained")
        parts.insert(0, _sentence(done, _change(case, "contained"), clock))
    elif case["state"] == "closed":
        parts.insert(0, _("Not marked contained."))
    elif case["state"] == "discarded":
        parts.insert(0, _("Not needed."))
    elif not parts:
        parts.append(_("Is there something to stop?"))
    return " ".join(parts), bool(waiting)


def _verify(case: Mapping[str, Any]) -> tuple[str, bool]:
    newest = case["verifications"][0] if case["verifications"] else None
    if newest is None:
        if case["state"] in cases.ENDED_STATES:
            return (
                _("Not needed.") if case["state"] == "discarded" else _("Nobody looked again."),
                False,
            )
        return _("Is it still there?"), False
    if newest["state"] == "pending":
        return _("seetact looks at {at}.").format(at=newest["due_text"]), False
    what = str(newest["verdict_label"] or "")
    return (
        _("Looked again at {at}: {what}.").format(at=newest["done_text"], what=what),
        newest["verdict"] == "still_present" and case["state"] in cases.ACTIVE,
    )


def _close(case: Mapping[str, Any], clock: Clock) -> str:
    if case["state"] == "discarded":
        return _("Ended in Assess.")
    if case["state"] == "closed":
        return _sentence(_outcome(case), _change(case, "closed"), clock)
    return _("How did it end?")


def steps(case: Mapping[str, Any], clock: Clock, asked: str | None) -> list[dict[str, Any]]:
    """The steps in order. ``asked`` opens another one than the case is at."""
    at = case["step"]
    order = cases.STEPS
    contain, waiting = _contain(case, clock)
    verify, still = _verify(case)
    text = {
        "assess": (_("Assess"), _("is it a real problem?"), _assess(case, clock), False),
        "contain": (_("Contain"), _("is there something to stop?"), contain, waiting),
        "verify": (_("Verify"), _("is it still there?"), verify, still),
        "close": (_("Close"), _("how did it end?"), _close(case, clock), False),
    }
    shown = asked if asked in order else at
    out = []
    for n, key in enumerate(order, 1):
        name, question, summary, attention = text[key]
        out.append(
            {
                "key": key,
                "n": n,
                "name": name,
                "question": question,
                "summary": summary,
                "attention": attention,
                # nothing to tell yet: the line repeats the question, until it is open
                "asks": summary.casefold() == question.casefold(),
                "now": key == at,
                "open": key == shown,
                "later": at is not None and n > order.index(at) + 1,
            }
        )
    return out


def history(case: Mapping[str, Any], clock: Clock) -> list[dict[str, Any]]:
    """Notes and changes in one list, newest first."""
    out: list[tuple[str, dict[str, Any]]] = []
    for n in case["notes"]:
        who = n["author"] or SEETACT
        out.append(
            (
                n["created_at"],
                {
                    "note": True,
                    "text": n["text"],
                    "who": _("{who}, {at}").format(who=who, at=clock(n["created_at"])),
                },
            )
        )
    for h in case["history"]:
        if h["action"] == "case.note_added":
            continue  # the note itself is above
        out.append((h["at"], {"note": False, "text": _what(h), "who": _by(h, clock)}))
    out.sort(key=lambda x: x[0], reverse=True)
    return [x for _at, x in out]


def _what(h: Mapping[str, Any]) -> str:
    d = h["details"]
    if h["action"] == "case.state_changed":
        after, before = d.get("after"), d.get("before")
        ended = d.get("outcome")
        how = _(cases.OUTCOMES[ended]) if ended in cases.OUTCOMES else None
        if after in cases.ENDED_STATES:
            label = _("Closed") if after == "closed" else _("Ended, not an incident")
            return f"{label}: {how}" if how else label
        if after == "contained":
            return (
                _("Nothing to contain")
                if d.get("containment") == cases.NOTHING
                else _("Marked contained")
            )
        if before == "draft":
            return _("Opened as an incident")
        return _("Opened again")
    if h["action"] == "case.updated" and d.get("expected") in EXPECTED_LABELS:
        return _("Activity expected: {answer}").format(answer=_(EXPECTED_LABELS[d["expected"]]))
    if h["action"] == "case.updated" and "manager" in d:
        return _("Took the case") if d["manager"] else _("Left the case without a manager")
    return _(ACTION_TEXT.get(h["action"], h["action"]))
