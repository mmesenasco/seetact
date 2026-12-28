# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The report inside the *Close* step (ADR 0075): it is saved with the case, it becomes
final when the case ends, and nobody loses words to a draft that lands meanwhile."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from starlette.testclient import TestClient

from teufelsberg.case_report import SECTION_MAX, digest, merge
from teufelsberg.db.models import CaseReport

from .test_case_report import _case, c  # noqa: F401
from .test_cases import _end, _open, _token


def _form(c: TestClient, url: str, **fields: str) -> dict[str, str]:  # noqa: F811
    """The *Close* step's form as a browser sends it, with some fields changed."""
    page = c.get(f"{url}?step=close").text
    seen = dict(re.findall(r'name="(\w+_seen)" value="(\w+)"', page))
    texts = dict(re.findall(r'<textarea name="(\w+)"[^>]*>([^<]*)</textarea>', page))
    texts.pop("text", None)  # the note
    assert len(seen) == len(texts) == 4
    return {"csrf_token": _token(c), "state": "closed", "back": "case", **texts, **seen, **fields}


def _report(c: TestClient, case: dict[str, Any]) -> dict[str, Any]:  # noqa: F811
    return c.get(f"/api/v1/cases/{case['id']}/report").json()  # type: ignore[no-any-return]


def test_closing_saves_the_report_and_makes_it_final(c: TestClient) -> None:  # noqa: F811
    case = _case(c)
    url = f"/cases/{case['id']}"
    r = c.post(
        f"{url}/state",
        data=_form(c, url, outcome="incident_resolved", impact="No service was reached."),
    )
    assert "This case is over: Incident resolved" in r.text
    report = _report(c, case)
    assert (report["state"], report["finalised_by"]) == ("final", "admin")
    assert report["sections"]["impact"] == "No service was reached."
    # the facts are the ones of a closed case
    assert report["facts"]["case"]["outcome"] == "incident_resolved"
    assert report["facts"]["case"]["closed_at"]
    # opened again, the report can be changed again and its words are still there
    c.post(f"{url}/state", data={"csrf_token": _token(c), "state": "open"})
    report = _report(c, case)
    assert (report["state"], report["sections"]["impact"]) == ("draft", "No service was reached.")


def test_a_case_closes_without_a_report(c: TestClient) -> None:  # noqa: F811
    case = _case(c)
    url = f"/cases/{case['id']}"
    r = c.post(f"{url}/state", data=_form(c, url, outcome="harmless_activity"))
    assert "This case is over" in r.text
    assert "Nobody wrote a report." in r.text
    report = _report(c, case)
    assert (report["state"], report["revision"]) == ("draft", 0)  # nothing was written


def test_the_words_are_kept_when_the_outcome_is_missing(c: TestClient) -> None:  # noqa: F811
    case = _case(c)
    url = f"/cases/{case['id']}"
    r = c.post(f"{url}/state", data=_form(c, url, impact="Two hours lost."), follow_redirects=False)
    assert r.headers["location"] == f"{url}?step=close&error=form"
    page = c.get(r.headers["location"]).text
    assert "Two hours lost.</textarea>" in page
    assert "Check the form" in page
    assert c.get(f"/api/v1/cases/{case['id']}").json()["state"] == "open"


def test_a_section_too_long_does_not_close_the_case(c: TestClient) -> None:  # noqa: F811
    case = _case(c)
    url = f"/cases/{case['id']}"
    data = _form(c, url, outcome="duplicate", impact="x" * (SECTION_MAX + 1))
    r = c.post(f"{url}/state", data=data, follow_redirects=False)
    assert "error=long" in r.headers["location"]
    assert "too long" in c.get(r.headers["location"]).text
    assert c.get(f"/api/v1/cases/{case['id']}").json()["state"] == "open"


def test_closing_through_the_api_finalises_too(c: TestClient) -> None:  # noqa: F811
    case = _case(c)
    url = f"/api/v1/cases/{case['id']}/report"
    c.put(url, json={"revision": 0, "sections": {"impact": "None."}})
    assert _end(c, case, "closed", outcome="attempt_blocked").status_code == 200
    assert _report(c, case)["state"] == "final"


def test_a_report_made_final_before_stays_so_until_the_case_reopens(
    c: TestClient,  # noqa: F811
) -> None:
    case = _case(c)
    url = f"/api/v1/cases/{case['id']}/report"
    c.put(url, json={"revision": 0, "sections": {"impact": "None."}})
    c.post(f"{url}/finalise", json={"revision": 1})
    _end(c, case, "contained")
    _end(c, case, "open")  # not contained after all: the case was never over
    assert _report(c, case)["state"] == "final"
    page = c.get(f"/cases/{case['id']}?step=close").text
    assert "The report is already final." in page
    assert 'name="impact"' not in page


def _row(sections: dict[str, str], ai: list[str] | None = None) -> CaseReport:
    return CaseReport(case_id="c", site_id="s", sections=sections, ai_sections=ai)


def test_merge_keeps_a_persons_words() -> None:
    seen = {"impact": digest(""), "open_points": digest("a")}
    # a draft landed in the section a person was writing: the person's words win
    row = _row({"impact": "by a model", "open_points": "a"}, ["impact"])
    assert merge(row, {"impact": "mine", "open_points": "a"}, seen) == ({"impact": "mine"}, [])
    # the person left the section empty: the draft stays
    assert merge(row, {"impact": "", "open_points": "a"}, seen) == ({}, [])
    # another person wrote in the same section: neither is lost in silence
    row = _row({"impact": "theirs", "open_points": "a"})
    assert merge(row, {"impact": "mine", "open_points": "b"}, seen) == (
        {"open_points": "b"},
        ["impact"],
    )
    # both wrote the same, or a browser sent its own line ends
    assert merge(row, {"impact": "theirs"}, seen) == ({}, [])
    assert merge(None, {"impact": " \r\n"}, seen) == ({}, [])


def test_a_draft_asked_from_the_step_saves_first(c: TestClient) -> None:  # noqa: F811
    case = _case(c)
    url = f"/cases/{case['id']}"
    r = c.post(f"{url}/report/draft", data=_form(c, url, impact="Mine."), follow_redirects=False)
    # no model is set here: the answer says so, and the words are safe
    assert r.headers["location"] == f"{url}?step=close&error=draft#close"
    assert _report(c, case)["sections"]["impact"] == "Mine."
    assert "No draft was asked" in c.get(f"{url}?step=close&error=draft").text


def test_the_status_line_asks_again_only_while_a_model_writes(c: TestClient) -> None:  # noqa: F811
    from .ingest_support import runtime_of

    case = _case(c)
    url = f"/cases/{case['id']}/report/status"
    assert "hx-get" not in c.get(url).text
    reporter = runtime_of(c).reporter
    assert reporter is not None
    reporter.pending.add(case["id"])
    try:
        assert f'hx-get="{url}"' in c.get(url).text
    finally:
        reporter.pending.discard(case["id"])


def test_another_persons_note_is_not_part_of_the_report_form(c: TestClient) -> None:  # noqa: F811
    case = _open(c)
    page = c.get(f"/cases/{case['id']}?step=close").text
    form = page[page.index('class="case-decide"') :]
    assert 'name="text"' not in form[: form.index("</form>")]


def test_every_value_of_the_facts_has_a_name_on_a_phone() -> None:
    root = Path(__file__).parents[1] / "src/teufelsberg"
    for path in (
        "web/templates/case_report_facts.html",
        "web/templates/history.html",
        "compliance/templates/compliance/stages.html",
    ):
        for cell in re.findall(r"<td[^>]*>", (root / path).read_text()):
            assert "data-label" in cell or "colspan" in cell, (path, cell)
