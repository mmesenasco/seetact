# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""The second attempt after an invalid answer says what was wrong (ADR 0047).

A model that cited something that is not in its input, or broke the schema, was asked the
same thing again and often made the same mistake. The retry now adds one fixed message
from seetact: what was refused and, for references, the only ones it may cite. It never
carries the refused answer (model text, possibly echoing attacker input) and holds no
personal data: only the aliases and event references the model already saw.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from teufelsberg.ai.providers import Message

# a numbered reference (an event e3, a check c5, a report's k1) or an alias (ip-2,
# host-1:443, step-4): pseudonyms, safe to send
REF = re.compile(r"^([a-z]\d{1,3}|[a-z]{1,12}-\d{1,4}(:\d{1,5})?|[a-z]{1,12})$")
MAX_LISTED = 80


def _key(ref: str) -> tuple[str, int, str]:
    m = re.match(r"^([a-z]+)-?(\d*)", ref)
    return (m.group(1), int(m.group(2) or 0), ref) if m else (ref, 0, ref)


def listed(refs: Iterable[str]) -> str:
    """The references, sorted and comma-separated, at most ``MAX_LISTED``."""
    shown = sorted((r for r in set(refs) if REF.match(r)), key=_key)
    return ", ".join(shown[:MAX_LISTED])


def allowed_line(refs: Iterable[str], field: str = "relies_on") -> str:
    """Said before the input: the only values ``field`` may hold."""
    return (
        f"The references in this input, the only values {field} may hold: "
        f"{listed(refs)}. Names of lists, networks, scenarios or tools are not references."
        "\n\n"
    )


def correction(code: str, refs: Iterable[str], field: str = "relies_on") -> Message:
    """The fixed message added to a retry: what made the previous answer invalid."""
    if code == "unknown_reference":
        text = (
            f"Your previous answer was refused: {field} held values that are not "
            f"references of this input. {field} may hold only these: {listed(refs)}. "
            "Write names of lists, networks, scenarios or tools in the text, never in "
            f"{field}. Answer again, in the same schema."
        )
    elif code == "report_required":
        text = (
            "Your previous answer was refused: this is the last turn, and it held no "
            "report. Write the report now, in the same schema."
        )
    elif code == "empty_turn":
        text = (
            "Your previous answer was refused: it asked for no check and wrote no "
            "report. Ask for at least one check, or write the report."
        )
    elif code == "link":
        text = (
            "Your previous answer was refused: it held a link or a web address. Write "
            "none. Answer again, in the same schema."
        )
    else:
        text = (
            "Your previous answer was refused: it did not match the schema. Answer "
            "again with one JSON object in the schema, nothing else."
        )
    return {"role": "user", "content": text}
