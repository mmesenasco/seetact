# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Translation layer (docs/design/ui-ia.md, Internationalization).

English only for now: these are pass-throughs, so every user-facing string is
already marked and a catalogue can be added later without touching call sites.
Never build sentences by concatenating translated fragments; use placeholders.
"""

from __future__ import annotations


def _(message: str) -> str:
    """Mark a user-facing string for translation."""
    return message


def N_(message: str) -> str:
    """Mark a string for translation where it is defined (a plugin's option title), to be
    translated with ``_()`` where it is shown."""
    return message


def ngettext(singular: str, plural: str, n: int) -> str:
    return singular if n == 1 else plural
