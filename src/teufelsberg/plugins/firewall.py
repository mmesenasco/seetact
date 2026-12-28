# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""What firewall plugins say in the same words, so that one correlation rule covers every
make: how a sign-in ended, that the configuration changed, and which device it was.
"""

from __future__ import annotations

from typing import Any

FIREWALL_ATTRIBUTES = frozenset({"change", "outcome", "user"})


def sign_in_facts(category: str, type_: str, attributes: dict[str, Any]) -> str | None:
    """Set ``outcome`` on a failed sign-in and ``change`` on a configuration change, and
    return the target of both: the firewall itself, by its name, so that attempts from
    many addresses meet. For plugins that report only the sign-ins that did not work."""
    if type_.endswith((".config_changed", ".config_defaulted")):
        attributes["change"] = "policy_changed"
    elif category == "authentication":
        attributes.setdefault("outcome", "failure")
    else:
        return None
    # SonicOS writes its serial number, not its name
    device = attributes.get("device") or attributes.get("sn")
    return str(device) if device else None
