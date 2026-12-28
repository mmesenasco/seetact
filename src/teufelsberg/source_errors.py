# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""A source's last error in words: what it means and what to do (issue: the 429 seen on an
indicator list said only "HTTP 429 from the feed").

The words come from the error's snake_case code and the HTTP status the tool answered with,
never from the tool's own text, which is third-party input. ``None`` when nothing better
than the stored message can be said.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from teufelsberg.i18n import N_, _


def _ago(delta: timedelta) -> str:
    from teufelsberg.web.views import ago

    return ago(delta)


def status_text(status: int) -> str:
    if status in (401, 403):
        return _(
            "The provider refused the request (HTTP {status}): the key is wrong, has expired "
            "or lacks a permission. Check it with the provider, and replace it under "
            "Credentials if it changed."
        ).format(status=status)
    if status == 404:
        return _(
            "Nothing was found at this address (HTTP 404): the provider may have moved or "
            "renamed it. Check the address in the source's options."
        )
    if status == 410:
        return _(
            "The provider no longer publishes this (HTTP 410). Look for its replacement on "
            "the provider's site, or retire the source."
        )
    if status in (408, 504):
        return _(
            "The provider did not answer in time (HTTP {status}). seetact tries again at the "
            "next read; nothing to change on your side unless it lasts."
        ).format(status=status)
    if 500 <= status < 600:
        return _(
            "The provider has a problem of its own (HTTP {status}). seetact tries again at "
            "the next read; nothing to change on your side unless it lasts."
        ).format(status=status)
    if 400 <= status < 500:
        return _(
            "The provider refused the request (HTTP {status}). Check the source's options "
            "against the provider's instructions."
        ).format(status=status)
    return _("The provider answered with an error (HTTP {status}).").format(status=status)


_CODES = {
    "fetch_failed": N_(
        "seetact could not reach the provider. Check that this machine can reach the "
        "internet, and the address in the source's options."
    ),
    "redirect_with_key": N_(
        "The provider sends the request on to another address. seetact does not follow it "
        "with your key: use the address it points to."
    ),
    "insecure_url": N_("The address must start with https://."),
    "tls_untrusted": N_(
        "The server's certificate is not signed by an authority seetact trusts. If the "
        "server has its own certificate authority, give its certificate in the source's "
        "options (Certificate authority)."
    ),
    "tls_client_refused": N_(
        "The server asks for a client certificate, or refused the one given: set or check "
        "Client certificate and its key in the source's options."
    ),
    "client_certificate_unreadable": N_(
        "The client certificate cannot be read: paste it in PEM, with its chain, from "
        "-----BEGIN CERTIFICATE----- to the end."
    ),
    "client_key_unreadable": N_(
        "The client certificate's key cannot be read, or its password is wrong: paste the "
        "key in PEM and check the password."
    ),
    "client_key_mismatch": N_(
        "The key given is not the client certificate's: paste the key that goes with it."
    ),
    "client_certificate_expired": N_(
        "The client certificate has expired: ask the provider for a new one and replace it."
    ),
    "ca_unreadable": N_(
        "The certificate authority in the source's options cannot be read: paste the "
        "certificate in PEM, from -----BEGIN CERTIFICATE----- to the end."
    ),
    "too_large": N_("What the provider sent is larger than the limit seetact accepts."),
    "too_many_indicators": N_(
        "The list holds more indicators than the source accepts: raise the limit in its "
        "options, or choose a smaller list."
    ),
    "web_page": N_(
        "The address returns a web page, not a list: the list may have moved, or the "
        "provider now asks for a sign-in. Check the address on the provider's site; until "
        "then the last good list, if any, stays in use."
    ),
    "no_addresses": N_(
        "Nothing the address returned is an IP address or a network, so there is no list "
        "to use. Check the address, and the format and column in the source's options."
    ),
    "mostly_unreadable": N_(
        "Almost nothing the address returned could be read as a list: it may be an error "
        "page or another format. The last good list, if any, stays in use."
    ),
    "empty_list": N_(
        "The provider sent an empty list after a full one: seetact keeps the last one. "
        "If the provider really emptied it, retire the source."
    ),
    "key_unreadable": N_("seetact cannot read the key: set it again under Credentials."),
    "key_invalid": N_("The stored key is not usable: set it again under Credentials."),
}


def _certificate_text(
    code: str, state: Mapping[str, Any] | None, now: datetime, last_good: datetime | None
) -> str:
    """A server's certificate that changed or expired. The names are the certificates'
    own, so anyone who answers at the address chose the new ones: they are quoted."""
    from teufelsberg.feeds import REFUSED_KEY, SERVER_KEY

    shown = (state or {}).get(REFUSED_KEY) or {}
    good = ((state or {}).get(SERVER_KEY) or {}).get(shown.get("server")) or {}
    if code == "tls_expired":
        return _(
            "The server's certificate expired on {date}. Whoever runs the server must renew "
            "it; nothing to change in seetact."
        ).format(date=shown.get("expires") or _("an unknown date"))
    parts = [_("The server's certificate is not the one of the last good read.")]
    if last_good is not None:
        parts[0] = _("The server's certificate is not the one of the last good read, {ago} ago.")
        parts[0] = parts[0].format(ago=_ago(now - last_good))
    if good and shown:
        parts.append(
            _(
                "It was \u201c{subject}\u201d, issued by \u201c{issuer}\u201d. Now it is "
                "\u201c{new_subject}\u201d, issued by \u201c{new_issuer}\u201d."
            ).format(
                subject=good.get("subject"),
                issuer=good.get("issuer"),
                new_subject=shown.get("subject"),
                new_issuer=shown.get("issuer"),
            )
        )
    parts.append(
        _(
            "If nobody changed the server, something else may be answering at its address: "
            "check the DNS, the router and any proxy, and do not trust the new certificate. "
            "If you changed it yourself, give its certificate authority in the source's "
            "options."
        )
    )
    return " ".join(parts)


def error_text(
    code: str | None,
    status: int | None,
    *,
    now: datetime,
    retry_until: datetime | None = None,
    last_good: datetime | None = None,
    state: Mapping[str, Any] | None = None,
) -> str | None:
    """The error in words, with what to do; ``None`` when the code is not known here.
    ``state``: the source's plugin state, for what it keeps of the server's certificate."""
    if code in ("tls_changed", "tls_expired"):
        return _certificate_text(code, state, now, last_good)
    if code == "rate_limited":
        parts = [
            _("The provider is limiting requests (HTTP {status}): seetact asked too often.").format(
                status=status or 429
            )
        ]
        if retry_until is not None and retry_until > now:
            parts.append(
                _("It asked to wait: seetact reads again in {wait}.").format(
                    wait=_ago(retry_until - now)
                )
            )
        else:
            parts.append(_("seetact waits a full interval before reading again."))
        if last_good is not None:
            parts.append(
                _("Meanwhile, what it read {ago} ago stays in use.").format(
                    ago=_ago(now - last_good)
                )
            )
        else:
            parts.append(_("Nothing has been read from it yet."))
        parts.append(
            _(
                "If it happens often, read less often: some providers publish a new "
                "version only once an hour."
            )
        )
        return " ".join(parts)
    if status is not None:
        return status_text(status)
    if code in _CODES:
        return _(_CODES[code])
    return None
