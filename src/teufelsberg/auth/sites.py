# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Site filtering (ADR 0062, point 2): everything a person sees and does is limited to
their sites. A site, or a record of a site, they cannot read answers 404, never 403, so
its existence is not revealed; on a site they read, an action they may not take is 403.
"""

from __future__ import annotations

from fastapi import HTTPException

from teufelsberg.auth.scopes import Forbidden, Principal
from teufelsberg.runtime import Runtime

SITE_NOT_FOUND = "site not found"


def visible_sites(runtime: Runtime, p: Principal, scope: str = "read") -> dict[str, str]:
    """The sites (name -> id, by name) on which the person holds ``scope``."""
    return {
        name: site_id for name, site_id in sorted(runtime.site_ids.items()) if p.can(scope, site_id)
    }


def visible_site_ids(runtime: Runtime, p: Principal, scope: str = "read") -> set[str]:
    return set(visible_sites(runtime, p, scope).values())


def ensure_site(
    p: Principal, site_id: str, scope: str = "read", missing: str = "not found"
) -> None:
    """A record of ``site_id``: 404 (``missing``) when the person cannot read that site,
    403 when they read it but may not do ``scope`` there."""
    if not p.can("read", site_id) and not p.can(scope, site_id):
        raise HTTPException(404, missing)
    if not p.can(scope, site_id):
        raise Forbidden(f"scope '{scope}' required on this site")


def site_id_for(runtime: Runtime, p: Principal, name: str, scope: str = "read") -> str:
    """A site named in a request: its id, or 404 when unknown or not the person's."""
    site_id = runtime.site_ids.get(name)
    if site_id is None:
        raise HTTPException(404, SITE_NOT_FOUND)
    ensure_site(p, site_id, scope, SITE_NOT_FOUND)
    return site_id


def chosen_site(runtime: Runtime, p: Principal, name: str | None) -> tuple[str, str]:
    """The site a page shows: the one asked for, else the person's first. 404 when the
    person reads no site at all, or asked for one that is not theirs."""
    if name:
        return name, site_id_for(runtime, p, name)
    sites = visible_sites(runtime, p)
    if not sites:
        raise HTTPException(404, SITE_NOT_FOUND)
    first = next(iter(sites))
    return first, sites[first]


def check_new_on(runtime: Runtime, p: Principal, name: object, scope: str = "admin") -> None:
    """Something is about to be created on the site a request names (a field that the
    handler validates after). A person holding ``scope`` on all sites passes, so an unknown
    name still gets the handler's own error; anyone else needs ``scope`` on that site,
    and a site that is not theirs answers 404."""
    if scope in p.all_sites:
        return
    if not isinstance(name, str):
        raise HTTPException(404, SITE_NOT_FOUND)
    site_id_for(runtime, p, name, scope)
