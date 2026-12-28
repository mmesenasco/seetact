# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Authentication and authorization dependency (ADR 0011, 0015).

Every route declares its scope with ``Depends(require_scope(...))``; a test
fails if a route has none (except ``EXEMPT_PATHS``). Session-authenticated
state-changing requests must carry the session's CSRF token; bearer-token
requests carry no cookies and are exempt from CSRF.
"""

from __future__ import annotations

import hmac
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from fastapi import Request
from fastapi.routing import APIRoute
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.auth.sessions import SESSION_COOKIE, load_session
from teufelsberg.auth.tokens import find_active_token
from teufelsberg.db.models import ApiToken, User, UserSiteRole
from teufelsberg.decoys import record_use
from teufelsberg.display import DISPLAY_COOKIE
from teufelsberg.display import authenticate as display_auth
from teufelsberg.evidence.chain import GLOBAL_CHAIN
from teufelsberg.runtime import client_ip, get_runtime
from teufelsberg.vault import PII

Scope = Literal["read", "operate", "admin", "identity", "display"]
# operate: an analyst's work on what happened (ADR 0062): dismiss and expect events,
# exceptions, acknowledging the level, asking for a triage or an investigation, a device's
# criticality. admin holds it.
# identity: resolve personal data (ADR 0034): a grant per person, apart from the role
# (ADR 0062); a token holds it only when it lists it and its owner has it.
# display: the live display only (ADR 0041); readers hold it implicitly, and a paired screen
# holds nothing else. It is never granted to an API token.
SCOPES: frozenset[str] = frozenset({"read", "operate", "admin", "identity", "display"})
ROLES: tuple[str, ...] = ("viewer", "analyst", "admin")
ROLE_SCOPES: dict[str, frozenset[str]] = {
    "viewer": frozenset({"read"}),
    "analyst": frozenset({"read", "operate"}),
    "admin": frozenset({"read", "operate", "admin"}),
}
# /display/pair: a screen asking to be paired, before it has any credential (ADR 0041).
# the sign-in steps after the password check their own half-way session (ADR 0063)
EXEMPT_PATHS: frozenset[str] = frozenset(
    {
        "/healthz",
        "/readyz",
        "/login",
        "/login/code",
        "/login/enrol",
        "/login/key/options",
        "/login/key",
        "/login/enrol-key/options",
        "/login/enrol-key",
        "/login/cancel",
        "/login/oidc",
        "/login/oidc/callback",
        "/display/pair",
    }
)
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
CSRF_HEADER = "X-CSRF-Token"
SCOPE_ATTR = "__teufelsberg_scope__"
# set on a route's dependency when an admin of one site may call it: the handler then
# checks the site (ADR 0062, point 3); without it, ``admin`` means an admin of all sites
ANY_SITE_ATTR = "__teufelsberg_any_site__"


@dataclass(frozen=True)
class Principal:
    """Who is asking and what they may do (ADR 0062).

    ``scopes`` is what they hold on at least one site: a route's scope is checked against
    it. ``all_sites`` is what they hold on every site, ``site_scopes`` what a role on one
    named site adds. A handler that touches a site's data asks ``can(scope, site_id)``.
    """

    user_id: str
    scopes: frozenset[str]
    via: Literal["session", "token", "display"]
    session_raw: str | None = None
    csrf_secret: str | None = None
    token_id: str | None = None
    display_id: str | None = None
    display_name: str | None = None
    display_site_id: str | None = None
    all_sites: frozenset[str] = frozenset()
    site_scopes: Mapping[str, frozenset[str]] = field(default_factory=dict)
    # the sites the person has a role on; None: all of them
    sites: frozenset[str] | None = frozenset()

    def can(self, scope: str, site_id: str) -> bool:
        if self.via == "display":
            return scope == "display" and site_id == self.display_site_id
        if scope == "identity":  # a grant per person, on their sites (ADR 0062)
            return "identity" in self.scopes and (self.sites is None or site_id in self.sites)
        return scope in self.all_sites or scope in self.site_scopes.get(site_id, frozenset())

    @property
    def instance_admin(self) -> bool:
        """An admin of all sites: instance-wide settings are theirs (ADR 0062, point 3)."""
        return self.via != "display" and "admin" in self.all_sites

    @property
    def every_site(self) -> bool:
        """Reads every site: instance-wide figures (metrics, status) are theirs to see."""
        return self.via != "display" and "read" in self.all_sites


class NotAuthenticated(Exception):
    """Handled by the app: 401 for the API, redirect to /login for pages."""


class Forbidden(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def effective_scopes(granted: list[Any] | frozenset[str]) -> frozenset[str]:
    """What a list of scopes allows: admin holds operate and read, operate holds read,
    read holds the display. identity is never implied."""
    scopes = frozenset(str(s) for s in granted) & (SCOPES - {"display"})
    if "admin" in scopes:
        scopes |= {"operate", "read"}
    if "operate" in scopes:
        scopes |= {"read"}
    return scopes | {"display"} if "read" in scopes else scopes


@dataclass(frozen=True)
class Access:
    """What a person can do now: on at least one site, on all sites, per named site."""

    scopes: frozenset[str]
    all_sites: frozenset[str]
    site_scopes: Mapping[str, frozenset[str]]
    sites: frozenset[str] | None  # the sites the person has a role on; None: all

    def capped(self, granted: frozenset[str], site_ids: Iterable[str] | None = None) -> Access:
        """A token: never more than its owner (ADR 0062, point 6). Limited to
        ``site_ids``, what the owner holds on all sites applies on those only, each as
        the owner can now act there, and a site the owner lost is gone."""
        if site_ids is None:
            return Access(
                self.scopes & granted,
                self.all_sites & granted,
                {k: v & granted for k, v in self.site_scopes.items()},
                self.sites,
            )
        chosen = frozenset(site_ids)
        if self.sites is not None:
            chosen &= self.sites
        per_site = {
            site_id: scopes
            for site_id in chosen
            if (scopes := (self.all_sites | self.site_scopes.get(site_id, frozenset())) & granted)
        }
        scopes = frozenset().union(*per_site.values())
        if "identity" in self.scopes & granted and "read" in scopes:
            scopes |= {"identity"}
        return Access(scopes, frozenset(), per_site, frozenset(per_site))


def _role_scopes(role: str | None) -> frozenset[str]:
    return effective_scopes(ROLE_SCOPES.get(role or "", frozenset()))


def site_role_scopes(role: str) -> frozenset[str]:
    """What a role on one named site allows there. An admin of one site manages that
    site's sources, inventory, notifications and displays; instance-wide settings need an
    admin of all sites (ADR 0062, point 3)."""
    return _role_scopes(role)


def user_access(user: User, site_roles: Mapping[str, str]) -> Access:
    """A person's access (ADR 0062): their role on all sites, their roles on named sites
    and identity when granted."""
    all_sites = _role_scopes(user.role)
    per_site = {
        site_id: scopes
        for site_id, role in site_roles.items()
        if (scopes := site_role_scopes(role) - all_sites)
    }
    scopes = all_sites.union(*per_site.values())
    if user.identity and "read" in scopes:
        scopes |= {"identity"}
    sites = None if all_sites else frozenset(site_roles)
    return Access(scopes, all_sites, per_site, sites)


def user_scopes(user: User) -> frozenset[str]:
    """What a person can do on all sites, with identity when granted."""
    return user_access(user, {}).scopes


async def load_access(session: AsyncSession, user: User) -> Access:
    rows = await session.execute(
        select(UserSiteRole.site_id, UserSiteRole.role).where(UserSiteRole.user_id == user.id)
    )
    return user_access(user, {site_id: role for site_id, role in rows.all()})


async def _token_principal(session: AsyncSession, token: ApiToken) -> Principal | None:
    owner = await session.get(User, token.user_id)
    if owner is None or owner.disabled:
        return None
    # never more than its owner can do now (ADR 0062, point 6)
    access = (await load_access(session, owner)).capped(
        effective_scopes(token.scopes), token.site_ids
    )
    return Principal(
        user_id=token.user_id,
        scopes=access.scopes,
        via="token",
        token_id=token.id,
        all_sites=access.all_sites,
        site_scopes=access.site_scopes,
        sites=access.sites,
    )


async def _authenticate(request: Request) -> Principal | None:
    runtime = get_runtime(request)
    auth_header = request.headers.get("authorization", "")
    decoy: str | None = None
    async with runtime.sessionmaker.begin() as session:
        if auth_header.lower().startswith("bearer "):
            token = await find_active_token(session, auth_header[7:].strip())
            if token is None:
                return None
            if not token.decoy:
                return await _token_principal(session, token)
            decoy = token.id  # never accepted (ADR 0065); recorded below
        else:
            raw = request.cookies.get(SESSION_COOKIE)
            loaded = await load_session(session, raw, runtime.settings.auth) if raw else None
            if loaded is not None:
                sess, user = loaded
                access = await load_access(session, user)
                return Principal(
                    user_id=user.id,
                    scopes=access.scopes,
                    via="session",
                    session_raw=raw,
                    csrf_secret=sess.csrf_secret,
                    all_sites=access.all_sites,
                    site_scopes=access.site_scopes,
                    sites=access.sites,
                )
    # outside the transaction above: these write on their own
    if decoy is not None:
        await _decoy(request, decoy)
        return None
    return await _display(request)


async def _decoy(request: Request, token_id: str) -> None:
    """A decoy token was presented: the same 401 as a wrong one, and a record."""
    await record_use(get_runtime(request).writer, "token", token_id, client_ip(request))


async def _display(request: Request) -> Principal | None:
    """A paired screen (ADR 0041): its cookie grants the `display` scope and nothing else."""
    raw = request.cookies.get(DISPLAY_COOKIE)
    if not raw:
        return None
    shown = await display_auth(get_runtime(request), raw, client_ip(request))
    if shown is None:
        return None
    return Principal(
        user_id=f"display:{shown.id}",
        scopes=frozenset({"display"}),
        via="display",
        display_id=shown.id,
        display_name=shown.name,
        display_site_id=shown.site_id,
    )


async def _csrf_ok(request: Request, principal: Principal) -> bool:
    if principal.via == "display":
        return request.method in SAFE_METHODS  # a screen only reads
    if principal.via != "session" or request.method in SAFE_METHODS:
        return True
    expected = principal.csrf_secret or ""
    supplied = request.headers.get(CSRF_HEADER, "")
    if not supplied and request.headers.get("content-type", "").startswith(
        ("application/x-www-form-urlencoded", "multipart/form-data")
    ):
        form = await request.form()
        value = form.get("csrf_token")
        supplied = value if isinstance(value, str) else ""
    return bool(expected) and hmac.compare_digest(expected, supplied)


async def _check(
    request: Request, principal: Principal, scope: Scope, any_site: bool = False
) -> None:
    if not await _csrf_ok(request, principal):
        raise Forbidden("CSRF token missing or invalid")
    # ``admin`` is an instance setting unless the route checks the site (ADR 0062)
    held = principal.all_sites if scope == "admin" and not any_site else principal.scopes
    if scope not in held:
        runtime = get_runtime(request)
        await runtime.writer.append_audit(
            chain_id=GLOBAL_CHAIN,
            site_id=None,
            actor_type="user",
            actor_id=principal.user_id,
            action="auth.scope_denied",
            subject=f"route:{request.method} {request.url.path}",
            details={
                "required": scope,
                "via": principal.via,
                "token_id": principal.token_id,
                "client_ip": PII("ip", client_ip(request)),
            },
        )
        raise Forbidden(f"scope '{scope}' required")


def require_scope(
    scope: Scope, *, any_site: bool = False
) -> Callable[[Request], Awaitable[Principal]]:
    """The route needs ``scope``. For ``admin``, an admin of all sites, unless
    ``any_site``: then an admin of any site gets in and the handler checks the site with
    ``teufelsberg.auth.sites`` (ADR 0062, point 3)."""

    async def dependency(request: Request) -> Principal:
        principal = await _authenticate(request)
        if principal is None:
            raise NotAuthenticated
        await _check(request, principal, scope, any_site)
        return principal

    setattr(dependency, SCOPE_ATTR, scope)
    setattr(dependency, ANY_SITE_ATTR, any_site)
    return dependency


def optional_scope(scope: Scope) -> Callable[[Request], Awaitable[Principal | None]]:
    """Like ``require_scope``, but an anonymous request gets None instead of a redirect to
    the login page: the live display shows its pairing screen then (ADR 0041)."""

    async def dependency(request: Request) -> Principal | None:
        principal = await _authenticate(request)
        if principal is not None:
            await _check(request, principal, scope)
        return principal

    setattr(dependency, SCOPE_ATTR, scope)
    return dependency


def api_routes(app: Any) -> list[tuple[str, APIRoute]]:
    """Every API route of an app with its full path. FastAPI 0.16x keeps included routers
    as one entry each (``_IncludedRouter``), so walking ``app.routes`` alone finds none of
    their routes: the scope tests use this instead."""
    out: list[tuple[str, APIRoute]] = []

    def walk(routes: list[Any], prefix: str) -> None:
        for route in routes:
            if isinstance(route, APIRoute):
                out.append((prefix + route.path, route))
            elif hasattr(route, "original_router"):
                context = getattr(route, "include_context", None)
                walk(route.original_router.routes, prefix + str(getattr(context, "prefix", "")))

    walk(list(app.routes), "")
    return out


def route_any_site(route: APIRoute) -> bool:
    """Whether an admin of one site may call the route (it checks the site itself)."""
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        if getattr(dep.call, SCOPE_ATTR, None) is not None:
            return bool(getattr(dep.call, ANY_SITE_ATTR, False))
        stack.extend(dep.dependencies)
    return False


def route_scope(route: APIRoute) -> str | None:
    """The scope a route requires, found in its dependency tree (None if it declares none)."""
    stack = list(route.dependant.dependencies)
    while stack:
        dep = stack.pop()
        scope = getattr(dep.call, SCOPE_ATTR, None)
        if scope is not None:
            return str(scope)
        stack.extend(dep.dependencies)
    return None
