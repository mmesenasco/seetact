# SPDX-FileCopyrightText: 2026 Massimiliano Mesenasco
# SPDX-License-Identifier: AGPL-3.0-only
"""Vendor security advisories in CSAF 2.0, matched against the inventory (ADR 0021, 0027).

KEV barely covers OT. Industrial vendors and CERTs publish their advisories as
CSAF documents: CISA (ICS and medical), Siemens ProductCERT, and the vendors
CERT@VDE hosts (Festo, KUKA, HIMA, ifm…). This core feed reads the providers a
site chooses and tells it when an advisory names a product of its inventory.

- **Discovery.** Each provider is a ``provider-metadata.json`` (CSAF section 7)
  or a distribution directory. From the metadata: the first TLP:WHITE/CLEAR
  distribution, either a directory with ``changes.csv`` or a ROLIE feed.
- **Incremental.** Only documents changed since the provider's cursor are
  fetched; the first run looks back ``since_days``. At most ``max_documents``
  per provider and poll; the rest follows at the next poll.
- **Integrity.** HTTPS and the ``.sha512``/``.sha256`` the provider publishes
  next to each document, then its OpenPGP signature (``.asc``), checked with
  ``sqv`` (ADR 0036) against the keys the provider metadata lists. The signing
  key is pinned: from ``fingerprints`` in the configuration, or on first use
  (audited as ``csaf.key_pinned``). An invalid signature or a different
  signing key refuses the document and marks the source failing; a missing
  signature is accepted as unverified unless signatures are required.
  Documents read from a folder are not verified.
- **Limits.** Every body is size-capped and schema-checked; a provider that
  cannot be read marks the source failing, never "no advisories".
- **Matching.** Affected products (``known_affected``, ``first_affected``,
  ``last_affected``; never ``fixed``) are compared with each inventory item:
  first by the CPE or PURL the advisory gives (``product_identification_helper``)
  against the item's own (ADR 0051), then by vendor and product name and the
  aliases (exact, or the item's name as a prefix of a longer product name: a
  product family). Each match records its basis. The version answers
  yes, no or "cannot tell" (feeds/versions.py); "cannot tell", a family match
  and an item without a version all give ``version_certain = false``.
- **Events**, as for KEV: ``csaf.baseline`` once per item on its first
  evaluation, then ``csaf.match`` per new advisory and ``csaf.updated`` when a
  matched advisory gets a new revision.
- Advisories are kept in compact form (``csaf_advisory``), so an inventory
  change is evaluated against what is already known, without refetching.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar, Literal
from urllib.parse import urljoin

import httpx2 as httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from teufelsberg.config import normalise_name
from teufelsberg.cpe import ANY as CPE_ANY
from teufelsberg.cpe import CpeError
from teufelsberg.cpe import parse as parse_cpe
from teufelsberg.db.engine import add_new
from teufelsberg.db.models import (
    CsafAdvisory,
    CsafCursor,
    CsafMatch,
    CsafProviderKey,
    InventoryItem,
)
from teufelsberg.feeds import CoreFeed, FeedCore
from teufelsberg.feeds.http import FeedError, get
from teufelsberg.feeds.names import replace_names
from teufelsberg.feeds.openpgp import Sqv, normalise_fingerprint
from teufelsberg.feeds.versions import Answer, in_range, same_version
from teufelsberg.i18n import N_
from teufelsberg.plugins.api import (
    MAIN,
    OFFLINE_KEY,
    EventIn,
    OfflineFileRef,
    PluginContext,
)
from teufelsberg.purl import PurlError
from teufelsberg.purl import key as purl_key
from teufelsberg.purl import read as read_purl

MAX_DOCUMENT_BYTES = 15 * 1024 * 1024
MAX_INDEX_BYTES = 20 * 1024 * 1024
MAX_PRODUCTS = 2_000
MAX_CVES_SHOWN = 20
TIMEOUT_S = 60.0
OPEN_TLP = frozenset({"WHITE", "CLEAR"})
SEVERITY_BASELINE = 40
UNCERTAIN_PENALTY = 15
AFFECTED = ("known_affected", "first_affected", "last_affected")
MAX_KEYS = 5
MAX_KEY_BYTES = 1024 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024


# --- options --------------------------------------------------------------------------


class ProviderOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(pattern=r"^[a-z0-9][a-z0-9_.-]{0,62}$")
    url: str = Field(pattern=r"^https://", max_length=2048)  # provider-metadata.json or dir/
    ot: bool = False  # an industrial vendor or CERT: its matches carry ``ot: true``
    require_hash: bool = True
    # Signing keys to accept (OpenPGP fingerprints); empty: pin the first one seen.
    fingerprints: list[str] = Field(default_factory=list, max_length=MAX_KEYS)
    require_signature: bool = False  # refuse unsigned documents from this provider
    # A directory provider has no metadata: where its public key is.
    key_url: str | None = Field(default=None, pattern=r"^https://", max_length=2048)

    @field_validator("fingerprints")
    @classmethod
    def _fingerprints(cls, value: list[str]) -> list[str]:
        cleaned = []
        for raw in value:
            fpr = normalise_fingerprint(raw)
            if fpr is None:
                raise ValueError(f"{raw!r} is not an OpenPGP fingerprint")
            cleaned.append(fpr)
        return sorted(set(cleaned))


class CsafOptions(BaseModel):
    model_config = ConfigDict(extra="forbid")
    providers: list[ProviderOptions] = Field(
        default_factory=list,
        max_length=50,
        title=N_("Providers"),
        description=N_(
            "The CSAF providers to follow: a name, an address and the signing keys each."
        ),
        json_schema_extra=MAIN,
    )
    directory: OfflineFileRef | None = Field(
        default=None,
        title=N_("Offline folder"),
        description=N_("A folder of CSAF documents, read instead of the providers."),
    )
    directory_ot: bool = Field(
        default=True,
        title=N_("The offline folder holds industrial (OT) advisories"),
        description=N_("Matches from the folder are marked as OT."),
        json_schema_extra={OFFLINE_KEY: True},
    )
    since_days: int = Field(
        default=365,
        ge=1,
        le=3650,
        title=N_("First look back"),
        description=N_("The first check reads documents changed in this many days."),
    )
    max_documents: int = Field(
        default=300,
        ge=1,
        le=5000,
        title=N_("Documents per check"),
        description=N_(
            "At most this many documents per provider and check; the rest follow at the next check."
        ),
    )
    interval_h: int = Field(
        default=12,
        ge=1,
        le=168,
        title=N_("Check every"),
        description=N_("How often seetact fetches it again."),
    )
    # required: every document needs a valid signature; optional: verified where
    # possible (sqv present, key published); off: not checked.
    verify_signatures: Literal["required", "optional", "off"] = Field(
        default="optional",
        title=N_("Signature check"),
        description=N_(
            "required: every document needs a valid signature. optional: checked where the "
            "provider publishes a key. off: not checked."
        ),
    )


# --- advisories -----------------------------------------------------------------------


@dataclass(frozen=True)
class Product:
    vendor: str  # normalised; "" for a leaf named only by an identifier
    product: str  # normalised
    version: str | None = None  # product_version, else the identifier's version
    range: str | None = None  # product_version_range
    cpe: str | None = None  # part:vendor:product from product_identification_helper
    purl: str | None = None  # pkg:type/namespace/name from it (ADR 0051)


def _identifiers(leaf: Mapping[str, Any]) -> tuple[str | None, str | None, str | None]:
    """(cpe key, purl key, the version they carry) from a leaf's identification helper;
    a wrong identifier is ignored, never fatal."""
    helper = leaf.get("product_identification_helper")
    if not isinstance(helper, Mapping):
        return None, None, None
    cpe = purl = version = None
    if isinstance(helper.get("cpe"), str):
        try:
            found = parse_cpe(helper["cpe"])
            cpe = found.key
            version = found.version if found.version not in CPE_ANY else None
        except CpeError:
            pass
    if isinstance(helper.get("purl"), str):
        try:
            package = read_purl(helper["purl"])
            purl = purl_key(package)
            version = package.version or version
        except PurlError:
            pass
    return cpe, purl, (_clip(version, 100) if version else None)


@dataclass(frozen=True)
class Advisory:
    tracking_id: str
    revision: str
    title: str
    released_at: datetime | None
    cvss: float | None
    cves: list[str]
    products: list[Product]


def _clip(value: Any, n: int) -> str:
    return " ".join(str(value or "").split())[:n]


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _leaves(tree: Mapping[str, Any]) -> dict[str, Product]:
    """product_id -> Product, from the vendor / product_name / version branches."""
    found: dict[str, Product] = {}

    def walk(branches: Any, vendor: str, product: str, depth: int) -> None:
        if not isinstance(branches, list) or depth > 12:
            return
        for branch in branches[:MAX_PRODUCTS]:
            if not isinstance(branch, Mapping):
                continue
            category = branch.get("category")
            name = _clip(branch.get("name"), 200)
            v, p = vendor, product
            version = rng = None
            if category == "vendor":
                v = normalise_name(name)
            elif category in ("product_name", "product_family"):
                p = normalise_name(name)
            elif category == "product_version":
                version = name
            elif category == "product_version_range":
                rng = name
            leaf = branch.get("product")
            if (
                isinstance(leaf, Mapping)
                and isinstance(leaf.get("product_id"), str)
                and len(found) < MAX_PRODUCTS
            ):
                cpe, purl, carried = _identifiers(leaf)
                if (v and p) or cpe or purl:
                    found[leaf["product_id"]] = Product(
                        v, p, version or (None if rng else carried), rng, cpe, purl
                    )
            walk(branch.get("branches"), v, p, depth + 1)

    walk(tree.get("branches"), "", "", 0)
    for leaf in (tree.get("full_product_names") or [])[:MAX_PRODUCTS]:
        if not isinstance(leaf, Mapping) or not isinstance(leaf.get("product_id"), str):
            continue
        cpe, purl, carried = _identifiers(leaf)
        if (cpe or purl) and leaf["product_id"] not in found and len(found) < MAX_PRODUCTS:
            found[leaf["product_id"]] = Product("", "", carried, None, cpe, purl)
    return found


def parse_advisory(body: bytes) -> Advisory:
    try:
        data = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError("the document is not JSON", code="not_json") from exc
    if not isinstance(data, Mapping) or not isinstance(data.get("document"), Mapping):
        raise FeedError("not a CSAF document", code="invalid_document")
    document = data["document"]
    tracking = document.get("tracking")
    if not isinstance(tracking, Mapping) or not isinstance(tracking.get("id"), str):
        raise FeedError("the document has no tracking id", code="invalid_document")
    tree = data.get("product_tree")
    leaves = _leaves(tree) if isinstance(tree, Mapping) else {}
    affected: set[str] = set()
    cves: list[str] = []
    cvss: float | None = None
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, Mapping):
            continue
        status = vuln.get("product_status") or {}
        if isinstance(status, Mapping):
            for key in AFFECTED:
                affected.update(x for x in status.get(key) or [] if isinstance(x, str))
        cve = vuln.get("cve")
        if isinstance(cve, str) and cve.startswith("CVE-") and cve not in cves:
            cves.append(cve[:30])
        for score in vuln.get("scores") or []:
            for key in ("cvss_v4", "cvss_v3", "cvss_v2"):
                value = (
                    (score.get(key) or {}).get("baseScore") if isinstance(score, Mapping) else None
                )
                if isinstance(value, int | float) and 0 <= value <= 10:
                    cvss = max(cvss or 0.0, float(value))
    products = sorted(
        {leaves[pid] for pid in affected if pid in leaves},
        key=lambda p: (p.vendor, p.product, p.version or "", p.range or ""),
    )
    return Advisory(
        tracking_id=_clip(tracking["id"], 200),
        revision=_clip(tracking.get("version") or tracking.get("current_release_date"), 100),
        title=_clip(document.get("title"), 300),
        released_at=_when(tracking.get("current_release_date")),
        cvss=cvss,
        cves=cves[:200],
        products=products,
    )


# --- fetching -------------------------------------------------------------------------


@dataclass(frozen=True)
class Change:
    url: str
    changed_at: datetime
    hash_url: str | None = None
    signature_url: str | None = None


def _json(body: bytes, what: str) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FeedError(f"the {what} is not JSON", code="invalid_index") from exc


async def changes(http: httpx.AsyncClient, url: str, since: datetime) -> list[Change]:
    """Documents changed after ``since``, oldest first, from a provider or a directory."""
    if url.endswith("/"):
        return await _directory(http, url, since)
    meta = _json(await get(http, url, MAX_INDEX_BYTES), "provider metadata")
    for dist in (meta.get("distributions") if isinstance(meta, Mapping) else None) or []:
        if not isinstance(dist, Mapping):
            continue
        directory = dist.get("directory_url")
        if isinstance(directory, str):
            return await _directory(http, urljoin(url, directory.rstrip("/") + "/"), since)
        for feed in (dist.get("rolie") or {}).get("feeds") or []:
            if isinstance(feed, Mapping) and str(feed.get("tlp_label", "")).upper() in OPEN_TLP:
                return await _rolie(http, urljoin(url, str(feed.get("url"))), since)
    raise FeedError("the provider lists no open distribution", code="no_distribution")


async def _directory(http: httpx.AsyncClient, base: str, since: datetime) -> list[Change]:
    body = await get(http, urljoin(base, "changes.csv"), MAX_INDEX_BYTES)
    found: list[Change] = []
    for row in csv.reader(io.StringIO(body.decode("utf-8", errors="replace"))):
        if len(row) < 2:
            continue
        when = _when(row[1].strip())
        path = row[0].strip()
        if when is None or not path.endswith(".json") or when <= since:
            continue
        found.append(Change(urljoin(base, path), when))
    return sorted(found, key=lambda c: (c.changed_at, c.url))


async def _rolie(http: httpx.AsyncClient, url: str, since: datetime) -> list[Change]:
    feed = _json(await get(http, url, MAX_INDEX_BYTES), "ROLIE feed")
    entries = ((feed.get("feed") or {}).get("entry") or []) if isinstance(feed, Mapping) else []
    found: list[Change] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        when = _when(entry.get("updated"))
        src = (
            (entry.get("content") or {}).get("src")
            if isinstance(entry.get("content"), Mapping)
            else None
        )
        if when is None or not isinstance(src, str) or when <= since:
            continue
        hashes = [
            link.get("href")
            for link in entry.get("link") or []
            if isinstance(link, Mapping) and link.get("rel") == "hash"
        ]
        best = next((h for h in hashes if str(h).endswith(".sha512")), None) or next(
            (h for h in hashes if isinstance(h, str)), None
        )
        signature = next(
            (
                link.get("href")
                for link in entry.get("link") or []
                if isinstance(link, Mapping)
                and link.get("rel") == "signature"
                and isinstance(link.get("href"), str)
            ),
            None,
        )
        found.append(
            Change(
                urljoin(url, src),
                when,
                urljoin(url, best) if best else None,
                urljoin(url, signature) if signature else None,
            )
        )
    return sorted(found, key=lambda c: (c.changed_at, c.url))


async def document(http: httpx.AsyncClient, change: Change, require_hash: bool) -> bytes:
    body = await get(http, change.url, MAX_DOCUMENT_BYTES)
    candidates = (
        [change.hash_url] if change.hash_url else [change.url + ".sha512", change.url + ".sha256"]
    )
    for hash_url in candidates:
        try:
            listed = (await get(http, hash_url, 4096)).decode("ascii", errors="replace")
        except FeedError:
            continue
        expected = listed.split()[0].lower() if listed.split() else ""
        algorithm = hashlib.sha512 if len(expected) == 128 else hashlib.sha256
        if algorithm(body).hexdigest() != expected:
            raise FeedError("a document does not match its published hash", code="hash_mismatch")
        return body
    if require_hash:
        raise FeedError("a document has no published hash", code="hash_missing")
    return body


def read_directory(path: str, limit: int) -> list[bytes]:
    try:
        files = sorted(p for p in Path(path).rglob("*.json") if p.is_file())[:limit]
        bodies = []
        for file in files:
            if file.stat().st_size > MAX_DOCUMENT_BYTES:
                raise FeedError("a document file is larger than the limit", code="too_large")
            bodies.append(file.read_bytes())
        return bodies
    except OSError as exc:
        raise FeedError(
            f"the CSAF folder cannot be read: {type(exc).__name__}", code="file_unreadable"
        ) from exc


# --- signatures (ADR 0036) -----------------------------------------------------------------


@dataclass(frozen=True)
class KeyRef:
    url: str
    fingerprint: str | None  # as the provider declares it


async def provider_keys(http: httpx.AsyncClient, provider: ProviderOptions) -> list[KeyRef]:
    """The public keys a provider lists (``public_openpgp_keys``), or its ``key_url``."""
    if provider.key_url:
        return [KeyRef(provider.key_url, None)]
    if provider.url.endswith("/"):
        return []
    meta = _json(await get(http, provider.url, MAX_INDEX_BYTES), "provider metadata")
    found: list[KeyRef] = []
    for key in (meta.get("public_openpgp_keys") if isinstance(meta, Mapping) else None) or []:
        if isinstance(key, Mapping) and isinstance(key.get("url"), str):
            found.append(
                KeyRef(
                    urljoin(provider.url, key["url"]), normalise_fingerprint(key.get("fingerprint"))
                )
            )
    return found[:MAX_KEYS]


@dataclass
class Signatures:
    """Checks one provider's documents during a poll."""

    sqv: Sqv
    core: FeedCore
    provider: str
    keys: list[bytes]
    declared: set[str]  # fingerprints the metadata lists
    pinned: set[str]  # from the configuration, or pinned on first use
    required: bool

    async def check(self, http: httpx.AsyncClient, change: Change, body: bytes) -> bool:
        """True when verified; False when unsigned and allowed; raises otherwise."""
        try:
            signature = await get(
                http, change.signature_url or change.url + ".asc", MAX_SIGNATURE_BYTES
            )
        except FeedError:
            if self.required:
                raise FeedError(
                    "a document has no OpenPGP signature", code="signature_missing"
                ) from None
            return False
        signers = await self.sqv.signers(self.keys, signature, body)
        if not signers:
            raise FeedError("a document's OpenPGP signature is not valid", code="signature_invalid")
        if self.declared and not signers & self.declared:
            raise FeedError(
                "the signing key is not one the provider declares", code="signing_key_mismatch"
            )
        if self.pinned and not signers & self.pinned:
            await self._propose(min(signers))
            raise FeedError("the provider's signing key changed", code="signing_key_changed")
        if not self.pinned:
            await self._pin(min(signers))
        return True

    async def _propose(self, fingerprint: str) -> None:
        """Keep the new key for a person to accept (Settings > Sources); audited once."""
        async with self.core.sessionmaker.begin() as s:
            known = (
                await s.execute(
                    select(CsafProviderKey).where(
                        CsafProviderKey.source_id == self.core.source_id,
                        CsafProviderKey.provider == self.provider,
                        CsafProviderKey.fingerprint == fingerprint,
                    )
                )
            ).scalar_one_or_none()
            if known is not None:
                return
            s.add(
                CsafProviderKey(
                    site_id=self.core.site_id,
                    source_id=self.core.source_id,
                    provider=self.provider,
                    fingerprint=fingerprint,
                    status="proposed",
                )
            )
        if self.core.writer is not None:
            await self.core.writer.append_audit(
                chain_id=self.core.site_id,
                site_id=self.core.site_id,
                actor_type="system",
                actor_id="csaf",
                action="csaf.key_proposed",
                subject=f"source:{self.core.source_id}",
                details={
                    "provider": self.provider,
                    "fingerprint": fingerprint,
                    "pinned": sorted(self.pinned),
                },
            )

    async def _pin(self, fingerprint: str) -> None:
        async with self.core.sessionmaker.begin() as s:
            s.add(
                CsafProviderKey(
                    site_id=self.core.site_id,
                    source_id=self.core.source_id,
                    provider=self.provider,
                    fingerprint=fingerprint,
                )
            )
        self.pinned = {fingerprint}
        if self.core.writer is not None:
            await self.core.writer.append_audit(
                chain_id=self.core.site_id,
                site_id=self.core.site_id,
                actor_type="system",
                actor_id="csaf",
                action="csaf.key_pinned",
                subject=f"source:{self.core.source_id}",
                details={"provider": self.provider, "fingerprint": fingerprint},
            )


async def signatures(
    http: httpx.AsyncClient,
    core: FeedCore,
    provider: ProviderOptions,
    mode: str,
    sqv: Sqv | None,
) -> Signatures | None:
    """The checker for a provider, or None when its documents go unverified."""
    required = mode == "required" or provider.require_signature
    if mode == "off":
        return None
    if sqv is None:
        if required:
            raise FeedError(
                "sqv is not installed: signatures cannot be checked", code="verifier_missing"
            )
        return None
    refs = await provider_keys(http, provider)
    if not refs:
        if required:
            raise FeedError("the provider publishes no OpenPGP key", code="key_missing")
        return None
    keys = [await get(http, ref.url, MAX_KEY_BYTES) for ref in refs]
    pinned = set(provider.fingerprints)
    if not pinned:
        async with core.sessionmaker() as s:
            pinned = set(
                (
                    await s.execute(
                        select(CsafProviderKey.fingerprint).where(
                            CsafProviderKey.source_id == core.source_id,
                            CsafProviderKey.provider == provider.name,
                            CsafProviderKey.status == "pinned",
                        )
                    )
                ).scalars()
            )
    return Signatures(
        sqv=sqv,
        core=core,
        provider=provider.name,
        keys=keys,
        declared={r.fingerprint for r in refs if r.fingerprint},
        pinned=pinned,
        required=required,
    )


# --- storing and matching -----------------------------------------------------------------


async def store(
    session: AsyncSession,
    core: FeedCore,
    provider: str,
    url: str,
    ot: bool,
    advisory: Advisory,
    now: datetime,
    signature_verified: bool = False,
) -> None:
    row = (
        await session.execute(
            select(CsafAdvisory).where(
                CsafAdvisory.source_id == core.source_id,
                CsafAdvisory.tracking_id == advisory.tracking_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        row = CsafAdvisory(
            site_id=core.site_id, source_id=core.source_id, tracking_id=advisory.tracking_id
        )
        session.add(row)
    row.provider = provider
    row.revision = advisory.revision
    row.title = advisory.title
    row.url = url[:2048]
    row.cvss = advisory.cvss
    row.cves = advisory.cves
    row.products = [p.__dict__ for p in advisory.products]
    row.ot = ot
    row.released_at = advisory.released_at
    row.fetched_at = now
    row.signature_verified = signature_verified


def _names(item: InventoryItem) -> set[tuple[str, str]]:
    return {(item.vendor, item.product)} | {
        (normalise_name(a["vendor"]), normalise_name(a["product"])) for a in item.aliases or []
    }


def _identified(item: InventoryItem, product: Mapping[str, Any]) -> str | None:
    """ "cpe" or "purl" when the advisory's identifier is one of the item's."""
    if product.get("cpe"):
        keys = set()
        for text in item.cpes or []:
            try:
                keys.add(parse_cpe(text).key)
            except CpeError:
                continue
        if product["cpe"] in keys:
            return "cpe"
    if product.get("purl") and product["purl"] in (item.purls or []):
        return "purl"
    return None


def _product_matches(item: InventoryItem, product: Mapping[str, Any]) -> tuple[bool, Answer, str]:
    """(match, version answer, basis). An identifier the advisory gives matches whatever
    the names; otherwise the names do. A family match never gives a certain version."""
    basis = _identified(item, product)
    exact = family = False
    if basis is not None:
        exact = True
    else:
        basis = "name"
        vendor, name = product.get("vendor", ""), product.get("product", "")
        for v, p in _names(item):
            if not vendor or v != vendor:
                continue
            exact = exact or p == name
            family = family or name.startswith(p + " ")
    if not exact and not family:
        return False, None, basis
    if item.version is None:
        return True, None, basis
    answer: Answer = None
    if product.get("range"):
        answer = in_range(item.version, str(product["range"]))
    elif product.get("version"):
        answer = same_version(item.version, str(product["version"]))
    else:
        answer = None
    if answer is False:
        return False, False, basis
    return True, (answer if exact else None), basis


def affects(item: InventoryItem, advisory: CsafAdvisory) -> tuple[bool | None, str]:
    """(True: certain; None: possible, version not certain; False: not affected, and
    what made the match). An identifier match counts before a name match."""
    best: bool | None = False
    best_basis = "name"
    rank = {"name": 0, "purl": 1, "cpe": 1}
    for product in advisory.products or []:
        named, answer, basis = _product_matches(item, product)
        if not named:
            continue
        if answer is True:
            if best is not True or rank[basis] > rank[best_basis]:
                best, best_basis = True, basis
            continue
        if best is False or (best is None and rank[basis] > rank[best_basis]):
            best, best_basis = None, basis
    return best, best_basis


@dataclass
class Evaluation:
    events: list[EventIn] = field(default_factory=list)
    matches: list[CsafMatch] = field(default_factory=list)
    revised: list[tuple[str, str]] = field(default_factory=list)  # (match id, revision)
    evaluated: list[str] = field(default_factory=list)


def _label(item: InventoryItem) -> str:
    return f"{item.vendor} {item.product}"


async def evaluate(session: AsyncSession, core: FeedCore, now: datetime) -> Evaluation:
    """What is new for the site's inventory. Reads only: ``record`` writes."""
    advisories = (
        (
            await session.execute(
                select(CsafAdvisory).where(CsafAdvisory.source_id == core.source_id)
            )
        )
        .scalars()
        .all()
    )
    items = (
        (await session.execute(select(InventoryItem).where(InventoryItem.site_id == core.site_id)))
        .scalars()
        .all()
    )
    result = Evaluation()
    for item in sorted(items, key=_label):
        known = {
            m.tracking_id: m
            for m in (
                await session.execute(
                    select(CsafMatch).where(CsafMatch.inventory_item_id == item.id)
                )
            ).scalars()
        }
        first = item.csaf_evaluated_at is None
        if first:
            result.evaluated.append(item.id)
        new: list[tuple[CsafAdvisory, bool]] = []
        for advisory in sorted(advisories, key=lambda a: a.tracking_id):
            answer, basis = affects(item, advisory)
            if answer is False:
                continue
            certain = answer is True
            match = known.get(advisory.tracking_id)
            if match is None:
                new.append((advisory, certain))
                result.matches.append(
                    CsafMatch(
                        site_id=core.site_id,
                        inventory_item_id=item.id,
                        tracking_id=advisory.tracking_id,
                        revision=advisory.revision,
                        first_seen_at=now,
                        baseline=first,
                        version_certain=certain,
                        basis=basis,
                    )
                )
            elif match.revision != advisory.revision:
                result.revised.append((match.id, advisory.revision))
                result.events.append(_event("csaf.updated", item, advisory, certain, now))
        if first and new:
            result.events.append(_baseline(item, new, now))
        elif not first:
            result.events.extend(_event("csaf.match", item, a, c, now) for a, c in new)
    return result


async def _catalogue_names(session: AsyncSession, core: FeedCore) -> Counter[tuple[str, str]]:
    """How many stored advisories of this source name each vendor and product."""
    stored = await session.scalars(
        select(CsafAdvisory.products).where(CsafAdvisory.source_id == core.source_id)
    )
    pairs: Counter[tuple[str, str]] = Counter()
    for products in stored:
        pairs.update(
            {
                (str(p.get("vendor") or ""), str(p.get("product") or ""))
                for p in products or []
                if isinstance(p, Mapping)
            }
        )
    return pairs


async def record(session: AsyncSession, evaluation: Evaluation, now: datetime) -> None:
    await add_new(session, evaluation.matches)  # an overlapping evaluation may be first
    for match_id, revision in evaluation.revised:
        match = await session.get(CsafMatch, match_id)
        if match is not None:
            match.revision = revision
    for item_id in evaluation.evaluated:
        item = await session.get(InventoryItem, item_id)
        if item is not None:
            item.csaf_evaluated_at = now
    await session.flush()


def _severity(cvss: float | None, certain: bool) -> int:
    base = 60 if (cvss or 0) >= 9 else 50 if (cvss or 0) >= 7 else 40
    return base if certain else base - UNCERTAIN_PENALTY


def _event(
    kind: str, item: InventoryItem, advisory: CsafAdvisory, certain: bool, now: datetime
) -> EventIn:
    return EventIn(
        category="vulnerability",
        type=kind,
        observed_at=now,
        severity=_severity(advisory.cvss, certain),
        # the advisory is part of the target: two advisories for one product never merge
        target=f"{_label(item)} / {advisory.tracking_id}"[:255],
        attributes={
            "advisory": advisory.tracking_id,
            "revision": advisory.revision,
            "title": advisory.title,
            "provider": advisory.provider,
            "url": advisory.url,
            "cvss": advisory.cvss,
            "cves": list(advisory.cves or [])[:MAX_CVES_SHOWN],
            "cve_count": len(advisory.cves or []),
            "version_certain": certain,
            "exposed": item.exposed,
            "ot": advisory.ot,
            "signature_verified": advisory.signature_verified,
            "inventory_item_id": item.id,
        },
    )


def _baseline(
    item: InventoryItem, found: Sequence[tuple[CsafAdvisory, bool]], now: datetime
) -> EventIn:
    ids = [a.tracking_id for a, _ in found]
    return EventIn(
        category="vulnerability",
        type="csaf.baseline",
        observed_at=now,
        severity=SEVERITY_BASELINE,
        target=_label(item),
        attributes={
            "count": len(ids),
            "advisories": ids[:50],
            "truncated": len(ids) > 50,
            "certain": sum(c for _, c in found),
            "max_cvss": max((a.cvss or 0.0 for a, _ in found), default=0.0),
            "ot": any(a.ot for a, _ in found),
            "exposed": item.exposed,
            "inventory_item_id": item.id,
        },
    )


# --- the feed -------------------------------------------------------------------------


class CsafFeed(CoreFeed):
    name: ClassVar[str] = "csaf"
    version: ClassVar[str] = "1"
    mode: ClassVar[Literal["push", "pull"]] = "pull"
    source_class: ClassVar[str] = "vulnerability-feed"
    title: ClassVar[str] = "Vendor advisories (CSAF)"
    short_title: ClassVar[str] = "CSAF"
    tagline: ClassVar[str] = "Siemens, CISA ICS, CERT@VDE and other vendors"
    summary: ClassVar[str] = (
        "Security advisories from industrial and IT vendors (CISA ICS, Siemens, CERT@VDE "
        "and any CSAF provider), matched against your inventory."
    )
    options_model = CsafOptions

    def __init__(self) -> None:
        self._fresh = False  # the last poll had no failure

    def default_freshness_s(self, options: Mapping[str, Any]) -> int:
        return (2 * int(options.get("interval_h", 12)) + 1) * 3600

    async def run_feed(self, ctx: PluginContext, core: FeedCore) -> None:
        interval_s = int(ctx.options["interval_h"]) * 3600
        async with httpx.AsyncClient(
            timeout=TIMEOUT_S,
            follow_redirects=True,
            max_redirects=3,
            headers={"User-Agent": "teufelsberg-csaf"},
        ) as http:
            while True:
                await self.poll(ctx, core, http)
                if await core.wait_next(ctx, interval_s, lambda: self.again(ctx, core)):
                    return

    async def again(self, ctx: PluginContext, core: FeedCore) -> None:
        """The inventory changed: evaluate the stored advisories, without fetching.
        Only after a poll without failures, and no heartbeat: not a sign of life."""
        if not self._fresh:
            return
        now = datetime.now(UTC)
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core, now)
        if evaluation.events:
            await ctx.submit(evaluation.events)
        async with core.sessionmaker.begin() as s:
            await record(s, evaluation, now)

    async def poll(self, ctx: PluginContext, core: FeedCore, http: httpx.AsyncClient) -> None:
        now = datetime.now(UTC)
        options = CsafOptions.model_validate(dict(ctx.options))
        failures: list[FeedError] = []
        sqv = Sqv.find() if options.verify_signatures != "off" else None
        if sqv is None and options.verify_signatures == "required":
            failures.append(
                FeedError(
                    "sqv is not installed: signatures cannot be checked", code="verifier_missing"
                )
            )
        elif sqv is None and options.verify_signatures == "optional" and options.providers:
            ctx.log.warning("csaf_signatures_unchecked", reason="sqv_not_installed")
        if options.directory:
            try:
                await self._read_folder(core, str(options.directory), options, now)
            except FeedError as exc:
                failures.append(exc)
        for provider in options.providers:
            try:
                await self._read_provider(core, http, provider, options, now, sqv)
            except FeedError as exc:
                failures.append(exc)
        async with core.sessionmaker.begin() as s:
            await replace_names(
                s, core.site_id, core.source_id, "csaf", await _catalogue_names(s, core), now
            )
        async with core.sessionmaker() as s:
            evaluation = await evaluate(s, core, now)
        if evaluation.events:
            await ctx.submit(evaluation.events)
        async with core.sessionmaker.begin() as s:
            await record(s, evaluation, now)
        self._fresh = not failures
        if failures:  # after the events: a failing provider never hides another's findings
            first = failures[0]
            await core.report(ctx, first)
        elif not evaluation.events:
            await ctx.heartbeat()

    async def _read_folder(
        self, core: FeedCore, path: str, options: CsafOptions, now: datetime
    ) -> None:
        for body in read_directory(path, options.max_documents):
            advisory = parse_advisory(body)
            async with core.sessionmaker.begin() as s:
                await store(
                    s,
                    core,
                    "folder",
                    f"file:{advisory.tracking_id}",
                    options.directory_ot,
                    advisory,
                    now,
                )

    async def _read_provider(
        self,
        core: FeedCore,
        http: httpx.AsyncClient,
        provider: ProviderOptions,
        options: CsafOptions,
        now: datetime,
        sqv: Sqv | None = None,
    ) -> None:
        async with core.sessionmaker() as s:
            cursor = (
                await s.execute(
                    select(CsafCursor).where(
                        CsafCursor.source_id == core.source_id,
                        CsafCursor.provider == provider.name,
                    )
                )
            ).scalar_one_or_none()
        since = cursor.last_change if cursor else now - timedelta(days=options.since_days)
        pending = _batch(await changes(http, provider.url, since), options.max_documents)
        checker = (
            await signatures(http, core, provider, options.verify_signatures, sqv)
            if pending
            else None
        )
        for change in pending:
            body = await document(http, change, provider.require_hash)
            verified = await checker.check(http, change, body) if checker else False
            advisory = parse_advisory(body)
            async with core.sessionmaker.begin() as s:
                await store(
                    s, core, provider.name, change.url, provider.ot, advisory, now, verified
                )
                await _advance(s, core, provider.name, change.changed_at)


def _batch(found: list[Change], limit: int) -> list[Change]:
    """The oldest ``limit`` changes, cut before a timestamp the cut would split: the
    cursor moves to the last timestamp read, so a shared one must be read whole."""
    if len(found) <= limit:
        return found
    boundary = found[limit].changed_at
    head = [c for c in found[:limit] if c.changed_at < boundary]
    return head or found[:limit]


async def _advance(session: AsyncSession, core: FeedCore, provider: str, when: datetime) -> None:
    cursor = (
        await session.execute(
            select(CsafCursor).where(
                CsafCursor.source_id == core.source_id, CsafCursor.provider == provider
            )
        )
    ).scalar_one_or_none()
    if cursor is None:
        session.add(
            CsafCursor(
                site_id=core.site_id, source_id=core.source_id, provider=provider, last_change=when
            )
        )
    elif when > cursor.last_change:
        cursor.last_change = when
