# Vendor advisories (CSAF)

KEV lists vulnerabilities exploited in the wild, but barely covers industrial equipment. Industrial vendors and CERTs publish their security advisories as **CSAF 2.0** documents, a machine-readable OASIS standard. The `csaf` feed reads the providers you choose and tells you when an advisory names a product of your inventory: a PLC, an HMI, an industrial switch, or any IT product whose vendor publishes CSAF. It never scans your devices and holds no credentials for them.

The feed is a core component (ADR 0021): it is managed as a source, but it reads your inventory.

## 1. Declare the inventory
Products are declared per site, as for KEV ([kev.md](kev.md)):

```yaml
sites:
  - name: plant
    inventory:
      - {vendor: Siemens, product: SIMATIC S7-1500, version: "3.0.1"}
      - {vendor: Phoenix Contact, product: CHARX SEC-3100, version: "1.6.3"}
      - vendor: Festo
        product: CPX-E-CEC
        aliases: [{vendor: Festo SE & Co. KG, product: CPX-E-CEC}]
```

Names are compared with the advisory's vendor and product names, case-insensitively. Two kinds of match:
- **Exact name.** With a declared version, the version is checked against the advisory's range (`vers:intdot/<2.5`, `<V3.0`, `<=R15B`…).
- **Product family.** Your product name is the start of the advisory's (`SIMATIC S7-1500` matches `SIMATIC S7-1500 CPU 1518-4 PN/DP`). The version is not checked: the match is reported as *not certain*.

A version that cannot be compared with confidence (an unusual format, a service-pack suffix) also gives a match whose version is *not certain*; it never means "not affected". Look the product up in an advisory and add an alias where its name differs from yours.

### Identifiers: CPE and PURL (ADR 0051)
Some advisories name each product with an identifier as well (`product_identification_helper`): a CPE, or a package URL (PURL). Red Hat, for example, gives a PURL for almost every package (`pkg:rpm/redhat/openssh@…?arch=x86_64`); Siemens and Cisco rarely give any. When an advisory's identifier is one of your product's, it matches whatever the advisory calls the product, and the version is checked as for an exact name:

```yaml
      - vendor: OpenBSD
        product: OpenSSH
        version: "8.7p1-38.el9"
        purls: ["pkg:rpm/redhat/openssh"]
        cpes: ["cpe:2.3:a:openbsd:openssh"]
```

PURLs and CPEs are written without version (the version has its own field) and without qualifiers such as the architecture; up to 8 of each. Both CPE forms are read in advisories (`cpe:2.3:…` and `cpe:/…`); a wrong identifier in an advisory is ignored. Each match says whether a CPE, a PURL or only the name made it (`basis` on `GET /api/v1/inventory/items/{id}`).

## 2. Choose the providers
Each provider is a `provider-metadata.json` (the CSAF discovery file) or a distribution directory ending in `/`.

```yaml
sources:
  - name: advisories
    plugin: csaf
    site: plant
    options:
      providers:
        - {name: siemens, url: "https://cert-portal.siemens.com/productcert/csaf/provider-metadata.json", ot: true}
        - {name: festo, url: "https://festo.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json", ot: true}
        - {name: kuka, url: "https://kuka.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json", ot: true}
```

Useful providers for manufacturing:
- **Siemens ProductCERT**, the provider above.
- **CERT@VDE**, which hosts a provider for each of many German automation vendors (Bender, Festo, HIMA, ifm, KUKA and others), at `https://<vendor>.csaf-tp.certvde.com/.well-known/csaf/provider-metadata.json`. The list is on CERT@VDE's *RSS feeds* page.
- **CISA** publishes CSAF for every ICS and medical advisory since 2017, covering vendors that publish no CSAF of their own. Its provider metadata is linked from the CISA CSAF repository on GitHub (`cisagov/CSAF`).

`ot: true` marks the provider as industrial: its matches carry `ot: true`, which correlation rules can use. The documents are fetched by your instance from the provider; seetact ships none (ADR 0023).

| Option | Default | Meaning |
|---|---|---|
| `providers` | — | Up to 50 providers: `name`, `url` (https only), `ot`, `require_hash` (default true), and for signatures `fingerprints`, `require_signature` (default false) and `key_url` (see below). |
| `verify_signatures` | `optional` | `required`: every document needs a valid OpenPGP signature; `optional`: verified wherever possible; `off`: not checked. |
| `since_days` | 365 | How far back the first run of a provider reads. |
| `max_documents` | 300 | Documents per provider and run; the rest follows at the next run. |
| `interval_h` | 12 | Hours between runs (1–168), varied by ±10 %. |
| `directory` | — | Offline sites: a folder of CSAF documents, read instead (YAML only). |
| `directory_ot` | true | Whether the folder's advisories are industrial. |

## 3. How it reads
- From the provider metadata, the first open (TLP:WHITE or CLEAR) distribution: a directory with `changes.csv`, or a ROLIE feed. Only documents changed since the last run are fetched.
- **Integrity:** HTTPS, and the SHA-512 or SHA-256 the provider publishes next to each document. A document that does not match, or has no hash while `require_hash` is on, is refused. Then its OpenPGP signature, below.
- Limits: 15 MiB per document, 20 MiB per index. A provider that cannot be read marks the source failing and, once old enough, stale: never "no advisories".
- Only products listed as affected (`known_affected`, `first_affected`, `last_affected`) count; `fixed` and `known_not_affected` never match.

## 4. Signatures
CSAF providers sign each document (`<document>.asc`) and list their public keys in the provider metadata (`public_openpgp_keys`). The image checks the signatures with `sqv`, Sequoia's verification program, run as a separate process ([ADR 0036](../adr/0036-copyleft-binaries-as-separate-processes.md)).

- **The key is pinned.** A key downloaded from the same server as the documents proves nothing if that server is compromised, so the feed remembers which key signs a provider's documents:
  - with `fingerprints` set for the provider, only those keys are accepted;
  - otherwise the first valid signature pins its key (trust on first use), recorded in the audit log as `csaf.key_pinned` with the provider and the fingerprint.
- **Refused, and the source marked failing:** an invalid signature (`signature_invalid`), a signature by a key other than the ones the provider declares (`signing_key_mismatch`), or by a key other than the pinned one (`signing_key_changed`).
- **A provider changes its key.** Its documents are refused and the new fingerprint is kept as *proposed* (audit: `csaf.key_proposed`). The source page (*Settings → Sources → the CSAF source → Provider signing keys*) shows the pinned and the proposed fingerprints side by side. Check the new one with the vendor through another channel, then:
  - **Accept the new key** (admin, with a confirmation): it replaces the pinned one (`csaf.key_accepted`, with the old and new fingerprints), and the refused documents are read again at the next run;
  - or **Forget** the provider's keys (`csaf.key_forgotten`): the next valid signature is pinned again;
  - for a provider with `fingerprints` in the YAML, neither button is offered: add the new fingerprint there.
  - API: `GET /api/v1/sources/{name}/csaf-keys` (`read`), `POST /api/v1/sources/{name}/csaf-keys/{provider}/accept` with `{"fingerprint": "..."}` and `POST …/{provider}/forget` (`admin`).
- **Unsigned documents** are accepted as *not verified* (the matches carry `signature_verified: false`), unless `verify_signatures: required` or the provider's `require_signature: true`, which refuse them (`signature_missing`).
- **A provider given as a directory** has no metadata: set `key_url` to its public key, or its documents stay unverified.
- **Without `sqv`** (running outside the image): `optional` stores documents as not verified and logs `csaf_signatures_unchecked`; `required` marks the source failing (`verifier_missing`). Install the `sqv` package of your distribution.
- Documents read from a folder (`directory`) are not verified.

## 5. What you get
| Event | When | Severity |
|---|---|---|
| `csaf.baseline` | an item's first evaluation: one summary of the advisories already naming it | 40 |
| `csaf.match` | a new advisory names the item | highest CVSS ≥ 9: 60, ≥ 7: 50, otherwise 40; 15 less when the version is not certain |
| `csaf.updated` | an advisory already matched gets a new revision | as above |

Attributes: the advisory ID, revision, title, provider, link, CVSS, up to 20 CVEs, `version_certain`, `exposed` (from the inventory), `ot` and `signature_verified`. Events are vulnerability findings (source class `vulnerability-feed`): they raise the risk side of the level within its cap, and never fire KEV's triggers.

A CVE can appear both in KEV and in a vendor advisory: you get both events, on purpose. KEV says *it is being exploited*; the advisory says *your vendor published a fix or mitigation for your product*.
