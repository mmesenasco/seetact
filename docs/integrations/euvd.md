# ENISA EU Vulnerability Database (EUVD) — experimental

The [EUVD](https://euvd.enisa.europa.eu/) is ENISA's vulnerability database, set up under the NIS2 Directive. Its list of **exploited** vulnerabilities is kept by ENISA with the EU CSIRTs and covers almost everything [CISA KEV](kev.md) lists, plus vulnerabilities that only European sources have reported as exploited.

The `euvd` feed matches that list against the site's inventory, like KEV. It is **experimental**: the EUVD API is public and needs no key, but its documentation is thin and its endpoints have changed since launch, so expect this feed to break before KEV does.

## Add the feed
```yaml
sources:
  - name: euvd
    plugin: euvd
    site: default
    # options:
    #   interval_h: 24
```

| Option | Default | Meaning |
|---|---|---|
| `interval_h` | 24 | Hours between runs (6–168), varied by ±10 %. |
| `url` | `https://euvdservices.enisa.europa.eu/api/search` | The search endpoint (https only), e.g. an internal mirror. The feed adds `exploited=true`, `size=100` and `page`. |
| `file` | — | Offline sites: read saved search results instead (`{"items": [...], "total": N}` or a list of entries; YAML only). |

One feed per site. Each run reads every page (about 20 today, one second apart). A run that cannot read the whole list (an error, a missing page, fewer entries than the total announced) marks the source failing and evaluates nothing: an incomplete list never reads as "nothing found". After two intervals without a good run, the source is stale.

## Matching
- Vendor and product of each product EUVD lists, case-insensitive with single spaces, against the inventory names and their aliases.
- Versions: `7.0.0 <7.4.4`, `7.0.0 ≤7.4.3` and single versions are compared with the declared version. Any other form, or an item without a declared version, gives a match whose version is not certain. A declared version outside every listed range is not a match.

## KEV first
When the site also has a working `kev` source, an item waits for its first KEV evaluation (the feed retries every 10 minutes meanwhile). A vulnerability that is already a KEV match of the item is recorded without an event: KEV stays the finding. Only what EUVD alone lists raises an event. Without a `kev` source, EUVD reports everything it matches.

If EUVD lists a vulnerability a day before KEV does, you get both events; the KEV one is the one that weighs.

## What you get
| Event | When | Severity |
|---|---|---|
| `euvd.baseline` | the first evaluation of an item: one summary of what EUVD alone lists | 0 |
| `euvd.exploited` | a new entry for an item | 0 |

Attributes: the EUVD ID, the CVE, the CVSS base score, the date EUVD marks as exploited since, a short description, `version_certain`, `exposed` (from the inventory), a link to the EUVD page and `source: ENISA EUVD`.

**Severity 0: shown, not weighed.** The events appear in Events and are kept with the inventory, but they do not move the alert level. Whether EU-only exploitation weighs like KEV is a separate decision, to take after the shadow run. Their CVEs are not watched by the [EPSS](epss.md) feed either, for the same reason.

## Data
EUVD content is public data from ENISA, fetched by your instance; seetact ships none (ADR 0023). No personal data is involved.
