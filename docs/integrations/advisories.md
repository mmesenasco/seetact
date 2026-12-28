# CERT advisories (RSS/Atom)

National CERTs publish their alerts and bulletins as RSS or Atom feeds: **CSIRT Italia** (ACN) several times a day, **CERT-AgID** a few times a week, and many vendors and other national CERTs the same way. The `advisories` feed reads them and tells you when an entry concerns *your* inventory. The rest of the news is read and dropped: this feed does not turn general news into alerts.

## Add the feed
```yaml
sources:
  - name: advisories
    plugin: advisories
    site: default
    # options:
    #   feeds:                     # default: CSIRT Italia and CERT-AgID
    #     - {name: csirt-italia, url: "https://www.acn.gov.it/portale/feedrss/-/journal/rss/20119/723192"}
    #     - {name: cert-agid, url: "https://cert-agid.gov.it/feed/"}
    #     - {name: vendor-psirt, url: "https://psirt.example/advisories.atom"}
    #   since_days: 14
    #   interval_h: 3
```

| Option | Default | Meaning |
|---|---|---|
| `feeds` | CSIRT Italia and CERT-AgID | Up to 30 feeds: `name` (lowercase) and `url` (https only). Setting the list replaces the defaults. |
| `since_days` | 14 | Entries older than this are ignored. |
| `interval_h` | 3 | Hours between runs (1–48), varied by ±10 %. |

The default addresses are the feeds the two CERTs publish; if one moves, set `feeds` yourself. A feed that cannot be fetched or read marks the source failing (after the events of the other feeds), and stale after two intervals: never "no advisories".

## What counts as a match
CERT texts are written for people, so the feed only matches what text allows with confidence. For each inventory item (and its aliases):

| Match | When | Severity |
|---|---|---|
| `cve` | the entry cites a CVE already matched to the item, through [KEV](kev.md) or a [vendor advisory](csaf.md) | 30 |
| `product` | the vendor **and** the product name both appear as whole words in the title or text | 25 |
| `vendor` | the vendor name appears as a whole word in the **title** ("Vulnerabilità in prodotti Fortinet"); vendor names shorter than 3 characters never match alone | 15 |

Each matching entry and item gives one `advisory.mention` event, with the feed, title, link, match kind, the CVEs cited (up to 20) and `exposed`. The first run summarises what the recent entries already mention in one `advisory.baseline` event. Each entry is evaluated once.

Events are vulnerability findings (source class `vulnerability-feed`), weighed low: they point you to a bulletin to read, they do not claim you are affected. Using the general news of a CERT as "external climate" for the level is a separate decision, not taken yet.

## Safety
Feeds are third-party input. The XML is refused if it declares a DOCTYPE or entities (nothing to expand or fetch), each feed is capped at 5 MiB and 500 entries, markup is stripped, only `http(s)` links are kept and every text is clipped. Only a hash of each entry's id is stored; no text of the advisories is kept, and nothing is redistributed (ADR 0023).

## Not covered
The CERT-AgID IoC feed is reserved to accredited public administrations, so it is not read.
