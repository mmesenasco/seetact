# CISA KEV

The [Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalogue lists vulnerabilities that are being exploited in the wild. seetact reads it and matches it against the products you declared for a site. It never scans your devices and holds no credentials for them.

## 1. Declare the inventory

In the YAML, per site (`config.example.yaml`):

```yaml
sites:
  - name: default
    inventory:
      - {vendor: Fortinet, product: FortiOS, version: "7.4.3"}
      - vendor: Synology
        product: DiskStation Manager
        aliases: [{vendor: Synology, product: DSM}]
```

Names are matched with the catalogue's `vendorProject` and `product`, case-insensitively and with repeated spaces ignored. The catalogue is not always consistent in how it names a product: look the product up in the catalogue and add an alias where its name differs. `GET /api/v1/inventory` shows what was loaded.

### CPEs: matches the name misses, and versions (ADR 0051)

KEV names products freely: FortiOS appears as "FortiOS", "FortiOS and FortiProxy" or "Multiple Products". Give a product one or more CPEs, without version, and seetact asks NVD which KEV vulnerabilities concern each CPE and for which versions:

```yaml
      - vendor: Fortinet
        product: FortiOS
        version: "7.4.3"
        cpes: ["cpe:2.3:o:fortinet:fortios"]
```

Both the 2.3 form and the older `cpe:/o:fortinet:fortios` are accepted, up to 8 per product. In Settings → Inventory, the product form has *Find CPEs in the NVD dictionary*: seetact searches the dictionary for the name you typed (admins only, at most once a day per search, `GET /api/v1/inventory/cpes?q=`) and lists the CPEs to tick, with how many dictionary entries each has. You can also look a product up in the [NVD CPE dictionary](https://nvd.nist.gov/products/cpe/search) yourself: pfSense, for example, has three. Then:

- a KEV entry matches when NVD lists its CVE for one of the product's CPEs, even if KEV names the product differently;
- with a version declared, a match inside a range NVD lists is **certain**; a version NVD lists as not affected is **no match**, even when the name matches; a version seetact cannot compare is **probable**;
- each match says whether the CPE or only the name made it (`basis` on `GET /api/v1/inventory/items/{id}`, `matched_by` on `kev.match` events).

Only configurations where the CPE is marked vulnerable count. NVD is asked once a day per distinct CPE, and again at once when a product's CPEs change. The request names the CPE only: never the version, addresses or host names. Without a key NVD allows 5 requests in 30 seconds; with a free [API key](https://nvd.nist.gov/developers/request-an-api-key) (option `nvd_key_file`, or a credential on the source's page) 50. When NVD cannot be reached, the last answer is used and nothing already found is removed; after a week without an answer the source reports `nvd_unreachable`.

## 2. Add the feed

```yaml
sources:
  - name: kev
    plugin: kev
    site: default
```

Or through the API: `POST /api/v1/sources` with `{"name": "kev", "plugin": "kev"}`. One feed per site; each matches its own site's inventory.

| Option | Default | Meaning |
|---|---|---|
| `interval_h` | 24 | Hours between fetches (1–168), varied by ±10 % so many installations do not all fetch at once. |
| `url` | the CISA JSON feed | Where to fetch from, e.g. an internal mirror. |
| `file` | — | Offline sites: read this copy of the catalogue instead (YAML only; the API refuses file options, ADR 0020). Update the file by your own means. |
| `nvd_key_file` | — | Optional NVD API key, for products with CPEs: 50 requests in 30 seconds instead of 5. |

The source is `ok` after each successful evaluation, including "not modified" answers. It turns stale after two intervals without one.

## 3. What you get

- **First evaluation of each item: one summary.** Everything already listed for that item is recorded as the baseline, and one `kev.baseline` event says how many entries there are, which ones (up to 50), and how many are known to be used in ransomware campaigns. This includes an item added to the inventory later. A long-standing backlog is information, not an alarm.
- **Afterwards: one `kev.match` event per new entry**, with the CVE, the vulnerability name, the date CISA added it, and whether ransomware use is known.
- **Version.** KEV entries carry no affected version ranges. For a product with a CPE, NVD's ranges decide (see above). For a product matched by name only, a declared version cannot be checked: every match is marked `version_certain: false` and weighs less; without a version, the product itself is listed.
- Matches are kept while the inventory item exists. Removing the item removes them.

Bind an item to the machines that run it (`addresses`, `hostnames`): then an exploit attempt that an IDS or IPS reports against one of them, for a CVE the item matches, raises the pattern `corr.exploit_on_known_vulnerable_asset` (see `docs/integrations/suricata.md`).

## 4. When it goes wrong

The source is marked failing with a code, and no "all clear" is ever inferred. Codes:

| Code | Meaning |
|---|---|
| `fetch_failed` | The feed could not be reached. |
| `http_error` | The feed answered with an error. |
| `too_large` | The catalogue is larger than 10 MiB. |
| `file_unreadable` | The `file` could not be read. |
| `not_json`, `invalid_catalogue`, `empty_catalogue` | The content is not a KEV catalogue. It is rejected as a whole. |
| `nvd_unreachable` | NVD gave no answer for a product's CPE for a week. Name matching goes on and earlier matches stay. |

Network access: the fetch goes out from the seetact container to `www.cisa.gov` over HTTPS and honours the usual proxy variables (`HTTPS_PROXY`). Where that is not allowed, use `file` or an internal `url`.
