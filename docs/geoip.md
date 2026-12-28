# IP geolocation

The live display (ADR 0041) places hostile addresses on a world map. seetact finds their country and city in a local database file. No address is sent anywhere.

## Where the data comes from
- **By default:** DB-IP Lite, "IP to City Lite" (CC BY 4.0), downloaded once a month from `download.db-ip.com` into `data_dir/geoip/`. It takes about 125 MB on disk. On small devices set `edition: country` for "IP to Country Lite", a few MB, which places addresses by country only.
- **A file of your own:** set `geoip.file` to an `.mmdb` file. Use this for an installation without internet access (copy the DB-IP file there each month), or for a MaxMind GeoLite2 City or Country file that you download under your own MaxMind account and licence. seetact reads the file as it is, never downloads or replaces it, and notices within a minute when you replace it.
- **Off:** `geoip.enabled: false`. The map then shows no countries, and says so.

```yaml
geoip:
  enabled: true
  edition: city          # or country
  # file: /data/GeoLite2-City.mmdb
  # check_interval_h: 24
```

## Organisation
seetact also names the organisation that announces an address, its autonomous system, from DB-IP "IP to ASN Lite" (CC BY 4.0), ADR 0070. The event and episode pages show it for an outside address: "Organisation: Example Hosting, LLC (AS64500)". It is context, not a verdict: attackers rent the same clouds as everyone else, and it never changes the level or the confidence.

- **By default:** downloaded once a month from `download.db-ip.com` into `data_dir/geoip/dbip-asn-lite.mmdb`, a few MB, by the same rules as the locations below, with its own state.
- **A file of your own:** `geoip.asn_file`, read as it is and never replaced (an offline copy, or a MaxMind GeoLite2 ASN file under your licence).
- **Off:** `geoip.organisation: false`, or `geoip.enabled: false` for both.
- It is the only source of organisation data in seetact: what a tool sends (CrowdSec's `as_name`) stays in the event's attributes as received and is not used for this.

```yaml
geoip:
  organisation: true
  # asn_file: /data/dbip-asn-lite.mmdb
```

## Research scanners
A good share of internet background noise comes from research and internet-wide scanners that name themselves in reverse DNS (ADR 0070). seetact recognises them by **forward-confirmed reverse DNS**: the address's PTR name must end with a suffix in a short list kept in seetact (`teufelsberg/data/research_scanners.yaml`), **and** that name must resolve back to the same address. The owner of an address controls its PTR record, so a PTR alone proves nothing.

- The list holds suffixes and operator names only, each entered after a real PTR record was forward-confirmed: today Censys (`censys-scanner.com`) and Shodan (`shodan.io`). A scanner missing from it reads as an ordinary address, which is the safe side. A hosting provider's generic name (`….bc.googleusercontent.com`) is not a scanner: its organisation says who hosts it.
- The event and episode pages say "Research scanner: Censys, reverse DNS confirmed", with the operator's page, and *What it means* adds that the scan is not aimed at you. It **still counts as a hostile event**: the level, the confidence and the correlations do not change.
- Lookups happen when a page shows the address, from the system resolver: at most 4 at a time and 60 new ones a minute, 2 seconds each, cached in memory for a day (10 minutes after a failure). Private, documentation and the site's own public addresses are never looked up. Nothing is stored.
- Without outbound DNS, turn it off; the answer is then "unknown", never "not a scanner":

```yaml
network_context:
  reverse_dns: false
```

## CDN and proxy addresses
When a site sits behind a CDN and its origin does not take the visitor's address from the proxy's header, every tool at the origin reports the CDN's addresses as attackers (ADR 0070). seetact reads the ranges each service publishes, at run time, once a day: today Cloudflare (`https://api.cloudflare.com/client/v4/ips`, no key). Nothing is shipped; the last good copy is kept in `data_dir/network/proxies.json`, and a failed read keeps it. A list that is not plausible (empty, over 500 ranges, a range wider than /8 or /16 in IPv6, or a private one) is refused whole.

An event whose actor is in those ranges:
- says "CDN or proxy (Cloudflare)" on its page, with what to set at the origin (for Cloudflare, the `CF-Connecting-IP` header);
- is not matched against indicator lists as an attacker, at ingest or when a list is read later;
- is not counted as an attacker on the live display, and gets no place on the map;
- puts a line in *Needs attention*, once per source: "{source} reports Cloudflare addresses as attackers…". It closes by itself after 7 days without such events.

The event stays an event: the level and the confidence do not change. Without outbound access, turn it off (`network_context.proxy_ranges: false`); nothing is excluded then. See [CrowdSec: behind a CDN](integrations/crowdsec.md#behind-a-cdn) for Nginx Proxy Manager.

## How the download works
- The first check runs a minute after start, then once a day. A file is downloaded only when the month changes, so once a month.
- Early in the month DB-IP may not have published the new file yet: last month's file stays in use, without an error.
- Each download is checked before it replaces the current file: https only, size limits, and it must open as a database of the expected kind. A failed download keeps the last good file and shows the error.
- `seetact geoip status` shows, for locations and for organisations, the edition, the month of the data, the last check and the last error. `seetact geoip update` downloads at once. The same state is shown at the foot of Settings → Displays.

## Privacy and the level
- Addresses are looked up when a page shows them and kept in memory only (at most 10,000). A location or an organisation is never stored with an event, so it follows the event's retention.
- Private, reserved and documentation addresses are never looked up, nor, for the organisation, the site's own public addresses.
- Coordinates are rounded to 0.1 degree, enough for a map.
- Geolocation never changes the level or the confidence: a failed download changes only what the map can draw.

## Credit
DB-IP Lite is licensed under CC BY 4.0. Every page that shows a location or an organisation links to [DB-IP](https://db-ip.com) ("IP geolocation by DB-IP"). See `THIRD-PARTY-NOTICES.md`.
