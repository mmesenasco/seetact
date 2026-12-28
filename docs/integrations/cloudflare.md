# Cloudflare

If your website sits behind Cloudflare, most attacks never reach it: Cloudflare's WAF, bot checks and rate limits stop them first, and your own tools see little. seetact reads Cloudflare's **security events** for one zone, **read-only**, with an API token that can only read that zone's analytics. It never changes a Cloudflare setting.

It works on every Cloudflare plan, the free one included. Logpush (Cloudflare pushing its logs) needs a higher plan, so seetact asks Cloudflare instead, every few minutes, through the GraphQL Analytics API (dataset `firewallEventsAdaptive`).

## What becomes an event

Each request a Cloudflare security product acted on is one event:

| Cloudflare product (`source`) | Event |
|---|---|
| managed WAF rules (`waf`, `firewallManaged`) | `cloudflare.waf_managed` |
| your own rules: custom rules, IP access rules, zone lockdown, user-agent blocking (`firewallCustom`, `ip`, `ipRange`, `asn`, `country`, `zoneLockdown`, `uaBlock`, …) | `cloudflare.waf_custom` |
| rate limiting rules (`ratelimit`) | `cloudflare.rate_limit` |
| bot checks and security level (`bic`, `hot`, `botFight`, `botManagement`, `securityLevel`) | `cloudflare.bot` |
| HTTP DDoS protection (`l7ddos`) | `cloudflare.ddos` |
| API Shield (`apiShield…`) | `cloudflare.api_shield` |
| anything else | `cloudflare.other` |

- **Actor:** the visitor's address as Cloudflare saw it (`clientIP`), the real one, not a Cloudflare address.
- **Target:** the host name the request named (`clientRequestHTTPHost`). Like CrowdSec's, it is kept as the target only when it is under one of the site's domains (*Settings → Site*); otherwise it is shown as unverified.
- **Category:** `network`. **Source class:** `cdn` (see below).
- **Attributes:** what Cloudflare did (`cf_action`), its product (`cf_source`), the rule's ID and description, the Ray ID (to find the request in Cloudflare's dashboard) and the path without its query string. The query string and the user agent are never read.

What Cloudflare did is the event's outcome. A challenge can be solved, so it is never counted as blocked:

| Action | Outcome |
|---|---|
| `block`, `connectionClose`, a failed challenge | blocked |
| `challenge`, `jschallenge`, `managedChallenge` | not known: the visitor may solve it |
| `log`, a solved challenge | not blocked: the request reached your server |
| `allow`, `bypass`, `skip`, a challenge not shown again (clearance cookie) | no event: an exemption you configured, not an attack |

## How it weighs

Cloudflare acts before your site, and most of what it reports is noise it already blocked. Its class, `cdn`, therefore weighs less than the tools on your own machines (ADR 0022, amendment of 13 December 2026): on its own it never takes the level above 2. It counts together with your other sources, and rules use it where it was chosen:

- `corr.access_after_probing`: what Cloudflare stopped counts as probing, so a successful sign-in from the same address within an hour fires.
- `corr.origin_reached_around_cdn`: an address Cloudflare acted on also reached your server directly, and your firewall or IDS says it let it through. Your server answers visitors that skip Cloudflare; the level is at least 3 for a day, and the response guide says how to close the origin to everyone but Cloudflare.
- `corr.origin_maybe_reached_around_cdn`: the same when the firewall or IDS does not say whether it blocked (most firewalls report only what they drop): a weaker signal, no minimum level. Suricata and OPNsense report allowed traffic, so with them the stronger rule can fire.

Only firewalls and IDS count for these: they see the address of the connection itself. A reverse proxy or CrowdSec behind Cloudflare names the visitor's address for traffic that did come through Cloudflare, so it would fire for every visitor.

## 1. Find the zone ID

In the Cloudflare dashboard, open the domain. The **Zone ID** is on its *Overview* page, in the *API* box: 32 characters, `0`–`9` and `a`–`f`.

## 2. Create a read-only token

*My Profile → API Tokens* (or *Manage Account → Account API Tokens*) → **Create Token** → **Custom token**:

- **Permissions:** one row, *Zone* → *Analytics* → *Read*. Nothing else.
- **Zone Resources:** *Include* → *Specific zone* → your domain.
- Optionally restrict *Client IP Address Filtering* to the address seetact connects from, and set an expiry date: when it expires, the source turns `error` and says so.

Copy the token once. It is shown only at creation.

## 3. Configure seetact

In *Settings → Sources → Connect a tool → Cloudflare*: the zone ID, and paste the token into its field. It is stored encrypted (ADR 0020) and never shown again; replace it on the source's page. From the terminal: `seetact source credential set <source> token_file`, with the token on standard input. Or declare the source in the YAML with the token in a file:

```yaml
sources:
  - name: cloudflare
    plugin: cloudflare
    site: default
    options:
      zone_id: 0123456789abcdef0123456789abcdef
      token_file: /run/secrets/cloudflare.token
```

One source per zone. Add the zone's domain to the site's domains (*Settings → Site*) so its host names count as targets.

## How it reads

- Every `poll_interval_s` (default 5 minutes) it reads the events since its cursor, oldest first.
- **The cursor is kept in the source's plugin state** (ADR 0014), so a restart neither skips nor repeats. Events arrive at Cloudflare's analytics a little late: each read goes back 10 minutes and skips what it already read (by Ray ID and rule).
- On the very first start it reads `first_lookback_s` (default 24 hours), never more.
- **The zone's limits come from Cloudflare** (the `settings` node of the API): the longest window one query may cover (24 hours on the free plan), the largest page and how old data may be (31 days at most). After a long outage it catches up window by window; data older than Cloudflare keeps is lost, and the source reports `cloudflare_gap` instead of staying quiet.
- A flood is read over several reads, a page at a time, never dropped.
- **Cloudflare may sample** the events it returns for busy zones (an adaptive dataset). Counts are then estimates: a sample still shows who attacked and with what, but not every request.

## When it fails

The source turns `error` with a reason that says what to fix, and never shows the token:

| Code | Meaning |
|---|---|
| `cloudflare_forbidden` | the token cannot read this zone's security events: it needs *Zone → Analytics → Read* on this zone, or it has expired |
| `cloudflare_zone_not_found` | no zone with this ID, or the token is not allowed to see it |
| `cloudflare_not_available` | Cloudflare does not offer security events for this zone |
| `cloudflare_gap` | part of the window was older than Cloudflare keeps, and was never read |
| `rate_limited` | Cloudflare asks to slow down; the next read tries again, the source does not turn `error` for this |
| `cloudflare_query_error`, `cloudflare_unknown_field` | Cloudflare refused the query, or no longer offers a field seetact reads: update seetact |
| `cloudflare_unreachable` | no network or DNS to Cloudflare |

## Known limits

- **Validation.** The mapping follows Cloudflare's published fields and is validated with synthetic records. If a live zone sends something it does not recognise, please open an issue.
- Only the security events. Cloudflare's HTTP request logs are not read: seetact is not a log store (ADR 0013).
- If your origin does not take the visitor's address from Cloudflare's header, your own tools still see Cloudflare's addresses: see "Behind a CDN" in the [CrowdSec guide](crowdsec.md#behind-a-cdn).
