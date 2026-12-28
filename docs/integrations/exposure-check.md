# Exposure check (Shodan or Censys)

The `exposure-check` source tells you what the internet sees on your site's public addresses: open ports, the service behind each, and the known vulnerabilities the provider reports. It reads data that Shodan or Censys already collected with their own internet-wide scans, using your own key (ADR 0058). seetact sends nothing to your addresses and never asks the provider to scan them.

It needs the site's public addresses: *Settings → Site → Public addresses*, or `sites[].public_addresses` in the configuration file (ADR 0057). Without them, the source reports `no_public_addresses`. When you set or change them in *Settings → Site*, the exposure check reads them at once instead of waiting for its next read.

## Choose a provider
Check the provider's current terms and allowance yourself; seetact ships no key (ADR 0023).
- **Shodan:** create an account and copy the API key from your account page. Looking up an address does not use query credits. Shodan allows its API in products as long as the data is attributed to Shodan, and seetact names Shodan next to everything it shows.
- **Censys:** create an account on the Censys Platform and a *personal access token* (*My Account → Personal Access Tokens*). Free accounts can look up hosts, with a monthly allowance of credits. Set the *Censys organization* only if your token belongs to one.

Shodan's free InternetDB is not used: its terms allow non-commercial use only.

## Configure
*Settings → Sources → Connect a tool → Exposure check*, with the key in its field. Or in YAML:

```yaml
sources:
  - name: exposure
    plugin: exposure-check
    site: default
    options:
      provider: shodan          # or censys
      key_file: /run/secrets/shodan_key
      # organization_id: ...    # Censys only
      # interval_h: 24          # 12 to 168
```

The key is a credential: stored encrypted (ADR 0020), never shown again, and replaced on the source's page or with `seetact source credential set exposure key_file`. It is never sent on a redirect, and no error message or log line contains it.

## What it raises
| Event | When | Category | Effect on the level |
|---|---|---|---|
| `exposure.baseline` | the first good read: how many addresses, services and vulnerabilities, how many of them exploited in the wild, how many addresses the provider has no data on or were not checked | network | none |
| `exposure.service_new` | a port the provider did not see at the last read | network | risk points |
| `exposure.service_gone` | a port it no longer sees | network | none |
| `exposure.cve_new` | a vulnerability the provider reports for the first time, or one that CISA KEV now lists | vulnerability | KEV-listed: at least level 3 for 7 days (`exposure.kev_on_public_address`); otherwise risk points |
| `exposure.more` | more than 50 changes in one read: the rest in one line | network | none |

At the first read, a KEV-listed vulnerability also raises its own `exposure.cve_new`, so the level reacts at once. The events name your address as their target, never as an attacker: they never count as attacks on the live display. Each event's page says what the provider sees and what to do, with the provider named.

## Limits
- **At most 32 addresses a read.** A block is expanded up to that, and the rest is counted as not checked. Choose single addresses or small blocks.
- **The provider's view, not a scan.** It can be days old, and the provider infers vulnerabilities from the version a service announces, so a patched system can be reported. Check before you act.
- **No data does not mean nothing is exposed.** When the provider has nothing on an address, seetact says so and keeps the ports seen before, rather than reporting them as closed.

## When it fails
The page and *Needs attention* say what the provider's answer means. A refused key (401/403) or a rate limit (429) stops the read and keeps the last state. A rate limit is not a failure: seetact waits as long as the provider asks, and **Fetch now** stays off until then.

## Data
- The source's state keeps digests of the addresses with their ports and vulnerability ids: never an address, and never the provider's text.
- The events keep the provider's product name and version, cleaned and shortened, to explain them. The provider's data is never exported or redistributed beyond your own events.
- Your organisation's public addresses are not personal data (ADR 0057).
