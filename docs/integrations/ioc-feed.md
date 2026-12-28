# Indicator feeds

The `ioc-feed` source reads a list of addresses and networks from a threat-intelligence service you subscribe to, with your own key if it needs one, and matches it against what your other tools report (ADR 0040). seetact ships no provider and no key (ADR 0023): the list and its licence stay between you and the provider.

Examples of lists you can use, with their terms as checked on 2026-11-27. Read the current terms yourself before you subscribe:
- **ThreatFox** (abuse.ch): IP:port indicators, CSV export, Auth-Key required. Free for non-profit use; commercial use generally needs a subscription through Spamhaus.
- **Spamhaus DROP / EDROP**: hijacked and criminal networks.
- **Your sector's MISP**, or your MSP's list, exported as CSV or plain text.

A CERT, an ISAC or an OpenCTI instance that shares STIX indicators over TAXII 2.1 is read by the [TAXII source](taxii.md) instead, and a MISP instance you have an account on by the [MISP source](misp.md).

## What it does
- **Fetches the list** from an https URL every `interval_min` minutes (default 60, at least 15). It accepts a plain list (one address or network per line, `#` comments) or CSV, optionally gzip or a zip holding one file.
- **Keeps the provider's current list.** Each fetch replaces it. An address or network leaves when the provider drops it.
- **Matches every new event.** When the actor of an event from outside, or the `peer` (the external address an internal host reached), is listed, the event gets `attributes.ioc_match`, the feeds that list it (`ioc_feeds`), and whether it was the actor or the peer (`ioc_on`). Event lists, episodes and the event's page show it in words: *listed by \<feed\>*, or *C2, listed by \<feed\>* when an internal machine reached a command-and-control server. When the listing source says more about the address (TAXII and MISP sources: confidence, labels, linked actors or malware, a title, first seen), the event also gets `ioc_context`, at most three entries, shown with it on the event page. The context is information for you and for the AI triage; it never changes the level.
- **What is on this list?** The form asks it in words, with what each answer leads to (`kind` in the configuration file and the API):
  - *Addresses known for bad behaviour* (`kind: malicious`, the default): scanners, spam, attackers, or a mix. A match is marked on the event and assumes nothing more; the level changes only through other rules.
  - *Only command-and-control servers* (`kind: c2`): an internal host reaching a listed address is a C2 connection (`attributes.c2_connection`), level 4, like a C2 detection from a firewall.

  | The list holds | Choose |
  |---|---|
  | Scanners, brute-force sources, spam senders, "bad IP" aggregates, botnet members | Addresses known for bad behaviour |
  | Command-and-control servers and nothing else (a C2 tracker's address list) | Only command-and-control servers |
  | A mix of C2 servers and other malware infrastructure (payload hosts, phishing) | Addresses known for bad behaviour |

  Not sure? Choose the first: a wrong *c2* raises the level to 4 for an ordinary match, a wrong *malicious* only leaves the match marked. You can change it later.
- **Looks back 7 days** (ADR 0054). When a fetch adds indicators, seetact looks for them in the last 7 days of events:
  - an event where the address is the outside actor, or the peer of an outside actor, is **marked** as listed, as it would have been on arrival: the event's page says the list named it later. No event is created and the level does not change: inbound activity from a listed address is marked, with no finding;
  - an internal host that reached a listed address is a finding: its event is marked too, and one `ioc.seen_before_listing` event per address names when, which source and which event (at most 50 per fetch, then one summary). With a command-and-control list it is a C2 connection.

  The source's page says what the last read marked and how many internal hosts had reached a listed address. Events that restate stored ones are left out of the live display's figures, so adding a list does not count old attacks again.
- **Only addresses and networks.** Domains and URLs are counted and skipped. So are private, loopback, link-local and multicast ranges, and networks wider than /8 (IPv4) or /32 (IPv6): they would match your own networks. The source's page shows what the last good read kept, how many of those are command-and-control servers, and what it skipped by reason (domains, URLs, file hashes, private or reserved addresses, networks too wide, unreadable values): counts only, never the indicators. `GET /api/v1/sources/{name}` returns the same counts under `indicators`.
- **Not a SIEM (ADR 0013).** Firewall traffic logs stay discarded, so a connection to a listed address that no tool reported as a detection is not seen. Keep your firewall's own reputation lists on: they check every connection.

## Your own address on a list
If the site lists its own public addresses (Settings → Site, ADR 0057), every read of this list checks them. An address on the list raises one `exposure.compromised.<list>` event, which brings the level to at least 4; one `exposure.cleared.<list>` follows when the list drops it. Nothing more is raised while it stays listed.

## What it raises
- **A successful sign-in from a listed address:** level 4 (trigger `identity.signin_from_listed_address`), whatever the source: VPN, Microsoft 365, a firewall portal.
- **An internal host reaching a listed address:** the correlation hit `corr.ioc_seen_internally` (severity 75), whether the match came on arrival or later from the look-back.
- **An internal host reaching an address on a C2 list** (`kind: c2`): level 4 (trigger `network.c2_connection`), and `corr.detection_then_c2` when an endpoint detection on the same host comes within a day.
- **Inbound activity from a listed address** (a blocked scan, a failed sign-in): marked, so you see it on the event, but no finding of its own. Listed scanners knock on every firewall.

## Configure
In the YAML, with the key in a file:

```yaml
sources:
  - name: threatfox
    plugin: ioc-feed
    options:
      url: https://threatfox-api.abuse.ch/v2/files/exports/{key}/full.csv.zip   # {key} is replaced
      format: csv
      column: ioc_value          # a header name, or a number from 1
      kind: c2
      key_file: /run/secrets/threatfox_key
      interval_min: 60
  - name: sector-list
    plugin: ioc-feed
    options:
      url: https://misp.example.org/export/ips.txt   # your provider's list
      format: list
```

- **`key_file` and the key's place:** send the key in a header with `key_header: Auth-Key`, or in the URL with `{key}`. The key is read at each fetch, never written to logs, and never part of an error message. A request that carries the key in a header never follows a redirect: the provider's answer is refused with `redirect_with_key`, so the key cannot travel to another host. Use the address the redirect points to.
- **`max_indicators`** (default 200,000, at most 1,000,000): a list beyond it is refused whole.
- **Without YAML:** *Settings → Sources → Connect a tool → Indicator feed*, with the key in its field. **Try the address** downloads the list with the form's settings before anything is created and says what seetact would keep and skip, or what went wrong in words (a refused key, a web page instead of the download, a wrong address). It recognises a plain list or a CSV table and the column that holds the addresses, by its header name (also a commented header, as ThreatFox exports it) or its number, and fills them in. The key is used for the try only and never shown back; type it again before you create the source. Or or `POST /api/v1/sources` with `credentials: {key_file: "…"}`. The key is stored encrypted (ADR 0020), never shown again, and replaced on the source's page or with `seetact source credential set <source> key_file` (the key on standard input).

## Your own certificate authority
A server whose certificate comes from an authority of your own (an internal PKI, a self-signed certificate) is refused with `tls_untrusted`: seetact checks every server against the public authorities. Give the authority's certificate in PEM in the option `ca_certificate` (*Certificate authority* on the source's page, pasted from `-----BEGIN CERTIFICATE-----` to the end; up to 8 certificates). It is trusted **besides** the public authorities, never instead of them, and there is no option to turn the check off: the chain, the server's name and the dates are always checked. Python's strict checks for public certificates (a key identifier on every certificate) are relaxed for this source, because many private authorities leave it out. In the YAML it is a file, `ca_certificate: /run/secrets/home_ca.pem`; on the page or through the API (`credentials: {ca_certificate: "…"}`) it is stored encrypted like a key. A certificate that cannot be read is reported as `ca_unreadable`, and the source reads with the public authorities only, so the next read fails in words rather than silently. For a self-signed server certificate, give that certificate itself.

### Certificate errors
At each good read seetact keeps the name, the issuer, the fingerprint and the expiry of the certificate the server showed. When a later read is refused, it asks the server for its certificate once more, on a connection that sends nothing, and compares:
- **`tls_changed`:** the certificate is another one. The page names both, with their issuers. If nobody changed the server, something else may be answering at its address: a DNS record, a router or a proxy that now sends the name elsewhere. Do not give the new certificate's authority before you know why it changed.
- **`tls_expired`:** the certificate ran out: whoever runs the server must renew it.
- **`tls_untrusted`:** the certificate is the same, or the source never read from this server: give its authority as above.

Nothing is ever accepted by itself: a new certificate from an authority seetact trusts reads as before, any other is refused. The TAXII and MISP sources and the indicator feed all work this way.

## Client certificate
Some servers ask the client for a certificate of its own (mutual TLS). Give it in PEM in `client_certificate` (*Client certificate*, with its intermediate certificates after it, up to 8), its private key in `client_key_pem` (*Client certificate key*), and the key's password in `client_key_password` if it has one. The certificate and the key go together. On the page or through the API they are stored encrypted like a key; in the YAML they are files (`client_certificate: /run/secrets/feed_client.pem`, `client_key_pem: /run/secrets/feed_client.key`). The key never touches the disk in clear: to hand it to the TLS library, seetact writes it encrypted with a one-time password to a private temporary file and removes it at once.

Before each read the key is checked against the certificate, and the certificate's dates. A problem is reported in words (`client_certificate_unreadable`, `client_key_unreadable`, `client_key_mismatch`, `client_certificate_expired`), and the read goes ahead without the certificate, so it fails visibly rather than looking calm. A server that refuses the connection because the certificate is missing or not accepted is reported as `tls_client_refused`, apart from `tls_untrusted` (the server's own certificate). The source's page shows the certificate's subject, its issuer and the day it expires. **Thirty days before it expires**, *Needs attention* says so, and again once it has expired. With TLS 1.3 the server says so after the handshake, and can close before the request reads it: when a server closes the connection without a word, seetact asks it once why, with a connection that sends nothing, so the refusal is still reported as `tls_client_refused`.

## When it fails
The source keeps the last good list and says why, in words, with what to do: the source's page and *Needs attention* explain the HTTP status the provider answered with (401/403: the key; 404: the address moved; 408/504 and 5xx: the provider's own problem, retried at the next read). Missing indicators never read as "nothing listed":

| Code | Meaning |
|---|---|
| `fetch_failed`, `http_error` | the provider cannot be reached, or refused (often a wrong or expired key) |
| `rate_limited` | the provider limits requests (HTTP 429): see below |
| `redirect_with_key` | the provider redirected a request that carries the key in a header: not followed |
| `too_large`, `too_many_indicators` | the file or the list is over the limits |
| `invalid_file` | not a readable list, CSV column or archive |
| `empty_list` | the provider returned nothing after a list: kept, in case it is a provider fault |
| `web_page` | the address returns a web page (declared as HTML, or starting like one): the list moved or now needs a sign-in. After a redirect to another host, the message names that host |
| `mostly_unreadable` | more than 90 % of the entries are unreadable (not addresses, domains, URLs or hashes): an error page or another format. Refused at any read; the last good list stays |
| `no_addresses` | the first read holds no address or network at all: with no list yet, the source is in error rather than showing a healthy list that matches nothing |
| `key_unreadable`, `key_invalid` | the key file is missing or empty |

*Try the address* says the same before the source exists: a web page (and where a redirect led), a list that is mostly unreadable, a list with no address.

### When the provider limits requests (HTTP 429)
Some providers refuse reads that come too close together; abuse.ch, for example, rebuilds ThreatFox's full export once an hour. seetact then:
- keeps the last good list and **does not mark the source as failing** (a source that was failing before is back to *ok*, since the provider answers again): the page says the provider is limiting requests, when seetact reads again and how old the list in use is. The source goes stale, and appears in *Needs attention*, only if no read succeeds within its expected interval (three intervals);
- waits as long as the provider asks (`Retry-After`, at most 24 hours), and at least a full interval;
- never reads earlier than the interval: the random spread added to each wait is only ever longer, and a restart does not read again before the interval since the last good read has passed (a change of the source's options does).

If it happens often, set *Check every* to the provider's update rhythm or a little more (75 minutes for an hourly export).

### Read it now
**Fetch now** on the source's page reads the list at once instead of at the next interval, for an administrator, and leaves an entry in the audit log (`source.fetch_requested`); the API is `POST /api/v1/sources/{name}/fetch` (`admin` scope). It is off while the provider asks to wait: reading anyway would only make the wait longer. The same button is on the page of every source seetact reads itself (KEV, CSAF, EPSS, EUVD, advisories, TAXII, MISP). The page then reloads until the read ends and says how it went: succeeded, or failed with the reason.

### What the page says about reads
For every source seetact reads, the page shows the **last good read** (not "last event": a list raises no events of its own). When the source still counts as working but its last read failed, that is said beside the status, on its page and in the list of sources: "OK · last read failed 13 h ago (HTTP 502); what it read 25 h ago stays in use". An error older than the last good read is shown as an **earlier error**, with the read that cleared it, not as the current state.

## Data
- The lists are the provider's data, stored only to match. They are never exported or redistributed, and they are deleted when the source is retired.
- The `peer` of events is personal data, handled like the actor (ADR 0040).

## Change a list after creating it
On the source's page, **Options** shows the same fields as the form that created it: address, what is on the list, interval and the advanced options. Save, and the source restarts and reads the list again at once. The key stays in **Credentials**: it is never shown, and the options form leaves it as it is. A list defined in the configuration file shows its options read-only; change them in the file. Each change is in the audit log with the names of the options changed, never their values.
