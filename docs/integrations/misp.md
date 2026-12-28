# Threat intelligence from MISP

The `misp-feed` source reads address indicators from a MISP instance you have an account on (your sector's ISAC, your MSP's, your own) and matches them against what your other tools report, like an [indicator feed](ioc-feed.md) (ADR 0052). seetact ships no instance and no key (ADR 0023): access and sharing terms stay between you and the instance's owner.

## What it does
- **Reads the instance** every `interval_min` minutes (default 60, at least 15), through `/attributes/restSearch`:
  - address attributes only: `ip-src`, `ip-dst`, `ip-src|port`, `ip-dst|port` (the port is dropped);
  - published, not deleted, and marked for detection (`to_ids`);
  - from events of the last `days` days (default 90);
  - only with one of `tags`, when you set some, and never with one of `not_tags`. Event tags count as the attribute's.

  The search is sent with POST but changes nothing on the instance.
- **Command-and-control.** An attribute tagged with one of `c2_tags` (by default `kill-chain:Command and Control`) names a C2 server: an internal host reaching it is a C2 connection (level 4). The others have the source's `kind`: `malicious` by default, or `c2` when everything you read names C2 servers.
- **Keeps what the event says.** The event's title (`info`), the attribute's `first_seen` (else the event date), galaxy names (`misp-galaxy:…="Name"`) as linked names, an `admiralty-scale:information-credibility` tag as a confidence (1 → 95 … 5 → 20), and the other tags as labels (`tlp:` tags are left out). A matching event shows them in a *Threat intelligence* line; the AI triage receives the confidence, labels and names, never the title. None of it changes the level.
- **Matches and looks back** exactly as an indicator feed does: on every new event, and over the last 7 days for addresses a read adds. Private ranges and networks wider than /8 (IPv4) or /32 (IPv6) are skipped. The source's page shows what the last good read kept, how many of those are command-and-control servers, and what it skipped by reason (domains, URLs, file hashes, private or reserved addresses, networks too wide, unreadable values): counts only, never the indicators. `GET /api/v1/sources/{name}` returns the same counts under `indicators`. Attributes not marked for detection are counted too.
- **Keeps the last good list.** A read that fails, an answer over `max_indicators`, or an answer that comes back empty after a list keeps the last list and marks the source failing.
- **Receives only.** seetact sends no sightings, events or addresses to MISP (ADR 0052).

Domains, URLs and hashes are not read yet: seetact's sources report addresses in normalized fields, not those.

## Configure
Create a MISP user for seetact with a read-only role, and an authentication key for it. In the YAML, with the key in a file:

```yaml
sources:
  - name: isac
    plugin: misp-feed
    options:
      url: https://misp.example.org
      key_file: /run/secrets/misp_key
      tags: ["tlp:clear", "tlp:green"]
      not_tags: ["false-positive"]
      days: 90
```

Or in *Settings → Sources → Connect a tool → Threat intelligence from MISP*, where the key is stored encrypted.

| Option | Default | Meaning |
|---|---|---|
| `url` | — | The HTTPS address of the instance. |
| `key_file` | — | The authentication key of the MISP user. |
| `kind` | `malicious` | `c2` when everything read names command-and-control servers. |
| `days` | 90 | Only attributes from events of the last days (1 to 3650). |
| `tags`, `not_tags` | — | Tags to require (any of them) and tags to leave out. |
| `c2_tags` | `kill-chain:Command and Control` | Tags that mark an attribute as a C2 server. |
| `interval_min` | 60 | Minutes between reads (15 to 1440). |
| `max_indicators` | 200000 | An answer with more addresses is refused; the last list is kept. |
| `ca_certificate` | — | The certificate authority of an instance with its own (below). |
| `client_certificate`, `client_key_pem`, `client_key_password` | — | A client certificate for a server that asks for one (below). |

## Your own certificate authority
A server whose certificate comes from an authority of your own (an internal PKI, a self-signed certificate) is refused with `tls_untrusted`: seetact checks every server against the public authorities. Give the authority's certificate in PEM in the option `ca_certificate` (*Certificate authority* on the source's page, pasted from `-----BEGIN CERTIFICATE-----` to the end; up to 8 certificates). It is trusted **besides** the public authorities, never instead of them, and there is no option to turn the check off: the chain, the server's name and the dates are always checked. Python's strict checks for public certificates (a key identifier on every certificate) are relaxed for this source, because many private authorities leave it out. In the YAML it is a file, `ca_certificate: /run/secrets/home_ca.pem`; on the page or through the API (`credentials: {ca_certificate: "…"}`) it is stored encrypted like a key. A certificate that cannot be read is reported as `ca_unreadable`, and the source reads with the public authorities only, so the next read fails in words rather than silently. For a self-signed server certificate, give that certificate itself. A server that shows another certificate than at the last good read is reported as `tls_changed`, and one whose certificate ran out as `tls_expired` ([certificate errors](ioc-feed.md#certificate-errors)).

## Client certificate
Some servers ask the client for a certificate of its own (mutual TLS). Give it in PEM in `client_certificate` (*Client certificate*, with its intermediate certificates after it, up to 8), its private key in `client_key_pem` (*Client certificate key*), and the key's password in `client_key_password` if it has one. The certificate and the key go together. On the page or through the API they are stored encrypted like a key; in the YAML they are files (`client_certificate: /run/secrets/feed_client.pem`, `client_key_pem: /run/secrets/feed_client.key`). The key never touches the disk in clear: to hand it to the TLS library, seetact writes it encrypted with a one-time password to a private temporary file and removes it at once.

Before each read the key is checked against the certificate, and the certificate's dates. A problem is reported in words (`client_certificate_unreadable`, `client_key_unreadable`, `client_key_mismatch`, `client_certificate_expired`), and the read goes ahead without the certificate, so it fails visibly rather than looking calm. A server that refuses the connection because the certificate is missing or not accepted is reported as `tls_client_refused`, apart from `tls_untrusted` (the server's own certificate). The source's page shows the certificate's subject, its issuer and the day it expires. **Thirty days before it expires**, *Needs attention* says so, and again once it has expired. With TLS 1.3 the server says so after the handshake, and can close before the request reads it: when a server closes the connection without a word, seetact asks it once why, with a connection that sends nothing, so the refusal is still reported as `tls_client_refused`.

## Errors
| Code | Meaning |
|---|---|
| `misp_refused` | MISP refused the key (HTTP 401 or 403). |
| `tls_untrusted`, `ca_unreadable` | The instance's certificate is not signed by a trusted authority; the authority given cannot be read. |
| `tls_changed`, `tls_expired` | The server shows another certificate than at the last good read; its certificate has expired. |
| `misp_unreachable` | The instance could not be reached, answered with an error, or redirected (a redirect is never followed: the request carries the key). |
| `misp_invalid`, `misp_too_large` | The answer is not a MISP attribute list, is larger than 32 MiB, or has more than 200 pages. |
| `too_many_indicators`, `empty_list` | The list was not trusted; the last one is kept. |
