# Threat intelligence over TAXII 2.1

The `taxii-feed` source reads the STIX 2.1 indicators of a TAXII 2.1 collection you have access to, with your own credentials, and matches their addresses against what your other tools report, like an [indicator feed](ioc-feed.md) (ADR 0052). National CERTs, sector ISACs, MSPs and OpenCTI instances share indicators this way. seetact ships no server and no credentials (ADR 0023): access and terms stay between you and the provider.

## What it does
- **Reads the collection** at the API root you give, every `interval_min` minutes (default 60, at least 15). It first reads everything. Afterwards it reads only the indicators added since the last read (`added_after`), and everything again every `full_every_h` hours (default 24), so an indicator the server drops also leaves seetact's list.
- **Takes the indicators that name addresses.** An indicator counts when its STIX pattern compares nothing but `ipv4-addr:value` or `ipv6-addr:value`, with `=`, `IN` or `ISSUBSET`. Examples:
  - `[ipv4-addr:value = '198.51.100.7']`
  - `[ipv4-addr:value IN ('198.51.100.7', '203.0.113.0/24')]`

  Patterns on domains, URLs or file hashes, and patterns that mix an address with something else (`[ipv4-addr:value = …] AND [file:hashes.MD5 = …]`), are skipped: the address alone would claim more than the indicator says. Patterns are read with `stix2-patterns`, the OASIS parser.
- **Respects the indicator's life.** A revoked indicator, or one past its `valid_until`, leaves the list, also when a later read brings the revocation.
- **Command-and-control.** An indicator in the `command-and-control` kill-chain phase names C2 servers: an internal host reaching one is a C2 connection (level 4). The others have the source's `kind`: `malicious` by default (listed, nothing more is assumed), or `c2` for a collection of C2 servers only.
- **Keeps what the indicator says.** Its `confidence`, `labels` and `indicator_types`, its `name` (shown as the title), its `valid_from` (first seen), and the names of the malware, intrusion sets, campaigns, threat actors and tools it `indicates` (from the relationships in the same collection). A matching event shows them in a *Threat intelligence* line; the AI triage receives the confidence, labels and names, never the title. None of it changes the level.
- **Matches and looks back** exactly as an indicator feed does: on every new event, and over the last 7 days for addresses a read adds. Private ranges and networks wider than /8 (IPv4) or /32 (IPv6) are skipped. The source's page shows what the last good read kept, how many of those are command-and-control servers, and what it skipped by reason (domains, URLs, file hashes, private or reserved addresses, networks too wide, unreadable values): counts only, never the indicators. `GET /api/v1/sources/{name}` returns the same counts under `indicators`. Revoked or expired indicators are counted too.
- **Keeps the last good list.** A read that fails, a collection over `max_indicators`, or a whole read that comes back empty after a list keeps the last list and marks the source failing. An incremental read that revokes everything is believed: the server said so.
- **Receives only.** seetact sends nothing back to the server: no sightings, no addresses (ADR 0052).

## Configure
In the YAML, with the password or key in a file:

```yaml
sources:
  - name: cert
    plugin: taxii-feed
    options:
      api_root: https://taxii.example.org/api1/
      collection: 91a7b528-80eb-42ed-a74d-c6fbd5a26116
      username: seetact
      password_file: /run/secrets/cert_taxii_password
  - name: opencti
    plugin: taxii-feed
    options:
      api_root: https://opencti.example.org/taxii2/root/
      collection: 3f5e2a1c-0000-4000-8000-000000000001
      key_file: /run/secrets/opencti_token
      key_header: Authorization   # the file holds "Bearer <token>"
      kind: malicious
```

Or in *Settings → Sources → Connect a tool → Threat intelligence over TAXII 2.1*, where the password or key is stored encrypted.

| Option | Default | Meaning |
|---|---|---|
| `api_root` | — | The HTTPS address of the TAXII 2.1 API root, as the provider gives it. |
| `collection` | — | The id of the collection that holds the indicators. |
| `kind` | `malicious` | `c2` when the collection lists only command-and-control servers. |
| `username`, `password_file` | — | HTTP basic sign-in. |
| `key_file`, `key_header` | — | A key in a header instead, for example `Authorization` with `Bearer …` in the file. |
| `interval_min` | 60 | Minutes between reads (15 to 1440). |
| `full_every_h` | 24 | Hours between whole reads (1 to 168). |
| `max_indicators` | 200000 | A collection with more addresses is refused; the last list is kept. |
| `ca_certificate` | — | The certificate authority of a server with its own (below). |
| `client_certificate`, `client_key_pem`, `client_key_password` | — | A client certificate for a server that asks for one (below). |

## Your own certificate authority
A server whose certificate comes from an authority of your own (an internal PKI, a self-signed certificate) is refused with `tls_untrusted`: seetact checks every server against the public authorities. Give the authority's certificate in PEM in the option `ca_certificate` (*Certificate authority* on the source's page, pasted from `-----BEGIN CERTIFICATE-----` to the end; up to 8 certificates). It is trusted **besides** the public authorities, never instead of them, and there is no option to turn the check off: the chain, the server's name and the dates are always checked. Python's strict checks for public certificates (a key identifier on every certificate) are relaxed for this source, because many private authorities leave it out. In the YAML it is a file, `ca_certificate: /run/secrets/home_ca.pem`; on the page or through the API (`credentials: {ca_certificate: "…"}`) it is stored encrypted like a key. A certificate that cannot be read is reported as `ca_unreadable`, and the source reads with the public authorities only, so the next read fails in words rather than silently. For a self-signed server certificate, give that certificate itself. A server that shows another certificate than at the last good read is reported as `tls_changed`, and one whose certificate ran out as `tls_expired` ([certificate errors](ioc-feed.md#certificate-errors)).

## Client certificate
Some servers ask the client for a certificate of its own (mutual TLS). Give it in PEM in `client_certificate` (*Client certificate*, with its intermediate certificates after it, up to 8), its private key in `client_key_pem` (*Client certificate key*), and the key's password in `client_key_password` if it has one. The certificate and the key go together. On the page or through the API they are stored encrypted like a key; in the YAML they are files (`client_certificate: /run/secrets/feed_client.pem`, `client_key_pem: /run/secrets/feed_client.key`). The key never touches the disk in clear: to hand it to the TLS library, seetact writes it encrypted with a one-time password to a private temporary file and removes it at once.

Before each read the key is checked against the certificate, and the certificate's dates. A problem is reported in words (`client_certificate_unreadable`, `client_key_unreadable`, `client_key_mismatch`, `client_certificate_expired`), and the read goes ahead without the certificate, so it fails visibly rather than looking calm. A server that refuses the connection because the certificate is missing or not accepted is reported as `tls_client_refused`, apart from `tls_untrusted` (the server's own certificate). The source's page shows the certificate's subject, its issuer and the day it expires. **Thirty days before it expires**, *Needs attention* says so, and again once it has expired. With TLS 1.3 the server says so after the handshake, and can close before the request reads it: when a server closes the connection without a word, seetact asks it once why, with a connection that sends nothing, so the refusal is still reported as `tls_client_refused`.

### Example: CISA AIS
The US Cybersecurity and Infrastructure Security Agency shares indicators through Automated Indicator Sharing (AIS), a TAXII 2.1 server that asks for a client certificate. Before seetact can read it, your organisation has to be onboarded by CISA:

- a PKI certificate from a certificate authority approved under the Federal Bridge (a commercial purchase, around USD 200; self-signed certificates are not accepted);
- the static public IP address (or range) seetact connects from, which CISA allows through its firewall: a connection from a dynamic address is refused;
- the AIS Terms of Use and the Interconnection Agreement, signed by the organisation.

CISA then gives the API root and the collections. Put the certificate and its key in the options above, and CISA's server certificate authority in `ca_certificate` if it is not a public one. seetact only **receives** from AIS: it never publishes indicators back (ADR 0052). AIS offers a public-facing test environment that checks the certificate and the connection before the production server. See CISA's [AIS page](https://www.cisa.gov/ais) and its TAXII server connection guide for the current conditions.

## Errors
| Code | Meaning |
|---|---|
| `taxii_refused` | The server refused the credentials (HTTP 401 or 403). |
| `tls_untrusted`, `ca_unreadable` | The server's certificate is not signed by a trusted authority; the authority given cannot be read. |
| `tls_changed`, `tls_expired` | The server shows another certificate than at the last good read; its certificate has expired. |
| `tls_client_refused` | The server asked for a client certificate, or refused the one given. |
| `client_certificate_unreadable`, `client_key_unreadable`, `client_key_mismatch`, `client_certificate_expired` | The client certificate or its key cannot be read (or the password is wrong), the key is not the certificate's, or the certificate has expired. |
| `taxii_no_collection` | No such collection at this API root (HTTP 404). |
| `taxii_unreachable` | The server could not be reached, answered with an error, or redirected (a redirect is never followed: the request carries credentials). |
| `taxii_invalid`, `taxii_too_large` | The answer is not a TAXII envelope, a page is larger than 20 MiB, or there are more than 500 pages. |
| `too_many_indicators`, `empty_list` | The list was not trusted; the last one is kept. |
