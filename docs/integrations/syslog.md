# Syslog

Most firewalls and appliances can send their events over syslog. seetact listens for syslog (ADR 0032), recognises each sender, keeps only the **security events**, and counts everything it drops.

The listener runs only while at least one syslog source is configured. Each sender (an address or a client certificate) belongs to exactly one source, and that source's plugin reads its messages:
- **`syslog-generic`**: CEF, LEEF, JSON or key=value, with a field mapping and a filter. Use it for any device that has no dedicated preset yet.
- **`fortigate`**: Fortinet FortiGate, no options needed ([fortigate.md](fortigate.md)).
- **`opnsense`**: OPNsense, including its Suricata alerts ([opnsense.md](opnsense.md)).
- **`suricata`**: a standalone Suricata sensor's EVE alerts ([suricata.md](suricata.md)).
- **`sonicwall`**: SonicWall firewalls and SMA appliances ([sonicwall.md](sonicwall.md)).
- **`sophos`**: Sophos Firewall ([sophos.md](sophos.md)).
- **`watchguard`**: WatchGuard Firebox ([watchguard.md](watchguard.md)).
- **`veeam`**: Veeam Backup & Replication ([veeam.md](veeam.md)).
- **`esxi`**: VMware ESXi ([esxi.md](esxi.md)).
- **`nextcloud`**: Nextcloud's audit log ([nextcloud.md](nextcloud.md)).
- **`opencloud`**: OpenCloud's audit stream, 9.3 and later ([opencloud.md](opencloud.md)).
- More device presets (Stormshield and others) follow, one by one.

## Listener
```yaml
syslog:
  tcp_port: 5514            # default; null turns it off
  # udp_port: 5514          # off by default: UDP senders can be forged (see below)
  # tls_port: 6514          # mutual TLS: the recommended transport
  # tls_cert_file: /run/secrets/syslog_server.pem
  # tls_key_file: /run/secrets/syslog_server.key
  # tls_client_ca_file: /run/secrets/syslog_clients_ca.pem   # the CA that signs the devices' certificates
  # max_message_bytes: 65536    # longer messages are cut and marked "truncated", never split
  # max_messages_per_min: 6000  # per sender; beyond it, messages are dropped and counted
  # max_connections: 256
  # idle_timeout_s: 300
```

The container runs without privileges, so the ports are above 1024. Map port 514 to them in your deployment if a device cannot use another port.
- **Docker Swarm:** publish in `mode: host` (`TB_SYSLOG_PORT` in the sample stack), or the sender's address is lost.
- **Kubernetes:** use a Service with `externalTrafficPolicy: Local`, or TLS with client certificates, which works through any Service.

TCP and TLS accept both octet counting and newline framing (RFC 6587). RFC 5424 and RFC 3164 headers are read, and so are messages with no header at all (some firewalls send only a body).

## Who may send
Syslog has no token. Every syslog source names the devices allowed to send to it (its senders), and there is no default. Three ways to create one:
- **Settings → Sources → Connect a tool:** pick the tool and list the devices' addresses (one per line) under *Devices allowed to send*. When the TLS listener is on, the form also takes certificate fingerprints. The page that follows shows the steps to configure the device and a live check: waiting for the first message (on which port), then received. If a device sends from an address no source knows (a second interface, NAT), the check names that address for an hour, so you can add it.
- **CLI:** `seetact source connect fw --plugin fortigate --sender 10.0.0.1` (repeat `--sender` for more devices; `--sender-cert <sha256>` for TLS). It prints the setup steps. `source create` takes the same options.
- **YAML:**

```yaml
sources:
  - name: fw
    plugin: syslog-generic
    senders:
      addresses: [10.0.0.1/32]              # TCP (or UDP, if enabled) from this address
      # cert_sha256: ["9f86d081...c00a08"]   # or: TLS with this client certificate
    options: { ... }                        # the mapping, below
```

- **Client certificate (recommended).** Set `tls_port` and the files above, then bind each device's certificate by its SHA-256 fingerprint (`openssl x509 -in device.pem -outform DER | sha256sum`). An unknown certificate is refused; no certificate ends the TLS handshake.
- **Address.** Accepted only for private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918), 100.64.0.0/10 (CGNAT), fc00::/7 (IPv6 ULA), link-local and loopback. Any other address must send over TLS with a client certificate, **including the documentation ranges 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24** (RFC 5737) used in examples and test labs: they are not private networks. Over TCP, a forged address is hard to achieve on a LAN. **Over UDP it is easy**, so UDP is off until you set `udp_port`.
- An address or certificate belongs to one source only: a source that claims a sender another source already has is refused, whether it comes from the YAML, the API, the CLI or the wizard. A retired source frees its senders.
- The senders of a source created through the API, the CLI or the wizard can be changed later on its page (*Devices allowed to send*), with `seetact source senders NAME --sender ADDRESS [--sender-cert FINGERPRINT]` (without options it lists them), or with `PATCH /api/v1/sources/{name}` and `senders`. Sources from the YAML show them read-only. `GET /api/v1/sources/{name}/onboarding` gives the live check of a syslog source: `waiting` or `received`, the listening ports and the unknown senders of the last hour.
- A message from anyone else is dropped before any parsing and counted. The log names the address at most once every ten minutes (`syslog_unknown_sender`), and `/metrics` counts it (`teufelsberg_syslog_dropped_total{reason="unknown_sender"}`).

## The generic preset
`format` is `cef`, `leef`, `json` or `kv`. The other options are the webhook mapping ([webhook.md](webhook.md)), applied to the parsed fields:

```yaml
options:
  format: cef
  match:                                   # keep only these; everything else is "filtered"
    name: [intrusion blocked, login failed]
  category: network
  type: {path: signature_id, prefix: "fw."}
  actor: {path: src}                       # the only field meant for an address
  target: {path: dhost}
  severity: {path: severity, map: {"10": 90, "5": 50}, default: 30}
```

The fields are:
- **CEF:** `vendor`, `product`, `device_version`, `signature_id`, `name`, `severity`, and every extension key (`src`, `dst`, `msg`, …).
- **LEEF:** `vendor`, `product`, `device_version`, `event_id`, and every attribute.
- **JSON:** the object as sent.
- **key=value:** every pair; values may be quoted.
- **Header:** the syslog header is under `syslog`, with `hostname`, `app_name`, `msgid`, `severity` and `facility`.

## Signals, not logs
A firewall's syslog is mostly traffic. seetact is not a SIEM (ADR 0013): only messages that pass the preset's filter become events. The rest is counted, per source and per hour, as **filtered** in the ingest rollups on the evidence chain. A filter that throws everything away therefore shows up as a source with many messages and no events. Raw messages are not stored.

Plugins that read free text (OPNsense, and the SSH lines of ESXi) also tell a routine line from one they do not understand. The source's page then has *Not recognised*: the programs those lines came from in the last 24 hours, up to 20 an hour, and how many lines each (`last_24h.not_recognised` and `unread_programs` in `GET /api/v1/sources/{name}`). The text is never kept: in a failed sign-in, a password may have been typed in place of the user name. Read the lines on the device; if a security event is among them, report its wording.

## Freshness
Silence is not safety. A syslog source becomes stale after `expected_freshness_s` without any message, filtered ones included; the default is 24 hours. Many devices can send a periodic heartbeat or system message: set the freshness to match it.

## Time
Events are placed in time by when seetact received them. The device's own timestamp is shown but never used for the level, because device clocks drift and RFC 3164 has no year or time zone. Messages are written in batches about once a second.
