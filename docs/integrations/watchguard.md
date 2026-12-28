# WatchGuard Firebox

The `watchguard` plugin reads the syslog of a WatchGuard Firebox (Fireware 12.x and the 2026 releases). IPS, anti-virus and APT Blocker detections, blocks of known-bad destinations, attack alarms, failed logins and configuration changes become events; allowed and denied traffic is counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from the public *Fireware Log Message Catalog*.** Field reports are welcome: please report a message that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On the Firebox
**System → Logging → Syslog Server** (Fireware Web UI):
- Tick *Send log messages to these syslog servers* and add the seetact address, port 5514, log format **Syslog**. If your release can only send over UDP, turn on seetact's UDP listener and keep the Firebox on a local network (UDP addresses can be forged).
- Tick *The serial number of the device* and *The time stamp*.
- Turn on logging in IPS, Gateway AntiVirus, APT Blocker, Reputation Enabled Defense, DNSWatch and Default Threat Protection (scans, floods, spoofing). Traffic logging on policies may stay off; if it is on, seetact counts those messages as filtered.

## In seetact
```yaml
sources:
  - name: firebox
    plugin: watchguard
    senders:
      addresses: [10.0.0.1/32]     # the Firebox, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → WatchGuard Firebox*. The source turns stale after 6 hours of silence.

## What becomes an event
Classification goes by the `msg_id` of each message (the catalog ID, for example `3000-0150`), never by its text.

| Fireware message | Event type | Severity |
|---|---|---|
| 3000-0150 IPS detected; 1AFF-0025/0026 HTTP IPS match; 1BFF-0011 SMTP IPS match | `watchguard.ips` (in `signature_id`, `signature_name`) | signature severity 5: 80, 4: 70, 3: 50, 2: 30, 1: 10 |
| 1AFF-0028, 1BFF-000C, 1CFF-000E, 21FF-000F virus found (HTTP, SMTP, FTP, POP3) | `watchguard.av` (name in `virus`) | 70 |
| 0F01-0015 APT threat | `watchguard.apt` | high 80, medium 60, low 40 |
| 1AFF-002C HTTP bad reputation | `watchguard.bad_reputation` | 50 |
| 1AFF-0040, 2DFF-0006 DNSWatch blackholed domain | `watchguard.dnswatch_blackhole` | 60 |
| 3000-0158 IP scan, 3000-0159 port scan, 3000-0153 SYN flood, 3000-0169 IP spoofing | `watchguard.ip_scan`, `…port_scan`, `…syn_flood`, `…ip_spoof` | 40 |
| 3000-0160 DDoS against a server | `watchguard.ddos` | 50 |
| 1100-0005 user authentication rejected | `watchguard.user_auth_failed` | 30 |
| 1100-0007 user locked out | `watchguard.user_lockout` | 60 |
| 3E00-0003, 5000-0001 management login rejected | `watchguard.admin_login_failed` | 50 |
| 1100-0008 BOVPN TLS; 0203-0011/0012/0020 IKE phase 1; 021A-0013/0014 IKEv2; 0206-0001 XAuth | `watchguard.vpn_auth_failed` | 30 |
| 0101-0001 configuration change by a management user; 1500-0000/0001 update from the Management Server | `watchguard.config_changed` | 20 |

**Sign-ins and changes.** Each of these sign-in events carries `outcome: failure`, and each configuration change `change: policy_changed`, with the firewall's own name as the target, so the sign-in rules of [correlation](../correlation.md) cover it like any other source.

Everything else is filtered: allowed and denied traffic, content-filtered DNS and web categories (policies, not attacks), status and diagnostic messages.

## Personal data
- The actor is the source address of a traffic message, or the last `from <address>` of an event sentence, which is where Fireware writes the remote party: a username containing "from 192.0.2.1" does not change it. A DDoS alarm names only the server, so it has no actor.
- Usernames (`[user@domain] from`, `User … is locked out`) go to `personal` and are stored only as a keyed pseudonym.
- URL paths lose their query string; the other text fields are IP-redacted and cut at 200 characters. Raw messages are not stored by default.
- The Firebox clock is not trusted for the event time: the arrival time is shown.

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **WatchGuard Firebox and XTM Appliances**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
