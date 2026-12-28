# Sophos Firewall

The `sophos` plugin reads the syslog of a Sophos Firewall (SFOS 19 to 22, XG and XGS). IPS, anti-virus, ATP, Zero Day Protection and WAF detections, DoS and spoofing drops, failed logins and administrator changes become events; firewall rule logs, web filter categories and statistics are counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from the public *Sophos Firewall syslog guide*.** Field reports are welcome: please report a message that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On the firewall
**Configure → System services → Log settings → Syslog servers → Add**:
- **Address / port:** the seetact address, port 5514 over TCP, or port 6514 with TCP-TLS and a certificate (bind its fingerprint as the sender).
- **Log format:** *Device standard* or *Sophos Fusion*; both are read.
- **Log selection:** at least IPS, Anti-virus, ATP, Zero-day protection, WAF, Authentication (all components), Admin and System events. Firewall rule (traffic) logs may stay off; if they are on, seetact counts them as filtered.

## In seetact
```yaml
sources:
  - name: sophos
    plugin: sophos
    senders:
      addresses: [10.0.0.1/32]     # the firewall, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → Sophos Firewall*. The source turns stale after 6 hours of silence.

## What becomes an event
| Sophos log | Event type | Severity |
|---|---|---|
| IDP, signatures or anomaly, Detect or Drop | `sophos.idp` (in `signature_id`, `signature_msg`) | from `priority`/`severity`: Critical or Alert 70, Error 60, Warning 50, Notice 40 |
| Anti-Virus, Virus / PUA | `sophos.av.virus` / `sophos.av.pua` (name in `malware` or `virus`) | 70 / 40 |
| ATP, Alert or Drop (a host contacted a known command-and-control server) | `sophos.atp` (in `threatname`) | 80 |
| Zero Day Protection (sandbox) verdict *malicious* | `sophos.sandbox.malicious` | 70 |
| WAF, Denied for an attack (SQL injection or XSS, cookie, URL or form hardening, anti-virus) | `sophos.waf.<reason>` | 40–70 |
| Firewall, DoS Attack or IP Spoof | `sophos.dos_attack`, `sophos.ip_spoof` | 40 |
| Event, failed SSL VPN, VPN, dial-in or VPN portal authentication; IPsec authentication failure | `sophos.vpn_auth_failed` | 40 (IPsec 30) |
| Event, failed admin console or appliance login | `sophos.admin_login_failed` | 50 |
| Event, other failed user authentication (firewall, user portal) | `sophos.user_login_failed` | 30 |
| Event, Admin changes (other than logins) | `sophos.config_changed` | 20 |

**Sign-ins and changes.** Each of these sign-in events carries `outcome: failure`, and each configuration change `change: policy_changed`, with the firewall's own name as the target, so the sign-in rules of [correlation](../correlation.md) cover it like any other source.

Everything else is filtered: firewall rule allow/deny/drop, web filter categories (policies, not attacks: malware on the web is logged as Anti-Virus), WAF Geo-IP and DNSRBL blocks, heartbeats, statistics and successful logins.

## Personal data
- The source address (`src_ip`, `sourceip` for legacy ATP logs) is the event's actor.
- Usernames (`user_name`, `user`) go to `personal` and are stored only as a keyed pseudonym.
- The free-text `message` of authentication and admin events names users and addresses, so it is dropped. URLs lose their query string, user agents are not kept, and the other text fields are IP-redacted and cut at 200 characters. Raw messages are not stored by default.
- The event time comes from the Fusion `timestamp`, which carries its offset; for the Device standard format, whose date has no offset, the arrival time is shown instead.

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **Sophos Firewall**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
