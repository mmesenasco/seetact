# SonicWall

The `sonicwall` plugin reads the syslog of SonicWall firewalls (SonicOS 6.5, 7 and 8) and of Secure Mobile Access appliances (SMA 100). Intrusion prevention, anti-virus, botnet blocks, dropped attacks, failed logins and configuration changes become events; traffic reports and connection logs are counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from SonicWall's public documentation.** Event IDs follow the SonicOS *Log Events Reference Guide*. Field reports are welcome: please report a message that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On the firewall
**Device → Log → Syslog** (SonicOS 7 and 8; *Manage → Log Settings → Syslog* on 6.5):
- **Syslog server:** the seetact address, port 5514. Use TCP where your release offers it; with UDP, turn on seetact's UDP listener and keep the sender on a local network (UDP addresses can be forged).
- **Syslog Format:** *Default* or *Enhanced Syslog*. The ArcSight (CEF) and WebTrends formats are not read.
- **Display UTC in logs:** on, so the event time can be shown.
- **Events:** keep Security Services, Users, VPN and Log → Configuration Auditing enabled for syslog. Turning traffic reporting off saves bandwidth but is not needed: seetact counts those messages as filtered.

For an **SMA 100**, point its syslog (Log → Settings) at the same address; its messages carry `id=sslvpn`.

## In seetact
```yaml
sources:
  - name: sonicwall
    plugin: sonicwall
    senders:
      addresses: [10.0.0.1/32]     # the firewall, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → SonicWall*. The source turns stale after 6 hours of silence.

## What becomes an event
| SonicOS event (m=) | Event type | Severity |
|---|---|---|
| 608, 609 IPS detection/prevention; 789, 790 IDP | `sonicwall.ips`, `sonicwall.idp` (signature in `sid`, `msg`) | signature priority 1: 70, 2: 50, 3: 30 |
| 794, 795 anti-spyware prevention/detection | `sonicwall.spyware` (in `sid`, `msg`) | 60 / 70 |
| 809 gateway anti-virus | `sonicwall.av` (in `sid`, `msg`) | 70 |
| 1201, 1477, 1519 botnet **responder** blocked (an inside host reached a botnet) | `sonicwall.botnet_responder` | 70 |
| 1200, 1476, 1518 botnet initiator blocked | `sonicwall.botnet_initiator` | 40 |
| Ping of death, IP spoof, SYN flood, land, smurf, Xmas tree, spank, FTP bounce attacks | `sonicwall.<attack>` | 40 |
| 82, 83, 177–179 port scans | `sonicwall.port_scan` | 30 / 40 |
| 30, 200 administrator login denied | `sonicwall.admin_login_failed` | 50 |
| 35 administrator logins disabled | `sonicwall.admin_login_disabled` | 70 |
| 32, 33, 243, 745, 749, 987 user login denied | `sonicwall.user_login_failed` | 30 |
| 329 user lockout; 583 user login disabled | `sonicwall.user_lockout`, `sonicwall.user_login_disabled` | 60 |
| 67, 140, 409, 312, 344 IPsec, XAUTH, IKE, L2TP authentication failed | `sonicwall.vpn_auth_failed` | 30 |
| 1382, 1432 configuration changed; 574 settings reset to defaults | `sonicwall.config_changed`, `sonicwall.config_defaulted` | 20 / 40 |
| SMA: user login failed | `sonicwall.sma_login_failed` | 40 |

**Sign-ins and changes.** Each of these sign-in events carries `outcome: failure`, and each configuration change `change: policy_changed`, with the firewall's own name as the target, so the sign-in rules of [correlation](../correlation.md) cover it like any other source.

Everything else is filtered: traffic reports (`c=1024`), connection opened and closed, Geo-IP blocks (a policy, not an attack), licence and status messages. Blocked alerts carry `blocked: true`.

## Personal data
- The source address (`src`) is the event's actor. The firewall's own address (`fw`) is not kept.
- Usernames (`usr`, `user`) go to `personal` and are stored only as a keyed pseudonym.
- `msg` and the other text fields are IP-redacted and cut at 200 characters. Raw messages are not stored by default.

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **SonicWall SonicOS**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
