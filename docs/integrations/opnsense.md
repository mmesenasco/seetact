# OPNsense

The `opnsense` plugin reads an OPNsense firewall's remote syslog: intrusion detection alerts, failed logins, lockouts and configuration changes become events; packet logs (`filterlog`) and routine messages are counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from the sources.** The message texts come from the OPNsense core sources (November 2026) and OpenSSH, the alerts from Suricata's EVE format. Field reports are welcome: please report any message that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On OPNsense
**System → Settings → Logging → Remote**, add a destination:
- **Transport:** TCP(4) or, better, TLS(4) with a client certificate (bind its fingerprint as the sender). UDP works only if seetact's UDP listener is on.
- **Hostname / Port:** the seetact address, port 5514 (6514 for TLS).
- **rfc5424:** ticked.
- **Applications / Levels:** leave empty to send everything; seetact keeps the security events and counts the rest. To save bandwidth, select at least `audit`, `suricata`, `sshd`, `sshd-session`, `lockout_handler` and the OpenVPN instances.

For intrusion detection alerts, **Services → Intrusion Detection → Administration** (advanced mode): tick **Enable eve syslog output**. seetact reads the EVE alerts only; the classic *Enable syslog alerts* lines are counted as filtered, so an alert is never counted twice.

## In seetact
```yaml
sources:
  - name: opnsense
    plugin: opnsense
    senders:
      addresses: [10.0.0.1/32]     # the address the firewall sends from, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → OPNsense*.

The source counts as stale after 6 hours of silence. A firewall that sends everything stays fresh on its routine messages; with a narrow application filter, raise `expected_freshness_s`.

## What becomes an event
| Program | Message | Event type | Severity |
|---|---|---|---|
| `suricata` | EVE alert | `suricata.<rule class>` (signature in `signature`, `signature_id`) | rule priority 1: 70, 2: 50, 3: 30, 4: 10 |
| `suricata` | EVE alert of a rule that only looks at the sender's address ([reputation rules](suricata.md#what-becomes-an-event)) | `suricata.reputation` | 10 |
| `suricata` | EVE alert of the same rules on the answer to a connection opened from your side | `suricata.reputation_contact` | 20 |
| `audit` | Web GUI authentication error | `opnsense.gui_login_failed` | 40 |
| `audit` | configuration changed | `opnsense.config_changed` | 20 |
| `audit` | reboot, power-off | `opnsense.device_rebooted`, `opnsense.device_shutdown` | 40 |
| `audit` | page not accessible for a logged-in user | `opnsense.page_denied` | 20 |
| `sshd`, `sshd-session` | invalid user, or a PAM error for an *illegal user* | `opnsense.ssh_invalid_user` | 30 |
| `sshd`, `sshd-session` | failed password, or a PAM error, for an existing user | `opnsense.ssh_login_failed` | 30 |
| `lockout_handler` | address blocked after repeated failures | `opnsense.lockout` | 60 |
| `openvpn_server<N>` | username/password verification failed | `opnsense.openvpn_auth_failed` | 30 |

**SSH.** Since OpenSSH 9.8 the program that signs people in is `sshd-session`, and OPNsense's keyboard-interactive logins write `error: PAM: … for <user> from <address>` for each failed attempt. A connection that tries an unknown user can also write one `Invalid user` line, so it can count one more event than its attempts. The `audit` line *could not authenticate for sshd* has no address and is counted as filtered: the line from SSH about the same attempt has it.

**Lockouts.** OPNsense keeps one table (`sshlockout`) for the web interface and SSH together: the event cannot say which sign-in was tried, and the block covers both.

**Sign-ins and changes.** Each of these sign-in events carries `outcome: failure`, and each configuration change `change: policy_changed`, with the firewall's own name as the target, so the sign-in rules of [correlation](../correlation.md) cover it like any other source.
A configuration change made from the web interface or the API also carries the address it came from.

DHCP leases update Settings → Inventory (ADR 0035), never the events: `dnsmasq-dhcp` `DHCPACK(...)` lines, ISC `dhcpd` `DHCPACK on ... to ...` lines and Kea `DHCP4_LEASE_ALLOC` lines give the address, the MAC address and, where the server logs it, the hostname. They count as *filtered*, and only addresses inside the site's `internal_networks` become devices.

**Not recognised.** A line from one of the programs in the table that is neither an event nor one of their known routine messages, or a line from a program seetact does not know, is not filtered in silence: the source's page counts it under *Not recognised*, by program. After an OPNsense update that changes the wording of a sign-in message, this is where it shows ([syslog](syslog.md#signals-not-logs)).

Everything else is filtered: `filterlog`, other DHCP messages, DNS, configd, successful logins, expired sessions, and the other EVE records (flows, DNS, TLS, statistics). EVE alerts take their actor as the standalone Suricata integration describes: on an alert about a response, the actor is whoever opened the connection, not the server that answered. EVE alerts in IPS mode carry `blocked: true` when Suricata dropped the packet. They carry the rule's CVE and ATT&CK tactic as the standalone Suricata integration describes (`docs/integrations/suricata.md`), when the EVE output includes the rule metadata.

## Personal data
- The client address is the event's actor. For the Web GUI it is the **last** address on the line, the one OPNsense appends: a username that contains "from 192.0.2.1" does not change it.
- Usernames go to `personal` and are stored only as a keyed pseudonym. The OpenVPN daemon line has no username.
- EVE alerts keep the signature, category, ports and protocol; the user agent is dropped and URLs lose their query string. Text is IP-redacted and cut at 200 characters.
- DHCP leases keep the address, the MAC address and the hostname on the device's inventory entry, deleted with it after `retention.events_days` without a sighting. A hostname with characters outside a DNS name is dropped.

## Forged lines (CVE-2026-63442)
OPNsense logs the Web GUI username as typed. The fix for CVE-2026-63442 (OPNsense 26.1.11) protects OPNsense's own lockout handler, and its local logs strip line breaks too, but the remote destinations do not (as of the November 2026 sources), and their TCP transport ends a message at each line break. A username with a line break therefore splits the line, and the second half can look like a separate, complete message. Someone who can reach the login page can therefore forge a "failed login" from an address of their choice.
- Do not expose the Web GUI to untrusted networks (it should never face the internet).
- Keep OPNsense updated.
- Treat a `gui_login_failed` burst from an address that never reached the firewall with suspicion; the packet logs on the firewall settle it.

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **OPNsense**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
