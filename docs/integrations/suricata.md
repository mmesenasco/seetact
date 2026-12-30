# Suricata

The `suricata` plugin reads the alerts of a standalone Suricata sensor (or Security Onion, or any Suricata you run yourself) from its EVE output over syslog. Every alert becomes an event; flows, DNS, TLS, HTTP, anomaly and stats records are counted and dropped (seetact is not a SIEM, ADR 0013).

For the Suricata built into OPNsense, use the [`opnsense`](opnsense.md) plugin: it reads the same alerts, with the same event types.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On the sensor
**1. EVE to syslog.** Add an `eve-log` output with `filetype: syslog` to `suricata.yaml` (Suricata 7 and 8), next to the one that writes `eve.json` if you keep it:

```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: syslog
      identity: "suricata"
      facility: local5
      level: Info
      types:
        - alert:
            metadata: yes
        - stats:
            totals: yes
            threads: no
            deltas: no

stats:
  enabled: yes
  interval: 300
```

Keep `stats` in the list. seetact drops those records, but their arrival every 5 minutes tells it the sensor is alive: without them a quiet network and a dead sensor look the same, and the source turns stale after 30 minutes (*silence is not safety*). If you leave `stats` out, raise `expected_freshness_s`.

**2. Syslog to seetact.** With rsyslog on the sensor (`/etc/rsyslog.d/60-teufelsberg.conf`):

```
local5.* action(type="omfwd" target="<seetact address>" port="5514"
                protocol="tcp" TCP_Framing="octet-counted"
                template="RSYSLOG_SyslogProtocol23Format")
```

Octet counting keeps each EVE record in one message, whatever it contains. For TLS, use rsyslog's `gtls` driver with a client certificate and bind its fingerprint as the sender.

**Already writing `eve.json` only?** Instead of a second output, let rsyslog read the file and forward it:

```
module(load="imfile")
input(type="imfile" File="/var/log/suricata/eve.json" Tag="suricata" Facility="local5")
```

**3. Traffic inside your network.** Two settings decide whether the sensor sees what you expect:
- **`EXTERNAL_NET`.** Most Emerging Threats rules match traffic from `$EXTERNAL_NET`, which defaults to `!$HOME_NET`: a scan from a device inside your network (a compromised laptop, lateral movement) then raises nothing. If the sensor should judge internal senders too, set `EXTERNAL_NET: "any"`, or keep `HOME_NET` to the servers it protects rather than the whole LAN. Expect more alerts from your own scanners and monitoring: dismiss them once with *Expect this from this address*.
- **Checksum offload.** When Suricata listens on the machine it protects (or in a virtual machine), the network card computes checksums after Suricata has seen the packets, so Suricata drops half of each conversation as invalid and alerts go missing; `SURICATA Applayer Protocol detection skipped` is the usual sign. Turn checksum checks off (`stream.checksum-validation: no`, and `checksum-checks: no` on the capture interface) and offload off on that interface: `ethtool -K <interface> tx off rx off gro off lro off`. A dedicated sensor on a mirror port does not need this.

## In seetact
```yaml
sources:
  - name: ids
    plugin: suricata
    senders:
      addresses: [10.0.0.5/32]     # the sensor, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → Suricata*.

## What becomes an event
- **Every EVE alert**, in the `network` category, with one type per rule class (the `classtype` of `classification.config`, lower case with underscores: `suricata.attempted_information_leak`, `suricata.a_network_trojan_was_detected`), or `suricata.alert` without one. The signature, its id and revision are attributes (`signature`, `signature_id`, `rev`). Thousands of signatures make a few dozen types, which exceptions and rules can name.
- **Severity** follows the rule's priority: 1 → 70, 2 → 50, 3 → 30, 4 → 10. Rules without one count as 3.
- **Reputation rules:** some Emerging Threats rules match on the sender's address alone, because it is on a list: Spamhaus DROP, DShield, CINS, compromised hosts, Tor (`ET DROP`, `ET CINS`, `ET COMPROMISED`, `ET TOR Known Tor…`). Their alerts have the type `suricata.reputation` and severity 10. They say who knocked, not what was sent, so they never change the level, feed no correlation and are not counted as attacks on the live display; the event list and the address's page show them. An alert whose record does not say its direction stays an ordinary one.
- **A device that reached a listed address:** when one of the same rules matches the *answer* to a connection opened from your side, the alert has the type `suricata.reputation_contact` and severity 20. The actor is your device and the listed address is what it *reached*. Large providers sit on such lists too, so a web browser can be enough: one contact weighs little. It still counts, because a device may be infected. When one of [your own indicator lists](ioc-feed.md) names the address too, `corr.ioc_seen_internally` raises the level as for any other tool. The event's page says what your lists say now, and the episode's page how many of your devices did the same, and whose networks they reached.
- **Actor** is the source address. **Target** is the HTTP host or the TLS SNI, when there is one; otherwise, when the destination is inside the site's networks, seetact takes that address as the target (an exploit on SMB or RDP names no host).
- **CVE:** when the rule names one (Emerging Threats rules carry it in `metadata.cve`; otherwise it is read from the signature, "… (CVE-2021-44228)"), the alert carries `cve`, normalized, and `cves` when there are several. If that CVE is a known-exploited vulnerability of the inventory item the target runs (a KEV or EUVD match, with the item's `addresses` or `hostnames` declared), seetact marks the event `known_exploited` and the pattern `corr.exploit_on_known_vulnerable_asset` fires: an attacker is aiming at a door that is really open. Enable `metadata: yes` in the EVE alert output, as in the snippet above.
- **ATT&CK tactic:** when the rule names one (Emerging Threats rules carry `mitre_tactic_id` and `mitre_tactic_name` in their metadata), the alert carries `attack_tactic`; with several, the earliest in ATT&CK order. It needs `metadata: yes` too. The tactic feeds `corr.tactic_progression_on_asset` (three tactics on one machine within a day) and the live display's kill chain. A network sensor watches the tactics that traffic shows: reconnaissance, initial access, execution, credential access, discovery, lateral movement, command and control, exfiltration and impact.
- **Attributes:** signature, category, action, gid/sid/rev, protocol, application protocol, destination port, interface. `blocked: true` marks alerts that an inline (IPS) Suricata dropped.
- **OT:** an alert on Modbus, DNP3 or EtherNet/IP carries `ot: true`. Enable those parsers in `app-layer.protocols` and load ICS rules (for example the industrial categories of Emerging Threats Open) to see them.

Everything else is filtered, and so are the classic `fast.log`-style syslog alerts: enabling them alongside EVE does not count an alert twice. Forwarding **both** the EVE syslog output and `eve.json` would, so pick one of the two ways above.

## Personal data
- **Who is the actor.** Suricata alerts on requests and on responses, and on a response the packet goes from the server back to the client. seetact picks the actor in this order:
  1. when the rule says which end is the target (`target:src_ip` or `target:dest_ip`), Suricata fills `alert.source` and `alert.target`, and seetact uses them: actor = source, destination and port = target;
  2. on a response (`"direction": "to_client"`), the actor is whoever opened the connection (`flow.src_ip`), and the destination and port are the server's;
  3. otherwise (requests, and Suricata 6, which has no `direction`), the packet's source is the actor and its destination the destination.

  When the alert is on a request and the actor opened the connection, the event carries `actor_request`. From an address outside, such a request is an attempt, whatever the rule calls it: *trojan* for a Mirai scan, *lateral movement* for an exploit against a router. An answer from your server, a connection opened from inside, and an alert without `direction` are never read that way, nor is a class or tactic about command and control, collection or exfiltration ([ADR 0076](../adr/0076-reach-and-visibility.md)).

  The attribute `direction` shows which case applied. Known limit: for a rule on a response without `target:`, such as a malicious download from an external server, the actor is the internal client that opened the connection, and the server appears as the external destination.
- The actor's address is handled like every actor (pseudonymised in evidence, deleted by retention).
- Signature text is IP-redacted and cut at 200 characters. URLs lose their query string; user agents and payloads are not kept, even if the EVE output includes them.
- Raw messages are not stored by default (`store_raw: false`).
