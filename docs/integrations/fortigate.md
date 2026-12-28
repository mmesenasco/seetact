# Fortinet FortiGate

The `fortigate` plugin reads a FortiGate's syslog output: IPS and DoS detections, antivirus, web attacks and failed logins become events; traffic logs are counted and dropped (seetact is not a SIEM, ADR 0013). It is built and tested against FortiOS 8.0 and the Fortinet *Log Message Reference*; earlier releases use the same fields.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On the FortiGate
```
config log syslogd setting
    set status enable
    set server <seetact address>
    set port 5514
    set mode reliable          # TCP; "udp" works only if seetact's UDP listener is on
    set format default         # default, rfc5424 and cef are all read
end
```

Keep logging on for the profiles that matter: IPS, antivirus, DoS policies, web filter, and the system and user event logs. Turning off traffic logging to syslog (`config log syslogd filter` → `set forward-traffic disable`, `set local-traffic disable`) saves bandwidth, but is not required: seetact counts those messages as *filtered*.

For TLS, FortiOS can encrypt syslog (`set enc-algorithm high`) and present a local certificate (`set certificate <name>`); bind that certificate's fingerprint as the sender. Check the options on your release.

## In seetact
```yaml
sources:
  - name: fortigate
    plugin: fortigate
    senders:
      addresses: [10.0.0.1/32]     # the address the FortiGate sends from, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → Fortinet FortiGate*.

The source counts as stale after 6 hours of silence. A FortiGate that logs system performance statistics (every few minutes, filtered) keeps it fresh; on a quiet network without them, raise `expected_freshness_s`.

## What becomes an event
| FortiGate log | Event type | Severity |
|---|---|---|
| IPS signature (`utm:ips`) | `fortigate.ips` (signature in `attack`, `attackid`, `cve`) | from the signature: critical 90, high 70, medium 50, low 30, info 10 |
| DoS anomaly (`utm:anomaly`) | `fortigate.anomaly` (in `attack`) | as above |
| Antivirus detection, blocked | `fortigate.av.detected` (name in `virus`) | 70 |
| Antivirus detection, passed through or only monitored | `fortigate.av.passed` (name in `virus`) | 85 |
| Other antivirus blocks (file name, size) | `fortigate.av.<eventtype>` | 40 |
| Web application firewall | `fortigate.waf.<eventtype>` (`signature`, `custom_signature`, `http_constraint`…) | from the signature |
| Virtual patching | `fortigate.virtual_patch` | from the signature |
| DLP, file filter | `fortigate.dlp`, `fortigate.file_filter` | 40 |
| Web filter or DNS filter, malicious, phishing, spam or botnet categories only | `fortigate.webfilter.malicious`, `fortigate.dns.malicious` | 60 |
| Administrator login succeeded | `fortigate.admin_login` | 10 |
| Administrator login failed | `fortigate.admin_login_failed` | 50 |
| Administrator locked out after failures | `fortigate.admin_login_disabled` | 70 |
| User authentication failed (local, FSSO, NTLM, web filter override) | `fortigate.user_auth_failed`, `…fsso_auth_failed`, `…ntlm_auth_failed`, `…override_auth_failed` | 30 |
| User locked out | `fortigate.user_lockout` | 60 |
| SSL-VPN login failed | `fortigate.sslvpn_login_failed` | 40 |
| Configuration changed | `fortigate.config_changed` | 20 |
| Reboot, shutdown | `fortigate.device_rebooted`, `fortigate.device_shutdown` | 40 |
| HA events at warning level or above | `fortigate.ha.<description>` (lower case, e.g. `fortigate.ha.ha_device_interface_failed`) | 40 |

Sign-in events carry `attributes.outcome` (`success` for an administrator login, `failure` for the rest) and name the FortiGate itself (its `devname`) as the target. Configuration changes name the administrator's address (from `ui`, "GUI(…)", "ssh(…)"), carry `attributes.change: policy_changed` and the part configured (`cfgpath`, such as `firewall.policy`); the values changed (`cfgattr`) are not kept, since they may hold addresses. With a FortiGate alone the correlation rules see: twenty failures from one address (`corr.authentication_failure_burst`) and a success after them (`corr.burst_then_success`), failures from ten addresses against the VPN (`corr.distributed_failures_on_target`), a configuration change from an outside address (`corr.firewall_changed_from_outside`: add a scoped exception for your provider's address), and failed sign-ins followed by a change from the same address (`corr.admin_failures_then_change`).

Everything else is filtered: traffic logs (including the session summary of a session that IPS blocked, which would count the attack twice), application control, email filter, SSL and SSH inspection, VoIP, CASB, ICAP, statistics, successful VPN logins, licences, Security Rating results and switch logs. Web filter blocks by policy (a category you denied, say) are not attacks and are filtered too.

## DHCP leases: the inventory
When the FortiGate is the DHCP server, its *DHCP Ack log* (log IDs 26001 for IPv4 and 26011 for IPv6, in the system event log) names the address, the MAC address and the hostname the client asked for. seetact uses it only to keep Settings → Inventory up to date (ADR 0035): it never becomes an event and counts as *filtered*. Only addresses inside the site's `internal_networks` become devices. Release logs (26002) are filtered. The CEF format is read through the same FortiOS field names, but has not been checked against a real capture yet.

## Personal data
- The source address (`srcip`, or `remip` for SSL-VPN) is the event's actor, handled like every actor (pseudonymised in evidence, deleted by retention).
- Usernames go to `personal` and are stored only as a keyed pseudonym.
- Event-log `msg` texts name users ("User alice failed in authentication"), so they are dropped; the fixed `logdesc` is kept. URLs lose their query string. Every other text field is IP-redacted and cut at 200 characters.
- Raw messages are not stored by default (`store_raw: false`).
- DHCP leases keep the address, the MAC address and the hostname on the device's inventory entry, deleted with it after `retention.events_days` without a sighting. A hostname with characters outside a DNS name is dropped.

## Fields
All three formats are mapped to the FortiOS field names. In CEF, FortiOS renames some fields (`src`, `dst`, `spt`, `dpt`, `duser`, `act`, `outcome`, `request`, `dhost`, `requestContext`…) and prefixes the rest with `FTNTFGT`; both are mapped back. The RFC 5424 format leaves out `devname`, so the syslog host name is used.

Kept as attributes: `devname`, `vd`, `logid`, `subtype`, `eventtype`, `action`, `status`, `policyid`, `profile`, `service`, `dstport`, `attack`, `attackid`, `ref`, `virus`, `filename`, `url`, `logdesc`, `reason`, `ui`, `method`, `level`, `count`, and the UTM `msg`. `observed_at` comes from `eventtime` (display only; the level engine uses the arrival time).

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **Fortinet FortiOS**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
