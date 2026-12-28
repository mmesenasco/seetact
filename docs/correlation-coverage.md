# Correlation coverage

This page maps the shipped correlation rules to the ATT&CK tactics they cover and to the integrations that feed them. It shows where seetact can recognise a multi-step attack today, and where it cannot. The rules themselves are described in `docs/correlation.md`.

## What a correlation rule is, and is not
An IDS such as Suricata ships tens of thousands of rules. Each one is a **signature**: it recognises one object in traffic, such as an exploit for one CVE, one malware family or one user agent. The count grows with every new vulnerability.

seetact does not inspect traffic (ADR 0025). Every alert those signatures raise reaches seetact as an event, and moves the level on its own through the engine's signals and triggers (`docs/engine.md`). A correlation rule sits one layer above. It links findings from **different tools** into one story, for example a burst of failed sign-ins followed by a success, or a sensor switched off and then activity on the same machine. These rules grow with the **behaviours** of attacks, which are few and stable, not with CVEs.

A rule that fires without cause costs a small team's trust. Each rule therefore ships with examples that must fire and examples that must not, and with a response guide (ADR 0043).

## Tactics
29 rules cover 13 of the 14 ATT&CK enterprise tactics. Each rule declares one tactic: the stage its pattern shows.

| Tactic | Rules | Shipped rules |
|---|---|---|
| Reconnaissance | 1 | `corr.origin_maybe_reached_around_cdn`. Scans and probing alone are single-source signals, not correlations |
| Resource development | 0 | Happens outside the site; no tool on the site can see it |
| Initial access | 3 | `corr.admin_failures_then_change`, `corr.exploit_on_known_vulnerable_asset`, `corr.origin_reached_around_cdn` |
| Execution | 3 | `corr.exploit_then_execution`, `corr.outside_signin_then_execution`, `corr.tactic_progression_on_asset` |
| Persistence | 1 | `corr.new_account_then_remote_signin` |
| Privilege escalation | 2 | `corr.admin_granted_then_signin`, `corr.privilege_change_after_risky_signin` |
| Defense evasion | 2 | `corr.firewall_changed_from_outside`, `corr.sensor_disabled_then_activity` |
| Credential access | 6 | `corr.access_after_probing`, `corr.authentication_failure_burst`, `corr.burst_then_success`, `corr.distributed_failures_on_target`, `corr.mfa_denials_burst`, `corr.mfa_fatigue_then_success` |
| Discovery | 2 | `corr.actor_many_assets`, `corr.deception_and_internal_evidence` |
| Lateral movement | 1 | `corr.hypervisor_opened_after_intrusion` |
| Collection | 1 | `corr.mail_rule_forward_and_hide` |
| Command and control | 3 | `corr.detection_then_c2`, `corr.ioc_seen_internally`, `corr.remote_access_after_outside_signin` |
| Exfiltration | 1 | `corr.transfer_tool_after_intrusion` |
| Impact | 3 | `corr.backup_tampered_after_intrusion`, `corr.many_vms_powered_off`, `corr.vms_powered_off_after_access`. Shadow copies deleted and encryption detected are single events from Wazuh, at the top of the level, not correlations |

No rule yet covers industrial control systems (OT): those rules wait for zones and asset roles to be validated with a manufacturing site.

## Integrations
Which shipped integrations a rule needs before it can fire. "Any sign-in source" means FortiGate (VPN and admin), Microsoft 365, Wazuh (Windows) or ESXi. FortiGate reports administrator sign-ins, failed and successful, and failed VPN sign-ins. "Any intrusion signal" means an event of severity 60 or more from an IDS, endpoint, identity, edge-detection or deception source: Suricata, Wazuh, Microsoft 365, CrowdSec or OpenCanary. Generic syslog and the webhook can feed any rule through their mapping.

| Rule | Needs | Fires with |
|---|---|---|
| `corr.access_after_probing` | probing from a sensor, then a successful sign-in | CrowdSec, Suricata, OpenCanary or a firewall, plus any sign-in source |
| `corr.actor_many_assets` | network events or failed sign-ins | any network source |
| `corr.authentication_failure_burst` | failed sign-ins | any sign-in source |
| `corr.burst_then_success` | failed, then successful sign-ins | any sign-in source |
| `corr.distributed_failures_on_target` | failed sign-ins from ten or more outside addresses against one service | any sign-in source |
| `corr.mfa_denials_burst` | multi-factor denials | Microsoft 365 |
| `corr.mfa_fatigue_then_success` | multi-factor denials, then a sign-in | Microsoft 365 |
| `corr.mail_rule_forward_and_hide` | mailbox rules | Microsoft 365 |
| `corr.admin_granted_then_signin` | a role granted, then a sign-in | Wazuh or Microsoft 365 |
| `corr.new_account_then_remote_signin` | an account created, then a sign-in from outside | Wazuh or Microsoft 365 |
| `corr.remote_access_after_outside_signin` | a sign-in from outside, then a remote-access tool installed | any sign-in source, plus Wazuh |
| `corr.sensor_disabled_then_activity` | a sensor disabled or tampered with | Wazuh or ESXi, plus any source on the same machine |
| `corr.deception_and_internal_evidence` | a decoy touched, and the actor seen inside | OpenCanary, plus Suricata, Wazuh or Microsoft 365 (a firewall or CrowdSec for internal actors) |
| `corr.ioc_seen_internally` | an internal host reaching a listed address | an indicator feed (abuse.ch), plus a firewall or IDS that reports destinations |
| `corr.detection_then_c2` | an endpoint detection, and a connection to a known C2 | Wazuh, plus an indicator feed |
| `corr.transfer_tool_after_intrusion` | an intrusion signal, then a data-transfer tool started (rclone, MEGA clients, WinSCP, restic and others) | Wazuh with seetact's Wazuh rules and Sysmon or process auditing on Windows, plus any intrusion signal |
| `corr.exploit_then_execution` | an exploit attempt from outside naming a CVE or initial access, then an execution detection on the same machine | Suricata or FortiGate IPS, plus Wazuh (seetact's Wazuh rules flag encoded PowerShell) |
| `corr.outside_signin_then_execution` | a sign-in from outside to a machine, then an execution detection on it | Wazuh (it reports both), or another sign-in source that names the machine, plus Wazuh |
| `corr.tactic_progression_on_asset` | detections naming three or more ATT&CK tactics about one machine | Wazuh, or Suricata with rule metadata (Emerging Threats), or both together |
| `corr.backup_tampered_after_intrusion` | an intrusion signal, then backups deleted or unprotected | Veeam, plus any intrusion signal |
| `corr.exploit_on_known_vulnerable_asset` | an exploit attempt naming a CVE, on a machine whose inventory item has a known-exploited match for it | Suricata or FortiGate IPS (they name the CVE), plus the KEV or EUVD feed and an inventory item bound to the machine's address or host name |
| `corr.firewall_changed_from_outside` | a firewall configuration change made from an outside address | FortiGate |
| `corr.admin_failures_then_change` | failed sign-ins to a firewall from an outside address, then a configuration change from it | FortiGate |
| `corr.hypervisor_opened_after_intrusion` | an intrusion signal, then a virtualization host opened | ESXi, plus any intrusion signal |
| `corr.many_vms_powered_off` | five or more virtual machines powered off on one host within 10 min | ESXi (hostd) |
| `corr.vms_powered_off_after_access` | a host opened up or signed in to over SSH, then many of its machines powered off | ESXi |
| `corr.origin_reached_around_cdn` | an address the CDN acted on, then (or before) seen by the site's firewall or IDS reaching the site directly, which says it let it through | Cloudflare, plus Suricata or OPNsense (they report allowed traffic) |
| `corr.origin_maybe_reached_around_cdn` | the same, when the firewall or IDS does not say whether it blocked | Cloudflare, plus a firewall or IDS (FortiGate, SonicWall, Sophos, WatchGuard report only what they block) |
| `corr.privilege_change_after_risky_signin` | a sign-in marked risky (`attributes.risk`) | **None shipped.** It waits for the Microsoft 365 sign-in risk module (Entra ID P1/P2), or a mapped webhook |

FortiGate alone feeds 7 rules, through its sign-ins, configuration changes and network events; another firewall alone feeds 1, because it reports neither sign-ins nor changes yet. FortiGate with Wazuh feeds 15 rules, and adding Microsoft 365 brings that to 18. OpenCanary, an indicator feed, Veeam, ESXi and the known-exploited vulnerability feeds with an inventory bring 8 more, Cloudflare with a firewall or IDS brings the 2 rules about the origin reached around the CDN, so 28 of the 29 rules can fire with shipped integrations. Settings → Rules shows which rules a site is waiting for, given its own sources.

## Gaps, and what closes them
| Gap | What would close it | Depends on |
|---|---|---|
| Exfiltration by volume | an unusual outbound volume from one machine, for tools the catalogue does not name | `bytes_out` for one homogeneous source class |
| Industrial control systems | a new IT→OT flow on an industrial protocol; a PLC programmed from a host that is not an engineering workstation; a known-exploited vulnerability on an OT asset reachable from IT | the Suricata OT preset, zones, an asset role |
| Risky sign-ins | the rule above | the Microsoft 365 sign-in risk module |

Each gap closes with a rule that ships with its examples, its guide and the integration that feeds it, in the order of the integrations roadmap (`docs/design/integrations-roadmap.md`).
