# Integrations roadmap (v1.0 and after)

Planning document, not a commitment: priorities, the v1.0 short-list and the backlog. The decisions it relies on are in ADR 0013 (boundaries), 0014 and 0021 (plugins and core feeds), 0022 (scoring weights per source), 0023 (third-party data and BYO-key) and 0026 (normalization). Last revised on 25 Nov 2026 (SME firewall share).

## Criteria
In order of weight:
1. **Coverage of the target.** First what a typical European, especially Italian, SME actually runs: Microsoft 365, FortiGate, a reverse proxy, Wazuh.
2. **Contribution to the alert level.** Each integration must feed at least one Risk or Evidence indicator (ADR 0022).
3. **Licence compatible with both editions** (ADR 0010, 0023, 0024).
4. **Leverage on standards.** A connector that speaks syslog, TAXII or webhooks is worth more than a plugin for a single vendor.
5. **NIS2 workflows** (detection, vulnerability handling, early warning) covered end to end.
6. **Effort and maintenance.** Stable, documented APIs come before fragile parsers.

## Rules every integration follows
- **Signals, not logs (ADR 0013).** A collector passes on security events: IPS and antivirus hits, VPN and admin authentication, configuration changes, alerts. Traffic and access logs are dropped in the parser; the drop is counted in the ingest rollups, so it is never silent. Log volume belongs to a SIEM, to which Teufelsberg exports.
- **Feeds that need core data are core feeds (ADR 0021).** A feed whose content is matched against the inventory or against observed events lives under `feeds/` and is still managed as a source. Examples: KEV, CSAF, EUVD, EPSS, CERT advisories, IoC lists checked against internal events.
- **Blocking is an action (ADR 0007), never a plain output.** It needs:
  - a declared action with risk, reversibility and a default TTL;
  - the protected allowlist (own IPs, LAN, admin addresses);
  - the policy matrix, whose default is `suggest`;
  - an audited lifecycle.
  
  No action exists in v0.1 (ADR 0002). Write credentials on firewalls are outbound credentials with the least privilege that can do the job (ADR 0020).
- **Official integrations run in process; community ones out of process (ADR 0014).** The presets listed below are written and maintained by the project. Until the out-of-process API exists, third parties integrate through the generic connectors.
- **Personal data (ADR 0012).** Identity and VPN sources carry usernames and addresses. Events keep them within retention. Evidence holds them only as vault tokens.
  - **Open point:** for identity sources the operator must be able to see *which* account is affected. Today's `EventIn.personal` stores a keyed hash, which is enough for OpenCanary but not here. These sources need a vault-token form that stays resolvable while retention allows; the plugin API is to be extended before Microsoft 365 (proposed in ADR 0034).

## Target verticals
The self-hosted, edge profile fits SMEs with much IT **and** OT on premises, within the NIS2 scope, that are frequent ransomware targets. In Italy, manufacturing is the main ransomware target.

| Tier | Vertical | Why it fits |
|---|---|---|
| 1 | Manufacturing (mechanical, electrical, automotive components, machinery) | IT and OT on site, main ransomware target, NIS2 Annex II for medium companies, small IT teams |
| 1 | Food and beverage | NIS2 Annex II, process plants and cold chain, costly downtime |
| 2 | Chemicals, plastics, rubber | NIS2, continuous processes, OT |
| 2 | Small multi-utilities (water, waste) | NIS2, SCADA, often exposed PLCs; public procurement |
| 2 | Logistics and automated warehouses | On-premises warehouse management, automation |
| 3 | Private healthcare (clinics, labs) | NIS2 Annex I, on-premises medical devices; specific regulation |
| 3 | Small local public administration | Legacy on premises; long sales cycle |
| Low | Professional firms, retail, services | Mostly cloud; reachable only through MSPs |

Even in factories the attack almost always enters through IT (VPN, credentials) and stops production: the IT core remains the main value, and OT adds visibility and specific signals. **OT coverage in v1.0 is light and built into the core:**
- CSAF advisories through the generic feed connector;
- industrial protocols in passive discovery (ADR 0027);
- Suricata OT preset;
- triggers on IT→OT flows (ADR 0022).

## v1.0 short-list: 22 inbound integrations
P0 = in v0.1 or blocking for v1.0. P1 = needed for v1.0.

Outputs (notifications, blocklist export) are **not** counted. Minor sources become configuration presets of a generic connector and are not counted either.

| # | Integration | Kind | P | Access | Credentials | Presets it also covers |
|---|---|---|---|---|---|---|
| 1 | Syslog collector (RFC 3164/5424, CEF, LEEF, JSON) with security-event filters | generic | P0 | UDP, TCP, TLS | – | Stormshield SNS, Cisco ASA/Meraki, Zyxel, pfSense, Palo Alto, MikroTik, UniFi, Veeam, Synology/QNAP (security events only, per preset) |
| 2 | Webhook / MQTT collector | generic | P0 | HTTP JSON, MQTT | – | Alertmanager, Home Assistant, n8n, scripts |
| 3 | Generic feed, **core** (declared formats: blocklist CSV/TXT/JSON, RSS/Atom, CSAF 2.0) | generic, core feed | P0 | HTTP polling | per feed | Spamhaus DROP/EDROP, FireHOL, Tor exits, blocklist.de, CINS Army, OpenPhish, foreign CERT advisories, vendor CSAF (Siemens, Schneider Electric, CERT@VDE, Cisco, Microsoft), CISA ICS advisories |
| 4 | STIX/TAXII 2.1 + MISP client | generic intel | P1 | TAXII 2.1, MISP REST | BYO-key | sector MISP/ISAC, OpenCTI, premium TAXII feeds |
| 5 | Sophos Firewall | internal, firewall | P1 | syslog parser (security events) | – | Sophos XG/XGS |
| 6 | CISA KEV | external, vulnerabilities, core feed | P0 | public JSON | – | – |
| 7 | EPSS (FIRST) — **built** (`epss`) | external, vulnerabilities, core feed | P1 | daily score file | – | – |
| 8 | EUVD (ENISA), NVD fallback | external, vulnerabilities, core feed | P1 | REST | optional NVD key | CVE.org |
| 9 | CSIRT Italia (ACN) + CERT-AgID — **built** (`advisories`, RSS/Atom) | external, CERT, core feed | P1 | RSS/Atom | – | any CERT or vendor RSS/Atom feed |
| 10 | Indicator feed with the user's key (`ioc-feed`, ADR 0040): list or CSV from a URL, key in a header or the URL | generic, core feed | P1 | HTTP polling | BYO-key | examples only: ThreatFox (abuse.ch, commercial use needs a Spamhaus subscription), sector MISP CSV exports |
| 11 | AlienVault OTX | external, IoC | P1 | API | BYO-key | – |
| 12 | Shadowserver | external, exposure | P1 | report API | BYO-key (own IPs/ASN) | – |
| 13 | CrowdSec (Security Engine + CTI) | internal + external | P0 | LAPI, CTI API | BYO-key for CTI | community blocklist |
| 14 | OpenCanary | internal, deception | P0 | webhook | – | Canarytokens |
| 15 | Wazuh — **alerts built** (`wazuh`) | internal, endpoint/SIEM | P1 | alerts: push from `wazuh-integratord` (`custom-teufelsberg` script, no Wazuh credentials); inventory: Wazuh API + indexer, later | alerts: – ; inventory: local | host software inventory, vulnerability detection (later) |
| 16 | Suricata (EVE JSON) | internal, IDS | P1 | EVE JSON | – | Security Onion; OT preset (Modbus, DNP3, EtherNet/IP, ICS rules) |
| 17 | Microsoft 365 / Entra ID — **base built** (`m365`) | internal, identity and mail | P1 | base: Office 365 Management Activity API, `ActivityFeed.Read` only (ADR 0039); later, optional: Microsoft Graph (sign-in risk, Defender alerts) | customer app registration (guided), certificate recommended | Exchange Online, Defender for Business alerts (optional module) |
| 18 | OPNsense | internal, firewall (native) | P1 | syslog (security events) + REST API (read; blocking as an action) | local, least privilege | built-in Suricata |
| 19 | WatchGuard Firebox | internal, firewall | P1 | syslog parser (security events) | – | – |
| 20 | Fortinet FortiGate | internal, firewall | P1 | syslog parser (security events) + External Threat Feed (U2) | – | FortiAnalyzer |
| 21 | SonicWall | internal, firewall/VPN | P1 | syslog parser | – | – |
| 22 | ESET PROTECT + Bitdefender GravityZone | internal, endpoint (European) | P1 | detections and incidents from the management console (API or syslog export) | read-only API key, least privilege | – |

**The reverse proxy is not a separate integration.** CrowdSec already reads its access logs and sends alerts (HTTP scenarios: scanners, path traversal, probing bursts). Ingesting access logs directly would be log collection (ADR 0013). The `crowdsec` integration documents the reverse-proxy setup instead. Its slot goes to ESET and Bitdefender, the European endpoint products most common in SMEs, moved forward from v1.1: they add internal Evidence, while light active scanning (inventory layer 2) already covers the perimeter that Greenbone would.

**Revision of 25 Nov 2026: SME share over origin.** Sophos and WatchGuard are among the most common firewalls in European SMEs, far more than Stormshield outside France and its public sector. They move forward from v1.1 into slots #5 and #19:
- **Stormshield SNS** becomes a preset of the syslog collector (its WELF audit logs are key=value, documented publicly), still maintained by the project. Its REST API and blocking move to the backlog, with the other firewall actuators.
- **Prometheus** as a source moves to v1.1. Metrics stay available as an *output* (`/metrics`, ADR 0028).

**Outputs and actions (not counted).**
- **U1, notifications (P0, ADR 0028):** signed outgoing webhook, Microsoft Teams, Slack, email over SMTP; Prometheus metrics for monitoring systems; SIEM export over syslog/CEF. No Home Assistant, ntfy or Telegram.
- **U2, blocklist export / EDL (P1) — an action, not an output (ADR 0007).** A URL served by Teufelsberg for FortiGate External Threat Feed, Palo Alto EDL, OPNsense/pfSense aliases and CrowdSec bouncers.
  - Each entry is an action instance with a TTL, checked against the protected allowlist, and `suggest` by default.
  - Entries leave the list when their TTL expires or when the action is reverted.
  - The URL is authenticated (HTTPS with basic auth or a token, as each firewall supports).
- **U3, blocking via firewall APIs (OPNsense; Stormshield after v1.0):** the same action lifecycle, through each firewall's actuator.

### Notes per integration
- **Microsoft 365 / Entra ID, within ADR 0013.** Teufelsberg collects already-processed security signals, not raw logs:
  - Entra ID Protection risky sign-ins and risk detections;
  - Defender alerts;
  - a **closed list** of audit operations that are signals in themselves, such as admin role assignments, new mail forwarding or inbox rules, and repeated MFA denials.
  
  General detection over the Unified Audit Log is out of scope; doing it would require revisiting ADR 0013 and ADR 0019's external-evaluator path.
- **FortiGate:** syslog parser and External Threat Feed only. The REST API is in the backlog, because its documentation is on the Fortinet Developer Network, which requires sponsorship by two Fortinet employees. A Fortinet lab is needed.
- **Stormshield (syslog preset):** keep `l_alarm`, `l_auth`, `l_vpn`, `l_system` and `l_sandboxing` events; drop `l_filter`, `l_connection` and the statistics logs. Before any blocking work, verify whether SNS can import a blocklist from a URL like FortiGate's External Threat Feed.
- **Sophos Firewall and WatchGuard:** syslog parsers built from the public log references, marked unverified until checked on a live system.
- **SonicWall:** a dedicated parser, because SonicWall VPNs weighed heavily in 2025 ransomware intrusions. It must recognise VPN logins, brute force and anomalies.
- **pfSense:** demoted to a syslog preset.
- **Firewall parsers** (FortiGate, OPNsense, SonicWall, Sophos, WatchGuard; Stormshield as a preset) keep IPS, antivirus, web-filter blocks, VPN and admin authentication, and configuration changes. Plain allow and deny traffic logs are dropped and counted. A port scan is recognised by the IDS or by CrowdSec, not by counting deny lines in Teufelsberg.
- **EUVD (#8): built, experimental** as the core feed `euvd` (`docs/integrations/euvd.md`): exploited vulnerabilities only, deduplicated against KEV. **To decide later:** whether EU-only exploitation weighs on the level (events have severity 0 for now) and whether their CVEs join the EPSS watch. The NVD fallback is not built.
- **Inventory layer 0 (ADR 0035): built** for FortiGate and OPNsense DHCP leases, plus internal addresses named by any event. Next readers: Stormshield and SonicWall DHCP logs, ARP tables. **To decide later:** whether asset precision and criticality enter relevance (ADR 0022); until then they are shown, not weighed.
- **Detection content** (ATT&CK, Sigma, YARA, Suricata rulesets) is reference data loaded as updatable packages, not integrations.
- **CSAF (#3, CSAF format): built** as the core feed `csaf` (`docs/integrations/csaf.md`). OpenPGP signatures are verified with `sqv` shipped in the image (ADR 0036), with the provider key pinned from the configuration or on first use. The blocklist, RSS/Atom and generic CSAF aggregator parts of #3 remain to do.

## Backlog after v1.0
Until a source has its own plugin, it comes in through a generic connector. The sequence follows the target segments: first complete the SME offer, then MSPs, then enterprise and OT.

| Release | Focus | Integrations | Covered meanwhile by |
|---|---|---|---|
| v1.1 | Complete the SME offer | Greenbone/OpenVAS; Prometheus as a source; Stormshield REST API and blocking; Synology/QNAP security events (Veeam, ESXi, Nextcloud and OpenCloud shipped early, in v0.x); Google Workspace audit; FortiGate REST API (after FNDN access); MikroTik; UniFi; AbuseIPDB (BYO-key); ticketing (TheHive, Jira, GLPI); industrial remote access (Teltonika RMS, HMS Ewon Talk2M, Siemens SINEMA RC); OT honeypot Conpot (GPL-2.0, separate process) | syslog, feeds, outgoing webhook, inventory |
| v1.2 | MSP and multi-tenant | Remote access and RMM (TeamViewer, AnyDesk, ConnectWise ScreenConnect, N-able); SentinelOne; Defender for Endpoint (full); CrowdStrike; Cisco Meraki API; Zeek; Keycloak/Authentik; Cloudflare; DMARC reports; OTLP | syslog, webhook, TAXII |
| v2.0 | Enterprise and premium BYO-key | Google Threat Intelligence / VirusTotal; Recorded Future; CrowdStrike Falcon Intelligence; Defender TI; GreyNoise Enterprise; Shodan/Censys; bidirectional SIEMs (Splunk, Sentinel, Elastic, QRadar); AWS, Azure, GCP; Kafka; NetFlow/IPFIX; SNMP traps | TAXII, syslog, Prometheus |
| v2.x | OT and critical infrastructure | Nozomi, Claroty, Dragos; sector ISACs (E-ISAC, EE-ISAC, FS-ISAC) through MISP | TAXII/MISP, feeds |

## Source terms to verify before release
These notes are indicative (ADR 0023). They must be checked against each provider's current terms before release.
- **abuse.ch** (checked 2026-11-27, terms effective 2025-11-04, updated 2026-10-21): ThreatFox, URLhaus and MalwareBazaar are free for non-profit use; commercial users generally need a Spamhaus subscription; no redistribution; Auth-Key required. Feodo Tracker and SSL Blacklist are CC0, but Feodo Tracker is currently empty. Not a preload candidate (ADR 0040): users bring their own feed and key.
- **AlienVault OTX:** free account and key; check the terms for commercial products.
- **Spamhaus:** DROP/EDROP are free; the DNSBLs are free only for non-commercial, low-volume use (DQS is paid).
- **AbuseIPDB, GreyNoise Community:** free tiers with non-commercial clauses, so BYO-key only.
- **DB-IP Lite** (checked 2026-11-27): CC BY 4.0, monthly, attribution link to DB-IP.com on every page that shows a location. Preloaded by the `geoip` feed (ADR 0041).
- **MaxMind GeoLite2:** account and licence key, EULA with attribution; usable as the user's own file in the `geoip` feed (ADR 0041).
- **CERT-AgID:** public bulletins, read by the `advisories` feed; the IoC feed is reserved to accredited public administrations, so it is out of reach for SMEs.
- **RSS/Atom advisories (#3 RSS/Atom part, #9): built** as the core feed `advisories` (`docs/integrations/advisories.md`). Only entries that name an inventory product or one of its known CVEs become events; using the general CERT news as "external climate" would change the level and needs its own ADR.
- **Shadowserver:** free, but tied to the network's owner, so the user registers their own IPs and ASN.
- **CISA KEV, NVD, EPSS, EUVD:** public data; EPSS asks for attribution to FIRST.
- **Emerging Threats Open:** check the licence of individual rules before redistributing them.
- **Fortinet FNDN:** access needs sponsorship; check whether its terms allow a commercial integration.

## Open points
- Stormshield import of URL blocklists (see above), before its blocking work.
- A vault-token form for usernames from identity sources (see the rules above).
- Weights for sources not yet in ADR 0022's default configuration, set when each integration is built.
