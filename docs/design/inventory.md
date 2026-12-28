# Asset inventory: layers and components

Design document for ADR 0027.

Teufelsberg builds its own inventory **without requiring another product**. It works from the first minute with what it sees in its sources, and becomes more precise with discovery, scanning, manual input and optional integrations. **An incomplete inventory costs precision on vulnerabilities, never functions.**

## Layers
Five layers. Each is optional and they add up: layers 0–3 are inside Teufelsberg, and layer 4 uses products the user already has.

| Layer | Produces | How | External dependency |
|---|---|---|---|
| 0. Implicit | Addresses, MAC addresses, hostnames and services observed | Every entity in the events of the integrations becomes an asset; DHCP leases and ARP tables from OPNsense, Stormshield, FortiGate | none |
| 1. Passive discovery | Device type, operating system, vendor, product | ARP, DHCP, mDNS, SSDP, NetBIOS; banner and user-agent fingerprints; vendor from the MAC (IEEE OUI registry); passive recognition of industrial protocols (Modbus, S7comm, EtherNet/IP, PROFINET, BACnet, OPC UA) | none (internal component) |
| 2. Light active scanning | Ports, services, product and often version | Periodic, low-intensity scans, prioritising services exposed to the internet | none (internal component) |
| 3. Guided manual input | Critical products and asset criticality | YAML today (`sites[].inventory`); later a questionnaire on the products most frequent in KEV (VPN, firewall, appliances, mail), CSV import, criticality override | none |
| 4. Integrations | Installed software with exact versions | Wazuh, Greenbone; later osquery, NetBox, GLPI, Intune | the user's product, optional |

Layers 0 and 3 already cover the highest share of risk for an SME: the few exposed edge devices, which concentrate most actively exploited vulnerabilities.

**OT assets.** Devices recognised from industrial protocols (PLCs, HMIs, gateways) go into an OT zone and are classified critical by default.
- Their discovery is **passive only**: no active scanning towards the plant network, which can disturb older PLCs.
- Their vulnerabilities are matched against vendor CSAF advisories (Siemens, Schneider Electric, CERT@VDE) and CISA ICS advisories, because KEV barely covers OT.

## What exists today (ADR 0035)
- **Assets** (`asset` table): internal addresses named by events (actor or target) and DHCP leases from FortiGate (log IDs 26001, 26011) and OPNsense (dnsmasq, ISC dhcpd, Kea). One asset per MAC address; an address-only asset is merged into the MAC asset that takes its address. Only addresses inside `sites[].internal_networks` become assets.
- **Bindings:** `sites[].inventory[].addresses` and `hostnames` tie a declared product to assets. Precision, zone and criticality are computed when read, never stored.
- **Declared devices (ADR 0053):** a person adds a device with a name and an address, host name or MAC (`POST /api/v1/assets?site=`, Settings → Inventory → *Add a device*), changes it (`PATCH /api/v1/assets/{id}`) or removes it (`DELETE`); naming a discovered device declares it. A device already known by that MAC or address becomes the declared one. Declared devices are kept until removed; removing one that a source named within the retention window leaves it as discovered. Devices can also be declared in the configuration file, `sites[].devices` (name; `ip`, `hostname` or `mac`; `criticality`; `exposed`; `other_names`; `serves`): they are synced at each start, take over a device a person declared or a source found with the same MAC or address, are read-only in the UI and the API (409), and are taken back when they leave the file. A device the database cannot give its address or MAC, because another device holds it, is left out with a notice on the inventory page; the start goes on. All need `admin` and are audited (`asset.declared`, `asset.changed`, `asset.removed`) with names, addresses, host names and MACs as vault tokens.
- **One machine, one name (ADR 0053, amended):** `other_names` on a device (`POST`/`PATCH /api/v1/assets`, `sites[].devices`, the device's page) lists the host names and addresses it also answers to, at most 50; `serves` lists the sites it serves from behind a reverse proxy. Both are used when events are read (`teufelsberg.machines`): `machines` and `served_by` on each episode, neighbours, the assessment, the AI checks. Correlation rules and the level do not read them. `GET /api/v1/asset-names/proposals?site=` (scope `read`) proposes links; `PATCH` with `other_names` accepts one, `POST /api/v1/asset-names/refused?site=` (`name`, `other` as the proposal's `with`; scope `admin`) refuses it for good (audited as `asset.name_refused`).
- **Zones:** `ot` (address in `sites[].ot_networks`), `exposed` (a bound product is `exposed`, or a person marked the device reachable from the internet), otherwise `internal`.
- **Criticality rules:** a person's override; else `critical` for OT, `high` for exposed, `normal` when a product is bound; else *to classify* (counts as normal). Overrides need `admin` and are audited (`asset.criticality_set`, `asset.criticality_cleared`).
- **CSV import** of products (`POST /api/v1/inventory/import`, Settings → Inventory): additive, audited, never overrides the YAML; imported items can be removed.
- **Products through the API** (`POST`/`PATCH /api/v1/inventory/items`): added or changed by a person, audited, never over the YAML; the names the site's catalogues use are suggested (`GET /api/v1/inventory/names`: by any part of the name first, then, when that finds fewer than asked, the closest names by trigrams, each with `match: exact | approximate`, so "Forti Gate" or "Fortinet Inc." still find what the catalogues call it; a short name the catalogue gives in brackets matches as a word ("Cisco ASA" finds "adaptive security appliance (asa)"), and words with a digit (a version, a model number) are also tried without, a little lower ("Windows Server 2022" finds "windows"); with the local helper model on (ADR 0064), the closest names by meaning fill the places left, `match: model`, shown as "suggested by the local model"; the product form shows the approximate ones as "Similar names" when the typed name is unknown) and a changed name or version starts the matching again from a baseline.
- **Products a source reports about itself (ADR 0061):** a device plugin (FortiGate, OPNsense, Sophos, WatchGuard, SonicWall, ESXi, Veeam) declares the product its senders run, as the catalogues name it. For each active source of such a plugin with senders that are single addresses, the inventory keeps one product with origin `source`: that product, no version, those addresses, not exposed. It follows the source's senders and goes when the source is retired or disabled, checked within a minute (audited as `inventory.added`, `inventory.updated`, `inventory.removed` by `source_products`). A person always wins:
  - no such product is kept when the site already has it from a person, the configuration file or an import;
  - declaring it replaces the source's;
  - changing it makes it the person's (`manual`), and seetact no longer changes or removes it;
  - it cannot be removed while the source reports it.

  The product page and the list say "reported by {source}". The version is not read from logs yet: a person sets it, which makes the product theirs.
- **A product proposed for a device without one (ADR 0064, point 7):** the device's page, and `suggested_product` in `GET /api/v1/assets/{id}`, propose one name the site's catalogues already hold, from the host name and the network card's vendor, by trigrams only (the local model is not used for devices yet: on the device bench it made one wrong proposal, trigrams none). The words of the host name are compared with the products of the catalogue vendor the card's vendor stands for ("Hangzhou Hikvision Digital Technology Co.,Ltd." is `hikvision`); a software name on a server's card ("veeam-backup" on a Dell card) and a host name without a known card are compared with every name, at a stricter threshold. A host name without words ("nas", "backup") gets the card's vendor's only catalogued product, if it has one; one whose words match nothing gets nothing. Phones, computers, household devices and default names (`android-…`, `iPhone-…`, `DESKTOP-…`, `ESP_…`) get nothing. `basis` says which: `vendor` or `name`. The page says "It looks like … Check it before adding it: seetact only compared names."; *Add this product* (admin) opens the product form filled in with the name and the device's address, and nothing is added until the person saves it. Computed when read, never stored; no effect on the level. `scripts/names_bench.py --devices` is the yardstick.
- **MAC vendors:** only from an IEEE MA-L file the operator downloads (`inventory.oui_file`, `oui.csv` or `oui.txt`); locally administered (randomised) MAC addresses have no vendor.
- **Retention:** a discovered asset not seen within `retention.events_days` is deleted (`assets.purged`); a declared one is kept, and `seetact retention plan` lists them under `kept`.
- **Not yet:** asset precision and criticality do not enter the alert level (ADR 0022); ARP tables, passive discovery, scanning and integrations are later layers.

## Precision and relevance
ADR 0022 multiplies a signal's relevance by the **precision** of what is known about the asset:

| What is known | From layers | Precision |
|---|---|---|
| Product and version confirmed | 2 (with version), 4 | 1.0 |
| Product or vendor only | 1, 2, 3 | 0.7 |
| Device existence only | 0 | 0.5 |

Functions that do not depend on the inventory:
- canaries and honeytokens;
- IDS;
- correlation of IoCs with logs;
- external context (CERT, KEV);
- firewall blocking;
- notifications.

## Open components and licences
Licences were read from the repositories' LICENSE files on 19 Nov 2026 (ADR 0024).

Under ADR 0010 and ADR 0024, only permissively licensed components ship in either edition. Go tools run as separate processes (ADR 0027), not as Python dependencies.

**Usable in both editions (attribution and licence text):**

| Component | Function | Licence |
|---|---|---|
| naabu | port scanning | MIT |
| httpx (ProjectDiscovery) | web service and technology identification | MIT |
| nuclei + nuclei-templates | product, version and exposure recognition | MIT |
| ZGrab2 | application banners | Apache-2.0 (with parts forked from the Go standard library) |
| Recog | banner/fingerprint → product, version, CPE | BSD-2-Clause |
| gopacket | packet capture and parsing for passive discovery | BSD-3-Clause |
| JA3 | TLS client fingerprints | BSD-3-Clause |
| Zeek | full passive analysis | BSD-3-Clause (heavy on small hardware: optional integration only) |
| osquery | host software inventory agent | Apache-2.0 or GPL-2.0, Apache-2.0 chosen |
| Fleet | osquery management | MIT except the `ee/` directory (commercial): MIT part only |
| Syft, Grype | SBOM and SBOM → vulnerabilities | Apache-2.0 |
| Trivy | container and host vulnerability scanning | Apache-2.0 |
| OSV-Scanner | dependency vulnerabilities through OSV | Apache-2.0 |
| NetBox | network inventory/CMDB | Apache-2.0 |

**Copyleft: integrate only as separate services run by the user, never shipped (ADR 0010):** nDPI (LGPL-3.0), RustScan, NetAlertX and Vuls (GPL-3.0), Satori and Scapy (GPL-2.0), masscan (AGPL-3.0).

**Excluded:**
- Nmap: Nmap Public Source License, not an OSI licence; an OEM licence is needed.
- JA4+: FoxIO License 1.1, non-commercial only.

**External products integrated over their APIs, not distributed:** Wazuh (GPL-2.0, engine AGPL-3.0), Greenbone (gvmd AGPL-3.0, openvas-scanner GPL-2.0), GLPI Agent and OCS Inventory (GPL-2.0), Snipe-IT (AGPL-3.0). A separate program that Teufelsberg talks to over the network imposes no licence obligation on Teufelsberg's code.

**Reference data:** the IEEE OUI registry (MAC → vendor) and the NVD CPE dictionary are public; the IEEE terms must be checked before redistribution.

## v1.0 proposal
Layers 0–3 are built entirely with permissive components, so the same code serves both editions.

| Layer | v1.0 components | Notes |
|---|---|---|
| 0 | own code + DHCP/ARP from OPNsense, Stormshield, FortiGate | active from the start, including during the population period |
| 1 | gopacket, Recog, JA3, OUI registry | Zeek only as an optional integration |
| 2 | naabu, httpx, nuclei with a reduced set of identification-only templates | low intensity, configurable time windows, scanner automatically allowlisted for canaries and IDS |
| 3 | questionnaire on edge products, CSV import, criticality override | the product list is generated from the vendors most frequent in KEV |
| 4 | Wazuh, Greenbone | osquery as an optional agent in v1.1 |

## Open points
- Deterministic criticality rules beyond zone and exposure (role, services), once passive discovery describes devices.
- Explicit customer authorisation before active scanning on networks managed by an MSP (ADR 0027).
- IEEE OUI terms for redistribution (until verified, the registry is BYO: ADR 0035).
- Passive discovery must remain an inventory function and not become an IDS (ADR 0025).
