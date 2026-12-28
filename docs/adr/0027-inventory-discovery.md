# ADR 0027 — Inventory built in layers, with passive-only discovery for OT

- Status: Accepted
- Date: 2026-11-24
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Extends: the declared inventory (`sites[].inventory`), ADR 0022 (relevance)
- Relates to: ADR 0002, 0007, 0010, 0013, 0025

## Context
Vulnerability relevance and asset criticality (ADR 0022) depend on knowing what is on the network. Requiring a separate CMDB or agent would make Teufelsberg depend on another product, which the target SMEs often do not have. Today the inventory is declared by hand in YAML (vendor, product, version, aliases). The design is in `docs/design/inventory.md`.

## Decision
- **Five cumulative, optional layers.** Each layer adds precision and none is required:
  - **0, implicit:** entities seen in events, plus DHCP and ARP from the firewalls;
  - **1, passive discovery;**
  - **2, light active scanning;**
  - **3, guided manual input:** today's YAML, later a questionnaire and CSV import;
  - **4, integrations:** Wazuh, Greenbone, later osquery, NetBox, GLPI, Intune.
- **Precision is recorded per asset** (product and version confirmed 1.0; product or vendor 0.7; existence only 0.5). It enters a signal's relevance (ADR 0022), so an incomplete inventory costs precision, never functions.
- **Criticality** is inferred by deterministic rules (role, services, exposure) with a manual override. An asset that cannot be classified counts as normal and raises a classification request in the UI.
- **The data model grows from declared items to assets.** v1.0 adds an asset table (identifiers, observed attributes, zone, criticality, precision, source layer), and declared items become one input among others. The declared YAML stays supported for GitOps. Addresses, MAC addresses and hostnames are personal data, with retention under ADR 0012.
- **Components:** permissive licences only (ADR 0010, 0024; licence table in `inventory.md`). The scanning and capture tools are Go programs (naabu, httpx, nuclei, gopacket-based capture). They run as **separate processes in a companion container**, not as Python dependencies, and they are listed in the SBOM. Nmap (NPSL) and JA4+ (non-commercial licence) are excluded. Zeek is an optional integration only.
- **Passive discovery** observes broadcast and service-discovery traffic and protocol banners to describe assets. It is an inventory function and never raises intrusion alerts by itself (ADR 0025). Capture needs a mirror port or a host interface, documented per deployment target.
- **Active scanning** is:
  - **off by default**, low-intensity, limited to configured ranges and time windows;
  - prioritised on internet-exposed services;
  - limited to identification-only templates (no exploitation or intrusive checks);
  - automatically allowlisted for canaries and IDS (ADR 0022).
  
  On a site managed by an MSP, it runs only after an **explicit customer authorisation** recorded as evidence (who authorised, scope, validity). It is not an action on an external system in the sense of ADR 0002/0007, but it needs the same care.
- **OT zone:** devices recognised by industrial protocols (Modbus, S7comm, EtherNet/IP, PROFINET, BACnet, OPC UA) go into an OT zone and are critical by default.
  - **Discovery there is passive only**: active scanning never targets the OT zone, because it can disturb older PLCs.
  - OT vulnerabilities are matched against vendor CSAF and CISA ICS advisories, because KEV barely covers OT.
- **Phasing:** v0.1 has layer 3 (YAML) only. Layer 0 and the asset table come with the firewall integrations. Layers 1, 2 and 4 come in v1.0, with osquery as an optional agent in v1.1.

## Consequences
- The product works without any inventory tool and improves with what the user already has, which is part of the commercial message and needs no external dependency.
- Discovery brings new code paths that handle attacker-controlled input (banners, broadcast packets) and must be size-limited and validated like any ingested data. Running it in a separate container limits the blast radius.
- A capture interface and active scanning raise deployment and authorisation questions (MSP customers, OT plants) that the UI must make explicit before enabling them.
- Open: deterministic criticality rules, IEEE OUI registry terms for redistribution.
