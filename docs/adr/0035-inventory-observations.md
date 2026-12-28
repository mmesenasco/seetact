# ADR 0035 — Assets and the inventory observations channel

- Status: Accepted
- Date: 2026-11-25
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Implements: [ADR 0027](0027-inventory-discovery.md) layer 0 and the asset table
- Amends: [ADR 0014](0014-plugin-api-boundary.md), [ADR 0032](0032-syslog-ingestion.md)
- Relates to: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0013](0013-product-boundaries.md), [ADR 0022](0022-alert-level-scoring-model.md), [ADR 0023](0023-third-party-data-and-byo-key.md)

## Context
ADR 0027 plans an asset table fed in layers, starting with layer 0: the internal devices that events already name, plus the DHCP and ARP data firewalls send. Until now the inventory held only declared products (`sites[].inventory`), with no link to a device.

Firewalls already send DHCP lease logs over the syslog we read (ADR 0032). The plugin API, however, returns only security events, and a DHCP lease is not one: turning it into an event would fill the events table with routine traffic, which ADR 0013 rules out.

## Decision
- **An asset table per site.** An asset is a device on an internal network: address, MAC address, hostname, how it was seen (`events`, `dhcp`, `arp`), first and last seen, and an optional criticality override. Only addresses inside the site's `internal_networks` become assets; external addresses never do.
- **Layer 0 from events.** The internal actor and target addresses of each accepted event mark an asset as seen. Writes are throttled (one per address every few minutes) so a busy source does not write on every event.
- **A separate observations channel in the plugin API.** A syslog plugin may return `ObservationIn` items (kind `dhcp_lease` or `arp`, address, MAC, hostname, time) next to its events. The core uses them only to update assets: they never become events, never enter the alert level and are not stored anywhere else. A message that carries only observations counts as *filtered* in the ingest rollups, as before. The first readers are FortiGate DHCP Ack logs (log IDs 26001 and 26011) and OPNsense DHCP leases (dnsmasq, ISC dhcpd and Kea).
- **One asset per MAC address.** An observation with a MAC finds its asset by MAC, then by address. When an address moves to another MAC, the old asset loses it. An asset known only by address is merged into the MAC asset that takes the address.
- **Declared products bind to assets.** An inventory item may list `addresses` and `hostnames`. Precision is computed when read, never stored: 1.0 when a bound item has a version, 0.7 when it has none, 0.5 for existence only.
- **Zone and criticality are computed when read.** Zone: `ot` when the address is in the site's `ot_networks`, `exposed` when a bound item is declared exposed, otherwise `internal`. Criticality: the manual override if set; otherwise `critical` for OT, `high` for exposed, `normal` for an asset with a bound product. An asset with none of these is *to classify*: it counts as normal and the page asks for a decision.
- **The override is evidence.** Setting or clearing it needs the `admin` scope and is audited on the site's chain with who and when. The audit entry names the asset by id; its address is a vault token.
- **Products can be imported from CSV.** Imported items are additive, audited and kept apart from the YAML ones: the file never overrides a product the YAML declares, and only imported items can be removed from the UI. The YAML stays authoritative for its own items (GitOps).
- **MAC vendor names are BYO.** The redistribution terms of the IEEE OUI registry are not verified (ADR 0027 open point), so nothing is shipped: an operator may point `inventory.oui_file` at a copy they downloaded. Without it, no vendor is shown.
- **Personal data.** Addresses, MAC addresses and hostnames are personal data. Assets are deleted when not seen within the event retention window, like the events that named them. Declared addresses in audit entries are vault tokens.
- **The alert level is untouched.** Asset precision and criticality do not enter relevance (ADR 0022) in this step; that needs its own decision and tests.

## Consequences
- The inventory page shows what is on the network without any agent or scanner, and gets better as the YAML or a CSV names products.
- DHCP hostnames are chosen by the client and are attacker-controlled: they are validated (DNS-label characters only, 253 at most) and always escaped.
- A firewall that does not log DHCP, or a network without `internal_networks`, gives an empty asset list. The page says so instead of reading as "nothing there".
- Push and pull plugins get the same channel when a first one needs it; out-of-process plugins (ADR 0014) will carry observations the same way as events.
