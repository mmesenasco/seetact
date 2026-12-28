# ADR 0061 — Products a source reports about itself

- Status: Accepted
- Date: 2026-12-10
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0035](0035-inventory-observations.md) (origins of an inventory item)
- Relates to: [ADR 0002](0002-product-scope-and-v0.1.md), [ADR 0014](0014-plugin-api-boundary.md), [ADR 0020](0020-runtime-managed-sources-and-credentials.md), [ADR 0051](0051-product-identifiers.md), [ADR 0053](0053-declared-devices.md)

## Context
A firewall, NAS or hypervisor connected as a source sends seetact its logs, but the device itself stays outside the inventory. Its page says "Products: None declared", so no vulnerability catalogue (KEV, EUVD, CSAF) is ever matched to it until a person declares product and version by hand. The device that guards the network is then the one seetact knows least about. A typical case is an OPNsense firewall on Sophos hardware. Declaring the hardware maker's product (Sophos Firewall) would be wrong: another software runs on it, and its advisories do not apply.

The plugin knows what it reads, because an `opnsense` source can only be OPNsense. Some logs also carry the software version, at start-up or after an update.

## Decision
1. **A plugin declares its product.** A plugin for one device family declares, as a fixed class attribute, the vendor and product names the vulnerability catalogues use for it (for example OPNsense for `opnsense`, FortiOS for `fortigate`). The name is never derived from log text. Generic plugins (syslog, webhook, Suricata on any host) declare nothing.
2. **The core binds it to the sender.** For a source that declares a product and has senders that are single addresses (`senders.addresses`, /32 or /128), the core keeps one inventory item per sender. It has the origin `source`, the source it comes from, the product, no version, the sender's address, and `exposed` false. It is created when the source is created or its senders change, follows those changes, and is removed when the source is retired. It is matched against the catalogues like any other item. Matching without a version gives product-only precision, as today for an item without one.
3. **Version only from the vendor's own fields.** A plugin may report the version through `PluginContext` (a new `ProductVersionIn`, like `ObservationIn` for leases under ADR 0014 and 0035). It does so only from the fields or messages where the vendor writes it, each with a test on real lines. A new version restarts that item's catalogue baselines, as a version changed by a person does today.
4. **A person always wins.** If a person, the configuration file or an import already has an item with the same product at that address, the core creates no item of its own. When the version the source reports differs from the declared one, the device page says so ("the source reports version X, the inventory says Y"). A person who edits a `source` item takes it over: it becomes `manual` and is no longer changed or removed by the source.
5. **Provenance shown.** The device page and the inventory list say where each product comes from: declared by a person, from the configuration file, imported, or reported by a named source.
6. **No pulls.** seetact does not query the device's API for its version: no new credential and no new access to the device (least privilege, ADR 0002). A later ADR may add an opt-in, read-only version check.

## Consequences
- A connected firewall gets catalogue matches without any extra step, and its known-exploited CVEs reach the level through the existing rules. A wrong product would give wrong matches, which is why the name is fixed per plugin and never guessed.
- `inventory_item` gains the origin `source` and a reference to the source (migration). Retiring the source removes its items and their matches, like other derived data.
- Each device plugin's declared names are checked against the catalogue names the bench expects (`tests/data/catalogue_name_queries.yaml`), where the bench has the product. Each version parser gets tests on real lines with documentation addresses.
- Docs: `docs/design/inventory.md` (the new origin), and a section "Your firewall in the inventory" in each device plugin's guide.

## Implementation note (2026-12-10)
Points 1, 2, 4 and 5 are in place. The products are declared for FortiGate, OPNsense, Sophos, WatchGuard, SonicWall, ESXi and Veeam, and reconciled at start and then every minute. Point 3, the version from the logs, is read as each device's format is confirmed, OPNsense first. Until then the version stays empty unless a person sets it, which makes the product theirs.
