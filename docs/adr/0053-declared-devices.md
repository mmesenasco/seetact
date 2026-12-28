# ADR 0053 — Devices you declare: named, kept until you remove them

- Status: Accepted
- Date: 2026-12-08
- Amended: 2026-12-26, by the other names of a device (see "Amendment: one machine, one name")
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0035](0035-inventory-observations.md)
- Relates to: [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0015](0015-token-scopes.md), [ADR 0020](0020-runtime-managed-sources-and-credentials.md), [ADR 0027](0027-inventory-discovery.md), [ADR 0051](0051-product-identifiers.md)

## Context
Under ADR 0035 a device exists only while a source names it. An event, a DHCP lease or an ARP entry marks it as seen, and it is deleted when no source has named it within the event retention window, like the events that named it. A person can change its criticality, and nothing else: it has no name, and a device that matters but stays quiet (a NAS, a PLC, a server behind a firewall that logs nothing about it) is either missing from the inventory or disappears after 30 days.

The inventory held only the addresses it had seen: a person had no way to add the devices they know, to name them, or to say that one of them is reachable from the internet. Exposure comes today only from a declared product marked exposed, so saying "this server is reachable" means inventing a product.

## Decision
1. **Two origins for a device**, as for sources (ADR 0020):
   - `discovered`: named by a source, as in ADR 0035, and deleted when unseen for the event retention window.
   - `declared`: entered by a person in the UI or the API. A declared device is configuration, like a declared product: it is **not** deleted when unseen, and stays until a person removes it.
2. **What a person declares.**
   - A **name** (required, at most 64 characters).
   - At least one of: an IP address inside the site's `internal_networks`, a host name, a MAC address. All are validated like observations (ADR 0035).
   - Optionally a **criticality** (the existing override) and **reachable from the internet**.
   - No free-text notes: they would collect personal text with no use for the level or the guides.
3. **Exposure without a product.** *Reachable from the internet* on a device gives the zone `exposed`, as a bound product declared exposed does. Criticality is still computed when read (ADR 0035): the override first, then `critical` for OT, `high` for exposed, `normal` for a device with a bound product.
4. **One device, not two.**
   - Declaring a device with the address or MAC of a discovered one turns that one into a declared device: same id, same history.
   - Naming a discovered device declares it, so a person's name is never lost to the 30-day rule.
   - Sources keep marking a declared device as seen. An observation that moves its address to another MAC follows ADR 0035; the declared name and settings stay on the device the person named.
5. **Removing.** A person may remove a declared device. It becomes discovered again if a source saw it within the retention window, and is deleted otherwise.
6. **Evidence and scope.** Declaring, changing and removing need the `admin` scope (ADR 0015) and are audited on the site's chain with who and when. Audit entries name the device by id; its addresses, host name and MAC are vault tokens, and the name is stored as a vault token too, since a person may name a device after its user (ADR 0012).
7. **The alert level is still untouched.** As in ADR 0035, device criticality and exposure do not enter relevance (ADR 0022). Declaring devices changes what the inventory shows and what the guides and the AI triage can say about an asset, not the level.
8. **Declaring in YAML comes later.** A `sites[].devices` list for GitOps users, read-only in the UI like `config` sources (ADR 0020), is a later step with its own pull request.

## Amendment: one machine, one name (2026-12-26)
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

An intrusion detection engine names a server by its address; a tool that reads web logs names it by the site a visitor asked for. The same visit then reads as two machines.

1. **A device has other names.** A person lists the host names and addresses it also answers to (`other_names`). A name belongs to one device of a site; a second one that claims it is refused.
2. **A site published by a reverse proxy belongs to the proxy.** That is the machine a visitor reached. The server behind it may list the site under `serves`: it is named beside the proxy, never in its place. A page always shows the site too, since two sites behind one proxy are one machine.
3. **Used when read.** Episodes, neighbours, *Is it a real problem?*, the device's page and the AI checks read every name of a machine as one. Events stay as the tools wrote them, so a link can be taken back. The AI gets no device name, as before.
4. **Correlation rules and the level do not read the links.** One effect is the same as for a host name of the inventory (ADR 0022): a site a person listed is recognised as the site's own when a visitor asks for it.
5. **Only a person links.** The host name a device gives itself by DHCP makes no link: a device could pass for another one.
6. **seetact proposes.** Over seven days, a name and a device that at least three outside addresses reached within a minute or two, as two different sources saw it, when no other device has more than half as many. An address that sweeps the network reaches every machine at once, and so supports none. A person says *Same machine* or *Not the same*; a refused pair is kept and not proposed again. Both answers need `admin` and are audited, with names and addresses as vault tokens.

## Consequences
- The inventory can hold the devices that matter even when no source mentions them, and shows a name instead of an address.
- Declared devices keep personal data (addresses, MAC addresses, host names, names) beyond the event retention window, by the person's own choice and only until they remove it. The retention page says so, and `seetact retention plan` lists declared devices apart.
- A device page shows where its data comes from: *declared by you* or *seen by \<source\>*, and both when both are true.
- The asset table gains an origin and a name; the API gains create, change and remove for devices.
