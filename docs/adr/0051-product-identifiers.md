# ADR 0051: Product identifiers: CPE and PURL next to the name

- Status: Accepted (amends 0021, 0035)
- Date: 2026-12-06
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
The inventory matches vulnerabilities to products by name: KEV, EUVD and CSAF compare their vendor and product with the product's name and aliases, case-insensitively. The names differ from source to source and within one source. A check on real data (December 2026, 25 KEV CVEs, 100 exploited EUVD entries, 36 CSAF advisories, 12 searches in the NVD CPE dictionary) found:

- KEV names products freely and without versions. Fortinet FortiOS is "FortiOS" in 9 KEV entries, but also "FortiOS and FortiProxy", "FortiOS and FortiProxy SSL-VPN" and "Multiple Products". The NVD query for the CPE `fortinet:fortios` restricted to KEV returns 21 CVEs, each with FortiOS marked vulnerable: matching by name finds 9 of them. Vendors move too: Juniper appears as "Hewlett Packard Enterprise (HPE)", Pulse Connect Secure is `ivanti:connect_secure`.
- NVD enriches every KEV CVE (since 15 April 2026 it prioritises them, within one business day). All 25 sampled KEV CVEs had CPEs, and 20 had version ranges.
- Almost every exploited EUVD entry is also in KEV (97 of 100). For the others NVD may have no CPE yet.
- CVE records written by the assigning organisations rarely carry identifiers (CPE in 1 of 28, PURL in 1 of 28).
- CSAF identifiers depend on the vendor. Siemens names 3 of 311 products with a model number, Cisco none of 1008. Red Hat gives a PURL for 700 of 713, and some CPEs in the older 2.2 form.
- The CPE dictionary finds the common SOHO products (FortiOS, Synology DSM, OPNsense, QNAP QTS, WatchGuard Fireware, MikroTik RouterOS, UniFi), but one product may have several CPEs: pfSense has three, Nginx Proxy Manager two.

No single identifier covers every source. The name stays necessary; an identifier, where a source has one, removes the guesswork.

## Decision
1. **A product may carry identifiers next to its name.** Each product keeps its vendor, product and aliases, and may have up to 8 CPEs and up to 8 PURLs. A CPE names a vendor and a product, with its part (application, operating system or hardware) and no version: the product's version stays in its own field. A PURL names a package without a version. Identifiers are part of the product's identity: changing them starts the matching again from a baseline, as a new name does. They are set in the YAML (`sites[].inventory[].cpes`, `.purls`), in the CSV import and in the product form.
2. **CPEs are suggested, not typed.** The product form searches the NVD CPE dictionary from the name the person typed, through seetact (never from the browser), and shows the vendor and product pairs with how many dictionary entries each has. The person chooses one or more. Searches are cached for a day.
3. **KEV through NVD.** For each CPE of the site's products, the KEV feed asks NVD which KEV CVEs concern it (`virtualMatchString` with the CPE, `hasKev`), with the version ranges NVD lists. The answer is cached for a day. One request per distinct CPE, paced to NVD's limit: 5 requests in 30 seconds without a key, 50 with one. The NVD API key is an optional credential of the KEV feed (ADR 0023). The request names the CPE only: never the product's version, addresses or host names. Only configurations where the CPE is marked vulnerable count; a CPE that only describes the platform another product runs on does not. A KEV entry matches a product when its CVE is in that answer for one of the product's CPEs, or, as today, when its names match.
4. **How sure a match is, and why.** Each match records its basis and is shown with it:
   - **certain:** an identifier matches and the product's version is inside a range the source lists as affected;
   - **probable:** an identifier matches and the version cannot be checked (no version given, or a range seetact cannot compare), or the name matches and the version is inside a listed range;
   - **name only:** the name matches and no version can be checked.
   When the same CVE matches through a CPE and through the name, the CPE match counts. The level keeps weighing KEV matches as it does today; only the explanation gains the basis.
5. **CSAF reads the identifiers advisories give.** The product tree's `product_identification_helper` is read for `cpe` (2.3 and 2.2 forms) and `purl`. An advisory matches a product through one of its identifiers, then through the name. PURLs are read and compared with `packageurl-python` (MIT, no runtime dependency). CPEs are read with seetact's own code: the known libraries are LGPL.
6. **Silence is not safety.** When NVD cannot be reached, the last answer is used for up to 7 days; afterwards the product page says that CPE matching for KEV could not be checked since a date, and the KEV feed reports the code `nvd_unreachable`. Matches already found are never removed because a lookup failed, and name matching goes on.
7. **Not now.**
   - The CVE Services API: CVE records too rarely carry identifiers.
   - OSV and ecosystem version schemes (`univers`, Apache-2.0, BSD and MIT): they come with matching for open-source packages.
   - CSAF model numbers and SKUs: too rare in the advisories seen.

## Consequences
- A product named as the person knows it can still match entries that name it differently: through its CPE for KEV, and through a CSAF identifier where the vendor gives one. The product page says, per match, whether an identifier or only the name made it.
- seetact makes new outbound requests to NVD, one per distinct CPE and per day, and one per dictionary search from the form. They reveal which products the site declares, not their versions or where they run. A person who does not want this leaves the CPEs empty; name matching works as before.
- NVD's data is public domain; the cached answers stay local to the site and are not redistributed (ADR 0023).
- New fields on the product (`cpes`, `purls`) and a cache table for NVD answers; matches gain a `basis`. Each step ships in its own pull request: CPEs and KEV through NVD first, CSAF identifiers second.
