# ADR 0036 — Copyleft programs shipped in the image, run as separate processes

- Status: Accepted
- Date: 2026-11-26
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0010](0010-licensing-and-dependencies.md), [ADR 0024](0024-licence-agpl-and-dual-licensing.md)
- Relates to: [ADR 0021](0021-core-feeds.md), [ADR 0027](0027-inventory-discovery.md)

## Context
ADR 0010 and 0024 keep shipped code permissive: copyleft tools are integrations with services the user runs. Some capabilities need a small, well-maintained program that only exists under a copyleft licence. The first is OpenPGP signature verification for CSAF documents: the maintained verifiers are GnuPG (GPL-3) and Sequoia's `sqv` (GPL-2.0-or-later as packaged by Debian; its library is LGPL-2.0-or-later). The Python libraries under permissive licences are unmaintained. Scanners and capture tools planned in ADR 0027 will raise the same question.

Asking each user to install such a program would leave the protection off for most installations.

## Decision
- **Exception.** The image may ship a program under GPL or LGPL when every condition below holds. Our code stays under its own licence (ADR 0024) and remains permissive in its dependencies.
  1. **Separate process only.** Teufelsberg runs it as an executable with arguments and files; no import, no linking, no copied code, no modified build.
  2. **Distribution package.** It is installed from the Debian package of the base image, unmodified, so its source is the corresponding Debian source package.
  3. **Notices.** The program, its licence and its source are listed in `THIRD-PARTY-NOTICES.md`; the package's copyright file stays in the image under `/usr/share/doc/`.
  4. **Listed here.** Each program is added to the table below with its licence and use, in the PR that ships it.
  5. **Optional at run time.** The feature works or degrades visibly without it (for installs outside the image), and says so; it never makes the situation look calmer.
- **Still excluded:** AGPL programs, and licences that restrict use (non-commercial, field-of-use, NPSL). ADR 0027's exclusions of Nmap and JA4+ stand.

| Program | Package | Licence | Use |
|---|---|---|---|
| `sqv` (Sequoia) | `sqv` (Debian) | GPL-2.0-or-later (program), LGPL-2.0-or-later (library) | Verifies the OpenPGP signatures of CSAF documents (`feeds/csaf.py`) |

## Consequences
- Signature verification works out of the box in the published image.
- The SBOM of the image lists these packages, as it lists every Debian package.
- Each new program is a one-line addition here plus its notice, not a new ADR, as long as the conditions hold.
- Anyone redistributing the image passes on the same notices and source offer; the Debian packages already carry them.
