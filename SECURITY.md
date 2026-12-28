# Security policy

seetact is a security tool, so a weakness in it matters twice: it can expose the network it watches. Thank you for reporting responsibly.

## Reporting a vulnerability
**Do not open a public issue.** Report it privately through GitHub: *Security → Report a vulnerability* on [the repository](https://github.com/mmesenasco/seetact/security/advisories/new).

Please include:
- the version (`seetact --version` or the image tag) and how it is deployed (Compose, Swarm, Kubernetes);
- what an attacker needs (network position, an account and its role, a source token);
- steps to reproduce, ideally against a test instance, and the impact you expect.

Never include real personal data or logs from a production network.

## What to expect
Our response goals:
- an acknowledgement within 7 days;
- an assessment and a plan within 30 days;
- a fix in the next release, or sooner for severe issues, published with a GitHub security advisory that credits you unless you prefer otherwise.

Please give us a reasonable time to release a fix before disclosing publicly; 90 days is the default.

## Supported versions
Until 1.0, only the latest release and `main` receive security fixes.

## Scope
In scope: the seetact server, its web UI and API, the sentinel, the shipped plugins and correlation rules, the container image and the deployment files in `deploy/`.

Out of scope: the third-party tools seetact integrates with (report those to their vendors), findings that need an admin account to harm the same instance, and denial of service by volume alone without a bypass of the documented rate limits. The design assumptions are in [`docs/threat-model.md`](docs/threat-model.md).
