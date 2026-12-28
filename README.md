<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img alt="seetact. See what matters. Act on it." src="docs/images/logo-light.svg" width="380">
  </picture>
</p>

<p align="center">
  <strong>One explainable alert level from the security tools you already run.</strong><br>
  Self-hosted, for small offices, SMEs and the MSPs who look after them.
</p>

<p align="center">
  <a href="https://github.com/mmesenasco/seetact/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mmesenasco/seetact/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: AGPL-3.0" src="https://img.shields.io/badge/licence-AGPL--3.0-blue"></a>
  <img alt="Python 3.13+" src="https://img.shields.io/badge/python-3.13%2B-3776ab">
  <img alt="Type checked with mypy" src="https://img.shields.io/badge/types-mypy%20strict-2a6db2">
  <img alt="Status: pre-1.0" src="https://img.shields.io/badge/status-pre--1.0-orange">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#integrations">Integrations</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

![The live display: a threat map, the live feed, the kill chain and the alert level over the last 24 hours](docs/images/live-display.png)

A small company often has a firewall, an intrusion detection system, Microsoft 365 and perhaps a honeypot. Each one raises its own alerts, and nobody has the time to read them together.

seetact reads them together. It turns their findings into **one alert level from 1 to 5**, says **why** in plain language, and guides a person from the first signal to the closed case.

## Highlights

- **A level you can check.** Written rules compute it, never an AI. Every change names its events, sources and weights, and the whole history can be replayed.
- **Silence is not safety.** A source that stops reporting lowers the confidence. It never makes things look calm.
- **One story instead of many alerts.** Correlation across tools, with Sigma-based rules, groups a scan, a burst of failed sign-ins and a successful one into a single campaign.
- **AI that advises, people who decide.** Triage, investigation and case reports run on the model you choose: Mistral, Anthropic, any OpenAI-compatible endpoint or a local Ollama. Addresses, names and accounts are replaced by aliases before anything is sent.
- **Guided cases.** Assess, contain, verify, close, with a workflow for NIS2 notifications.
- **Response with approval.** Actions run only when a person has approved them, or allowed them in advance within strict limits.
- **Evidence that holds.** Hash-chained records, with personal data pseudonymised and kept in an encrypted vault.

## A look inside

![The overview: level 5, why it rose, and whether the sources can be relied on](docs/images/alert-level.png)

<table>
  <tr>
    <td width="50%"><img alt="The events page, grouped into episodes and campaigns" src="docs/images/events.png"><br><strong>Events, grouped.</strong> Episodes and campaigns instead of a raw log.</td>
    <td width="50%"><img alt="A campaign: who, on what, seen by which tools, and why each episode belongs to it" src="docs/images/campaign.png"><br><strong>Campaigns.</strong> One attacker across three tools, and why each episode belongs.</td>
  </tr>
  <tr>
    <td width="50%"><img alt="An episode's page, which answers whether it is a real problem" src="docs/images/episode.png"><br><strong>Is it a real problem?</strong> Answered first from seetact's own data, without AI.</td>
    <td width="50%"><img alt="An AI triage with its hypothesis, the checks it suggests and the aliases it used" src="docs/images/ai-triage.png"><br><strong>AI triage.</strong> A hypothesis, what to check, and what the model saw.</td>
  </tr>
</table>

<sub>Screenshots use demonstration data and documentation addresses.</sub>

## How it works

```mermaid
flowchart LR
    T["Your security tools<br>firewall, IDS, cloud, decoys"] --> I["Collect and<br>normalise"]
    F["Threat intelligence<br>and inventory"] --> C
    I --> C["Correlate"]
    C --> L["Alert level 1 to 5<br>with confidence"]
    L --> O["Overview, live display,<br>notifications"]
    C --> K["Episodes, campaigns<br>and cases"]
    L --> K
    A["AI roles<br>your own model"] -. advice .-> K
    K --> P{"A person<br>approves"}
    P --> R["Responders"]
    L --> E[("Hash-chained<br>evidence")]
    K --> E
```

The AI has no path to the alert level: this is a design boundary, recorded in [ADR 0005](docs/adr/0005-alert-level-engine.md) and [ADR 0009](docs/adr/0009-ai-integration.md). seetact is a decision layer, not a SIEM: it keeps no general log store, and it can forward its findings to one ([ADR 0013](docs/adr/0013-product-boundaries.md)).

## Integrations

| Area | Supported |
|---|---|
| Firewalls and network | [FortiGate](docs/integrations/fortigate.md), [OPNsense](docs/integrations/opnsense.md), [Sophos](docs/integrations/sophos.md), [WatchGuard](docs/integrations/watchguard.md), [SonicWall](docs/integrations/sonicwall.md), [Suricata](docs/integrations/suricata.md), [Cloudflare](docs/integrations/cloudflare.md) |
| Detection and deception | [CrowdSec](docs/integrations/crowdsec.md), [Wazuh](docs/integrations/wazuh.md), [OpenCanary](docs/integrations/opencanary.md) |
| Cloud, servers and backups | [Microsoft 365](docs/integrations/m365.md), [VMware ESXi](docs/integrations/esxi.md), [Veeam](docs/integrations/veeam.md), [Nextcloud](docs/integrations/nextcloud.md), [OpenCloud](docs/integrations/opencloud.md) |
| Vulnerabilities | [CISA KEV](docs/integrations/kev.md), [EPSS](docs/integrations/epss.md), [ENISA EUVD](docs/integrations/euvd.md), [vendor advisories (CSAF)](docs/integrations/csaf.md), [CERT advisories](docs/integrations/advisories.md), [exposure check (Shodan or Censys)](docs/integrations/exposure-check.md) |
| Threat intelligence | [MISP](docs/integrations/misp.md), [TAXII 2.1](docs/integrations/taxii.md), [your own indicator feeds](docs/integrations/ioc-feed.md) |
| Anything else | [Any syslog source](docs/integrations/syslog.md), [a JSON webhook](docs/integrations/webhook.md) |
| Outputs | [Microsoft Teams, Slack, email, signed webhook, syslog/CEF](docs/notifications.md), [Prometheus metrics](docs/monitoring.md), [JSON Lines export](docs/export.md) |

## Quick start

You need Docker with Compose.

```bash
git clone https://github.com/mmesenasco/seetact.git
cd seetact/deploy/compose
mkdir -p secrets
openssl rand -hex 32 > secrets/vault_key                          # keep a copy in your password manager
printf '%s' 'choose-a-long-password' > secrets/admin_password     # at least 12 characters
docker compose up -d --build
```

Open <http://localhost:8080> and sign in as `admin`. Then:

1. **Connect a source.** *Settings → Sources → Connect a tool* issues a token and shows the snippet for your tool.
2. **Describe your site** in [`config.example.yaml`](config.example.yaml): internal networks, and the products to match against known vulnerabilities.
3. **Add a notification channel**, so that a rising level reaches someone ([notifications](docs/notifications.md)).
4. **Turn on HTTPS** ([guide](docs/deploy/https.md)) and **schedule a backup** ([guide](docs/backup.md)).

Other ways to run it: the [published image](deploy/compose/README.md), [Docker Swarm from Git](docs/deploy/swarm-gitops.md) or [Kubernetes](deploy/k8s/).

## Documentation

| Topic | Read |
|---|---|
| The alert level and its rules | [Engine](docs/engine.md), [correlation](docs/correlation.md), [rule coverage](docs/correlation-coverage.md) |
| Working with it | [Events](docs/events.md), [cases](docs/cases.md), [response](docs/response.md), [live display](docs/display.md), [NIS2 workflow](docs/compliance.md) |
| AI | [Models, roles, budgets and what is sent](docs/ai.md) |
| Running it | [Users and roles](docs/users.md), [backup](docs/backup.md), [monitoring](docs/monitoring.md), [audit log](docs/audit.md) |
| Security | [Threat model](docs/threat-model.md), [hardening](docs/hardening.md), [the sentinel](docs/sentinel.md) |
| Design | [Vision](docs/vision.md), [architecture decision records](docs/adr/README.md), [development guide](docs/development.md) |

`docker compose exec teufelsberg seetact --help` lists the commands. The most useful are `verify` (recompute the evidence chains), `replay` (recompute the level and compare it with the history) and `backup`.

## Engineering

- **Decisions on record.** More than 70 [architecture decision records](docs/adr/README.md), each with its context and consequences.
- **Tested.** More than 4,500 test cases, on SQLite and PostgreSQL. Correlation rules carry their own test cases, and full attack scenarios run against the engine.
- **Strict by default.** Typed Python checked by mypy, ruff on every change, and a content security policy without inline styles or scripts.
- **Supply chain.** Only permissively licensed libraries, and an SBOM for every published image.

Built with FastAPI, SQLAlchemy, htmx and plain JavaScript.

## Project status

The latest release is **0.5.0**. seetact is under active development, and breaking changes are possible before 1.0; the [changelog](CHANGELOG.md) lists them.

## Contributing

Issues and pull requests are welcome: start with [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in [SECURITY.md](SECURITY.md).

## Licence

Copyright © 2026 Massimiliano Mesenasco.

seetact is free software under the [GNU Affero General Public License v3.0 only](LICENSE): if you offer a modified version over a network, you must offer its source to its users. A commercial licence is available for organisations that need other terms. Third-party components are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

<sub>Package and file names use the project's codename, Teufelsberg, after the Cold War listening station in Berlin.</sub>
