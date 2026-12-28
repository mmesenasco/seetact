# ADR 0009 — AI integration: bring-your-own models per role

- Status: Accepted
- Date: 2026-11-18
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

## Context
Teufelsberg ships no models. *(Amended by [ADR 0064](0064-local-helper-models.md), 2026-12-11: small non-generative helper models under a permissive licence may be downloaded on a person's request; generative models are still brought by the user.)* Users bring their own providers (local or cloud). Setup must stay simple with one model and become granular with several. GDPR and EU sovereignty preferences apply; logs contain attacker-controlled text (prompt-injection risk).

## Decision
**Three-level configuration:**
1. **Connections** — provider endpoint + key; the app lists available models.
2. **Models** — chosen from connections. The first model added becomes the **default**.
3. **Roles** (`triage`, `investigation`, `validator`, `reporting`, `postmortem`) — each inherits the default unless assigned a specific model. With one model, the roles screen is hidden.

```yaml
ai:
  default: mistral-small
  roles:
    investigation: claude-sonnet   # others inherit the default
    validator: local-apertus
```

**Assistance:** suggested role assignment when models are added (fast → triage, capable → investigation, different provider/family → validator); warnings (not blocks) when validator and analyst share a model; automatic fallback to the default on failure (logged); monthly budget per connection, optionally per role.

**Data protection:** each connection carries a locality label — `local`, `eu`, `non-eu`. Policies can restrict roles that see raw data to `local`/`eu`. Stronger pseudonymization (IPs, hostnames, usernames) for `non-eu` connections. *(Amended by [ADR 0047](0047-ai-triage.md), 2026-12-04: the label is now the inference location — On your network, Europe (EU/EFTA), United States, Global; only the first two count as `local`/`eu`.)*

**Providers at launch:** generic OpenAI-compatible (covers Ollama, vLLM, OpenRouter and most others), Anthropic native, Mistral. Presets for EU inference providers (Scaleway, IONOS, OVHcloud, Regolo/Seeweb). Documentation states that a non-EU model hosted in the EU addresses GDPR but only partially addresses sovereignty. For validator independence, prefer a different model family, not just a different host. ~~Library: LiteLLM (MIT).~~ Superseded by [ADR 0033](0033-ai-provider-clients.md): two small clients written in house on `httpx`.

**Prompt-injection mitigation:** models receive extracted, sanitized fields, not raw logs; structured JSON outputs validated against schemas; models can only choose from the closed set of declared actions (ADR 0007); all prompts and responses go to the audit log.

## Consequences
- Zero-config path: one connection, one model, everything works.
- The role abstraction keeps the SOC role model (ADR 0008) independent of providers.
