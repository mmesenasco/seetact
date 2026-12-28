# ADR 0033 — AI provider clients written in house, not LiteLLM

- Status: Accepted, amended 2026-12-04 (Anthropic API version and structured outputs)
- Date: 2026-11-25
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0009](0009-ai-integration.md) ("Library: LiteLLM (MIT)")

## Context
ADR 0009 chose LiteLLM to reach many model providers through one interface. Before any AI code was written, we looked at it again:
- **Supply chain.** In 2026 the published `litellm` package was compromised twice. In March, versions 1.82.7 and 1.82.8 shipped a credential stealer after a poisoned CI action leaked the publishing token. In October, version 1.107.0 shipped a stealer and a remote code loader through a compromised release pipeline. Both payloads went after exactly what Teufelsberg holds: API keys, the vault key, tokens and environment variables.
- **Size and churn.** The package targets hundreds of providers and also ships a proxy and gateway. It releases every few days, with hundreds of versions so far. Each update is third-party code to review for a product aiming at CRA Class I (ADR 0025).
- **What we need is small.** Most local and EU providers speak the OpenAI-compatible chat completions API: Ollama, vLLM, OpenRouter, Mistral, Scaleway, IONOS, OVHcloud and Regolo. Anthropic has its own Messages API. We need chat with a JSON schema answer, model listing, timeouts, retries and token counts for the budget.

## Decision
- **No LiteLLM, and no other provider SDK.** We write two small clients on `httpx`, which is already a dependency:
  - **OpenAI-compatible:** `POST /v1/chat/completions` with structured output (`response_format` with a JSON schema, falling back to JSON mode where it is not supported) and `GET /v1/models`;
  - **Anthropic:** `POST /v1/messages`, with the JSON schema in `output_config.format` and the answer validated on our side. *(Amended 2026-12-04: the first draft gave the schema as a tool; structured outputs are now generally available on every Anthropic model, and forced tool use is not supported on Claude Opus 5.5.)*
- **One internal interface** (`ai/providers.py`): `complete(messages, schema, *, model, timeout) -> Completion` returns the parsed object, token usage, latency and the provider's request id. Everything above it (roles, budgets, the audit, pseudonymization by locality, fallback to the default model) stays as ADR 0009 describes.
- **Every answer is validated against its schema** with pydantic, whatever the provider says it supports. An invalid answer is a failure, retried once, and then falls back as ADR 0009 says.
- **Presets are configuration, not code:** base URL, locality label and default models for the EU providers that ADR 0009 lists.
- **Tests run against recorded fixtures and a local fake server.** CI never calls a real provider.

## Consequences
- No new dependency, and a few hundred lines of code we own and can review.
- A provider that speaks neither API (Google Vertex, AWS Bedrock natively) is not supported directly. It can be reached through an OpenAI-compatible gateway the user runs, such as OpenRouter or a self-hosted proxy, which then sits on the user's side of the boundary.
- When a provider changes its API, we update our client. The two APIs we target are the most stable in the field.

## Amendment (2026-12-04): Anthropic API version and structured outputs
Checked against Anthropic's documentation on 2026-12-04, before writing the client:
- The client sends `anthropic-version: 2026-10-21`. That version refuses `temperature`, `top_p` and `top_k` with a 400 on every model, so the Anthropic client sends none of them; the OpenAI-compatible client keeps `temperature: 0`.
- The schema goes in `output_config.format` (`type: "json_schema"`). Raw requests are not transformed, so the client removes what structured outputs refuse (length and numeric bounds, `maxItems`, `minItems` above 1, `oneOf`) and requires objects that forbid extra keys; pydantic still enforces the full model on the answer.
- Current Claude models always think (adaptive thinking): answers may start with `thinking` blocks, which the client skips, and thinking counts toward `max_tokens` and is billed as output. The client's default `max_tokens` leaves room for it.
- `stop_reason: "refusal"` is a distinct outcome (`refused`, with the provider's category such as `cyber`): a security triage can trip a cyber classifier, and the record must say so rather than report a malformed answer.
- Errors 529 (`overloaded_error`) and 5xx are retried once; 402 (`billing_error`) is its own code.
- The Claude API has no EU inference: `inference_geo` is `global` (default) or `us`. The preset is therefore `non-eu`.
