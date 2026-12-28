# ADR 0047 — AI triage of an episode (v0.2)

- Status: Accepted, amended 2026-12-04 (inference location; roles as lists of models), 2026-12-05 (the requester of a triage; the validator) 2026-12-13 (allowed locations per site) and 2026-12-28 (the rule an IDS matched); amended by [ADR 0060](0060-ai-investigation.md) (the `investigation` role) and [ADR 0071](0071-cases-and-ai-role-orchestration.md) (roles run as tasks of a case)
- Date: 2026-12-02
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0002](0002-product-scope-and-v0.1.md) (step 7), [ADR 0007](0007-actions-and-approval.md), [ADR 0009](0009-ai-integration.md), [ADR 0012](0012-evidence-integrity-and-personal-data.md), [ADR 0033](0033-ai-provider-clients.md), [ADR 0037](0037-episodes.md), [ADR 0045](0045-runtime-notification-channels.md)

## Context
ADR 0002 puts AI triage with user-supplied models after v0.1, as recommendations only. ADR 0009 sets the configuration (connections, models, roles), the locality labels and the prompt-injection rules; ADR 0033 the clients. What was left open is the first concrete use: what the model reads, when it runs, what it answers, where the answer goes and what it costs.

The unit is the episode (ADR 0037): the events of one actor close in time, which is how a person reads an incident. Everything the model reads comes, in the end, from attackers: it must be able to steer only the text of a recommendation, never anything the product does.

## Decision
1. **Two roles in v0.2: `triage` and `validator`** *(amended 2026-12-05; was triage only)*. The triage reads an episode and recommends. The validator, when a person assigns it a model, gives a **blind second opinion** after each successful triage: it reads the same input, never the triage's answer, and code compares the two (the same group of hypotheses, malicious, harmless or unknown, and the same proposed action agree; the same group with another action agrees partly; otherwise they disagree). Neither sets or changes the level or the confidence, acts or notifies. In v0.2 the verdict is shown; [ADR 0048](0048-bounded-ai-autonomy.md) requires it as the second key of an autonomous action. The other roles of ADR 0009 come later.
2. **Off until a connection exists.** With no AI connection nothing calls out and the AI parts of the UI are hidden. A connection is created in *Settings → AI* or in YAML, like the notification channels (ADR 0045):
   - provider kind (`openai_compatible` first, with the Mistral and Ollama presets; `anthropic` next, both in v0.2), base URL, inference location (point 10), the key, the models the provider lists, a default model and a monthly budget in tokens; optionally the prices the person pays per million tokens, with their currency, for an estimated cost *(amended 2026-12-04: presets ship no prices, which change too often to keep up to date)*;
   - the key is encrypted like channel secrets (AES-GCM, HKDF info `teufelsberg ai credential v1`, AAD = connection id + field) and never shown again;
   - presets are configuration (ADR 0033). The first is **Mistral** (European endpoint by default, point 10); EU hosts of ADR 0009 follow. HTTPS is required, except for a `local` connection on the site's own networks (Ollama on the LAN);
   - *Test connection* lists the models and makes one tiny call.
3. **When it runs.**
   - **Automatically** when the level rises to 4 or 5: the episodes behind the strongest contributions to that change, at most 3. An episode already triaged runs again only if it gained a correlation or a higher severity since.
   - **On request:** *Ask for a triage* on any episode, at any level. It spends budget and sends data out, so it needs the `admin` scope (ADR 0015); reading a triage needs `read`.
   - At most 20 automatic triages per site per hour. Past the cap, or with the budget spent, the episode says *not triaged* and why: silence must not read as "nothing to say".
4. **What the model reads.** Code builds the input from the episode, never the model:
   - normalized fields only: category, type, severity, times, outcome, source names, correlation ids with their guide titles, the zone and criticality of the asset, counts; attributes from a fixed allowlist;
   - **never** raw payloads and never plugin free text (messages, descriptions): they are third-party input (ADR 0014). One exception, the name of the rule an IDS matched *(amended 2026-12-28)*;
   - **addresses, host names and accounts become aliases** for the request (`ip-1`, `host-2`, `account-1`), with the facts that matter kept beside them (internal or external, zone, country). This holds for every locality in v0.2; sending clear values to a `local` or `eu` connection may become an option later, by amendment;
   - bounded: at most 40 events (the most severe and the correlated first) and 24 KB.
5. **What it answers.** A JSON schema, validated with pydantic whatever the provider claims (ADR 0033):
   - `summary` (at most 600 characters, plain text);
   - `hypothesis`: one of `benign_scan`, `ordinary_traffic` *(added 2026-12-28)*, `misconfiguration`, `test_or_admin`, `intrusion_attempt`, `intrusion_likely`, `unknown`, with a confidence `low`, `medium` or `high`;
   - `relies_on`: the aliases and event references it used; each must exist in the input;
   - `checks`: at most 5 steps for a person; `questions`: at most 3 things only a person can know;
   - `would_propose`: one action id from the closed catalogue of ADR 0007, or `none`. In v0.2 it is **recorded only**: never executed, never shown as a button. It is the material ADR 0048 needs.

   An answer that fails the schema, cites what is not in the input, or holds a link is invalid: retried once, then recorded as failed. Text is shown escaped, never as HTML, Markdown or links, and labelled *AI-generated, may be wrong*.
6. **Where it goes.** The episode page only: model, inference location, time, cost, the answer, and *Triage again*. Not in notifications, the digest, the level card, the live display or exports (v0.2).
7. **Records.** A table `ai_triage` holds per call: site, first event id and the event ids covered (at most 50), trigger (`auto` or `manual`, the requester as a user id *(amended 2026-12-05; was a vault token)*: like every audit entry, a user id is an internal identifier, not personal data, and erasing the user removes the login behind it), connection, model, the inference location asked for and the one the provider reported, status (`ok`, `failed`, `over_budget`, `skipped`), the input as sent (aliases only), the answer, tokens, cost, latency and the provider's request id. An episode shows the triages whose first event is among its events: the durable link ADR 0037 anticipated, without storing episodes. Retention follows the events. The evidence chain gets an `ai.triage` audit entry with the hashes of input and answer, model and tokens: no clear values (ADR 0012).
8. **Budget.** Monthly per connection, in tokens (input and output, thinking included where billed as output) *(amended 2026-12-04; was a currency amount from declared prices)*. With the person's prices, the UI also shows an estimated cost. At 100 % calls stop until the next month and the Settings page and each untriaged episode say so. A warning shows at 80 %.
9. **Evaluation.** `seetact ai eval` runs the triage over the shipped scenarios against a connection the user chooses and scores the hypothesis against the scenario's expected label. Opt-in, never in CI. Tests use recorded answers and a local fake server (ADR 0033); CI never calls a provider.

10. **Inference location** *(amended 2026-12-04)*. Each connection says where inference runs, with one of four values the UI names plainly: **On your network** (`local`), **Europe (EU/EFTA)** (`europe`), **United States** (`us`) and **Global** (`global`, when the provider commits to no place). They replace the labels `local`, `eu`, `non-eu` of ADR 0009; only `local` and `europe` count as European. *Europe* says EU/EFTA because that is what providers promise: Mistral's European endpoint runs in EU and EFTA countries, and EFTA includes Switzerland, which is neither in the EU nor in the EEA. Under the GDPR, the EEA EFTA states (Iceland, Liechtenstein, Norway) apply it as EU states do, and Switzerland has an EU adequacy decision; NIS2 is not yet part of the EEA Agreement and does not apply in Switzerland. Each preset location therefore also carries the provider's own wording (`geography`), shown beside the label, so a customer who needs the EU alone can see that a region does not promise it.
    - **Chosen where the provider allows it.** A preset lists the locations its provider offers, with the endpoint or parameter that selects each and its price factor; the connection form shows a drop-down with only those, and the budget applies the factor. Checked 2026-12-04: Mistral offers Europe (`api.eu.mistral.ai`, "data centers in EU and EFTA countries"), US (`api.us.mistral.ai`), both at 1.1x list price, and global (`api.mistral.ai`, no location commitment); **the Mistral preset defaults to Europe**. Anthropic offers global (default) and US (`inference_geo: "us"`, 1.1x), no EU. Ollama runs on your network. Regional endpoints may serve fewer models, so *Test connection* lists the models of the chosen endpoint and says if the default model is missing.
    - **Declared where it cannot be chosen.** For a custom connection the person declares the location, and the UI shows it as *declared*.
    - **Shown** as a label on each connection and on each triage ("Inference: Europe (EU/EFTA)", with the provider's geography).
    - **Checked where the provider reports it.** Anthropic returns where inference ran (`usage.inference_geo`). A report that differs from what was asked keeps the triage but marks it with a visible warning and records both values; `global` asks for no place, so any report satisfies it. A provider that reports nothing leaves the location *unverified*: the endpoint is then the only evidence.
    - **Limited per site** *(amended 2026-12-13)*. A site may allow only some locations (`sites[].ai_allowed_locations` in the configuration file, which wins, or *Settings → Site*, or `PUT /api/v1/sites/{site}/settings/ai_allowed_locations`; audited). Empty, the default, sets no limit. Each role, the validator and the investigation of ADR 0060 included, then uses the first of its models whose connection runs in an allowed location; a custom connection counts where it is declared. With none, nothing is sent: a triage or second opinion is recorded as skipped (`location_not_allowed`, with the allowed locations), an investigation is refused, and the site's *Needs attention* says which role stopped. The limit never changes the level or the confidence.

11. **Roles take a list of models** *(amended 2026-12-04)*. A role (ADR 0009) is assigned an ordered list of up to five models, each a connection and optionally a model other than its default, so several models can serve one role. v0.2 runs the first usable model of `triage`; voting between three or more models on one role is a later decision, which this shape allows without changing how assignments are stored. Connections are instance-wide, like notification channels (ADR 0045). The assignments are a runtime setting (`ai.roles`), changed with `PUT /api/v1/ai/roles/{role}` and audited (`ai.role_changed`); a connection that serves a role cannot be deleted. A connection test (`POST /api/v1/ai/connections/{name}/test`, `seetact ai test`) lists the models of the chosen endpoint and makes one tiny call, which counts in the budget.

## Consequences
- v0.2 still performs no write actions on external systems. The AI calls out only when someone configured a connection.
- Prompt injection can at worst change the text of one recommendation: aliases, a closed schema, checked references and no links keep it away from the level, from actions and from the user's clicks.
- Aliases cost some insight (the model cannot recognise a known address of the customer); it gets the facts beside each alias instead. Revisit with real triage data.
- The records of `would_propose` let us measure, before any autonomy, how often the model's choice matches what people did.

## Amendment (2026-12-13): allowed locations per site
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

**Context.** Point 10 shows where inference runs but enforces nothing. An organisation, or an MSP for one of its customers, may have promised that the data of a site is processed only in Europe or only on its own network. Connections are instance-wide, so the promise is a site's, not a connection's.

**Decision.** Point 10 gains *Limited per site* (above). The page offers three choices (anywhere; Europe or your network; only your network); the API and the configuration file take any set of the four locations. An unreadable stored value reads as the strictest choice, on your network only, so nothing leaves by mistake. *Settings → AI* names, on each connection, the sites that do not allow where it runs.

**Consequences.** A site's promise on where its data is processed is enforced by seetact, not only shown. A role whose models all run elsewhere stops for that site, visibly: never a silent fallback to another place, and never a silent stop.

## Amendment (2026-12-28): the rule an IDS matched
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

**Context.** An IDS alert reached the model as a rule class only, for example `suricata.misc_attack`. The rule's name says what was looked for, and without it the model could only answer that something should be confirmed. It also read an alert the sensor could never have blocked as one that was let through.

**Decision.**
1. The input carries the matched rule: its name, class and id. The rule set wrote the name, not the traffic, but it stays third-party text: printable characters only, at most 120, with addresses, host names, accounts and links replaced, in a field the instructions call data.
2. The outcome of a source that only watches (ADR 0076, point 6) goes as `seen`, not as `not_blocked`.
3. What seetact knows of the target goes beside it: the port, whether the exposure check sees it open from outside, and that the machine is the reverse proxy in front of the site's names.
4. For a rule that looks at an address alone, the input says which side the list names, and how many devices of the organisation reached such addresses in the last day. The hypotheses gain `ordinary_traffic`: everyday use by the organisation's own devices that a rule reported. Before it, the only honest answer was `unknown`.
5. The instructions say that seetact keeps no packets and no payload (ADR 0013), so the model does not ask for them.

**Consequences.** Rules an organisation wrote itself may name its own systems: their names go with the replacements above, and a word that is neither an address nor a host name stays. The other limits of point 4 are unchanged.
