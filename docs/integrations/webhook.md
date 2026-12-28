# Generic webhook

For tools without their own plugin: anything that can POST JSON over HTTP. A **mapping** in the source's `options` says which parts of the body become which event fields. seetact holds no credentials for the tool.

## 1. Connect

**From the web UI (admins):** Sources, then *Connect a tool*. Pick *Any tool that sends JSON* (under *Other tools*) and paste the field mapping as JSON in *Options*, give the source a name and, optionally, the addresses allowed to send. The next page shows the same ready-to-paste steps, each with *Copy* and *Download as file*, and a live check that changes from *Waiting…* to *Received*, or tells you why a push was refused. The token is shown only on that page; from the source page, *Rotate* shows new steps (the old token keeps working for 24 hours).

From the command line:

```bash
docker exec -it $(docker ps -qf name=teufelsberg) \
  seetact source connect ids --plugin webhook \
    --option category=network \
    --option 'type={"path": "rule.name", "prefix": "myids."}' \
    --option 'actor={"path": "src_ip"}' \
    --wait 120
```

This creates the source, issues its token and prints a test request with the address and token in it. Point the tool at that address with the header `Authorization: Bearer <token>`. `--wait` reports the first push, or why it was refused (see [OpenCanary](opencanary.md#1-connect-in-one-step) for the meaning of each reason). Through the API, the same is `POST /api/v1/sources` with `"plugin": "webhook"`, the mapping as `"options"`, and `"issue_token"`. A mapping can also be declared in the YAML (`config.example.yaml`).

Set `expected_freshness_s` to the tool's real cadence: by default a day without any push marks the source stale.

## 2. The mapping

```yaml
options:
  items: "alerts[*]"            # optional: one event per element of this list
  category: network             # authentication | network | malware | vulnerability | honeypot | system
  type: {path: rule.name, prefix: "myids.", default: unknown}
  actor: {path: src_ip}         # who acted: usually an address
  target: {path: host}          # what was hit: an asset or service
  observed_at: {path: ts, format: iso8601}      # or epoch_s / epoch_ms
  severity: {path: prio, map: {high: 70, low: 20}, default: 30}
  attributes: {rule_id: rule.id, dst_port: dst.port}
```

| Option | Required | Meaning |
|---|---|---|
| `category` | yes | A fixed category for every event of this source. |
| `type` | yes | The event type is `prefix` + the value at `path`. Characters outside `A–Z a–z 0–9 _ . : / @ -` become `_`, and the result is cut at 80 characters. Without a value at `path`, `default` is used. |
| `items` | no | A path ending in `[*]` (`[*]` alone for a top-level list). Without it, the body must be one object, or a list of objects. |
| `actor`, `target` | no | Plain values only, cut at 255 characters. |
| `observed_at` | no | The time the tool reports. Without it, or if the value is missing or unreadable, the arrival time is used and `attributes.observed_at_source` says `missing` or `invalid`. A time without a zone is read as UTC. The alert level never relies on this time (it uses the arrival time). |
| `severity` | no | `map` turns the tool's values into 0–100 (exact match first, then case-insensitive). A number without a map entry is used as is, limited to 0–100. Anything else gets `default` (30 if not set). |
| `attributes` | no | Up to 16 `name: path` pairs; names in `snake_case`. Only plain values (text, numbers, true/false) are kept; text is cut at 256 characters. |

**Paths** are dotted keys with optional list indexes: `rule.name`, `alerts[0].src`, `data.hits[2].ip`. Keys use letters, digits, `_` and `-`. `[*]` is allowed only at the end of `items`. No other expressions: this keeps the mapping predictable and its attack surface small.

A mapping with an unknown option, a wrong path or an unknown category is refused when the source is created (API: 422) or when the YAML is loaded (`seetact serve` stops with one line naming the field).

## 3. Limits and personal data

- At most 1000 items per request, within the source's `max_body_bytes` and rate limits. Above the soft limit, events are aggregated rather than dropped.
- A body that is not JSON, an `items` path that does not lead to a list, or an item that is not an object is rejected as a whole with `invalid_payload` and a code (`not_json`, `items_not_list`, `not_object`, `item_not_object`, `too_many_items`). The onboarding status shows it.
- **Addresses belong in `actor` only**, which retention pseudonymizes. In `target` and in attributes, IP literals are replaced with `<ip>`. Do not map usernames or other personal values into attributes unless you need them: they are stored as sent.
- Raw bodies are stored per `store_raw` and `retention.raw_days`, as for other sources.

## 4. Example: a tool that sends one alert per request

Body:

```json
{"event": "login_failed", "user_ip": "203.0.113.7", "service": "vpn", "time": 1795168800, "level": 3}
```

Mapping:

```yaml
options:
  category: authentication
  type: {path: event, prefix: "vpn."}
  actor: {path: user_ip}
  target: {path: service}
  observed_at: {path: time, format: epoch_s}
  severity: {path: level, map: {"1": 20, "2": 40, "3": 60, "4": 80}}
```

Result: an event `authentication` / `vpn.login_failed`, actor `203.0.113.7`, target `vpn`, severity 60.
