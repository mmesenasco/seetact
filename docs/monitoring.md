# Monitoring with `/metrics`

`GET /metrics` exposes the alert level, the confidence and the health of sources and notifications in the Prometheus text format (version 0.0.4, ADR 0028). Prometheus and Grafana read it directly, and so do the Prometheus collectors of Zabbix, Checkmk and PRTG. Monitoring systems that MSPs already run can therefore alert on seetact without a custom integration.

## Access
The endpoint needs a token with the `read` scope (ADR 0015), sent as a bearer token. A request without one gets `401` and is never redirected to the login page. Create a dedicated token for the scraper:

```bash
seetact token create --name prometheus --scopes read --user admin
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: teufelsberg
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/teufelsberg.token
    static_configs:
      - targets: ["teufelsberg.example.com"]
```

## Metrics
All are gauges. Timestamps are Unix seconds (UTC).

| Metric | Labels | Meaning |
|---|---|---|
| `teufelsberg_info` | `version`, `mode` | always 1; `mode` is `observe-only`, or `acting` while a responder of any site can act (enabled, out of dry run, with its credential) |
| `teufelsberg_alert_level` | `site` | current level 1–5. **Absent** until the engine has computed one, so a missing level is never mistaken for a calm 1 |
| `teufelsberg_confidence` | `site`, `state` | 1 for the current state (`ok`, `degraded`, `unknown`), 0 for the others; `unknown` when there is no engine state |
| `teufelsberg_calibrating` | `site` | 1 during the population period after the first start |
| `teufelsberg_acknowledgement_pending` | `site` | 1 while level 5 waits for a person's acknowledgement |
| `teufelsberg_engine_updated_timestamp_seconds` | `site` | when the engine last updated the site |
| `teufelsberg_source_status` | `site`, `source`, `plugin`, `status` | 1 for the source's status (`pending`, `ok`, `stale`, `error`, `disabled`); retired sources are not listed |
| `teufelsberg_source_expected_freshness_seconds` | `site`, `source`, `plugin` | the maximum silence before the source counts as stale |
| `teufelsberg_source_last_event_timestamp_seconds` | `site`, `source`, `plugin` | last event received (absent if never) |
| `teufelsberg_source_last_success_timestamp_seconds` | `site`, `source`, `plugin` | last successful report (absent if never) |
| `teufelsberg_notifications_pending` | `channel` | notifications waiting for delivery |
| `teufelsberg_notifications_failed` | `channel` | notifications abandoned after 24 hours and still kept (7 days) |
| `teufelsberg_notification_last_delivered_timestamp_seconds` | `channel` | last successful delivery (absent if never) |

The metrics hold no addresses, usernames, URLs or secrets.

## Example alert rules
Silence is not safety, so alert on missing data as well as on the level:

```yaml
groups:
  - name: teufelsberg
    rules:
      - alert: seetactLevelHigh
        expr: teufelsberg_alert_level >= 4
        labels: {severity: critical}
      - alert: seetactConfidenceNotOk
        expr: teufelsberg_confidence{state="ok"} == 0
        for: 15m
      - alert: seetactNoLevel
        expr: absent(teufelsberg_alert_level) or (time() - teufelsberg_engine_updated_timestamp_seconds > 600)
      - alert: seetactSourceNotOk
        expr: teufelsberg_source_status{status=~"stale|error"} == 1
        for: 10m
      - alert: seetactNotificationsFailing
        expr: teufelsberg_notifications_failed > 0 or teufelsberg_notifications_pending > 10
      - alert: seetactDown
        expr: up{job="teufelsberg"} == 0
        for: 5m
```

## Which build is running
`GET /api/v1/status` returns `version`, `commit`, `mode` (as the metric) and each site's own `mode`, and the status strip at the bottom of every page shows them (`seetact v0.5.0 (build abc1234)`). Images published by CI carry the commit; a local build shows the version only. After a stack update, compare the commit with the one on `main` to be sure the new image was pulled.

## Anchoring the evidence
Once a day, after the retention run, the log holds a `chain_heads` line with the `seq` and hash of every evidence chain. Copy it to a system you trust (ticketing, a document store) from time to time: an entry deleted or rewritten later no longer matches a head you kept.
