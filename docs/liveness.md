# Is a source alive?

A source is `ok` while signs of life arrive in time, and `stale` when they stop. Silence is never read as safety (ADR 0050). What counts as a sign of life depends on the source. Each source's page says which one applies, under *How seetact knows it is alive*:

| How | Sources | What happens when it breaks |
|---|---|---|
| **Heartbeat** | any push source with `heartbeat_interval_s` | `stale` after three missed beats (15 minutes with a 5-minute beat), even if events still arrive |
| **seetact fetches it** | sources seetact polls (Microsoft 365, feeds) | `stale` when fetching stops working |
| **seetact checks the tool** | CrowdSec with `lapi_url` | `stale` or `error` within minutes |
| **Every message** | syslog sources | `stale` when the device stops sending anything, events or not |
| **Heartbeats arrive, no interval set** | a push source receiving heartbeats (in the last day) without `heartbeat_interval_s` | not counted as liveness unknown, but a missing heartbeat is not noticed until you set the interval |
| **Events only: liveness unknown** | push sources without a heartbeat (OpenCanary, webhooks, CrowdSec without the LAPI) | `stale` only after the plugin's window: 24 hours, 7 days for a honeypot |

The Overview counts the push sources with *events only*, and the source list marks them "liveness unknown".

If a tool cannot send heartbeats and you accept that, choose *Don't warn about this source* on its page (or set `liveness_warning: false` on a source in the configuration file, or `PATCH /api/v1/sources/<source>` with `{"liveness_warning": false}`). The Overview stops counting it and the list marks it "liveness unknown, not warned"; the page still says how seetact knows it is alive. The choice is recorded in the audit log. It changes only the warning: a source that stays silent longer than its window still turns `stale` and lowers the confidence.

## Add a heartbeat
1. On the machine where the tool runs, call the heartbeat endpoint every few minutes, with the source's token and, over HTTPS, the certificate the tool uses. The setup steps of every push source end with this line, with the token already in it:
   ```
   */5 * * * * curl -fsS -m 20 -X POST -H "Authorization: Bearer <token>" http://<seetact>/ingest/<source>/heartbeat
   ```
   With HTTPS, add `--cacert /path/to/seetact.crt`. The beat then fails exactly when the tool's own sending would: a wrong address, an expired token, a certificate the tool does not trust.
2. Set `heartbeat_interval_s` on the source to the same interval (`5m`), on the source's page (*Settings → Heartbeat interval*, for sources created in seetact), in the configuration file, or with `PATCH /api/v1/sources/<source>`. From then on only heartbeats keep the source `ok`.

The endpoint takes an empty body, creates no event, and has the same authentication, address check (`allowed_ips`) and request limit as the source's ingest. In a container setup, the beat can be a small service next to the tool (for example a loop with `curl` and `sleep 300`), on the same network as the tool.

A heartbeat proves that the path from the tool's machine to seetact works, not that the tool itself runs. Where seetact can check the tool itself (CrowdSec's LAPI), prefer that.
