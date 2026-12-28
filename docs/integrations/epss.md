# EPSS exploit likelihood (FIRST)

[EPSS](https://www.first.org/epss/), the Exploit Prediction Scoring System by FIRST, estimates every day the probability that a CVE is exploited in the next 30 days. KEV says a vulnerability *is* exploited; a vendor advisory says it *exists*; EPSS says how *likely* it is to be used.

The `epss` feed does not look at every CVE. It watches only those that already matter to the site: the CVEs of its [KEV](kev.md) matches and of the [vendor advisories](csaf.md) matched to its inventory. When one of them crosses the threshold, you are told that a known weakness of yours has become likely to be used. Add it next to `kev` and/or `csaf`; on its own it has nothing to watch.

## Add the feed
```yaml
sources:
  - name: epss
    plugin: epss
    site: default
    # options:
    #   threshold: 0.1          # 10 %: the probability that raises an event
    #   interval_h: 24
```

| Option | Default | Meaning |
|---|---|---|
| `threshold` | 0.1 | Probability (0.01–1.0) above which a watched CVE raises an event. |
| `interval_h` | 24 | Hours between runs (6–168), varied by ±10 %. FIRST publishes once a day, shortly after 13:30 UTC. |
| `url` | the FIRST daily file | Where to fetch the score file from, e.g. an internal mirror (https only). |
| `file` | — | Offline sites: read this copy of the score file (`.csv` or `.csv.gz`) instead (YAML only). |

One feed per site. The daily file (about 250,000 CVEs) is read as a stream; only the scores of watched CVEs are kept. Limits: 20 MiB compressed, 200 MiB uncompressed. A file that cannot be fetched or read marks the source failing and, after two intervals, stale.

## What you get
| Event | When | Severity |
|---|---|---|
| `epss.baseline` | the first run: one summary of the watched CVEs already above the threshold | 40 |
| `epss.high` | a watched CVE rises above the threshold | 50, or 60 when the probability is 50 % or more |

Falling back below the threshold is silent; a later rise raises a new event. Attributes: the CVE, `epss`, `percentile`, the threshold, `via` (`kev` or the advisory IDs that made the CVE relevant), `exposed`, the score date and model version, and `source: FIRST EPSS`.

Events are vulnerability findings (source class `vulnerability-feed`): they raise the risk side of the level within its cap.

## Attribution
EPSS scores are the work of FIRST and the EPSS Special Interest Group. seetact fetches them from FIRST's publication on your instance and ships none (ADR 0023); every event names the source and the model version, as FIRST asks.
