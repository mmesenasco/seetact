# Export

seetact is not a SIEM (ADR 0013): it keeps events only for a short retention and has no general log search. To archive or search them, export them to your SIEM. `seetact export` writes one site's data as JSON Lines, one record per line.

```bash
seetact export --site default -o default.jsonl                 # everything still retained
seetact export --site default --since 2026-11-01 --until 2026-12-01 -o november.jsonl
seetact export --site default --include-personal-data -o full.jsonl
```

`-o -` (the default) writes to standard output. A file is created readable by its owner only (mode 0600). Every export is recorded on the site's evidence chain as `export.created`, with the time window, whether personal data was included, the record counts and the file's digest.

## What is in the file
| Record `type` | What it is |
|---|---|
| `export` | First line: format, version, site, time window, `personal_data`, and the site's chain head (seq and hash) when the file was written. |
| `event` | An accepted event, as on the Events page: source, times, count, category, `event_type`, severity, actor, peer, target, attributes, and the dismissal if there was one. |
| `engine_input` | The input log of the level engine (`seq`, `at`, `kind`, `payload`, `config_version`), for an offline replay. |
| `level_change`, `confidence_change`, `audit` | The site's evidence chain, exactly as stored, with `seq`, `prev_hash` and `row_hash`. |
| `end` | Last line: the number of records of each type and the SHA-256 of every line before it. A file that was cut short or edited no longer matches. |

`--since` and `--until` select by the time a record was received or written. A file that does not start at the beginning of the input log replays as a *partial* log (see [Replay](engine.md#replay)).

## Personal data
By default the file holds **no addresses, usernames or free text** written by people:
- actor and peer addresses, and targets that are addresses, become pseudonyms (`ps:` and 24 hex characters). The same address always gets the same pseudonym within one installation (it is a keyed hash made with the vault key), so patterns stay visible;
- other address-looking strings in event attributes become `<ip>`;
- a dismissal keeps its time, category and user ID, but not its reason;
- evidence keeps its vault tokens (`pd:…`).

`--include-personal-data` exports the clear values instead. Evidence records stay exactly as stored, so their hashes can still be checked. The values behind their vault tokens are added in a `resolved` map next to the record; an erased value is `null`. Use this only for a destination that is allowed to hold personal data, and keep the file's retention in line with yours.

## Replaying an export
`seetact replay --file default.jsonl` replays the input log in the file without a database, for example on another machine. It accepts the same `--engine-config`, `--rules`, `--from`, `--to` and `--json` options as a replay of the database. A file whose digest does not match is refused.

In a file without personal data, addresses are pseudonyms. Settings that match addresses, such as the ranges of known scanners, do not apply in that replay, and the command says so. Verification of the stored timeline is exact only if those settings did not affect it; otherwise export with `--include-personal-data`.
