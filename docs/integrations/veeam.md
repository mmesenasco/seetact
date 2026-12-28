# Veeam Backup & Replication

The `veeam` plugin reads the syslog that Veeam Backup & Replication (versions 12 and 13) forwards. Ransomware operators delete backups before they encrypt: restore points, jobs and repositories deleted by a person, protections switched off and malware found in a backup become events. Job sessions, restore points created and the rest are counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from the public *Veeam Backup & Replication Event Reference*.** Field reports are welcome: please report an event that should have arrived and did not. Some editions may not offer event forwarding; check *Options* in your console.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On the backup server
In the console: **Options → Event Forwarding → Syslog servers → Add**: the seetact address, port 5514 over TCP, or port 6514 over TLS with a certificate (bind its fingerprint as the sender). Veeam sends RFC 5424 messages, application `Veeam_MP`, with the event id as `instanceId`.

## In seetact
```yaml
sources:
  - name: veeam
    plugin: veeam
    senders:
      addresses: [10.0.0.20/32]    # the backup server, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → Veeam Backup & Replication*. The source class is `backup`. The source turns stale after 36 hours of silence: Veeam reports job sessions every day.

## What becomes an event
| Veeam event id | Event type | `change` | Severity |
|---|---|---|---|
| 10050 restore point deleted (not by `SYSTEM`) | `veeam.restore_point_deleted` | `backup_tampered` | 60 |
| 23090 job deleted | `veeam.job_deleted` | `backup_tampered` | 55 |
| 32120 objects removed from a job | `veeam.job_objects_deleted` | `backup_tampered` | 50 |
| 28200 backup repository deleted | `veeam.repository_deleted` | `backup_tampered` | 70 |
| 28980 object storage deleted | `veeam.object_storage_deleted` | `backup_tampered` | 65 |
| 29900 archive storage deleted | `veeam.archive_storage_deleted` | `backup_tampered` | 65 |
| 31800 encryption password deleted | `veeam.encryption_password_deleted` | `backup_tampered` | 60 |
| 23220 KMS server deleted | `veeam.kms_server_deleted` | `backup_tampered` | 60 |
| 42401 four-eyes authorization disabled | `veeam.four_eyes_disabled` | `backup_protection_disabled` | 70 |
| 42260 malware detection exclusions added | `veeam.malware_exclusions_added` | `backup_protection_disabled` | 55 |
| 41600 malware activity detected (category `malware`, tactic `impact`) | `veeam.malware_detected` | – | 80 |

A restore point removed by `SYSTEM` is the retention policy at work and is filtered. On its own, tampering stays below level 4: the rule `corr.backup_tampered_after_intrusion` raises it when an intrusion signal came first anywhere on the site.

## Personal data
- The user who acted (`UserName`, the full name in `UserFullInfo`, or the "by user …" of the description) goes to `identity` and is stored as a vault token. `SYSTEM` is never an identity.
- The description is not kept, because it names the user. VM, job and repository names are kept, IP-redacted and cut at 200 characters. Raw messages are not stored by default.
- The target is the backup server (`VbrHostName`, otherwise the syslog host name).

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **Veeam Backup & Replication**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
