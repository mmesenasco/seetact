# Nextcloud

The `nextcloud` plugin reads Nextcloud's audit log (the `admin_audit` app) over syslog. It turns into events what matters for the accounts and the data: failed and successful sign-ins, a second factor refused, a new account, a password changed, an account added to the administrators, a file or folder shared outside the organisation, an app enabled, and the brute-force protection noticing an address. Everything else the audit log records, every file read and written first, is counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from Nextcloud's source (the `admin_audit` messages of versions 31 to 35, and version 36's `operation` identifiers).** Field reports are welcome: please report a line that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source. Nothing is stored in seetact: no account, no key; the server sends.

## On the Nextcloud server
Turn on the audit log:
```sh
occ app:enable admin_audit
```
Write it to syslog, in `config/config.php`:
```php
'log_type_audit' => 'syslog',
'syslog_tag_audit' => 'Nextcloud',
'logfile_audit' => '',
```
Then forward it with rsyslog (`/etc/rsyslog.d/60-seetact.conf`):
```
:programname, isequal, "Nextcloud" action(type="omfwd" target="<seetact>" port="5514" protocol="tcp" TCP_Framing="octet-counted" template="RSYSLOG_SyslogProtocol23Format")
```
**In a container** (the official image has no syslog daemon), keep the audit log in a file and let rsyslog on the host read it:
```php
'log_type_audit' => 'file',
'logfile_audit' => '/var/www/html/data/audit.log',
```
```
module(load="imfile")
input(type="imfile" File="/path/to/nextcloud/data/audit.log" Tag="Nextcloud" Facility="local5")
local5.* action(type="omfwd" target="<seetact>" port="5514" protocol="tcp" TCP_Framing="octet-counted" template="RSYSLOG_SyslogProtocol23Format")
& stop
```
Each line of the file is one JSON object; the plugin reads it with or without a syslog header.

Send only the audit log. Nextcloud's main log (`nextcloud.log`) also writes `Login failed: '…' (Remote IP: '…')` for every failure the audit log already records: the plugin drops that line so a failure counts once, and reads from the main log only the brute-force notice (`Bruteforce attempt from "…" detected for action "…"`). Forwarding the main log is useful for that notice alone.

## In seetact
```yaml
sources:
  - name: nextcloud
    plugin: nextcloud
    senders:
      addresses: [10.0.0.40/32]    # the Nextcloud host, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → Nextcloud*. The source class is `identity`, as Microsoft 365. The source turns stale after 24 hours of silence: a server in use writes to the audit log all day.

## What becomes an event
The plugin reads `data.operation` when it is there (version 36 on) and the message otherwise; a watched message under another operation is dropped.

| Audit message (operation from 36) | Event type | Attributes | Severity |
|---|---|---|---|
| `Login failed: "…"` (`auth.login.failed`) | `nextcloud.signin.failure` (authentication) | `outcome: failure` | 25 |
| `Login successful: "…"` (`auth.login.succeeded`) | `nextcloud.signin.success` (authentication) | `outcome: success` | 10 |
| `Failed two factor attempt by user …` (`auth.twofactor.failed`) | `nextcloud.signin.mfa_denied` (authentication) | `outcome: failure`, `mfa: denied` | 40 |
| `User created: "…"` (`users.user.created`) | `nextcloud.directory.account_created` | `change: account_created` | 40 |
| `Password of user "…" has been changed` (`users.user.password_changed`) | `nextcloud.directory.password_changed` | `change: password_changed` | 20 |
| `User "…" added to group "admin"` (`groups.member.added`) | `nextcloud.directory.role_assigned` | `change: role_assigned`, `role: admin` | 60 |
| `… has been shared via link`, `to the email recipient`, `to the remote user`, `to the remote group` (`sharing.share.created`) | `nextcloud.sharing.external_share` | `change: external_share`, `share` (`public_link`, `email`, `remote_user`, `remote_group`), `item` (`file`, `folder`) | 15 |
| `App "…" enabled` (`apps.app.enabled`) | `nextcloud.app_enabled` | `change: app_enabled`, `app` | 20 |
| main log: `Bruteforce attempt from "…" detected for action "…"` | `nextcloud.bruteforce_detected` (authentication) | `action` | 40 |

Not events: shares to users and groups of the same server, membership of other groups, logouts, sign-in attempts before their result, second factors that succeeded, file operations, versions, trash bin, tags. The Nextcloud version of each line goes into `nextcloud_version`.

The event types follow Microsoft 365's, so the same rules apply without a copy of their own: `corr.authentication_failure_burst` and `corr.burst_then_success` (one address), `corr.distributed_failures_on_target` (many addresses on one server), `corr.mfa_denials_burst` and `corr.mfa_fatigue_then_success`, `corr.admin_granted_then_signin` and `corr.new_account_then_remote_signin` (one account).

Sync clients sign in often: successful sign-ins of the same account from the same address within the deduplication window are counted on one event.

## Personal data
- The address of the client (`remoteAddr`) is the event's actor; the target is the host name from the syslog header.
- A name tried in a failed sign-in goes to `personal` (one-way pseudonym); an account that signed in, was created, changed or made an admin, or shared a file, goes to `identity` (vault token).
- File paths, file names, share recipients, share tokens and user agents are never kept. Raw messages are not stored by default.
