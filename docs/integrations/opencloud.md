# OpenCloud

The `opencloud` plugin reads the **audit stream** of OpenCloud 9.3 and later over syslog. It turns into events what matters for the accounts and the data: failed and successful sign-ins, a new account, a password changed or reset, the Admin or Space Admin role given to an account, a public link or a share to another server, and an administrative action OpenCloud refused (a user trying to give themselves the admin role, for example). Everything else the stream records, file uploads and downloads first, is counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from OpenCloud's documentation and source (the audit service of v9.3.0 and reva's event catalog, v3.1.0).** Field reports are welcome: please report a record that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source. Nothing is stored in seetact: no account, no key; OpenCloud sends.

## Which audit log
OpenCloud has two. The **audit stream** (9.3 and later, `OC_AUDIT_ENABLED=true`) writes one JSON record per line with `schema_version` 1.x, records sign-ins with their outcome and the client's address, and holds no free text. The **legacy audit log** (`AUDIT_LOG_TO_FILE`, `AUDIT_FORMAT`) is deprecated since 9.3 and will be removed; it has another format, no sign-ins, and this plugin does not read it. A record with another major schema version is dropped rather than guessed.

## On the OpenCloud server
Turn the stream on and start the audit service (in `.env` or the container's environment):
```sh
OC_AUDIT_ENABLED=true
OC_ADD_RUN_SERVICES=audit
AUDIT_OUTPUT_STDOUT=true
```
Send the container's output to seetact with Docker's syslog log driver:
```yaml
services:
  opencloud:
    logging:
      driver: syslog
      options:
        syslog-address: "tcp://<seetact>:5514"
        syslog-format: rfc5424
        tag: opencloud-audit
```
When the audit service runs in the same container as the other services, their own log lines share the output: the plugin keeps only audit records (a JSON object with `event.name` and `schema_version`) and counts the rest as filtered. Running the audit service in a container of its own keeps the stream apart and the counts clean. Docker sends from the Docker host: add that address to the source's senders. Any other log agent that forwards the lines over syslog works too; the plugin reads the record with or without a syslog header.

**Client address.** OpenCloud's proxy sets `client.address` and trusts `X-Forwarded-For` only from the networks in `PROXY_TRUSTED_PROXIES` (by default loopback and private ranges). Behind a reverse proxy with a public address (Cloudflare, a cloud load balancer), list it there, or every sign-in seems to come from the proxy and the rules that count addresses see one.

## In seetact
```yaml
sources:
  - name: opencloud
    plugin: opencloud
    senders:
      addresses: [10.0.0.41/32]    # the Docker host, as seetact sees it
```

There are no options. Or use *Settings → Sources → Connect a tool → OpenCloud*. The source class is `identity`, as Microsoft 365. The source turns stale after 24 hours of silence.

## What becomes an event
| Audit record | Event type | Attributes | Severity |
|---|---|---|---|
| `opencloud.auth.login`, `outcome: failure` | `opencloud.signin.failure` (authentication) | `outcome: failure`, `reason`, `auth_method` | 25 |
| `opencloud.auth.login`, `outcome: success` | `opencloud.signin.success` (authentication) | `outcome: success`, `auth_method` | 10 |
| `opencloud.user.create` | `opencloud.directory.account_created` | `change: account_created` | 40 |
| `opencloud.user.password.change` / `.reset` | `opencloud.directory.password_changed` | `change: password_changed`, `by` (`change`, `reset`) | 20 / 30 |
| `opencloud.app_role.assign` to Admin / Space Admin | `opencloud.directory.role_assigned` | `change: role_assigned`, `role` (`admin`, `space_admin`) | 60 / 50 |
| `opencloud.public_link.create`, `opencloud.ocm.share.create` | `opencloud.sharing.external_share` | `change: external_share`, `share` (`public_link`, `remote_user`), `password` | 15 |
| identity or administration record with `outcome: denied` | `opencloud.admin_action_denied` | `outcome: denied`, `action` (such as `app_role.assign`) | 40 |

The roles are recognised by the fixed IDs of OpenCloud's built-in roles; assigning User or User Light is not a change of rights. Not events: file and folder operations, shares inside the organisation, space changes, group membership, logouts, failed records other than sign-ins and refused admin actions.

The event types follow Microsoft 365's, so the same rules apply without a copy of their own: `corr.authentication_failure_burst` and `corr.burst_then_success` (one address), `corr.distributed_failures_on_target` (many addresses on one server), `corr.admin_granted_then_signin` and `corr.new_account_then_remote_signin` (one account).

What OpenCloud counts as a sign-in depends on the identity provider: with Keycloak (a session ID in the token) the first token of a session; with the built-in provider every new access token, renewals included. Basic auth and app tokens authenticate every request, so for them OpenCloud records only failures. Repeated sign-ins of one account from one address within the deduplication window are counted on one event.

## Personal data
- The client address is the event's actor; the target is the host name from the syslog header.
- A name tried in a failed sign-in goes to `personal` (one-way pseudonym). Accounts are named by their OpenCloud ID (`target.id`), the same in every record, and go to `identity` (vault token).
- File names, paths, link IDs and user agents are never kept. Raw messages are not stored by default.
