# HTTPS

The compose and Swarm files start seetact in plain HTTP. HTTPS is a choice you make, knowing which tools must follow (ADR 0049). While the UI runs in plain HTTP, passwords and sessions travel in clear on your network, and the Overview says so. There are two ways to get HTTPS (ADR 0046):
- **seetact serves HTTPS itself:** a certificate made at first start (`self-signed`), or your own (`files`). The session cookie is then `Secure` on its own.
- **A reverse proxy serves HTTPS** (NPM, Traefik, Caddy, an ingress on Kubernetes) and talks to seetact over HTTP: keep `server.tls.mode: off` and set `auth.cookie_secure: true`.

## Before you turn HTTPS on
Every tool that pushes to seetact (CrowdSec, OpenCanary, webhooks) keeps sending to the `http://` address. After the switch that address answers nothing, and a tool that does not trust the certificate stops sending. OpenCanary does not even start when its startup message fails. So, for each push source:
1. change its URL to `https://…`;
2. give it the certificate (the **HTTPS** box on the source's page or in *Settings → Site*, `GET /api/v1/tls/certificate`, or `seetact tls show --pem`), or skip the check for that connection only;
3. check that the certificate covers the address the tool sends to: `openssl x509 -noout -ext subjectAltName -in seetact.crt` (see `server.tls.hostnames` below);
4. after the restart, check on each source's page that events arrive again.

## Going back to HTTP after 0.1.0-rc9
0.1.0-rc9 turned HTTPS on in the shipped files. Starting with the next release they start in HTTP again:
- **To go back to HTTP:** deploy without `TB_TLS`, or with `TB_TLS=off` (compose: `SEETACT_SERVER__TLS__MODE: "off"`), and point every push source back to `http://…`.
- **To stay in HTTPS:** set `TB_TLS=self-signed` in the stack's variables (compose: `SEETACT_SERVER__TLS__MODE: self-signed`) **before** you deploy the new release. The certificate stays the same.

For a public name with a Let's Encrypt certificate, use a reverse proxy: seetact does not request certificates itself.

## Modes

| `server.tls.mode` | What seetact serves | When |
|---|---|---|
| `off` | plain HTTP | behind an HTTPS reverse proxy or ingress |
| `self-signed` | HTTPS with a certificate it made at first start | a LAN installation without a proxy |
| `files` | HTTPS with your certificate and key | you have a certificate from your own CA, or from a public one |

With environment variables: `SEETACT_SERVER__TLS__MODE=self-signed`. On Docker Swarm, the stack variable `TB_TLS`.

## A self-signed certificate
- **What is made:** an ECDSA P-256 key and a certificate in `<data dir>/tls/` (`seetact.crt`, and `seetact.key`, readable by its owner only). Nothing leaves the data directory; backups copy them with it.
- **What it covers:** `localhost`, `127.0.0.1`, the host of `server.public_url` and the names in `server.tls.hostnames`. List the names and addresses people and tools use to reach seetact:
  ```yaml
  server:
    public_url: https://seetact.lan:8443
    tls:
      mode: self-signed
      hostnames: [seetact.lan, 192.0.2.50]
  ```
  From the environment, a comma-separated list: `SEETACT_SERVER__TLS__HOSTNAMES=seetact.lan,192.0.2.50`; on Docker Swarm, the stack variable `TB_TLS_HOSTNAMES`. **Include the address tools send to.** Inside a container seetact cannot know the address of the machine it runs on, so a tool that sends to `https://192.0.2.50:8088` refuses the certificate, even when it trusts it, until that address is listed here. A source's setup page warns when the address you opened seetact with is not covered.
- **How long it lasts:** 398 days. At start, seetact makes a new one when fewer than 30 days remain or when the names changed. The Overview warns 14 days before it expires, so an instance that never restarts still learns about it.
- **Checking it.** The browser warns that it does not know who issued the certificate. Before you accept it, compare the SHA-256 fingerprint the browser shows (the padlock, then the certificate's details) with seetact's, which is in three places:
  - at the bottom of the sign-in page;
  - in the start-up log (`tls_certificate`);
  - in the output of `seetact tls show`.
- **Tools that send to seetact** (CrowdSec, OpenCanary, webhooks, Veeam) must trust it. The **HTTPS** box on every push source's page and in *Settings → Site* shows the fingerprint, the expiry, the names it covers and *Download the certificate* (also `GET /api/v1/tls/certificate` and `seetact tls show --pem`); the site settings list the push sources that must trust it. Give the file to the tool as the certificate to trust (for example `curl --cacert seetact.crt`; for OpenCanary, `"verify"` in its handler), or turn off certificate checking for that one connection if the tool allows nothing else. A new certificate, after a renewal or a change of names, has to be given to the tools again. seetact says so: after a change of certificate or protocol, *Needs attention* on the Overview names the push sources that have not sent since, until each one sends again. A self-signed certificate that covers only `localhost` is also flagged there: no tool on your network can verify it, so set `server.public_url` or `server.tls.hostnames`.
- **No HSTS:** with a self-signed certificate it would stop browsers from letting you accept the certificate at all.

## Your own certificate
```yaml
server:
  tls:
    mode: files
    cert_file: /run/secrets/seetact.crt    # PEM; the full chain if your CA has intermediates
    key_file: /run/secrets/seetact.key     # PEM, not encrypted
    hsts: true                             # optional: browsers then always use HTTPS for this name
```
- **Checked at start:** the key must belong to the certificate, and the certificate must be in force. A problem stops the service with one line naming it.
- **Replacing the certificate:** replace the files and restart. The Overview warns 14 days before the certificate expires.
- **HSTS** (`max-age` one year) only when you ask for it, and only in this mode. Turn it on once the certificate is trusted by every browser that uses seetact.

## Behind a reverse proxy
Set `server.tls.mode: off` and `auth.cookie_secure: true`, point the proxy at `http://<seetact address>:<port>`, and list the proxy's address in `server.forwarded_allow_ips`, so seetact sees the real client addresses. Alternatively, keep HTTPS behind the proxy (upstream `https://…`), with the proxy trusting seetact's certificate or not checking it.

## The health check
The image's health check (`python -m teufelsberg.healthcheck`) asks `/healthz` on 127.0.0.1 over HTTPS and then over HTTP, so it works in every mode. On Kubernetes, the shipped manifests keep `off`, because the ingress serves HTTPS.
