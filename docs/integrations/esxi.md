# VMware ESXi

The `esxi` plugin reads the syslog of VMware ESXi hosts (7 and 8). Ransomware aimed at hypervisors follows the same path: SSH or the shell enabled, lockdown mode disabled, a root sign-in, defences switched off, virtual machines powered off, disks encrypted. Those steps become events; everything else the host logs is counted and dropped (seetact is not a SIEM, ADR 0013).

> **Built from the public ESXi log formats (hostd, sshd, shell.log).** Field reports are welcome: please report a message that should have become an event and did not.

Read [syslog.md](syslog.md) first: the listener, the transports and how senders are bound are the same for every syslog source.

## On each host
```sh
esxcli system syslog config set --loghost="tcp://<seetact>:5514"
esxcli network firewall ruleset set --ruleset-id=syslog --enabled=true
esxcli system syslog reload
```
Use `ssl://<seetact>:6514` for TLS. On ESXi 8, turn on audit records too (they are off by default):
```sh
esxcli system auditrecords local enable
esxcli system auditrecords remote enable
esxcli system syslog reload
```
vCenter does not forward the logs of its hosts: configure every host (or set `Syslog.global.logHost` with a host profile).

## In seetact
```yaml
sources:
  - name: esxi
    plugin: esxi
    senders:
      addresses: [10.0.0.30/31]    # the hosts, as seetact sees them
```

There are no options. Or use *Settings → Sources → Connect a tool → VMware ESXi*. The source class is `hypervisor`. The source turns stale after 24 hours of silence.

## What becomes an event
| ESXi message | Event type | Attributes | Severity |
|---|---|---|---|
| SSH enabled (`esx.audit.ssh.enabled`, hostd) | `esxi.ssh_enabled` | `change: hypervisor_access_opened` | 60 |
| ESXi Shell enabled (`esx.audit.shell.enabled`) | `esxi.shell_enabled` | `change: hypervisor_access_opened` | 60 |
| Lockdown mode disabled or exited | `esxi.lockdown_disabled` | `change: hypervisor_access_opened` | 70 |
| sshd: accepted password, keyboard-interactive or key | `esxi.ssh_login` (authentication) | `outcome: success` | 30 |
| sshd: failed password, invalid user | `esxi.ssh_login_failed` (authentication) | `outcome: failure` | 25 |
| shell: `execInstalledOnly` set to false | `esxi.exec_installed_only_disabled` | `sensor_state: tampered` | 80 |
| shell: host firewall disabled | `esxi.firewall_disabled` | `sensor_state: tampered` | 65 |
| shell: audit records disabled | `esxi.audit_records_disabled` | `sensor_state: tampered` | 70 |
| shell: syslog configuration changed | `esxi.syslog_changed` | `sensor_state: tampered` | 50 |
| shell: `vim-cmd vmsvc/power.off`/`power.shutdown`, `esxcli vm process kill` | `esxi.vm_stopped_from_shell` | `change: vm_stopped_from_shell` | 45 |
| the same, fed by the list of every VM (`vim-cmd vmsvc/getallvms`, `esxcli vm process list`) in one line | `esxi.vm_stopped_from_shell` | `change: vm_stopped_from_shell`, `mass_stop: true` | 70 |
| hostd: `<vm> on <host> in <datacenter> is powered off` (one per machine, however it was stopped) | `esxi.vm_powered_off` | `change: vm_powered_off`, `vm` (the machine's name) | 10 |

On their own these events do not reach level 4. Three rules raise them: `corr.hypervisor_opened_after_intrusion` when an intrusion signal came first anywhere on the site, `corr.many_vms_powered_off` when five or more machines are powered off on one host within 10 minutes, and `corr.vms_powered_off_after_access` when that happens after the host was opened up or signed in to over SSH. A loop typed once in the shell stops every machine but logs one command line: the power-offs are counted from hostd, one event per machine. A host shut down for maintenance powers its machines off too, and the power-off rule's guide says to check that first. Shell commands are read only from the `shell` program's lines. The command is kept (without the `[user]:` prefix), IP-redacted and cut at 200 characters.

## Personal data
- The SSH client address is the event's actor.
- An account that signed in or typed a command goes to `identity` (vault token); a name tried in a failed sign-in goes to `personal` (one-way pseudonym).
- The target is the host name from the syslog header. Raw messages are not stored by default.

## The device in the inventory
Each sender of this source that is a single address appears in **Settings → Inventory** as **VMware ESXi**, "reported by" the source, so the vulnerability catalogues (KEV, EUVD, CSAF) are matched to it without declaring it (ADR 0061). It has no version until you set one. Setting it, or changing anything else, makes the product yours, and seetact no longer changes it. If you have already declared the product, yours stays and the source adds nothing. Declare the software the device runs, not the hardware maker's product.
