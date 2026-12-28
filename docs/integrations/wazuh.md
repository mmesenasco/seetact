# Wazuh

seetact receives Wazuh alerts pushed by a small integration script that runs on the Wazuh manager (`custom-teufelsberg`). It holds **no Wazuh credentials**: no API user, no indexer access. Detection stays in Wazuh; seetact correlates what it found with the other sources (ADR 0025).

Wazuh's own syslog output was not used: its documented configuration offers no TCP or TLS, and UDP syslog cannot be authenticated (ADR 0032).

## What it does

Each alert becomes one event of source class `endpoint`, with type `wazuh.<rule id>` (for example `wazuh.60122`). Severity is the Wazuh level scaled to 0–100 (level 5 → 33, level 7 → 47, level 12 → 80).

| Wazuh alert | Category | Normalized attributes |
|---|---|---|
| groups `authentication_success` | `authentication` | `outcome: success` |
| groups `authentication_failed`, `authentication_failures`, `invalid_login` | `authentication` | `outcome: failure` |
| groups `virus`, `malware`, `rootcheck`, `virustotal`, `yara` | `malware` | |
| groups `attack`, `ids`, `web`, `web_scan`, `recon`, `sysmon_event3` | `network` | |
| anything else (file integrity, Windows changes…) | `system` | |
| agent disconnected or stopped (504, 506), Defender protection or Windows Firewall disabled (62152, 62157, 62159, 67005, 92008–92015) | | `sensor_state: disabled` |
| logs cleared (groups `logs_cleared`, `log_clearing`, `log_clearing_auditlog`) | | `sensor_state: tampered` |
| Administrators group changed (60154), member added to an admin group (4728, 4732, 4756 on a well-known admin SID) | | `change: role_assigned` |
| account created (group `adduser`, event 4720) | | `change: account_created` |
| a service installed (7045, 4697) whose executable or service name is a known remote-access tool | | `change: remote_access_installed`, plus `remote_access_tool` (the tool's name) |
| a process started (Sysmon 1, Windows 4688) that is a known data-transfer tool, by its executable name or Sysmon's original file name | | `transfer_tool: true`, plus `transfer_tool_name`; tactic *exfiltration* |

- **Target:** the agent's address when it has a fixed one, otherwise its name. Using the address lets the same machine meet what firewalls and IDS report (`asset`, ADR 0019). For "agent disconnected", the manager names the agent in its message; seetact reads the agent from there.
- **Actor:** the remote address the alert names (`data.srcip`, or Windows `ipAddress`), when it is a real address. Local sign-ins have no actor.
- **ATT&CK tactic** (`attack_tactic`):
  - From `rule.mitre` when Wazuh gives one. When it lists several tactics, the earliest in ATT&CK order is kept, so a tag never makes an event look later in an attack than it is.
  - Otherwise from seetact's table of Windows event ids (log cleared, service or scheduled task created, account created, member added to a security group, Defender disabled).
  - **Sign-in alerts never carry a tactic.** Wazuh tags failed Windows logons T1531 (impact), and a failed logon must not read as a late tactic.

## Personal data

- **Usernames never go to attributes.**
  - A failed attempt's name is an attempted name, stored only as a pseudonym (`attributes.username_pseudonym`).
  - The account of a successful sign-in, of an account creation or of an admin-group change is an account a response may act on. It goes to the vault, and only a token is stored (`attributes.account_ref`, ADR 0034).
- **Raw log lines (`full_log`) are not kept.** The raw store is **off by default** for this source, because alerts carry full log lines. Rule descriptions are IP-redacted and capped at 200 characters.
- Addresses appear only in `actor` and `target`, which retention handles.
- **Windows SIDs** of the account an event is about (`targetUserSid`, the new account's `targetSid`, a group member's `memberSid`) are stored only as a pseudonym (`attributes.account_sid_pseudonym`). The SID is the same in every event, while the name is not: a group change names the member by its distinguished name. The pseudonym lets the rules tie these events to one account (`attributes.user`). System SIDs (the null SID, SYSTEM, LOCAL and NETWORK SERVICE) are skipped.

## 1. Connect

**From the web UI (admins):** Sources, then *Connect a tool*. Pick Wazuh (under *Endpoint protection*), give the source a name and, optionally, the manager's address as the only allowed sender. The next page shows the steps below with the address and token already in them, and a live check that turns from *Waiting…* to *Received*.

From the command line:

```bash
seetact source connect wazuh --plugin wazuh --allowed-ip 192.0.2.5 --wait 300
```

## 2. Wazuh side (what the steps contain)

1. **Save the script** as `/var/ossec/integrations/custom-teufelsberg`. It is shown in full on the setup page. It uses only Python's standard library and runs with the Python bundled with Wazuh.
2. **Make it executable by Wazuh:**

   ```bash
   chmod 750 /var/ossec/integrations/custom-teufelsberg
   chown root:wazuh /var/ossec/integrations/custom-teufelsberg
   ```

3. **Add three `<integration>` blocks** to `/var/ossec/etc/ossec.conf`. Each has the URL as `hook_url`, the source token as `api_key` and `<alert_format>json</alert_format>`:
   - alerts of **level 7 and above**;
   - **sign-ins**, successful and failed, at any level (`<group>authentication_success,authentication_failed,authentication_failures,</group>`). The sign-in rules need both outcomes;
   - **protections disabled, agents gone, services installed and transfer tools started**, at any level (`<rule_id>…</rule_id>`: the sensor rules in the table above, 61138, a new Windows service, and 100730–100732 from seetact's rules below, all below level 7).
4. **Recommended: add seetact's Wazuh rules** as `/var/ossec/etc/rules/teufelsberg_rules.xml` (shown in full on the setup page). Wazuh's base ruleset has rules for neither of these:
   - *Inhibit system recovery* (ATT&CK T1490), the step ransomware takes just before encrypting. At level 12, the rules flag:
     - shadow copies deleted or shrunk (`vssadmin`, `wmic shadowcopy delete`, WMI or CIM from PowerShell);
     - backups deleted with `wbadmin`;
     - recovery disabled with `bcdedit`.
   - *A data-transfer tool started* (ATT&CK T1567.002, T1048), at level 5: the tools of seetact's catalogue (see *Data-transfer tools* below), by executable name, or by Sysmon's original file name when the file was renamed.
   - *PowerShell started with an encoded command* (ATT&CK T1059.001), at level 10: `-enc`, `-EncodedCommand` and their abbreviations, followed by a payload of 40 characters or more. Some management tools do this too, which is why seetact raises it only after an exploit attempt or a sign-in from outside on the same machine. Any other Wazuh rule tagged with the execution tactic counts as well.

   They read new processes, so they need Sysmon (event 1) or Windows process-creation auditing (event 4688). The recovery and PowerShell rules also need the command line included. Their ids, 100710–100741, are in Wazuh's range for local rules: change them if yours already use them, in the `<rule_id>` block too. A command line that merely mentions the recovery commands (a text file named after them, for instance) also matches.
5. **Restart the manager:** `systemctl restart wazuh-manager`.

`wazuh-integratord` runs the script once per alert. The script sends the alert unchanged, as JSON, with the token as a bearer token. It accepts only a 202 answer and never prints the token: refusals appear in `/var/ossec/logs/integrations.log` with the HTTP status only. For a private CA, add `<options>{"ca_file": "/path/to/ca.pem"}</options>` to each block.

## Volume, duplicates and freshness

- Every Windows or Linux sign-in is an alert, so a manager with a few dozen hosts sends a steady flow. Floods are aggregated by the ingest pipeline, never dropped silently.
- An alert that matches two blocks (a failed sign-in of level 7, for example) is sent twice. The second copy is merged by deduplication (`dedup_window_s`, default 300 s).
- The source turns **stale** after 24 hours without any alert: with sign-ins forwarded, a silent manager means the integration has stopped, not that nothing happened.

## Rules it feeds

With this source, the shipped correlation rules that wait for an endpoint source or for sign-in outcomes can fire:
- `corr.burst_then_success` (RDP or SSH brute force that worked);
- `corr.sensor_disabled_then_activity` (protection disabled or logs cleared, then activity on the same machine);
- `corr.detection_then_c2` (a detection, and a connection to a known C2 from the same machine).
- `corr.admin_granted_then_signin` (an account added to an administrators group, then used to sign in);
- `corr.new_account_then_remote_signin` (a new account used to sign in from outside within a day).
- `corr.remote_access_after_outside_signin` (a sign-in from outside, then a remote-access tool installed on the same machine).
- `corr.transfer_tool_after_intrusion` (an intrusion signal, then a data-transfer tool started anywhere on the site; it needs seetact's Wazuh rules).
- `corr.exploit_then_execution` (an exploit attempt reported by an IDS or firewall, then an execution detection on the same machine).
- `corr.outside_signin_then_execution` (a sign-in from outside, then an execution detection on the same machine).

Alerts from seetact's Wazuh rules carry the tactic *impact*: while the site is at level 4, an impact tactic takes it to level 5 (ADR 0022).

Settings → Rules shows which ones are active.

## Remote-access tools

A new Windows service is checked against a catalogue of remote-access tools (RMM, remote desktop, tunnels) derived from [LOLRMM](https://github.com/magicsword-io/LOLRMM) (Apache-2.0; see `THIRD-PARTY-NOTICES.md`). The check uses the service's executable name, or its service name. Generic or very short names (`agent.exe`, `setup.exe`, Windows' own programs, admin tools such as PsExec or PuTTY) are left out, so a tool that only uses such names is not recognised. Installing one of these tools is not a finding by itself, because IT uses them every day. It becomes one in `corr.remote_access_after_outside_signin`. The catalogue is refreshed with `scripts/lolrmm.py`.

## Data-transfer tools

A started process is checked against a short catalogue of tools seen in data theft, written for seetact (`teufelsberg/plugins/data/transfer_tools.json`): Rclone, MEGAsync, MEGAcmd, megatools, WinSCP, restic and Windows `ftp`. Each entry names the MITRE ATT&CK technique and the source that reports the tool's use; MITRE ATT&CK is attributed in `THIRD-PARTY-NOTICES.md`. Starting one of these tools is not a finding by itself: backups and file transfers use them every day. It becomes one in `corr.transfer_tool_after_intrusion`. Windows only for now; a tool renamed on disk is recognised only through Sysmon, which reports the original file name.

## Known limits

- **Agents with a dynamic address** (`ip: any`) are named, not addressed, so they do not meet firewall events about the same machine yet. Joining names and addresses through the inventory is planned.
- **Agent disconnected:** the agent is read from the manager's message (`'<name>-<address>'`). A message in another shape keeps the whole text as the target.
- **Tactic coverage:** about 22% of Wazuh's Windows rules carry a MITRE tag (ruleset 4.14.9). The table of Windows event ids covers the ones that matter most for correlation; the rest carry no tactic.
