# Response: carrying out approved actions

On a case, an AI model may propose actions from seetact's list ([cases](cases.md), [AI](ai.md#proposed-actions-the-role-response-v04)). A person approves or rejects each one. A **responder** carries out the approved ones on another system, such as banning an address. It is an *actuator* in [ADR 0072](adr/0072-response-actions-and-actuators.md).

Without a responder, an approval is recorded and nothing runs: you carry the action out yourself.

## What a responder does
- It is **off until you enable it**, and acts only on its own site, only for the actions its plugin lists.
- **Each action lasts a limited time.** The plugin sets a default and a maximum (for a CrowdSec ban: 4 hours, at most 24), and the person who approves chooses within them. seetact keeps its own timer and undoes the action when the time ends, even when the other system would expire it too. *Undo now* on the case undoes it at once.
- **The target is checked again** just before the action runs, as when it was proposed (ADR 0072, point 3). An address that has since become one of the site's own, a protected range or a CDN's address is never acted on: the execution fails with the reason.
- **An action runs once.** The proposal's id is the key the responder receives: after a restart, an execution cut short is run again with the same key, and an undo cut short is due again.
- **A failure is a failure.** When the other system refuses or cannot be reached, the case says *failed: it did not happen*, with the reason. An undo that fails is tried again every 5 minutes, five times. After that the case says to undo it by hand on the system.
- **What it records.** Every step goes into the audit and the hash chain: `action.executing`, `.succeeded`, `.failed`, `.held`, `.expired`, `.reverted` and `.undo_failed`. Each carries the case, the proposal, the responder, the model and the validator behind it. The target is a vault token; the reference the system answered (a decision id) is kept for the undo.
- **Nothing a responder does changes the level** or the confidence.

## The kill switch
**Settings → Response → Stop all actions**, `PUT /api/v1/actions/switch` with `{"on": false}` (an admin of all sites), or `seetact actions stop`. The switch is audited; turning it back on is also a signal about seetact itself (`seetact.actions.resumed`). Enabling a responder that is not in dry run, or turning its dry run off, is one too (`seetact.responder.armed`).

While it is off:
- nothing new runs. An approval is recorded and waits as *held*;
- when the switch is on again, a held action runs only if its proposal is still valid (24 hours from when it was proposed). Past that it expires, so an old action never starts without someone reading it again;
- what is in place stays until its time ends, or until a person undoes it: undos always run.

`seetact actions status` shows the switch and how many actions are in place, waiting or held. `seetact actions resume` turns it on again.

## Limits
- **Caps per hour.** At most 20 actions started per site, and 10 of one action per site (`response.max_per_site_hour`, `response.max_per_action_hour`). An action over a cap waits as *held* with the reason, and runs when the hour has room, while its proposal is valid.
- **Dry run.** A responder in dry run records what would run and calls nothing; the case says so. Use it to watch what approvals would do before acting for real.

## Autonomy (experimental)
By default every action waits for a person. An admin of a site can let seetact act on its own when nobody answers, inside an **envelope** set in advance ([ADR 0048](adr/0048-bounded-ai-autonomy.md); **Settings → Response → Autonomy**, or `PUT /api/v1/sites/{site}/autonomy/{action}`). The person who sets it owns what runs inside it.

**Which actions.** Only the actions ADR 0072 marks *allowed*: low risk, reversible and time-bound, and carried out by an enabled responder of the site. Today that means blocking an outside address with CrowdSec. `block_network` and `revoke_sessions` are *not yet*; `disable_account`, `quarantine_host` and `egress_stop` never run on their own.

**The envelope, per site and per action:**
- **When nobody decides:** wait for a person (default), act after a delay (5 minutes to 4 hours, 15 by default), or act at once.
- **From level** 4 or 5.
- **For how long:** at most the responder's default (4 hours for a CrowdSec ban). An action nobody chose stays shorter than one a person may choose.
- **At most an hour** (1 to 20, 5 by default) and **at most targets a day** (1 to 100, 20 by default), the blast radius.
- **Observation only:** seetact records what it would have done next to what people decided, and acts on nothing.

**The keys, checked by code.** seetact acts on its own only when all of these hold; otherwise the proposal waits for a person, and the case says which key was missing:
1. the envelope is on and an enabled responder carries the action out;
2. the site's level, from the engine, is at least the envelope's;
3. a correlation is behind the episode;
4. the second opinion agrees;
5. the limits have room and the kill switch is on.

The target checks run as for any proposal, and again before the action. A model's words change none of this.

**After a delay.** The proposal is notified at once, with a link to the case. A person who approves or rejects before the delay ends decides. At the end of the delay every key is checked again: if the level fell or the switch is off, it waits for a person.

**After every action** every channel of the site is notified, with a link to the case and its *Undo now*. The evidence keeps the whole trail: the proposal, the second opinion, the envelope rule and who set it (`autonomy.*`), then the execution, the timer and the undo (`action.*`). An envelope widened is also a signal about seetact itself (`seetact.autonomy.widened`); one made narrower stays in the audit.

## Adding a responder
**Settings → Response → Add a responder** (Response is in the menu under Settings). Choose the plugin when there is more than one, name it and choose its site; options with a default are under *Advanced options*. It is created off, and in dry run unless you untick it. Then:
1. Set its credential: type the value itself (for CrowdSec, the machine's password), not a file name. It is stored encrypted, never shown again, and separate from any read credential of the same product (ADR 0006, 0020).
2. Run *Check*: it reaches the system and signs in, writing nothing. The result shows on the responder. When it fails, it says why:

   | Reason | What to check |
   |---|---|
   | the name was not found | seetact runs in a container: a service name works only on a network seetact shares with the system. Try the system's IP address. |
   | nothing listens on that port | the port, and that the system is running |
   | the secure connection failed | `http` or `https` in the address, and the certificate |
   | no route | the network between seetact and the system |
   | the credential was refused | the machine name and its password |

   The log has the same reason as a code (`dns_failed`, `connection_refused`, `tls_failed`, `no_route`, `unauthorized`), never the address.
3. *Turn on*. It still only records what it would do until you choose *Leave dry run: act for real*.

Each responder shows its state (on or off), its mode (dry run or for real), its settings and how long each action lasts. *Change settings* changes its address and other options in place; the change is audited. *Delete* asks for confirmation next to the responder. Removing the credential turns the responder off. A responder with actions still in place or waiting cannot be deleted: undo them first.

While a responder can act for real (on, not in dry run, with its credential), the line at the bottom of every page no longer says *Observe-only*: it says that seetact changes your tools only through actions a person approved or allowed in advance. The response guides, `/api/v1/status`, the `teufelsberg_info` metric and the notifications of that site say the same.

The same through the API, as an admin of the responder's site:
- `POST /api/v1/actuators`;
- `PUT /api/v1/actuators/{name}/credentials/{option}` with `{"value": ...}`;
- `PATCH /api/v1/actuators/{name}` with `revision` and `enabled` or `dry_run`;
- `POST /api/v1/actuators/{name}/check`;
- `DELETE /api/v1/actuators/{name}?revision=N`.

From the terminal:
- `seetact actuator list`;
- `seetact actuator check NAME`;
- `seetact actuator credential set NAME OPTION`, with the value on standard input;
- `seetact actuator credential clear NAME OPTION`.

A running server picks the change up within seconds.

In the configuration file, responders go under `response.actuators`, with the credential as a file option (see `config.example.yaml`). They are shown read-only on the page.

Each responder plugin has its own guide. The first is CrowdSec, which bans an address or its /24 ([integrations/crowdsec.md, Letting seetact ban](integrations/crowdsec.md#letting-seetact-ban)).
