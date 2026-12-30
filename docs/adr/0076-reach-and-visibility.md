# ADR 0076 — The level says how far someone got; what seetact sees is a measure of its own

- Status: Accepted
- Date: 2026-12-24, amended 2026-12-26 (how the new count works) and 2026-12-30 (requests from outside; the count decides), below
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0022](0022-alert-level-scoring-model.md) (how Evidence is counted, what corroborates), [ADR 0041](0041-live-display.md) (what the live display leads with)
- Relates to: [ADR 0005](0005-alert-level-engine.md), [ADR 0019](0019-correlation-engine.md), [ADR 0037](0037-episodes.md), [ADR 0050](0050-source-liveness.md), [ADR 0070](0070-network-context.md)

## Context
Every address on the internet is scanned all day. A site that connects a second and a third security tool sees more of that traffic, and several tools report the same attempt, each in its own words. ADR 0022 gives each class of source its own share of the Evidence score, so what is seen and what happens move together.

A person who connects a tool should learn something new about the site, and see that they now watch more of it. The level should move only when what happens on the site has changed.

## Decision
1. **Reach.** Code places every event an attacker may have caused on a scale of four, from fields the event already has:

   | Reach | Meaning | Examples |
   |---|---|---|
   | `knock` | someone tries from outside, with no sign of an effect | a scan, a generic exploit, a failed sign-in |
   | `aimed` | the attempt has to do with this site | an exploit for a vulnerability that server is known to have, an exposed decoy touched |
   | `inside` | a sign inside the network, or a sign-in that should not have worked | a device that contacts a command server, malware on a machine, a decoy touched from inside |
   | `advancing` | someone moves or does damage | lateral movement, backups deleted after a sign of intrusion, encryption |

   An event is a `knock` only when code can say so: an outside actor, and nothing that places it higher. An event code cannot place has no reach and is counted as in ADR 0022: a doubt never makes anything look calmer. An episode has the highest reach of its events.
2. **Knocks do not add up.** Any number of knocks, from any number of tools, leaves the level at 1. An unusual amount is shown, not scored. Inside the network accumulation still counts: many weak signs on one machine are a serious sign.
3. **One fact is counted once.** Reports of the same actor against the same machine at the same time are one fact, with the list of tools that saw it. It weighs as its most severe report, not as their sum. The independent corroboration level 4 asks for (ADR 0022) takes two different facts, for example an exploit seen by the IDS and a new process seen on the machine.
4. **Direct triggers stay as they are**, with their minimum levels. So do the five levels, decay, the way down, dismissals, scoped exceptions, the separation of Risk and Evidence, and replay.
5. **Visibility** is shown beside the level: which stages of an attack the connected tools can report, and which none can. Connecting a tool raises it. It never changes the level. It is not the confidence, which says whether the connected tools are being heard: a level 1 with little visibility reads as "nothing seen, and little is watched".
6. **The live display answers three questions, in this order:** has anyone got in, is there something to look at, how much knocking is there. Knocks are counted by address, not by event, in the display's neutral colour. The share blocked leaves the headline figures, because it depends on which tools are connected; it stays with each source. *Not blocked* is said only of a source that can block; of the others the display says *seen, not stopped here*. Charts mark when a source starts or stops reporting.
7. **No settling-in period for a new source, and nothing learned.** Its first event counts like any other. The model stays deterministic and explainable (ADR 0005).

## Guarantees
Each is a test before the new count decides the level:
- one more tool that sees the same traffic does not change the level;
- one more tool never lowers it;
- a thousand knocks leave the level at 1;
- one sign inside the network raises the level, even in the first minute of a new source;
- every attack scenario of the bench reaches at least the level it reaches with ADR 0022.

## Delivery
Reach is shown first, on events and episodes, and changes nothing else. The display follows. The new count then runs beside the present one, which keeps deciding; a page shows where the two differ. It takes over in a change of its own, once the comparison has been read. It took over on 2026-12-30 (see the amendment).

## Amendment, 2026-12-26: how the new count works
Points 2 and 3, made exact so that the guarantees can hold together. Everything else of ADR 0022 stays.

1. **Knocks.** A knock weighs nothing. Neither does a pattern that knocks alone can complete, as long as every event behind it is a knock: a burst of failed sign-ins, failures from many addresses, one address on many machines, several techniques tried on one machine, an address that both the CDN and the firewall saw. When another pattern shows that someone got in, for example a sign-in that succeeds after a burst of failures, the knocks behind it weigh again.
2. **The tools that watch traffic speak with one voice.** An IDS, a firewall, an edge detector and a CDN look at the same packets. On one machine, and for one stage (an attempt that has to do with the site, a sign inside, someone who moves on), the strongest account of each actor stands for all of them, under one cap: the highest of the tools that reported. A tool that sees a machine or an account from inside, a decoy or a backup reports another fact, and counts on its own as in ADR 0022.
3. **Two different facts.** The corroboration level 4 asks for takes two such parts on one machine. Two tools on the same traffic are one part. One tool that reports an attempt and then a sign inside is two. It cannot depend on how many tools share the work: either adding a tool would raise the level, or adding one could lower it.
4. **Any machine can set the level,** not only the one with the most points: a loud report elsewhere does not hide two facts on one machine.
5. **One machine, one name** (ADR 0053): the names a person gave a machine are read as one.

In the bench, a brute force cut by a ban and one that moves from address to address never get in. The new count keeps them at level 1, where ADR 0022 gives 2 or 3. Every other scenario reaches at least its present level, and a test holds both.

Known limit: a pattern that counts failures counts reports, so two tools that report the same failures complete it sooner. It matters only when a sign-in then succeeds.

The comparison runs in the service. Every fifteen minutes an engine with the new count reads the recorded inputs, the first time from the oldest kept. It writes only the periods in which the two levels differ, with counts and names of tools, never an address. *History*, *Compare the new level count* and `GET /api/v1/level/comparison` show them.

## Amendment, 2026-12-30: a request from outside is an attempt, whatever its rule is called
Intrusion detection rules are named after what an exploit is for. A Mirai scan has the class *A Network Trojan was detected*, and a rule for a flaw in a home router names the tactic *lateral movement*. Sent from the internet to a machine that is not vulnerable, both are scans, yet the count could not place them and read them as a possible sign inside.

The sensor knows who opened the connection. An alert on a **request**, sent by an outside address on a connection **that address opened**, is an attempt when its class is *trojan* or its tactic is execution, persistence, privilege escalation, defense evasion, lateral movement or impact.

What still counts as before:
- an answer from the site's own machine, and a connection opened from inside;
- a rule whose class says that something succeeded;
- command and control, collection and exfiltration, by class or tactic: such a request may reach something that is already in;
- an alert that does not say its direction: in doubt it is never a knock.

An exploit for a vulnerability the machine is known to have stays `aimed`. An exploit that works and shows no other sign stays an attempt, as accepted below.

The same reading holds for the trigger that takes level 4 to 5 on a late tactic: the name of a scan does not fire it.

## Amendment, 2026-12-30: the count decides the level
The comparison on the reference installation showed what this ADR was written for. After an IDS joined the firewall, one pattern made of three scans, from three addresses, took the level from 2 to 3. It stayed there: the steady noise from the internet kept the score just above the point from which the level may come down. The new count gave a lower level, and what still held it was the class and tactic names of requests from outside, which the amendment above settles.

- The count is part of the engine configuration: `count: reach`, the default, or `count: sources`, the count of ADR 0022. It is part of `config_version`, so every level change says which count gave it, and a replay never compares one with the other.
- At the change, the evidence in force is placed again from the recorded inputs. An event no longer kept counts as a sign. The level goes on from where it was: up at once, down one level at a time with its usual waits. The change is an audit entry, `level.count_changed`.
- *History* says what weighs and how many attempts from outside were not scored.
- The comparison beside the level, its page and its endpoint have done their work and are removed. A what-if replay compares the two counts on the recorded inputs.

## Consequences
- Connecting a tool reads as what it is: more of the site is watched.
- An attack that worked and was seen only at the perimeter stays a `knock` or `aimed` until something else shows its effect. Three things answer this: the check against the site's known vulnerabilities, the later signs tied to the same address or machine, and the visibility, which says when no connected tool could report such an effect.
- Two sites with the same level can have very different visibility, so both are shown wherever the level is.
- Reach depends on inventory and networks being declared: a machine seetact does not know cannot make an attempt `aimed`.
