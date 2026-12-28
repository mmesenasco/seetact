# ADR 0048 — Bounded AI autonomy, experimental and off by default

- Status: Accepted (2026-12-02), amended 2026-12-05 (observation optional; when an action runs without an answer); amended by [ADR 0072](0072-response-actions-and-actuators.md) (autonomy ships with the first actuator)
- Date: 2026-12-02
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Amends: [ADR 0007](0007-actions-and-approval.md) ("AI proposals always require human approval")
- Relates to: [ADR 0009](0009-ai-integration.md), [ADR 0022](0022-alert-level-scoring-model.md), [ADR 0025](0025-cyber-resilience-act-posture.md), [ADR 0047](0047-ai-triage.md)

## Context
ADR 0007 makes every AI proposal wait for a person. Most of our customers have no round-the-clock SOC: an alert at night or on a weekend can wait hours for an approval, which is the time an intrusion needs to spread. Some situations need an answer in minutes.

The risk of autonomy is less that the model is wrong than that it is **steered**. What the model reads comes from attackers, who can write it to obtain a harmful action: blocking the administrator's address, isolating a production server, disabling an account. The limits therefore cannot live in the prompt; they must be deterministic code around the model.

## Decision
1. **Experimental, off by default**, per site and per action, behind a flag the UI labels *experimental*.
2. **A person sets the envelope in advance.** For each site: which actions, from which level, on which targets, for how long. The model chooses only inside it, and deterministic checks enforce it:
   - only actions declared **low risk, reversible and time-bound** (ADR 0007), such as blocking an external address for a few hours;
   - **never** a target in the protected allowlist, in the site's OT networks or on its own infrastructure;
   - a cap on autonomous actions per hour and on the blast radius, so an attacker cannot make seetact block everything;
   - a global kill switch, and the undo at the end of each action's time-to-live.
3. **Two keys.** An autonomous action needs a level of 4 or more computed by the deterministic engine, a correlation that caused it, the triage's proposal and the **agreement of an independent validator model** (ADR 0009). The model alone never acts.
4. **When an action runs without an answer** *(amended 2026-12-05)*. The proposal is always notified with *Approve* and *Reject*. Inside the envelope, for each action, a person chooses what happens when nobody answers:
   - **off** (the default): nothing runs until a person approves;
   - **after a delay** the person sets: if nobody answers in time, the action runs. During the day a person decides; at night no time is lost;
   - **at once**: the action runs as soon as both keys agree, and the notification tells what was done, with its undo.

   Every mode keeps every other condition of points 2 and 3: the envelope, the two keys, the caps, the kill switch.
5. **After every action**, an immediate notification ("seetact blocked X for 4 hours") with an undo button, and the full trail in the evidence chain: proposal, validator, envelope rule, timer, execution, undo.
6. **Observation before going live is optional** *(amended 2026-12-05)*. A site can run its envelope in observation first: seetact records what it would have done and compares it with what people did. It is not required. `seetact ai eval` measures the triage on the shipped scenarios in the meantime.
7. **The human is still the incident manager:** the person who sets the envelope owns the incident and every action taken inside it.

## Regulatory reading
- **AI Act:** the project assesses autonomous actions on IT for cybersecurity purposes as outside the AI Act's high-risk class for critical infrastructure. Actions touching OT are excluded here, which keeps that boundary clear. The CRA posture is [ADR 0025](0025-cyber-resilience-act-posture.md).
- *Settled 2026-12-05:* the observation period is optional (point 6). The time before an unanswered action runs is the site's choice for each action: off by default, a delay, or at once (point 4).

## Consequences
- ADR 0007's rule becomes: AI proposals need human approval unless the site enabled autonomy for that action and every condition above holds.
- The product vision's "AI proposes, people approve" gains: "or a person approved the envelope in advance".
- Nothing here ships before an actuator exists; v0.2 only records what the triage would propose (ADR 0047).

## Amendment (2026-12-14): with the first actuator
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

Autonomy ships in the release of the first actuator (CrowdSec), not after it, still experimental and off by default ([ADR 0072](0072-response-actions-and-actuators.md) point 6). Only the actions ADR 0072 marks *allowed* (low risk, reversible, time-bound) can run inside an envelope. Every condition above is unchanged.
