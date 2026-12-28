# ADR 0077 — Campaigns: episodes tied by declared reasons

- Status: Accepted, amended 2026-12-28 (campaigns as facts for the AI roles and the case report)
- Date: 2026-12-26
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers
- Relates to: [ADR 0007](0007-actions-and-approval.md), [ADR 0019](0019-correlation-engine.md), [ADR 0037](0037-episodes.md), [ADR 0053](0053-declared-devices.md), [ADR 0070](0070-network-context.md), [ADR 0071](0071-cases-and-ai-role-orchestration.md), [ADR 0076](0076-reach-and-visibility.md)

## Context
An episode is one visit (ADR 0037). An attacker makes several: the same address comes back during the day, or several addresses of one operator take turns. Each visit is a row, and a person has to notice that they belong together.

Joining too much is worse than joining too little: a real attack hidden inside background noise is one nobody reads. On the open internet almost any two visitors have something in common, so what they share matters less than how rare it is.

## Decision
1. **A campaign is a set of episodes tied by reasons a person can read.** Written rules decide, with no learning and no score. The AI does not create or change campaigns. A case stays a person's decision and may hold a campaign.
2. **One strong reason is enough:**
   - the same address, back within seven days;
   - within a day: the same decoy credential, the same CVE on the same machine, or the same account from another address.
3. **Two medium reasons within a day are enough:**
   - the same network (/24 or /48), or the same organisation;
   - at least two techniques in common (scenarios or signatures; looking around does not count);
   - the same machine (ADR 0053);
   - they began within five seconds, as one tool saw it.
4. **Only what is rare ties.** A trait that five other networks showed before the last day is background, for every reason except the address and the /24. It is measured on what came before, so a campaign that starts today does not make its own marks common; past fifty networks a trait is background even when it is new. A site with less than two days of memory counts every network it has seen: there, nothing is known to be rare.
5. **No chains.** An episode is compared with the one that began the campaign, not with the last that joined. An address already in the campaign needs no other proof.
6. **Research scanners** (ADR 0070) are tied by their address alone. The site's own addresses, its proxies and its own devices make no campaign.
7. **In doubt, apart, and said.** The same /24 or two techniques in common within a day, or two medium reasons within seven days, make a *suspected* relation, said on both episodes with its reasons, at most three for each. An organisation, a machine or a moment never say it alone: many strangers rent from one provider, and everybody reaches the one public server of a small site. A suspected relation joins nothing and changes no number.
8. **A person has the last word.** They join two episodes or two campaigns, say that two are not related, or take an episode out. The rules never undo it, and never undo a link they made themselves. These actions need `operate` and are audited; what the rules do is a reading of the events, and is not.
9. **Saved, as references.** A campaign has an address of its own that does not depend on its members, so a link to it holds as it grows. It keeps the ids of episodes and the reasons, nothing else, and goes with its events. When its first episode expires, the next becomes the one others are compared with. Two campaigns joined by a person keep the older address; the other leads to it.
10. **The alert level does not read campaigns.** A campaign reaches as far as the furthest of its episodes (ADR 0076). How many there are adds nothing.

Every minute seetact reads the addresses that sent something new and asks the rules about their episodes. The last seven days are held in memory and read again at start.

## Amendment (2026-12-28): campaigns as facts for the AI roles and the case report
- Decision-makers: Massimiliano Mesenasco (maintainer, product owner)
- Technical drafting: AI-assisted, reviewed and approved by the decision-makers

The triage, the investigation and the report read one episode, or the episodes of a case, and missed that the same address had come back for days.

1. The input of the triage and of the investigation, and the facts of a case report, say which campaign an episode belongs to: how many episodes, addresses and machines, over which time, what the tools did, and the kinds of reasons that tie them. Never a value of a reason: an address, a network or an account goes to a model as an alias or not at all (ADR 0047).
2. A suspected relation is a count only, with the instruction not to read the episodes as one story.
3. The models are told that a campaign shows that someone comes back, not that they got in. Point 1 of the decision stands: a model makes, changes and names no campaign.
4. A campaign may hold more episodes than the case. The report says how many are outside.

## Consequences
- The bench of ADR 0037 scores campaigns too: two stories joined is an error the tests refuse, stories left apart may only become fewer, and those left apart must at least be suspected.
- An operator who changes network, tools and target between visits is not recognised. A person who sees it can join the episodes.
- One provider's customers are not one actor, so an operator who rents many machines from a large provider is tied only by what those machines do.
- Attackers can read these rules. They can avoid being tied, which leaves the rows of today; to be tied to somebody else they need that party's address, or two rare traits of it on the same day. A person can take an episode out.
