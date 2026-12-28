### Changed
- IDS alerts from rules that match on the sender's address alone (Spamhaus DROP, DShield, CINS, compromised hosts, Tor) have their own type, `suricata.reputation`, with severity 10 and an explanation of their own. They no longer change the level, feed correlation or count as attacks on the live display. An exception or a filter on their former type, usually `suricata.misc_attack`, no longer covers them.
- An IDS event's page keeps the rule's technical fields in *Rule details*, and names every field in words.
