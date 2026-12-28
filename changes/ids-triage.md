### Changed
- The AI triage of an intrusion detection alert reads the matched rule's name, class and id, whether the rule looks at the sender's address only, the port reached and whether it is public, and whether the target is the reverse proxy of your sites. Addresses, host names, accounts and links are taken out of the rule's name.
- An alert from a tool that only watches goes to the model as *seen*, not as *not blocked*, and the model no longer asks for packet contents seetact does not keep.
