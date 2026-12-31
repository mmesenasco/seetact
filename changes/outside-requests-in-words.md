### Changed
- A request from outside that a rule calls a trojan reads *Trojan-like request*, not *A network trojan was detected*: the sender looks like one, no machine of the site has it. An alert about a machine of the site keeps the rule's words. Episodes, neighbours and campaigns return `request_types` in the API.
- *Does it concern you* compares the product an IDS rule names with the inventory, not only a CVE, and shows the rule as written.
