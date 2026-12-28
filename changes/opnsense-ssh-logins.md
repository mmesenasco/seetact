### Fixed
- OPNsense: failed SSH logins are read again on versions where the program is `sshd-session` and the message comes from PAM. Before, only the lockout that followed them was seen.

### Changed
- OPNsense: a lockout says after how many failed sign-ins the address was blocked, what the block covers, and what to check when the address is inside the network.
