### Fixed
- Failed sign-ins on OPNsense, SonicWall, Sophos Firewall and WatchGuard now say that they failed, so the sign-in patterns cover them: many failures from one address, failures from many addresses against one service, failures followed by a success.
- Configuration changes on those firewalls feed the patterns about a firewall changed from outside. On OPNsense they also say which address the change came from.
