# Sluice contributor instructions

This repository is a public-development snapshot, not an instruction to access
any live appliance. Never infer permission to connect to a server.
Preserve existing networking when developing installers: no global firewall
flush, no main default-route replacement, and an independent timed rollback for
network changes. Use disposable Linux environments for privileged tests.
Never commit credentials, VPN files, firmware, captured client metadata or real
household addresses; use synthetic values.
All internal identifiers (package, units, users, paths, nft tables) are `sluice`.
Host-specific values belong in topology.json, never in code.
Read docs/release-readiness.md before claiming the project is ready for release.
