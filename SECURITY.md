# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's
**Security** tab and choose **Report a vulnerability** (GitHub private
vulnerability reporting). Only the maintainer sees these reports. No e-mail
contact is published.

When reporting, include:

- the affected version or commit;
- your setup (topology shape, not real addresses);
- reproduction steps;
- impact.

**Never include** real VPN configuration files, keys, service credentials,
backups, learning records or household address/MAC inventories. Use synthetic
values.

Please do not open public issues for vulnerabilities until a fix or mitigation
is available.

## Scope

In scope:

- the management web application;
- the broker RPC and its peer-UID allowlists;
- VPN import validation;
- firewall and policy-routing generation, including fail-closed behaviour and leaks;
- DNS classification;
- TV delivery;
- backups;
- the installer and its rollback.

Out of scope:

- vulnerabilities in Debian packages (report them to Debian or upstream);
- your VPN provider;
- TV firmware;
- the inability of a VPN to unlock any particular service.

## Supported versions

Sluice is experimental. Only the latest commit on the default branch receives
fixes. See [docs/security.md](docs/security.md) for the security model and
known limitations.
