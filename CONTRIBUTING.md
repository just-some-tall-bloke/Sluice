# Contributing

> Sluice is licensed under [PolyForm Noncommercial 1.0.0](LICENSE.md)
> (source-available, not open source).
>
> **Outside code contributions are not accepted at present.** Bug reports,
> reproducible test cases, documentation corrections and design discussion in
> issues are welcome. Pull requests containing code will be closed unread, because
> there are no inbound contribution terms yet (see
> [licensing notes](docs/licensing-proposal.md#contributions)). This may change
> later. Report security problems privately ([SECURITY.md](SECURITY.md)), never
> in a public issue.

## Ground rules

- **Never commit** VPN files, keys, certificates, service credentials, backups,
  learning records, real IP/MAC inventories, firmware, ROMs or screenshots of
  real data. Use synthetic values: RFC 5737/RFC 1918 example addresses,
  `02:00:00:…` MACs, `.invalid` domains.
- Never weaken these properties to make a test pass:
  - fail-closed routing;
  - per-UID broker allowlists;
  - unprivileged web, DNS and TV services;
  - source/MAC scoping;
  - LAN/management separation.
- No global firewall flushes, no changes to the main default route, no shell
  interpolation of user input.
- Keep assets local. No CDNs, remote fonts or tracking.
- State the evidence for any behavioural claim, distinguishing:
  - unit tests;
  - namespace (kernel) tests;
  - provider observations;
  - physical-device tests.

## Development

On Debian 13:

```sh
sudo apt install python3 python3-flask python3-cryptography python3-dnspython gunicorn nodejs
python3 -W error::ResourceWarning -m unittest discover -s tests -v
node tests/tv_installer.test.cjs
python3 tools/scan_release.py
bash -n scripts/sluice-install && shellcheck -S warning scripts/sluice-install
```

Unit tests use an illustrative topology (`SLUICE_EXAMPLE_TOPOLOGY=1`, set by
each test module). Production services refuse to start without
`/etc/sluice/topology.json`.

Privileged kernel tests (`tests/kernel_*.py`) create and delete their own
network namespaces and assert the host's main routes are unchanged. Run them
only as root on a **disposable** VM or CI runner, never on your workstation or
router:

```sh
sudo env PYTHONPATH="$PWD" SLUICE_EXAMPLE_TOPOLOGY=1 python3 tests/kernel_policy.py
sudo env PYTHONPATH="$PWD" SLUICE_EXAMPLE_TOPOLOGY=1 python3 tests/kernel_local_services.py
```

Maintainers can keep a local, untracked denylist of private values in
`.work/private-markers.txt`. The release scanner then checks for them without
printing them.
