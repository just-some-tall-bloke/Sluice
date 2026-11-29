# Testing and evidence

Claims in this repository use four evidence levels. They are not interchangeable.

| Level | Meaning |
|---|---|
| **Unit** | Python/Node tests with mocks and synthetic data. They prove logic, not networking. |
| **Namespace** | Real Linux kernel routing, nftables and conntrack in disposable namespaces with synthetic veth "tunnels". No real VPN provider. |
| **Provider observation** | A real VPN tunnel on real hardware, observed by its operator. |
| **Physical device** | A real TV or client used by a person. One success is not general support. |

## Public snapshot results (2026-11-29)

### Windows workstation

Environment: Windows 11 workstation, Python 3.13.17, Flask 3.1.3,
Werkzeug 3.1.9, cryptography 50.0.2, dnspython 2.9.2, Node 26.13.1.
Dependencies came from existing local copies only; nothing was downloaded.

| Command | Result |
|---|---|
| `python -W error::ResourceWarning -m unittest discover -s tests` | 75 run, all passed; 1 module skipped (`test_private_state`: broker needs POSIX `pwd`/Unix sockets) |
| `node tests/tv_installer.test.cjs` | passed |
| `node --check` on `app.js` and `installer.js` | passed |
| `bash -n scripts/sluice-install` | passed |
| `python tools/scan_release.py` (with local private-marker denylist) | 0 findings |
| `python -m sluice.admin check-topology examples/topology.example.json` | valid |

New coverage in this snapshot:

- topology validation and overlap rejection, including injection attempts;
- firewall output contains only the configured topology;
- SSH independent of web settings;
- WAN-outage fail-open tables stay terminal;
- closed configuration field sets;
- fresh-install restore: tunnels disabled, management kept, files rolled back on failure;
- hostapd/dnsmasq rendering and escaping;
- secret files are O_EXCL/0600;
- systemd unit hardening and the separate TV UID;
- installer invariants: no global flush, no default-route edits, no NOPASSWD,
  rollback armed before network changes, `confirm` needs a new session.

An independent code review of the installer, units and compiler found ten
problems. All were fixed and have regression tests where testable:

- module calls with `python3 -I` ignored `PYTHONPATH`, so every install would
  have failed after arming the rollback;
- `sudo` hid `SSH_CONNECTION`, so `confirm` could never succeed;
- an invalid topology could pass preflight;
- dnsmasq could not open its lease directory;
- rollback left VPN instances enabled;
- the upgrade rollback did not restore unit files;
- the transient rollback timer did not survive a reboot;
- reserved policy-routing ranges were not checked;
- a second install orphaned a pending rollback timer;
- device-scoped flows opened before the broker learned a lease kept the direct
  mark. They are now flushed with `conntrack -D` on lease changes. This last
  fix is **untested**: it needs Linux.

### Linux validation (2026-11-29, disposable container)

Environment:

- a throwaway `debian:trixie` container, pinned by digest `sha256:3cda3ca4…dafba2`;
- run under Docker Desktop's WSL2 VM (kernel 6.18), with `--network none`,
  `NET_ADMIN`/`SYS_ADMIN` and writable `/proc/sys`, so the namespace tests had no
  route to any real network;
- Debian packages: Python 3.13.5, python3-flask 3.1.1, python3-werkzeug 3.1.3,
  python3-cryptography 43.0.0, python3-dnspython 2.7.0, gunicorn 23.0.0,
  nftables 1.1.3, conntrack 1.4.8, iproute2 6.15.0, nodejs 20.19.2, shellcheck 0.10.0.

The container and image were removed afterwards.

| Check | Result |
|---|---|
| `python3 -W error::ResourceWarning -m unittest discover -s tests` | 77 run, all passed (the broker tests that skip on Windows ran here) |
| Node syntax and TV installer tests | passed |
| `shellcheck -S warning scripts/sluice-install` | one warning (SC2120, unused arguments in `need_root`), fixed, then clean |
| `tests/kernel_policy.py` (namespace) | 19 checks passed: synthetic WAN baseline, closed/open failure, separate exits, DNS-set insert/refresh/expiry and client scoping; main table unchanged |
| `tests/kernel_local_services.py` (namespace) | 10 checks passed: exact device/host/port allowed; other port, UDP, host, source IP and MAC denied; missing lease denied; blocked device denied; main table unchanged |
| Leftover namespaces | 0 |
| `sluice-install preflight` (no systemd, Wi-Fi or WAN in the container) | correctly reported 6 blocking problems and exited 1. It read the topology, checked reserved routing ranges, warned that it was not an SSH session, and changed nothing. |

These are namespace-level results with synthetic veth "tunnels". They do not
exercise a real VPN provider, hostapd or a physical client.

**Still not run**

- **The installer** end to end: install, confirm, rollback, upgrade and
  uninstall need systemd, a Wi-Fi interface and a real WAN. They have never run.
  Treat the installer as **experimental**.
- The `conntrack -D` flush on lease changes (it needs a running broker with DHCP leases).
- Failure tests: broker restart, tunnel loss, reboot ordering, WAN outage.

## Private deployment observations (pre-publication code, not this snapshot)

These come from the earlier private deployment of the same core code, under its
former internal name and with machine-specific deployment scripts that are not
published. They do not certify this public snapshot.

- **Namespace**: two synthetic exits, closed/open failure behaviour, rule-loss
  backstop, persistent conntrack decisions, DNS-set timeout insert, refresh and
  expiry. Local-service exceptions: exact device/host/port allowed; other port,
  UDP, host, source IP and MAC denied; missing lease denied; blocked device denied.
- **Provider observation**: two OpenVPN tunnels from one provider ran
  simultaneously in separate namespaces. Marked HTTPS probes reported the
  expected exit countries. LAN DNS answered over UDP and TCP. Fresh SSH, WAN and
  DNS checks passed before each timed rollback was cancelled.
- **Physical device**: on one TV, one UK public-service streaming app played
  video through its assigned tunnel. This needed several exact player hostnames
  added after learning sessions. A native Indonesian streaming app also played
  smoothly. A third service played in a browser but buffered. These are
  single-title, single-device observations.
- **Not tested anywhere yet**:
  - real-provider WireGuard;
  - deliberate live tunnel loss;
  - physical-client DNS/IPv6 bypass attempts;
  - reboot ordering;
  - WAN outage;
  - restore on hardware;
  - TV launcher installation on a physical TV;
  - long-term AP stability.
