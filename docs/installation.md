# Installation and lifecycle (experimental)

`scripts/sluice-install` is the only supported installation path. It has been
syntax-checked and unit-tested for its safety invariants. **It has not yet been
run end to end on real hardware or a VM** ([testing](testing.md)). Keep console
or out-of-band access available for the first installation.

## Prerequisites

- Debian 13 with systemd. The host's WAN must already work: an Ethernet
  interface with a default route, from DHCP or static configuration you
  maintain yourself. Sluice never edits it.
- A Wi-Fi interface that is not used by anything else: no NetworkManager
  management, no ifupdown or systemd-networkd config, no wpa_supplicant, no IPv4
  address. Its driver must support AP mode ([Wi-Fi hardware](wifi-hardware.md)).
- SSH access from a network listed in `ssh_networks`.
- Packages. The installer does not install packages and never runs an OS upgrade:

  ```sh
  sudo apt install python3 python3-flask python3-cryptography python3-dnspython gunicorn \
    nftables iproute2 iw hostapd dnsmasq-base conntrack wireguard-tools openvpn openssl
  ```

  `dnsmasq-base` and `hostapd` must not also run as their own system services on the
  same interface. If `hostapd.service` or `dnsmasq.service` is enabled, preflight fails.

  If NetworkManager is running, mark the Wi-Fi interface unmanaged yourself, for
  example `/etc/NetworkManager/conf.d/90-sluice-unmanaged.conf` containing:

  ```ini
  [keyfile]
  unmanaged-devices=interface-name:wlan0
  ```

## 1. Describe the topology

Copy `examples/topology.example.json` and change **every** value
([configuration](configuration.md)). Important checks:

- `wan_interface` / `lan_interface`: `ip -br link`.
- `lan_cidr`: a private range that overlaps nothing you already use.
- `ssh_networks`: must contain the address you SSH from (preflight checks this).
- `wifi_country`: your actual regulatory country.

## 2. Preflight (read-only)

```sh
sudo scripts/sluice-install preflight --topology topology.json
```

Preflight checks:

- the OS and packages;
- that both interfaces exist and the LAN interface is wireless;
- that the driver advertises AP mode;
- that the WAN default route exists;
- that the LAN interface has no address;
- that the LAN range overlaps no existing route;
- that your SSH source is inside `ssh_networks`;
- for conflicting managers (NetworkManager, ifupdown, networkd, wpa_supplicant);
- for conflicting services (hostapd, dnsmasq, wildcard port-53 listeners) and
  for active ufw/firewalld (warning only).

It then prints the normalised topology, the derived gateway and the DHCP range.
**Review that output.**

`install --dry-run` prints every action without changing anything.

## 3. Install

```sh
sudo scripts/sluice-install install --topology topology.json
```

Order of operations:

1. Snapshot: main routes, rules, the relevant sysctls and your SSH connection,
   saved to `/var/backups/sluice/install-<UTC>/` (root-only).
2. **Arm the rollback**: a persistent systemd timer, `sluice-rollback.timer`,
   set for an absolute deadline (default 600 s; change it with
   `SLUICE_ROLLBACK_SECONDS`). It fires even if your SSH session dies. If the
   host reboots past the deadline, it fires at boot (`Persistent=true`).
   Installing or upgrading is refused while a rollback is pending.
3. Create the system accounts (`sluice-web`, `sluice-dnsproxy`, `sluice-tv`,
   `sluice-dhcp` and the group `sluice-control`).
4. Copy the code to `/opt/sluice`. Then:
   - create `/etc/sluice` and `/var/lib/sluice`;
   - write the initial empty configuration;
   - generate the Wi-Fi passphrase and a self-signed TLS key;
   - render hostapd, dnsmasq and firewall files.
5. Create the administrator with a random password, written to
   `/root/sluice-initial-credentials.txt` (0600). The Wi-Fi passphrase is in
   `/etc/sluice/wifi-passphrase` (0600). Neither is printed or logged.
6. Install the units and `/etc/sysctl.d/60-sluice.conf`. This enables IPv4
   forwarding, sets loose rp_filter (needed for mark-based routing) and disables
   IPv6 on the LAN interface.
7. Start the services. Then check each unit individually, the firewall table,
   and that the main routing table is unchanged.

## 4. Confirm from a new session

Open a **new** SSH connection and run:

```sh
sudo scripts/sluice-install confirm
```

`confirm` refuses if (`sudo` hides `SSH_CONNECTION`, so the installer reads it
from the invoking shell's process chain):

- it is run from the installing session;
- the timer has already fired;
- any unit is inactive;
- host DNS does not resolve.

Only then does it disable and remove the timer. If you cannot reconnect, do nothing: the
rollback runs automatically.

The rollback removes only:

- Sluice units;
- `table inet sluice`;
- policy rules in priorities 10002–12049 and tables 20001–21024 / 30001–31024;
- `sl-*` namespaces;
- the LAN address.

It also restores the recorded sysctl values. It does not touch the WAN, the main
routing table or other firewall tables.

**Interrupted install:** the timer was armed before any network change, so it
cleans up at its deadline. `sudo scripts/sluice-install status` shows the
installer phase. `rollback` runs the cleanup immediately. Re-running `install`
after a rollback is supported: steps are idempotent and existing configuration,
secrets and credentials are retained.

## 5. First use

1. Browse to `https://<host WAN address>:<management_port>/` from a management network.
2. Verify the certificate fingerprint and sign in as `admin` with the password
   from the credentials file.
3. Change the password under Settings, then delete the file.
4. Import a VPN configuration ([VPN providers](vpn-providers.md)) and start it.
   Create profiles or device policies ([profiles](profiles-and-learning.md)).

## Upgrade

```sh
git pull   # or unpack the new release after reviewing it
sudo scripts/sluice-install upgrade
# from a NEW SSH session:
sudo scripts/sluice-install confirm
```

The upgrade backs up `/opt/sluice` and `config.json`, then arms an
upgrade-specific rollback that restores both and restarts services. It then
replaces the code and units and restarts the broker, DNS ingress, web and TV
services. VPN workers restart only if you restart them.

Configuration schema changes are never applied silently. A future schema version
will need an explicit migration step.

## Backup and restore

- **Export**: Settings → Backup. This creates an AES-256-GCM archive with a
  scrypt-derived key from a passphrase of 12+ characters. It contains:
  - the routing configuration;
  - VPN provider configurations and service credentials (sensitive!).

  It excludes the admin password, Wi-Fi passphrase, TLS key, learning history,
  TV library (export that separately from the TV page) and firmware.
- **Validate**: Settings → Validate backup. This decrypts and validates the
  archive unprivileged inside the web service. Nothing is changed.
- **Restore**: only onto a fresh installation with no tunnels, profiles or
  device policies (`backup.restore`). The archive is validated first against
  this installation's topology. Restore keeps the current management networks
  so you are not locked out. All tunnels come back **disabled**: start each one
  after review. Until then, assigned VPN traffic fails closed.
  - Merging into a populated installation is not supported.
  - If the LAN subnet differs, profiles that reference old client addresses may
    fail validation; adjust the topology or the backup first.

For host-level recovery, also keep root-only copies of `/etc/sluice` (contains
secrets) and `/var/lib/sluice/web`.

## Uninstall

```sh
sudo scripts/sluice-install uninstall          # keeps /etc/sluice and /var/lib/sluice
sudo scripts/sluice-install uninstall --purge  # also deletes data and accounts (asks you to type DELETE)
```

Uninstall removes only Sluice-owned resources:

- units and the drop-in;
- `table inet sluice`;
- reserved rules and tables;
- `sl-*` namespaces;
- the LAN address;
- `60-sluice.conf`, with the recorded sysctls restored;
- `/opt/sluice` and `/usr/local/lib/sluice`.

It leaves alone:

- Debian packages (remove them with apt yourself if no longer needed);
- your NetworkManager or ifupdown configuration;
- backups under `/var/backups/sluice`.
