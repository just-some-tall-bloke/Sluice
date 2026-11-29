# Sluice

Selective VPN routing for a home network.

Sluice turns a Debian 13 computer with Ethernet and a Wi-Fi card into a small
gateway. Devices join a dedicated Sluice Wi-Fi network. You choose which
services or devices use which VPN tunnel; everything else uses your ordinary
internet connection. Traffic you assign to a VPN **fails closed** by default: if
the tunnel is down, that traffic is blocked rather than leaking onto your
normal connection.

> **Status: experimental.** Sluice comes from one working private deployment.
> The public installer and portability changes have unit tests only. They have
> **not** been run on real hardware in this form (see [Testing and evidence](docs/testing.md)).
> Do not install it on a router you depend on without console access and a
> recovery plan.

> **No access promise.** A VPN changes the network path. It does not guarantee
> that any streaming service, programme or device will work, and providers may
> detect or block VPN use. You are responsible for complying with your VPN
> provider's and streaming services' terms and with local law.

## What it does

- **HTTPS management interface** (unprivileged), reachable only from private
  networks you list. Devices on the Sluice Wi-Fi never get management access.
- **Privileged broker** with a typed Unix-socket RPC. Each calling service is
  identified by `SO_PEERCRED` and gets its own operation allowlist.
- **Independent VPN tunnels** (WireGuard or OpenVPN), each in its own network
  namespace and policy-routing table. The host's main default route is never
  replaced.
- **Service profiles**: route destinations by DNS name or IP range, optionally
  only for selected devices. **Device policies** route a whole device.
- **DNS-based classification**: client DNS goes through Sluice. Answers for
  profile domains add short-lived, per-client destination entries in nftables.
- **Opt-in metadata learning**: time-limited, single-device DNS and connection
  metadata, to help you build profiles. Payloads are never captured.
- **TV launcher library**: saves URL launchers and can serve a short-lived
  installation page to one TV. These are web-app shortcuts, **not** Android APK
  installation.

## Architecture at a glance

```
 Internet ── WAN (Ethernet, unchanged) ──┐
                                         │  main table: your existing default route
                       ┌─────────────────┴──────────────┐
  Sluice Wi-Fi ── LAN ─┤ nftables table inet sluice     │── slv1 ── netns sl-<id> ── VPN A
  (TVs, devices)       │ fwmark → policy table per VPN  │── slv2 ── netns sl-<id> ── VPN B
                       │ unreachable fallback = closed  │
                       └────────────────────────────────┘
  Management (HTTPS) ← private management networks only (WAN side)
```

See [Architecture](docs/architecture.md) and [Security model](docs/security.md).

## Supported scope

| Area | Scope |
|---|---|
| OS | Debian 13 (trixie), systemd. Other distributions are untested. |
| Topology | Ethernet WAN with an existing working default route, and a dedicated Wi-Fi LAN served by hostapd. |
| Client IP | IPv4 only. Client IPv6 is blocked on the Sluice LAN. |
| VPN | WireGuard and OpenVPN client configs from your provider, validated and regenerated (never executed). |
| Wi-Fi | Needs a driver with stable AP mode. Advertised AP support is not proof. See [Wi-Fi hardware](docs/wifi-hardware.md). |

Observed in the private deployment (not a guarantee): one Intel Mac mini running
Debian 13 with a Broadcom Wi-Fi AP, two OpenVPN tunnels, and playback of one
UK and one Indonesian streaming service on one TV.

## Quick start

Read [Installation](docs/installation.md) first. In outline, on the target host
over SSH from a management network:

```sh
sudo apt install python3 python3-flask python3-cryptography python3-dnspython gunicorn \
  nftables iproute2 iw hostapd dnsmasq-base conntrack wireguard-tools openvpn openssl
cp examples/topology.example.json topology.json   # then edit every value
sudo scripts/sluice-install preflight --topology topology.json
sudo scripts/sluice-install install --topology topology.json --dry-run
sudo scripts/sluice-install install --topology topology.json
# then, from a NEW SSH session within 10 minutes:
sudo scripts/sluice-install confirm
```

If you cannot reconnect, an independent timer rolls the network changes back
automatically.

## Documentation

- [Installation, upgrade, backup, restore, uninstall](docs/installation.md)
- [Configuration](docs/configuration.md) and [example topology](examples/topology.example.json)
- [VPN providers and credentials](docs/vpn-providers.md)
- [Profiles, device policies and metadata learning](docs/profiles-and-learning.md)
- [TV launchers](docs/tv-launchers.md)
- [Wi-Fi hardware and firmware](docs/wifi-hardware.md)
- [Security model and known limitations](docs/security.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Testing and evidence](docs/testing.md)
- [Release plan](docs/release-plan.md) and [release readiness](docs/release-readiness.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## Licence

Sluice is **source-available** under the [PolyForm Noncommercial License 1.0.0](LICENSE.md)
(SPDX: `PolyForm-Noncommercial-1.0.0`). It is **not** open source and not
OSI-approved. You may use, study, modify and share it for noncommercial
purposes, including use by charities, schools, research and government bodies.
Commercial use is not licensed; ask the copyright holder for separate permission.
See [the licensing notes](docs/licensing-proposal.md) for how specific uses are
treated. Third-party components keep their own licences; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
