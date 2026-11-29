# Architecture

## Components and privileges

| Unit | Runs as | Privileges | Role |
|---|---|---|---|
| `sluice-lan` | root, oneshot | `CAP_NET_ADMIN` | Gives the LAN interface its gateway address and disables IPv6 on it. Touches nothing else. |
| `sluice-firewall` | root, oneshot | `CAP_NET_ADMIN` | At boot, loads `/etc/sluice/firewall.nft`. This atomically replaces only `table inet sluice`. |
| `sluice-broker` | root | `NET_ADMIN`, `NET_RAW`, file capabilities only; no `SYS_ADMIN` | The only privileged decision point: config, routes, nft, VPN lifecycle, DNS resolution. |
| `sluice-netns@<id>` | root, oneshot | `SYS_ADMIN` (netns mount), `NET_ADMIN` | Creates one VPN namespace and veth pair from validated metadata. |
| `sluice-vpn@<id>` | `DynamicUser` | `NET_ADMIN`, `NET_RAW` inside its namespace | Runs one native WireGuard/OpenVPN client from systemd credentials. |
| `sluice-dnsproxy` | `sluice-dnsproxy` | `NET_BIND_SERVICE` only | LAN DNS ingress. Its UID may call only `dns.resolve`. |
| `sluice-dhcp` | dnsmasq, drops to `sluice-dhcp` | as dnsmasq requires | DHCP only (`port=0`). |
| `sluice-ap` | root (hostapd) | `NET_ADMIN`, `NET_RAW` | Wi-Fi access point. |
| `sluice-web` | `sluice-web` | none | HTTPS management (gunicorn + Flask). |
| `sluice-tv-delivery` | `sluice-tv` | none; AF_INET to the LAN only | Plain-HTTP TV installation pages. It cannot reach the broker. |

The broker socket `/run/sluice/broker.sock` is owned by `root:sluice-control`
with mode 0660. Group membership only lets a process connect. Authorisation
uses the peer UID from `SO_PEERCRED`:

- root: all operations;
- `sluice-web`: the management allowlist;
- `sluice-dnsproxy`: `dns.resolve` only;
- any other UID: the connection is refused.

## Routing

- Every tunnel gets a slot `n` (1–1024), with:
  - host interface `slv<n>`;
  - a link-local `/30` from `169.254.128.0/18`;
  - routing tables `20000+n` (closed) and `30000+n` (explicit fail-open);
  - an fwmark `0x53000000 | n` (fail-open adds `0x10000`).
- Policy rules at priority `10000 + 2n (+1)` send marked packets to their table.
  Each table has a terminal `unreachable default` route, so a missing tunnel
  drops traffic instead of falling back to the main table.
- `table inet sluice` classifies new client connections in `prerouting`. It
  stores the decision in the conntrack mark, so established flows keep their
  route. The forward chain then:
  - rejects closed-marked traffic that is not leaving through its own tunnel;
  - drops unknown marks;
  - blocks client IPv6 and DNS-over-TLS (853);
  - blocks access to private and special ranges, except explicit local-service
    grants.
- Deleted tunnels retire their slot. A new tunnel never reuses a mark that
  existing conntrack entries may still carry.
- The WAN default route in the main table belongs to your existing network
  configuration. Sluice reads it to build fail-open tables and never changes it.

## DNS classification

The LAN DNS listener (`gateway:53`) forwards every query to the broker. The
broker:

1. picks a resolver: WAN upstream, or the tunnel's resolver through a marked,
   device-bound socket;
2. follows the CNAME/HTTPS alias chain for the queried name only;
3. adds `(client, address)` pairs with the answer's TTL to the profile's nft set.

The broker returns the answer only after the set entry exists, so the client's
first connection is classified correctly. If the broker or the assigned tunnel
is unavailable, the DNS answer is `SERVFAIL`. Sluice never silently falls back
to the WAN.

Limitations: DNS over HTTPS inside ordinary HTTPS cannot be classified. Shared CDN
addresses can carry several services. See [security](security.md).

## Files

| Path | Contents | Mode |
|---|---|---|
| `/etc/sluice/topology.json` | Interfaces, LAN, SSH/management networks, ports, Wi-Fi country | 0644 |
| `/etc/sluice/config.json` | Tunnels (no secrets), profiles, device policies, settings | 0600 |
| `/etc/sluice/secrets/<id>.json` | Provider config and service credentials | 0600, dir 0700 |
| `/etc/sluice/tunnel-meta/<id>.json` | Non-secret per-tunnel metadata for systemd credentials | 0600 |
| `/etc/sluice/tls/` | Self-signed management certificate and key | key 0600 |
| `/etc/sluice/wifi-passphrase`, `hostapd.conf` | Wi-Fi secret and rendered AP config | 0600 |
| `/var/lib/sluice/web/` | Admin password hash, sessions, TV launcher library (SQLite) | 0600 files |
| `/var/lib/sluice/tv-delivery/` | Short-lived TV session codes (shared web/tv group) | 0660 |
| `/var/lib/sluice/{destinations,learning}.json` | DNS destination cache; opt-in learning sessions | 0600 |

## Naming

The public name and every internal identifier is `sluice`: the Python package,
units, users, paths, nft table, interface prefixes (`slv`, `slp`, `sl-`) and
backup/library formats. There is no compatibility layer for earlier private
installations.
