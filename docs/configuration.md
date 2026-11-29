# Configuration

Sluice has two configuration layers.

## 1. Host topology — `/etc/sluice/topology.json`

The installer writes this file and services only read it. The web interface
cannot change it, because a wrong value can disconnect the host. See
[`examples/topology.example.json`](../examples/topology.example.json). All
values in the example are illustrative.

| Field | Meaning | Validation |
|---|---|---|
| `schema_version` | Always `1` | exact |
| `wan_interface` | Interface with your existing default route (never modified) | Linux name, ≤15 chars, not `slv*`/`slp*`/`lo*` |
| `lan_interface` | Wi-Fi interface Sluice owns exclusively | as above; must differ from WAN |
| `lan_cidr` | Client network | RFC 1918 IPv4, `/16`–`/28`. The gateway is the first host. |
| `ssh_networks` | Sources allowed to reach SSH (port 22) on the WAN | 1–16 private IPv4 networks; must not overlap the LAN |
| `management_networks` | Initial sources for HTTPS management | same rules; changeable later in Settings |
| `upstream_dns` | WAN resolvers for unassigned traffic | 1–8 addresses, not loopback or LAN |
| `management_port` | HTTPS management port | 1–65535, distinct from 22/53/67 |
| `tv_delivery_port` | Plain-HTTP TV page port (LAN only) | distinct from all of the above |
| `wifi_country` | Regulatory country for hostapd | ISO 3166 alpha-2, upper case |

Derived values (`python3 -m sluice.admin check-topology FILE` prints them):

- the gateway address (first host);
- the default DHCP pool (`.100`–`.200` on a /24, a proportional range on smaller networks);
- all firewall scopes;
- the TV page address;
- the addresses reserved against VPN tunnel overlap.

SSH reachability comes **only** from `ssh_networks`. A mistake in the web
management settings therefore cannot lock you out of SSH.

To change topology later, use a maintenance window with console access:

1. `sudo scripts/sluice-install uninstall` (data is kept).
2. Edit the file.
3. Run `install` again (with preflight and a fresh rollback timer).

## 2. Appliance configuration — `/etc/sluice/config.json`

The broker manages this file. Edit it through the web interface. Every change
is validated as a whole, compiled to nftables, and applied atomically. On
failure the previous rules are restored.

Main sections:

- `tunnels`: name, two-letter country, protocol, slot, resolver addresses. No secrets here.
- `profiles`: service rules (domains, CIDRs, optional device MACs, action
  `vpn`/`direct`/`block`, priority, `fail_open`, DNS policy). See
  [profiles](profiles-and-learning.md).
- `clients`: per-device policies, keyed by MAC address.
- `settings`:
  - `upstream_dns`, `management_networks`, learning limits and `local_services`
    can be changed in Settings;
  - `ssid`, `wifi_channel`, `wifi_width`, `dhcp_start` and `dhcp_end` are
    host-console settings (below).

Objects have closed field sets. Unknown fields are rejected rather than stored.

### Wi-Fi and DHCP settings (console procedure)

Supported Wi-Fi values:

- 2.4 GHz: channels 1, 6 and 11, at 20 MHz;
- 5 GHz, non-DFS: channels 36, 40, 44 and 48, at 20, 40 or 80 MHz.

Change them with console access:

```sh
sudo cp -a /etc/sluice/config.json /root/config.json.before
sudoedit /etc/sluice/config.json            # settings.ssid / wifi_* / dhcp_*
sudo env PYTHONPATH=/opt/sluice python3 -P -m sluice.render all --root /etc/sluice   # validates, then renders
sudo systemctl restart sluice-broker sluice-ap sluice-dhcp
```

If rendering fails, nothing is written. Restore the copy and fix the values.

### Local-service exceptions

These let selected Sluice devices reach one service on your private network,
for example a media server. Each exception has:

- one private IPv4 host outside the client LAN;
- one TCP port;
- 1–64 device MACs.

Access requires the device's MAC and its current DHCP address together. Without
a lease, no rule is generated. A device under a `block` policy stays blocked.
Exceptions never grant SSH or management access.

## Limits

- 64 tunnels, 128 profiles and 256 device policies;
- 512 domains or CIDRs per profile;
- 32 local services;
- a 2 MiB configuration file;
- 32,768 cached DNS destinations.
