# Profiles, device policies and metadata learning

## Service profiles

A profile describes a service by the destinations it uses:

- **domains** (`example.com` also matches subdomains; `*.` is accepted and normalised);
- **CIDRs** (IPv4 ranges are enforced; IPv6 ranges are kept but client IPv6 is blocked);
- optionally **devices** (MACs). The profile then applies only to those devices'
  current DHCP addresses. With no devices listed, it applies to every client.

A profile has these settings:

- **Action**: `vpn` (needs an assigned tunnel), `direct` or `block`.
- **Priority**: higher wins. Ties are broken by the stable profile ID.
- **DNS policy**: `tunnel` resolves through the tunnel's resolver (recommended
  for location-sensitive services); `wan` uses your upstream resolvers.
- **Fail-open**: off by default. When off and the tunnel is down, matching
  traffic is rejected. When on, it falls back to the WAN.
- **Validation status**: a label for your own notes. Sluice never sets
  `verified` by itself:
  - `provisional` means not yet tested;
  - `observed` is set when you add domains from a learning session;
  - `verified` is set only by you.

Domain matching happens at DNS time. Each answer adds that client's
`(client, address)` pair to the profile's nftables set until the record's TTL
expires. One device's lookups never change another device's routing.
Established connections keep their original decision (conntrack mark) even after
the set entry expires.

### Practical advice

- Start from exact hostnames you have observed. Avoid broad CDN suffixes
  (`akamai…`, `cloudfront…`, `fastly…`): they carry many unrelated services, and
  Sluice warns about them.
- Streaming services often use separate hosts for the catalogue, authentication,
  licences/DRM and video segments. A profile that covers only the entry domain is
  usually incomplete. Use learning mode on the actual device.
- The disabled starter profiles in the source (`sluice/catalog.py`) contain only
  official entry domains. They are discovery aids and are **not** known to work.

## Device policies

A device policy (keyed by MAC) routes **all** IPv4 traffic from that device:

- `vpn` through a chosen tunnel;
- `direct`;
- `block`.

Device policies and profiles share one priority order. A device policy applies
only while the device has a DHCP lease.

## Metadata learning (opt-in)

Learning helps you find the hosts a service uses on a specific device.

- You start a session for **one** client address. It lasts 30 s to 1 hour, up to
  the configured maximum (default 15 minutes).
- At most 8 sessions run at once, and one per client.
- During the session Sluice records:
  - DNS names that device queried, with answer addresses and counts;
  - new connection tuples (destination address, protocol and port, from
    conntrack `NEW` events).
- **Never recorded:** packet payloads, URLs, TLS contents, other devices, or
  anything outside a session.
- Sessions are capped (3,000 names, 5,000 destinations). They are deleted
  automatically after the retention period (default 1 day, maximum 30), and you
  can delete them at any time.
- You choose which observed domains to add to a profile. Only names actually
  seen in that session can be added.
- Learning data is stored root-only in `/var/lib/sluice/learning.json`. It is
  excluded from backups.

Privacy note: learning reveals what a household member's device does. Use it
only on devices you are entitled to inspect, tell the device's user, and
delete sessions when you are done.
