# Third-party notices

Sluice's own licence ([PolyForm Noncommercial 1.0.0](LICENSE.md)) does not
cover the material below. Each item remains under its own terms.

## Incorporated material

- **MengTo Skills — gradient border flashlight technique.** MIT License,
  Copyright (c) 2026 Meng To. The pointer-tracking card-rim effect in
  `sluice/static/app.css` and `sluice/static/app.js` adapts this algorithm. The
  full notice is in [docs/licenses/mengto-skills.txt](docs/licenses/mengto-skills.txt).
  Other interface icons, the Sluice mark and the TV icon are original to this
  project (`tools/make_tv_icon.py` regenerates the PNG).

## Runtime dependencies (not vendored; installed from Debian)

| Package | Upstream licence |
|---|---|
| Flask, Werkzeug, Jinja2, MarkupSafe, ItsDangerous, Click, Blinker | BSD-3-Clause |
| cryptography | Apache-2.0 OR BSD-3-Clause |
| dnspython | ISC |
| gunicorn | MIT |
| hostapd, dnsmasq, nftables, iproute2, iw, conntrack-tools, wireguard-tools, OpenVPN | Their own licences (GPL family and others). They run as separate programs, are not linked or redistributed by Sluice, and are installed by you from Debian. |

Check the exact terms for the versions you install in
`/usr/share/doc/<package>/copyright`.

## References, not incorporated

- The TV install function signature was learned from public third-party research
  on a TV platform's browser API (the `vidaa-edge` project on GitHub). No code
  from that project is included; `sluice/tv_installer/installer.js` is original.
- t2linux documentation is referenced for firmware acquisition on some Apple
  hardware. Nothing from it is included, and no firmware is distributed.

## Trademarks

Streaming-service and vendor names appear only to describe compatibility or to
name public entry domains in disabled starter profiles. No logos are
distributed. Sluice is not affiliated with, or endorsed by, any VPN provider,
streaming service or TV manufacturer.
