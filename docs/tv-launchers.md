# TV launchers

The TV library stores **URL launchers**. A launcher is a name, an HTTP(S) launch
URL, an optional icon URL and notes. It can:

- open a vendor's hosted TV web app or an ordinary website/PWA in the TV's browser;
- on some TVs whose browser exposes a legacy vendor install function, add a
  custom launcher tile that opens that URL. The TV must support it and you must
  confirm on screen.

It **cannot**:

- install Android APKs or native app packages;
- sideload store apps;
- bypass DRM, subscriptions or regional licensing;
- change a TV's DNS, certificates or system files.

Sluice never contacts or configures a TV itself.

## Hosting a launcher for one TV

1. In **TV apps**, choose a launcher and **Host on gateway**. Then pick a TV that
   is currently connected to the Sluice Wi-Fi.
2. Sluice shows an address (`http://<gateway>:<tv_delivery_port>/`) and an
   8-digit code. The code is valid for 10 minutes and only from that TV's
   current IP address. Every page asset rechecks this.
3. On the TV browser, open the address and enter the code. The page shows the
   launcher. **Open app** follows the URL. **Install launcher** is enabled only
   if the TV browser exposes a compatible install function. It asks for
   confirmation, sends one request, and reports the TV's callback.
4. **Stop** in the web interface ends the session immediately.

The TV page is plain HTTP on the LAN with no management routes. See
[security](security.md) for what the code protects.

## Portable bundle

**Download ZIP** creates a static bundle (`index.html`, `installer.js`,
`app.js`, `style.css`, icon). You can serve it from any static server during a
supervised test. It contains no credentials and no gateway controls.

## Compatibility and evidence

- The install path targets a vendor-specific browser function. Its signature was
  learned from public third-party research. That project's code is **not**
  included ([third-party notices](../THIRD_PARTY_NOTICES.md)).
- The page logic is tested only in a Node VM with a synthetic API.
- **Physical-TV installation through Sluice has not been tested.** A callback of
  `0` is the TV's own report, not proof of playback.
- Remove installed launchers with the TV's own app menu. Deleting a library
  entry does not uninstall anything.
- Launchers have random `sl-…` identifiers. Re-installing the same ID updates
  the same tile. Export the library (JSON) to keep the IDs.

Sluice ships no service logos. If you want an icon, use an image URL that you
have the right to use.
