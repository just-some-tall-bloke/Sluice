Sluice TV launcher bundle

Extract all files together. Serve the directory from a separate unprivileged
static server on the LAN during a supervised TV test. Do not expose it online.
The bundle has no account credentials, remote command queue or gateway controls.
Keep the LAN management service authenticated and isolated from the TV network.

On an ordinary browser, Open app follows the launch URL. Check compatibility
only detects the legacy Hisense_installApp function. An absent function does not
prove that every installation method is impossible. Some firmware requires a
trusted browser origin; other firmware blocks custom installations entirely.
No DNS redirect or certificate change is performed by Sluice. A future
trusted-origin experiment requires a separate, reversible TV-specific setup.

For supported TV browser contexts, open index.html on the TV and select Install
launcher. An optional icon URL overrides the bundled Sluice PNG. Keep the icon
URL reachable later if the TV needs to reload it; the TV may cache it on install.
Review the confirmation, then check the TV's app menu and test remote navigation,
video and DRM. A callback of zero is a TV-reported result, not playback proof.
If no callback arrives, outcome is unknown; check the TV before retrying.

The random sl- ID identifies this custom launcher, not the vendor's official
store ID. Installing the same ID updates the same custom entry. Remove launchers
using the TV's own app menu; deleting the library record does not uninstall it.
Keep a JSON library export to preserve IDs. Importing matching IDs updates them.

This can launch a vendor's hosted TV app or a website/PWA URL. It cannot install
Android APKs, native packages, bypass DRM, grant subscriptions, change geography
or enable standards-based PWA/service-worker support in an incompatible browser.
No app-list file reads/writes or fallback to HiUtils_createRequest are included.

API signature reference (third-party, firmware compatibility unverified):
https://github.com/weinzii/vidaa-edge/blob/main/src/app/services/app-management.service.ts
