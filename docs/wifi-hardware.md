# Wi-Fi hardware and firmware

Sluice's client LAN is a Wi-Fi access point run by `hostapd` (nl80211). Whether
this works depends entirely on your Wi-Fi chipset, driver and firmware.

## Requirements

- `iw list` shows `AP` under supported interface modes. **This is necessary but
  not sufficient.** Many drivers advertise AP mode and are unstable, limited to
  2.4 GHz, limited to a single client, or need firmware that is not shipped by
  default.
- The configured channel must be allowed for your `wifi_country`, and the
  driver must accept it. Sluice offers only non-DFS channels (1, 6 and 11 at
  2.4 GHz; 36–48 at 5 GHz).
- The interface must not be used by any other manager ([installation](installation.md)).

## Before relying on it, test

1. Run `sluice-install preflight` (it checks for AP-mode advertisement).
2. After installing, run `journalctl -u sluice-ap` and check that hostapd
   reaches `AP-ENABLED`.
3. Connect a real client. Confirm that it associates, gets a DHCP lease and
   resolves DNS, and that direct traffic reaches the internet.
4. Leave a client streaming for an extended period. Watch for disconnects,
   `iw dev <lan> station dump` errors and thermal problems.

A USB Wi-Fi adapter with a well-supported in-kernel AP driver is often a more
predictable choice than a built-in laptop/desktop card.

## Observed hardware (not a support list)

In the private deployment, Debian 13 on one Intel Mac mini (2018) with a
Broadcom Wi-Fi chip (driver `brcmfmac`):

- ran a WPA2 5 GHz AP (channel 36, 80 MHz);
- one TV associated and streamed.

Probes at 20 MHz on 2.4/5 GHz and a WPA3 probe reached `AP-ENABLED`, but those
probe configurations were not tested with clients. Transmit power had to be
fixed explicitly on that hardware. This is one machine's observation, not proof
for other units, firmware versions or clients.

## Firmware is your responsibility

Some chipsets need firmware that Debian does not ship. Certain Apple/Broadcom
chips are an example: their firmware comes from Apple's macOS images. **Sluice
does not download, bundle, extract or redistribute firmware**, and the installer
never touches firmware.

If your hardware needs proprietary firmware:

- obtain it lawfully, through your hardware vendor or an established community
  process for your platform (for Apple T2-era Macs, see the t2linux project's
  Wi-Fi documentation);
- verify its integrity and record its provenance yourself;
- install it before running Sluice preflight;
- never commit firmware to this repository. `.gitignore` excludes `firmware/`.
