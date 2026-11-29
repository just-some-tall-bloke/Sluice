# Security model and known limitations

## Goals

1. Traffic you assign to a VPN never silently uses the ordinary connection (fail-closed).
2. Devices on the Sluice Wi-Fi cannot manage Sluice or reach your private networks,
   except through explicit per-device local-service grants.
3. The internet-facing and client-facing services hold no privileges. One small
   broker makes every privileged change, through typed operations.
4. Installing or changing Sluice must not cut off the operator's SSH path.

## Controls

**Management web**
- Served over HTTPS only (self-signed certificate; check its fingerprint on first use).
- Reachable only from listed private IPv4 networks. The firewall enforces this,
  and the app checks the source address again.
- Forwarded headers are ignored (`--forwarded-allow-ips=`): there is no proxy trust.
- One `admin` account. The password is a scrypt hash and is generated randomly
  at install time.
- Sessions are server-side random tokens, stored only as digests:
  - they rotate at login and are revoked at logout and on password change;
  - they expire after 8 hours;
  - cookies are `__Host-`, Secure, HttpOnly and SameSite=Strict.
- Every POST needs a per-session CSRF token.
- Login failures are limited to 8 per source per 15 minutes.
- Strict CSP with no third-party origins, `frame-ancestors 'none'` and `no-store`.
- Request bodies, VPN files and passphrases are never logged.

**Broker**
- Peer UID (`SO_PEERCRED`) decides the allowlist; socket group membership alone grants nothing.
- Request size limits per role, a bounded thread pool, and error messages
  redacted for keys, PEM blocks and auth tokens.
- Native commands are fixed argument arrays. There is no shell.
- IDs, MACs, addresses, domains, ports and interface names are validated before
  they reach nft or ip.
- Configuration objects use closed field sets, so unknown fields are rejected.

**VPN import**
- Provider files are parsed and regenerated, never executed.
- Rejected:
  - WireGuard `PostUp`-style hooks;
  - OpenVPN `up`, `script-security`, `plugin` and `management` directives;
  - external file references;
  - compression;
  - non-`tun` devices;
  - tunnel addresses that overlap the LAN, management, SSH or transfer networks.
- OpenVPN needs either a CA or a pinned peer fingerprint.
- Workers are `DynamicUser` services inside their own namespaces. Secrets reach
  them only as systemd credentials.

**Firewall ownership**
- Sluice only creates, replaces or deletes its own `table inet sluice` (and
  `table inet sluice_tunnel` inside each VPN namespace).
- nft transactions are checked (`nft --check`) and then applied atomically.
- No global flush, ever.

**TV delivery**
- Separate UID with no capabilities and no access to the broker, `/etc/sluice`
  secrets or management databases.
- Listens on `gateway:port` and accepts LAN sources only (systemd
  `IPAddressAllow` plus app checks plus a Host check).
- Each session has:
  - an 8-digit code;
  - binding to the selected TV's current IP address;
  - a 10-minute expiry;
  - per-IP throttling of failed attempts;
  - an authorisation check on every asset.
- No management routes and no credentials over plain HTTP.

**Local-service exceptions**
- One private host, one TCP port, an explicit MAC list, and only while that MAC
  has a current DHCP lease.
- The source must match both IP and MAC. A block policy still wins.
- These grants never open SSH or management ports.

**Installer**
- See [installation](installation.md). The installer:
  - runs a preflight;
  - takes a backup;
  - arms an independent timed rollback before network changes;
  - cancels it only after validation from a new SSH session;
  - uses no passwordless sudo.
- Secrets are generated into new 0600 files and never passed as arguments.

## Known limitations (read before deploying)

- **Not independently audited.** This is a hobby-scale project with unit tests
  and limited private observations.
- **Plain HTTP TV pages.** The 8-digit code is visible to anyone who can observe
  LAN traffic. It authorises viewing one launcher page for 10 minutes, nothing more.
- **Encrypted DNS.** DNS over TLS (853) is blocked. DNS over HTTPS (443) cannot
  be distinguished from ordinary HTTPS without TLS interception, which Sluice
  deliberately does not do. A client using DoH bypasses domain classification.
  CIDR rules and device policies still apply.
- **Shared CDN addresses.** Different services can share IP addresses. The
  per-client destination sets reduce but do not remove misrouting. Broad CDN
  suffixes trigger a warning.
- **IPv6.** Client IPv6 is blocked on the Sluice LAN. Selective IPv6 routing is not implemented.
- **Exit probe.** To report a tunnel's public exit country, the broker contacts
  a third-party service (`api.country.is`) over verified HTTPS:
  - every 60 s per connected tunnel, through that tunnel;
  - every 10 min from the WAN.

  That service sees your VPN and WAN public addresses. Making this optional is an
  open owner decision.
- **Wi-Fi.** WPA2-PSK with CCMP. WPA3/SAE is not configured. AP isolation is
  enabled, so LAN clients cannot talk to each other.
- **Self-signed certificate.** Browsers warn. Check the fingerprint
  (`openssl x509 -in /etc/sluice/tls/certificate.pem -noout -fingerprint -sha256`).
- **Single administrator.** There are no roles and no MFA.
- **Failure behaviour that is not yet tested end to end** (see [testing](testing.md)):
  - real provider tunnel loss;
  - broker restart under load;
  - reboot ordering;
  - WAN outage;
  - restore on real hardware.

  The design intent is fail-closed: terminal unreachable routes, SERVFAIL DNS,
  and a persisted firewall loaded before services start.
