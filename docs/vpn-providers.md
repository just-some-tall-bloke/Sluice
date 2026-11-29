# VPN providers and credentials

Sluice does not include, recommend or contact any VPN provider. You supply a
standard client configuration from a provider you are entitled to use.

## Import

In the web interface, go to **Connections → Import**. Choose WireGuard (`.conf`)
or OpenVPN (`.ovpn`) and enter:

- a name;
- the two-letter exit country you expect;
- optionally, the provider name.

The file is uploaded over HTTPS to the broker. It is parsed, and a new native
configuration is generated. **The uploaded file is never executed or passed
through unchanged.**

### WireGuard

- One `[Interface]` with `PrivateKey` and `Address`. `DNS`, `MTU` and
  `ListenPort` are optional.
- 1–8 `[Peer]` sections, each with `PublicKey`, `AllowedIPs` and `Endpoint`.
  `PresharedKey` and `PersistentKeepalive` are optional.
- Rejected: `PostUp`/`PreDown`-style hooks, `SaveConfig = true`, and any
  directive not listed above.
- `Table` is forced to `off`. Sluice does its own routing; the provider's
  `AllowedIPs` does not change your host routes.

### OpenVPN

- Needs an inline `<ca>`, or `peer-fingerprint`. `remote-cert-tls server` is enforced.
- Inline `<cert>`, `<key>`, `<tls-auth>` and `<tls-crypt>` blocks are accepted.
  External file references are rejected.
- Rejected:
  - scripts and plugins (`up`, `down`, `script-security`, `plugin`, …);
  - `management`, `config`, `cd` and `chroot`;
  - compression;
  - non-`tun` devices.
- Routes, `redirect-gateway` and pushed routes are replaced by Sluice policy
  routing. Pushed DNS servers are recorded and can become the tunnel's resolvers.
- If the file has `auth-user-pass`, provide the **service** username and password
  in the import form. Many providers issue these separately from your account
  login; use those, not your account password. They are stored in a root-only
  secret file and handed to the worker as a systemd credential. They never
  appear in command lines or logs.

Tunnel addresses must not overlap the client LAN, management or SSH networks, or
Sluice's reserved `169.254.128.0/18` transfer range.

## After import

- The tunnel is created **disabled**. Start it from Connections.
- A connected tunnel reports:
  - its handshake/connection state from the native client;
  - its public exit IP and country, from a marked HTTPS probe to a third-party
    service ([security](security.md)).

  Check that the country matches what you expect before assigning profiles.
- Profiles that use **tunnel DNS** need a tunnel IPv4 resolver, either from the
  file or pushed by the server.
- Deleting a tunnel retires its routing slot permanently. This keeps old
  connections from being mis-marked. Reclaiming retired slots is a manual,
  supervised operation.

## Provider support

Only native WireGuard and OpenVPN client configurations are supported. Provider
apps, proprietary protocols and account APIs are not. Real-provider tunnel
behaviour observed so far: two OpenVPN tunnels from one provider in the private
deployment. **Real-provider WireGuard has not been tested.**
