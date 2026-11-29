# Troubleshooting

Always keep a second SSH session open while diagnosing networking.

| Symptom | Check |
|---|---|
| Preflight fails | Read each `FAIL:` line. It never changes anything, so fix and re-run. |
| Install validation failed | `sudo scripts/sluice-install status`, `journalctl -u 'sluice-*' -b`. The rollback timer is still armed; `sudo scripts/sluice-install rollback` undoes it now. |
| Lost SSH after install | Wait for the rollback deadline (default 10 min). It restores the pre-install network state. |
| `confirm` refuses | Run it from a **new** SSH connection, before the timer fires. Every unit must be active and host DNS must work. |
| AP will not start | `journalctl -u sluice-ap`. Look for driver/firmware messages (`dmesg`), an unsupported channel/width for your country, or another process using the interface. Try channel 36/20 MHz or 6/20 MHz ([configuration](configuration.md)). |
| Clients get no address | `systemctl status sluice-dhcp`, `journalctl -u sluice-dhcp`. Check that `ip -br addr show <lan>` shows the gateway address. |
| Clients have no DNS | `systemctl status sluice-dnsproxy sluice-broker`. While the broker is down, DNS answers are SERVFAIL by design. |
| Assigned service does not load | Check: is the tunnel connected and does its exit country match (Connections)? Is the profile enabled with the right tunnel? Use **Diagnostics → DNS lookup** and **Route lookup** with the client's address. Run a learning session to find missing hosts. |
| Works on one device, not another | Device-scoped profiles apply only to listed MACs with current leases. Check the client is not using DNS over HTTPS (DoH bypasses domain rules; see [security](security.md)). |
| Everything assigned is blocked | Intended fail-closed behaviour while the tunnel is down. Fix the tunnel, or enable fail-open on that profile if you accept leaks. |
| Management page refuses (403) | Your address is not in the management networks. Use SSH from an `ssh_networks` source and correct the setting. |
| Certificate warning | Expected (self-signed). Compare the SHA-256 fingerprint with `openssl x509 -in /etc/sluice/tls/certificate.pem -noout -fingerprint -sha256`. |
| TV page says unavailable | The session expired (10 min) or was stopped, the TV's IP address changed, or the code was wrong. Start a new session. |

Useful read-only commands:

```sh
sudo nft list table inet sluice
ip -4 rule show
ip -4 route show table 20001        # closed table for tunnel slot 1
sudo conntrack -L -m 0x53000001/0xffffffff 2>/dev/null | head   # flows on slot 1
journalctl -u sluice-broker -n 100 --no-pager
```

When asking for help, share only redacted output. It must not contain VPN
files, keys, service credentials, MAC/IP inventories or learning records.
