# Hide!

**A system-wide VPN client for macOS, in design.**

Hide! aims to answer two questions at a glance. Where is my traffic going? What happens if that route fails?

[Design brief](.design/brief.md) · [Connection design](docs/connections.md) · [Globe preview](.design/globe.png) · [Contributor instructions](AGENTS.md)

> [!NOTE]
> This repository contains design and development notes. There is no installable client yet.

![Hide! in light and dark modes with a fictional route map](.design/monochrome.png)

*Interface concept with sample data. No live measurements.*

## How routing should work

When protection is active, Hide! should send traffic through an approved tunnel or block it. A failed server must never silently switch an app to a direct connection. The inspector should show which paths have been checked and which traffic macOS excludes from VPN routing.

| Planned mode | TCP | UDP |
| --- | --- | --- |
| VPN | Selected VPN | VPN or blocked |
| Tor | Tor | Blocked |
| VPN then Tor | Tor reached through VPN | Blocked |
| Hybrid, explicitly selected | Tor | Selected VPN or blocked |

## First milestone

Test a native macOS packet tunnel with Mihomo on a real Mac. Verify DNS, IPv4, IPv6 and UDP behavior across a network change and an engine failure. Publish the observed limits alongside the results.

## Contributing

Design feedback is welcome. Use fictional server names and addresses in examples. Keep subscription links, credentials, bridge details and packet captures private.

The project is intended for open-source release. License selection is pending.
