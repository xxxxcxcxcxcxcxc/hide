# Hide!

**A system-wide VPN client for macOS.** See the route your apps use, switch network identities and check what happens if a connection fails.

> **Design preview** · Hide! is in development. The screens use sample data. No VPN build is available yet.

![Hide! overview with an illustrative route across Europe, a New identity button and automatic Tor bridge selection](.design/globe.png)

[Design brief](.design/brief.md) · [Connection profiles](docs/connections.md) · [Contributor guide](AGENTS.md)

## One place to manage your connection

- **Switch identities.** Choose an existing identity or create one with its own subscriptions, DNS preferences and bridge policy.
- **Explore the route.** Toggle between TCP and UDP. The globe illustrates approximate server locations. The arcs do not trace the physical path of packets.
- **Choose a profile.** Start with a preset, import a configuration or build your own. Review the routing policy before applying it.
- **Manage Tor bridges.** Try saved bridges automatically, request more through Tor Project or enter one manually. Bridge locations stay hidden.

## Light and dark appearances

![Compact route concept in light and dark modes with a sidebar and a minimal connection diagram](.design/minimal.png)

The compact view keeps the active profile, kill switch and DNS policy visible alongside the route.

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
