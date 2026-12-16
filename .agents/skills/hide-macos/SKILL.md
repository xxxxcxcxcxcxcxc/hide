---
name: hide-macos
description: Design, develop or review the Hide! macOS VPN client. Use for its routing, Tor profiles, tunnel lifecycle, native interface and GitHub documentation.
---

# Hide! for macOS

Read the repository [instructions](../../../AGENTS.md). Use only the sections relevant to the task. For design work, consult the [brief](../../../.design/brief.md) and show decisions in English UI copy. Keep illustrative data clearly identified.

## Routing and failure behavior

Trace the affected traffic from its origin through rule selection, DNS, engine, tunnel and actual egress. Include the client's own updater, subscription refresh and probes. A system proxy alone cannot cover all applications.

- Assess both IPv4 and IPv6, TCP, UDP including QUIC, and DNS. Block unsupported paths explicitly. Check that a skipped UDP rule cannot reach a permissive catch-all.
- In strict mode GeoIP and GeoSite may choose protected routes or deny traffic. Do not configure direct bypass for apps, LAN or a failed node. Document the minimal tunnel transport and bootstrap traffic separately. Avoid routing the tunnel into itself.
- For the selected Mihomo native TUN backend, follow the [native TUN and application routing checks](../../../docs/NATIVE_TUN.md). Measure process attribution, route coverage and failure behavior independently. For the earlier Network Extension lab, use [Apple routing guidance](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic) and [deployment options](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).
- For Tor, distinguish direct access to the Tor entry from reaching it through VPN. Resolve destination names through Tor. Block arbitrary UDP in Tor-only mode. Allow VPN-carried UDP only in an explicitly selected hybrid policy. Never downgrade Tor traffic on failure.
- On profile change, hold traffic, retire old flows and resolver state, apply the new configuration, then verify before releasing traffic. Report uncertainty. A new circuit does not guarantee a different IP or a fresh browser identity.
- Limit subscription imports to allowed fields. Keep credentials in Keychain. Reject attempts to change protection policy or expose a control listener.

## Evidence and user feedback

Separate requested policy, effective engine decisions and observations from external checks. A successful IP lookup proves only that request's path. Show “Traffic blocked” only with evidence of enforcement. Otherwise show “Protection unverified” and a recovery action. Keep the menu bar and main window consistent.

For network changes, test applicable failures on a controlled Mac with a recovery path. Use synthetic traffic and sanitized observations. Check each affected protocol before, during and after transitions.

| Scenario | Evidence to collect |
| --- | --- |
| Connect, reconnect or change profile | No early application traffic on the physical interface, no stale DNS or old flows |
| DNS failure, UDP unsupported, IPv6 unavailable | Explicit denial or allowed tunnel, no direct retry |
| Provider crash, engine exit, all nodes down | Verify OS behavior independently of the UI, including the gap before restart |
| Sleep, wake, interface change or UI quit | Compare effective routes and observed egress against policy |
| Intentional disconnect | Verify the chosen lock policy and show any return to direct access explicitly |

Record OS and engine versions, test scope, exceptions and unverified cases. Do not claim system coverage from unit tests. For documentation-only changes, check links and feature status without modifying networking.

## Distribution

Before packaging, verify the installer, privilege boundary and cleanup on a clean Mac. For a signed Network Extension build, also verify Developer ID provisioning, system extension approval and notarization. Review the license and redistribution obligations for each pinned dependency. Keep the project license undecided until the maintainer selects it.

## Connection workflow

For profiles, identities, imports, bridges, map previews or Security Audit Mode, read the [connection requirements](../../../docs/connections.md). Keep the profile editor common to built-in, imported and custom drafts. Keep New identity visible on Overview. Check that the map never reveals bridge locations or implies a verified physical path. Use controlled checks of the client for diagnostics.

For system-wide application compatibility, including ordinary CLI traffic, apply the [client audit criteria](../../../docs/SECURITY_AUDIT.md). Keep preview results separate from observed protection.
