# Security Audit Mode

## Scope

Hide! should carry ordinary network connections from macOS applications, including independent command-line tools, through the same full-tunnel policy. A user should not need per-tool proxy settings. No special application allowlist, local proxy or scanner integration is required. Inspector observes the selected policy without relaxing it.

In Settings → Mihomo TUN, enable **Security Audit compatibility** for an identity. This explicitly disables Mihomo destination sniffing and uses the existing protected `redir-host` DNS configuration. The fixed internal fake-IP range remains in the generated settings because the pinned engine derives the TUN IPv4 address from it. Real DNS responses do not use the synthetic address pool in `redir-host` mode. Audit compatibility selects gVisor, the currently supported system-reader stack, with MTU 1400 for VPN-only profiles and 1280 for Tor paths. It preserves the user's normal saved stack and MTU when disabled. Traffic still follows the active VPN/Tor policy and rejects unsupported traffic. The option does not establish raw L3 or ICMP forwarding. See the [Mihomo TUN configuration](https://wiki.metacubex.one/en/config/inbound/tun/).

Inspector reports sampled OS routes, the default DNS resolver, kernel tunnel byte counters and observed core UDP activity during an active session. End-to-end routing, kill-switch behavior and identity transitions remain unverified until the independent live acceptance test.

## Protocol contract

- TCP connections follow the chosen path if supported. A successful local handshake alone cannot establish remote reachability.
- UDP follows the explicit UDP policy. Tor cannot transport general UDP. Block unsupported datagrams and prevent implicit direct retries.
- Raw IP, ICMP and custom packet semantics require separate verification for each backend. A stream proxy or a local synthetic reply does not demonstrate end-to-end packet delivery. Do not promise transparent support.
- IPv4, IPv6 and DNS each need independent evidence. Identify any mandatory operating system exceptions and distinguish them from application traffic.

## Acceptance checks

Use a controlled Mac and owned test endpoints. Compare the selected policy, the effective route, the physical interface and the endpoint observation. Keep only redacted results. Never infer absence of leaks from a single public address lookup.

| Check | Expected evidence |
| --- | --- |
| Standard GUI and CLI clients with no proxy configuration | Both follow the same full-tunnel policy |
| DNS address mapping | Synthetic answers stay bound to the correct destination and identity. No stale mapping after a switch |
| Destination integrity | The controlled receiver confirms the intended destination even for an unrecognized application payload |
| Transport and packet size | Document delivery failures by address family and selected path. No silent fallback |
| Local exposure | No unexpected listener or management port |
| Bounded concurrent sessions | Resources return to baseline after cancellation and idle cleanup |
| Tunnel loss, sleep and interface changes | No unapproved application egress during transitions. Confirm recovery independently |
| Unknown protocol | Explicitly blocked where unsupported. Report uncertainty if the OS bypasses interception |

## Reporting

Show Passed, Failed, Not tested or Inconclusive per check with a timestamp and OS and engine versions. Keep policy review separate from measured results. Invalidate previous results after route changes. A failed or inconclusive check must not produce a verified protection state.

See [connection design](connections.md), [Apple routing guidance](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic) and [Tor SOCKS limitations](https://spec.torproject.org/socks-extensions.html).

## Local Mihomo check

Set `HIDE_TEST_MIHOMO` to an absolute path to a trusted local Mihomo binary, then run `swift test`. The two optional tests use Mihomo's config checker and synthetic loopback relays. Python 3 is required for the relay test. The tests cover the four preset rule sets, Hybrid's TCP and UDP choices and the absence of TCP fallback to a local direct witness after relay loss. They do not measure macOS full-tunnel interception.

With `HIDE_TEST_PINNED_MIHOMO`, a separate synthetic test sends a DNS request through an explicitly selected SOCKS outbound and observes a loopback DNS witness after the SOCKS listener is closed. It covers only TCP DNS to a numeric address, with a three-second observation window. It does not validate DoH, resolver bootstrap, macOS system DNS, or the absence of all leaks.

A separate local DoH fixture checks proxy routing and a failed SOCKS handshake against a loopback witness. It deliberately disables certificate verification for its synthetic self-signed certificate, so it does not demonstrate production TLS validation. Resolver bootstrap and macOS system DNS remain unverified.

## Local Tor and Keychain checks

Set `HIDE_TEST_TOR` to an absolute path to a trusted local Tor binary to check a synthetic bridge configuration with networking disabled. Set `HIDE_TEST_KEYCHAIN=1` to verify temporary Keychain items and their isolation by identity and secret type. The test removes the items it creates.

## Local IP packet checks

Set `HIDE_TEST_TUN2SOCKS` to an absolute path to a trusted local tun2socks binary alongside `HIDE_TEST_MIHOMO`, then run `swift test`. The test passes synthetic IPv4 and IPv6 UDP datagrams through a local datagram socket pair, tun2socks and a loopback Mihomo listener. It verifies the returned payload, address family, addresses and ports. No system interface or route is created. The test establishes that the local adapter can pass these packets and leaves macOS interception and live endpoint verification to the signed tunnel tests.
