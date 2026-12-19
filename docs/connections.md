# Connection design

Design requirements for Hide! on macOS. These controls are planned. No tunnel is running in the preview.

## Start from a profile

Open **Profiles → Add profile**. Choose **Use a preset**, **Build your own** or **Import**. All three paths open the same editable draft. A profile describes routing. An identity supplies its own subscription choices, credentials, DNS preferences and bridge policy. Switching identities must never overwrite a shared profile.

| Preset | Application TCP | General UDP | When a required component fails |
| --- | --- | --- | --- |
| VPN | Selected VPN | VPN if supported | Block affected traffic |
| Tor only | Tor with no upstream VPN | Block | Keep traffic blocked |
| Tor over VPN | Tor reached through VPN | Block | Never retry Tor outside the VPN |
| Hybrid | Tor | Selected VPN | Block each failed path, including dependent paths |

For Hybrid, offer **Reach Tor through VPN** separately and explain its effect on the Tor entry connection. Warn that TCP and UDP can expose different public addresses. Handle name resolution independently. Keep Tor destination names within Tor, including onion names. Do not send all DNS to the UDP path. Explicitly block any unhandled traffic. Full tunnel applies to every preset.

## Build and import

1. Choose a subscription or server. Show capabilities as supported, unavailable or unverified.
2. Select the TCP path and an independent UDP policy. Offer DNS and bridge choices valid for that combination. Explain unavailable options in place.
3. Preview effective routes for TCP, UDP, DNS, IPv6 and unknown traffic. Show what happens on failure. Mark rules that cannot be represented safely. Routing accepts local GeoIP and GeoSite text lists for VPN-only profiles. A list can contain CIDRs, exact domains and domain suffixes prefixed with `+.`. Matches go to a separately checked VPN server or REJECT before the default TCP/UDP rules, with UDP always blocked when disabled. All other traffic follows the profile. Lists are private local files referenced by digest in Keychain. Missing or changed lists stop profile preparation. Limit: 12 MiB and 500,000 entries. Domain matching requires visible names and IP rules do not trigger DNS resolution. The native guard permits up to two carrier endpoints. Live system routing is pending the combined test.
4. Save a draft or choose **Apply**. Keep the existing protected session until a safe transition is ready. A failed transition must never enable direct access.

Support pasted text, local files and HTTPS subscriptions. Prioritize Mihomo YAML, then compatible sing-box JSON and WireGuard or AmneziaWG profiles as validated. Report exactly what was imported, changed, rejected or unsupported. Never silently reinterpret arbitrary third-party configurations. Parse locally with bounded size, nesting and references. Never execute embedded scripts or fetch nested resources without review. Keep credentials and signed URLs out of previews and exports. Treat redirects, private addresses and policy-changing updates as trust boundaries. Preserve the last working version. Offer **Duplicate and edit** for presets and remote profiles.

The preview can refresh a saved HTTPS subscription through an imported VPN server using a pinned local Mihomo process. It accepts opaque HTTPS subscription URLs, Mihomo YAML, plain or Base64 VLESS/Hysteria2 links and single Amnezia links up to 128 KiB. It follows up to four validated HTTPS redirects through the selected path, resolving each hop with the configured protected resolver when supplied. Cross-host numeric or local hostnames, redirect loops and untrusted formats are rejected. It asks the user to add or replace nodes after reviewing the counts. A failed refresh leaves saved nodes in place. The bootstrap server connection uses the current network. Scheduled refresh is still pending.

Some opaque HTTPS subscriptions are provider-gated. The opt-in Happ-compatible device binding sends a stable random installation identifier in `X-HWID`, an explicit compatible user agent and coarse macOS metadata. Approval is saved for the exact subscription URL in Keychain. The identifier is never rotated between identities to avoid creating extra device slots. Cross-origin redirects are blocked for these requests. Xray/Happ JSON arrays and single configs with compatible VLESS TLS/Reality outbounds, including basic XHTTP and WebSocket host/ALPN settings, are imported as individual nodes, with repeated endpoints deduplicated. Provider routing, listeners, DNS and other arbitrary configuration are excluded. If the provider returns device-binding placeholders, the importer preserves existing nodes and prompts for the explicit option.

A manual selection stays pinned. Auto checks eligible saved VPN profile servers in order until a required transport succeeds or the user cancels. Inspector and subscription refresh retain the three-server limit. UDP checks skip servers without UDP enabled. Subscription refresh may advance after a failed local listener, upstream loss, or a connection, timeout or SOCKS handshake error before a response. Certificate failures, HTTP errors, disallowed redirects, invalid content, size violations, cancellation and cleanup errors stop the refresh. There is no direct retry. The system VPN profile can prepare a two-member fallback group when the required default transports use Auto and share the primary server. Both members must pass the required checks and use the same observed physical interface. An alternate GeoIP/GeoSite server takes priority over a standby. Mihomo performs recurring HTTPS 204 health checks only in the guarded session. New flows can move between the two approved carriers. DNS follows the group, and UDP is blocked when the profile disables it. Live switchover and UDP continuity still need the combined test.

## Identity and bridges

Keep the active identity selector and **New identity** visible on Overview and in the menu bar. The selector switches to an existing identity. The button opens a sheet to choose a name, allowed subscriptions, profile, DNS and bridge policy. Show the proposed changes before applying them. On activation, hold traffic, retire old sessions, isolate resolver and Tor state, verify the new policy and report the observed result. A new identity cannot clear browser cookies or guarantee a new exit IP.

**Tor bridges** opens a sheet with Off, Automatic and Manual. In Automatic, try permitted saved or bundled options through the required entry path. Reuse a working bridge. If none works, offer **Request bridges** through an official Tor Project channel. Surface a CAPTCHA if required. Offer manual paste, cancellation, retry and an explanation of failure. If bridges are required, never silently connect without one. Keep bridge data out of screenshots, logs and geographic views.

The local configuration checks cover a generated Tor configuration with networking disabled. Manual and Automatic require a valid bridge list, and managed transports require a runtime-supplied executable. Mihomo's Hybrid rules use a verified local Tor SOCKS port for TCP and a separately verified VPN server for UDP. The loopback integration substitutes synthetic relays to check both decisions and observes a local witness when the TCP relay is stopped. A live Tor-over-VPN HTTPS check and a separate direct-mode obfs4 HTTPS check passed. System-wide Tor egress remains unverified.

Automatic prepares up to four distinct candidates, with the active identity's saved bridges before optional public obfs4 entries. It skips transports the runtime cannot launch. Overview waits for Tor bootstrap on the selected entry path before sending an HTTPS request. It does not cache a winner. Use the [Tor Project bridge distribution channels](https://support.torproject.org/tor-browser/circumvention/getting-bridges/) for new entries. [Onionoo](https://metrics.torproject.org/onionoo.html) publishes public relay data and sanitizes bridge endpoints.

The combined check in Overview also runs the UDP echo through the native packet reader when the profile requires VPN-carried UDP. It discards partial results on Tor loss, echo failure or cancellation. The HTTPS and UDP checks are sequential and share the Tor session lifetime. They do not demonstrate simultaneous system-wide capture. The local test pairs a synthetic HTTPS service on a private SOCKS socket with the pinned Mihomo reader and a loopback UDP relay.

The direct Tor profile check can try vanilla and obfs4 bridges one at a time, wait for the bootstrap notice, and stop and remove private state before the next attempt. Local tests start a real Tor process with networking disabled and exercise timeout, shutdown, and exhaustion. Managed obfs4 requires a separate process group. Shutdown signals that group and waits for it to retire. Tor over VPN supports managed obfs4 with the authenticated SOCKS upstream. Optional public catalog requests use the selected VPN carrier for Tor over VPN and the current network for direct Tor; the catalog is limited to 64 KiB and plugin directives are ignored. A live public catalog check completed HTTPS on the third obfs4 candidate using Homebrew obfs4proxy. The bundled Lyrebird's live bootstrap, catalog fetching through a real VPN and system-wide Tor routing remain unverified.

The Tor-over-VPN process pair uses a dedicated authenticated SOCKS listener on loopback. For an Overview check, Mihomo starts with a candidate VPN server. Tor receives an explicit SOCKS upstream. The HTTPS check passes its destination hostname through a Tor Unix socket in a fresh owner-only directory. A successful result applies only to that request. The experimental system-lab action verifies the VPN path and Tor HTTPS before activating the native packet reader. TCP and numeric HTTPS DNS are routed to Tor over a loopback SOCKS listener while UDP follows its independent VPN or block policy. The Tor entry uses an authenticated private VPN listener and an observed physical uplink. Either process exiting triggers shutdown of the other and interrupts the native guarded session. The Tor SOCKS loopback port is reachable by local processes for the session lifetime. The authenticated Unix control socket supports built circuit observations and a NEWNYM request. Existing application sessions and cookies are unaffected. Direct Tor and Hybrid system sessions use one numeric vanilla or obfs4 bridge. Automatic can use the bundled public obfs4 catalog. The entry listener uses a dedicated interface-bound direct outbound limited to the selected numeric bridge address and TCP port, with every other request rejected. The native guard allows this bridge and, in Hybrid, one verified UDP VPN carrier. Bridge-free direct system sessions match built general circuits’ advertised guard endpoints against actual numeric TCP connections on the private, interface-bound Tor carrier. The guard admits at most two observed carriers, including any UDP VPN. If the match is missing, system activation stops. An unapproved guard change is blocked until reconnection. The local witness verifies the obfs4 client’s authenticated SOCKS upstream and synthetic bridge address. The local witness test checks for direct TCP fallback when the selected VPN is down. System-wide bootstrap and DNS behavior, process-exit timing and guard enforcement still require the combined test.

## Globe

Use a local geography dataset. Draw a logical route for the selected flow or circuit, with separate TCP and UDP views. Label evidence as configured, observed or unknown. Never infer a live circuit from a preset. Prefer country or unknown when the city is uncertain. Suppress local and bridge locations. Never send endpoints to a third-party map service. Hide stale markers immediately on identity changes. Provide an equivalent text list for VoiceOver and reduced motion.

## Security Audit Mode

Inspector checks Hide! itself with synthetic traffic and controlled test endpoints. Keep full-tunnel protection active. Compare intended and observed DNS handling, address family, route and failure behavior. Distinguish synthetic DNS answers and local responses from verified remote results. Check for stale address mappings after identity changes, unexpected destination changes, resource growth and recovery under bounded load. Keep the report local and redact secrets.

| Test | Expected outcome |
| --- | --- |
| Import with a direct catch-all or management listener | Explain the conflict and prevent unsafe activation |
| Required bridge unavailable | Display recovery options and preserve the block |
| UDP unavailable in Hybrid | Block UDP without direct fallback |
| Multiple Tor circuits or missing city data | Select a flow or show uncertainty instead of inventing a route |
| Switch identities while resolving a name | No old result or location appears in the new session |
| Engine failure or incomplete evidence | Distinguish verified blocking from unverified protection |

### Connection defaults

The profile check starts with editable HTTPS 204 and UDP DNS probe endpoints. The UDP request asks for example.com and checks the response transaction ID and question through the selected VPN. A controlled echo server is also supported. Connection DNS defaults to numeric Cloudflare DoH when no custom resolver is saved. Carrier hostnames are resolved via an eligible numeric VPN first. The connection form allows an explicit encrypted bootstrap on the current network only if no eligible numeric VPN exists, before system protection begins. TLS or VPN resolver failures stop the operation rather than retrying on the current network.

### Observed route geography

The live map uses the embedded DB-IP City Lite database (CC BY 4.0) without sending relay, bridge or VPN endpoint addresses to a geolocation service. Tor control reports built general circuits and successful streams. The globe displays one observed active circuit, or its recent path for up to thirty seconds, with an optional VPN entry estimate. A private bridge's location is not shown. VPN endpoint estimates are derived from the pinned carrier and shown only when core observations include that outbound. Geolocation is approximate and paths can vary across streams. The full globe uses Natural Earth 1:110m public-domain coastlines and supports rotation.
