# Hide!

<img src=".design/brand/hide-icon.png" alt="Hide! folded mint H app icon" width="104">

**A system-wide VPN client for macOS.** See the route your apps use, switch network identities and check what happens if a connection fails.

> **Local preview** · The app uses sample routes. Optional checks and subscription refresh use the network. The system tunnel is in development.

## Project status

The macOS preview provides the interface, local identities and profile editing. It can import supported configuration fields and save server credentials and bridge entries in Keychain. The globe shows illustrative routes. The [system lab](docs/NATIVE_TUN.md#experimental-system-launch) adds a separate Connect flow for VPN profiles. Its running status identifies a process and routes, with protection explicitly unverified.

The [Swift worker](docs/NATIVE_TUN.md#diagnose-interface-setup-separately) runs the pinned engine as the normal user. A separate privileged helper creates the test interface and passes its descriptor to the worker. The scoped test requires an active PF firewall and verifies temporary destination blocks. On December 19, 2026, the macOS Apple Silicon acceptance session passed TCP and UDP over IPv4 and IPv6 using the local relay, observed PF blocking before and after the test, confirmed fail-closed process attribution, and restored the initial routes and DNS. The session also installed the matching privileged helper and launched the packaged application. Application-specific matching remains unavailable with the unprivileged reader. A December 19 live unprivileged profile check through two real VPN carriers passed HTTPS, native UDP/DNS packets, protected DNS, local native profile startup and standby selection. A separate live Tor-over-VPN HTTPS check passed. The system-wide activation, firewall failover, bridge-free direct Tor bootstrap and OS DNS restoration remain unverified.

Before a usable VPN release, Hide! still needs live validation of the privileged tunnel lifecycle, system-wide routing and DNS enforcement, a verified kill switch, verified server connections, system routing through Tor and bridge discovery, and failure and recovery testing. Distribution also requires a licensing decision and a verified installer.

![Hide! overview with an illustrative route across Europe, a New identity button and automatic Tor bridge selection](.design/globe.png)

[Design brief](.design/brief.md) · [Connection profiles](docs/connections.md) · [Contributor guide](AGENTS.md)

## Check a VPN profile

For a VPN profile, open **Overview → Check VPN profile**. The form supplies a public HTTPS 204 test and, when UDP is enabled, a DNS query to a numeric resolver. Both are editable, and a user-controlled UDP echo server remains supported. The packaged preview includes pinned Mihomo. A development build can choose the pinned binary manually. Hide! checks eligible saved servers in order until the first successful result for each required protocol, or until the user cancels. A failed required check stops preparation.

The UDP profile check sends a synthetic IPv4 or IPv6 packet through the pinned Mihomo native packet engine on a private socket pair. It uses gVisor for this isolated exchange because System and Mixed require an assigned interface address. The selected profile stack is still checked separately for configuration syntax. Inspector retains the independent SOCKS echo check.

The resulting TUN configuration uses the identity’s stack, MTU and numeric DoH endpoint. Mihomo checks the same descriptor-based configuration used by the packet reader. After successful VPN probes, Overview starts and stops the prepared gVisor profile on a private packet socket when both selected carriers have numeric addresses. Inspector, other stacks and unresolved names use a fixed blocking profile for the startup test. A separate process checks that it detects engine exit. PF checks rules for the current user. Inspector also warns about conflicting split routes and existing unscoped tunnel defaults. These checks leave routes and firewall rules unchanged. A successful check does not establish system DNS coverage or activate protection. Tor profiles are excluded from this VPN-only check.

When TCP and UDP use Auto and share a verified primary VPN, the app can prepare a second verified carrier and configure Mihomo’s automatic fallback group. The same HTTPS 204 endpoint is used for recurring health checks after system activation. DNS follows the group. A manual server choice or a separate split server takes precedence. The two-carrier guard prevents an unapproved fallback. System startup and blocking transitions clear existing PF states under the block. This interrupts old connections. The guard permits only carrier traffic, tunnel traffic, loopback and narrow DHCP/IPv6 neighbor discovery exceptions during protection. Disconnect retains the block and Unlock Internet explicitly restores normal access. The root helper installs a temporary system DNS resolver pointing at the TUN, verifies the unscoped default and restores the original DNS on stop. If a synthetic resolver is ignored, it records and temporarily changes the physical primary service DNS addresses. Root recovery restores those addresses after a crash. Live switchover and UDP continuity remain part of the system test. While the native session runs, the status panel shows Mihomo’s actual cumulative traffic and active TCP/UDP flows grouped by outbound. The controller uses an owner-private Unix socket. Destination addresses and process names are discarded. These observations confirm what the core handled, and the combined test must establish system-wide coverage. The disconnected globe remains an illustration. The live globe uses the bundled offline DB-IP City Lite database for the observed VPN carrier address and public relays of a Tor circuit with successful streams. A recent circuit is shown for up to 30 seconds when streams close. Multiple circuits may be active at once. Private bridge locations are hidden. IP location estimates may differ from physical locations and do not identify all internet hops. No per-address location queries leave the device.

Routing supports per-identity local GeoIP/GeoSite text lists of IPv4/IPv6 CIDRs, exact domains and `+.example.com` domain suffixes. Matches can use another verified VPN server or be blocked. The remaining traffic follows the profile. The native guard allows up to two distinct carrier endpoints, so a split server may require sharing the primary TCP and UDP server. Domain rules require visibility of the destination name. The system test is still needed to establish live routing and DNS coverage.

## Check a Tor route

The packaged preview includes Tor and Lyrebird from the pinned official Expert Bundle. Homebrew Tor and obfs4proxy are development fallbacks. Select a Tor profile and open **Overview → Check Tor route**. Enter an HTTPS endpoint that returns 204. The direct mode contacts Tor over the current network. Tor over VPN requires the pinned Mihomo binary and checks saved carriers using a fixed generic HTTPS endpoint before starting Tor. The selected Tor destination is requested through Tor. Both modes send the destination hostname through a private Tor SOCKS socket. The processes stop after the check. Tor-only profiles send no UDP probe.

The opt-in system lab also offers **Connect system tunnel** in the Tor over VPN check. It verifies the entry VPN, starts Tor through that VPN, checks HTTPS through Tor and passes the native packet reader a loopback Tor SOCKS outbound. Numeric HTTPS DNS is routed through Tor. UDP uses its verified VPN or is blocked by the profile. Tor or its entry process stopping interrupts the system session. The loopback SOCKS listener is accessible to local processes while the session runs. A private authenticated Tor control socket provides built-circuit counts and a New Tor circuit action. Tor may rate-limit the request and existing application connections can remain open. Direct Tor and Hybrid can also activate the system lab through a numeric vanilla or obfs4 bridge. Automatic can use the bundled public obfs4 list. Its authenticated local entry listener permits only that numeric bridge and binds to the observed physical uplink. Bridge-free direct system routing can prepare a PF allowlist from advertised public entry relays observed on the authenticated Tor carrier. It refuses to activate if those observations are missing. An unapproved relay change is blocked, and switching to a different guard may require reconnecting. Live validation is pending. The local witness verified obfs4’s authenticated SOCKS entry without contacting the synthetic bridge. Live Tor routing, DNS coverage and failure enforcement still require validation.

For Hybrid or a custom Tor profile with UDP enabled, open **Overview → Check both routes**. The form supplies editable HTTPS and UDP probe endpoints. Select an ordinary DNS reply or a user-controlled UDP echo service. After HTTPS returns 204 through Tor, Hide! keeps the Tor session open while checking UDP-capable VPN servers in order until one succeeds. The UDP server can differ from the Tor entry VPN. Both checks must succeed and the Tor session must still be running. The report names the entry path and the UDP server. These checks do not change system routes.

**Automatic** tries up to four saved compatible bridges and up to four distinct discovered or bundled public candidates per entry path. Live public discovery defaults to enabled. **Manual** uses the saved list together for route checks. **Off** lets Tor choose its normal entry. Local tests cover network-disabled Tor startup and shutdown and a separate synthetic HTTPS exchange through a private socket. A live Tor-over-VPN HTTPS check passed with bridges off. On December 20, 2026, both the bundled Tor with Homebrew obfs4proxy and a separate standalone check of the bundled Tor with bundled Lyrebird completed HTTPS through public obfs4 bridges. System-wide Tor routing remains unverified.

## One place to manage your connection

- **Switch identities.** Choose an existing identity or create one with its own subscriptions, DNS preferences and bridge policy. During a system session, the selector prepares the new carrier names through the current tunnel. The old engine is stopped under a retained firewall block. A staged helper then permits only the new carrier endpoints while checking the new profile before handing off its TUN. VPN, Tor over VPN and direct Tor with a fixed bridge are supported by this switch protocol. A bridge-free direct Tor identity requires its own initial connection. Live switch and recovery behavior remain pending the combined administrator test.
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

## Run the macOS preview

On macOS 14 or later with Swift 6, run:

```sh
./scripts/run-preview.sh
swift test
```

The script builds and opens the local preview. Use `./scripts/run-preview.sh --package-only` to build a separate copy in `.build/packaged` without closing or launching an app. Both bundles include the unprivileged profile checker. Try a preset from **Profiles**, switch to UDP on **Overview**, or create a separate identity. Run the [combined acceptance session](docs/ACCEPTANCE.md) before relying on system protection. See the [audit plan](docs/SECURITY_AUDIT.md) for what must be verified before an active system tunnel ships. See [native TUN and application routing](docs/NATIVE_TUN.md) for the current macOS backend and its verification status. The [Network Extension lab](docs/PACKET_LAB.md) remains available for signed deployment research.

### Preview import formats

- **Mihomo YAML.** Paste or open a local file with a top-level `proxies` list. Import supports a subset of TLS-enabled VLESS and Hysteria2 nodes, including VLESS Reality and basic WebSocket and gRPC transport settings. It also reads single-peer WireGuard and AmneziaWG v1/v2/v3 nodes using the [pinned Mihomo fields](https://github.com/MetaCubeX/mihomo/blob/v1.19.35/adapter/outbound/wireguard.go#L96-L131). It skips nodes that have unknown options or disable certificate checks. Routing, external listeners, remote providers and all other top-level sections are ignored.
- **WireGuard / AmneziaWG.** Open or paste a single-peer `.conf` file. Hide! keeps its own DNS policy and rejects shell hooks and unsupported options. Version 3 fields in a file select version 3 if the version is absent. In Mihomo YAML, set `version: 3` explicitly. Mixed legacy and version 3 options are rejected.
- **Amnezia links.** Paste a single `vpn://` link in Import profile, or refresh an HTTPS subscription that returns one link. Hide! accepts Base64URL JSON and [Qt-compressed exports](https://github.com/amnezia-vpn/amnezia-client/blob/703b9137e0e903b5b9e8c2de2c123ba98195a859/client/ui/controllers/importController.cpp#L137-L145) up to 128 KiB decoded with one AWG container and an embedded single-peer configuration. Management credentials are excluded. Never share a link or screenshot containing one.
- **Hide! JSON.** Select this format to apply an existing preview routing profile. Example:

```json
{"policy":{"tcp":"Tor","udp":true},"server":"Paris","bridges":"Automatic"}
```

Review the accepted and skipped counts before saving manual imports. Hide! stores imported nodes in Keychain for the selected identity. Manual imports can add to or replace the manual server list. **All servers** shows the global fallback order and lets you configure UDP for VLESS nodes. URI and Xray VLESS imports enable UDP as a capability to be verified before connection; Xray imports prefer XUDP encoding. Explicit local UDP disables survive refresh. Inspector can check an HTTPS 204 response or one UDP echo through a selected server. For UDP, enter the IPv4 or IPv6 address and port of an echo server you control. A matching reply confirms only that exchange.

Server names retain the provider's Unicode labels from Mihomo `name`, URI fragments and Xray `remarks`. Internal Xray outbound tags are used as fallback names and to match older saved entries during refresh. Unchanged connections keep their server IDs and route selections when their display names update. Happ-style fragment metadata is excluded from the visible title. The import review, server list, route choices and checks include a country and flag when the provider supplies a recognizable region or the local DB-IP database maps the numeric carrier address. Endpoint estimates are labeled and no country lookup sends a network request. Provider regions and carrier locations do not establish exit geography.

**Servers** provides separate All servers, Manual and named subscription tabs for each identity. Right-click Manual to remove all manual servers with one confirmation. Subscription lists are preserved. Add an HTTPS link in the subscription editor or paste it in Import profile. Save & import automatically downloads and saves the supported nodes, using the current network described in the editor. Each subscription can be renamed, refreshed or removed independently. A successful refresh replaces only that subscription's list, preserving unchanged server IDs, local UDP choices and the global fallback order. An unsuccessful refresh retains the previous nodes. Each list can hold 128 servers, with up to 512 servers and 32 subscriptions per identity. Refresh through an imported VPN or Auto using the pinned Mihomo binary. The importer accepts opaque HTTPS links, Mihomo YAML, Xray/Happ JSON, single Amnezia links and plain/Base64 VLESS and Hysteria2 links. Up to four validated HTTPS redirects can be followed through the selected path, preserving protected DNS and TLS checks. Local and numeric cross-host redirects, invalid content and unsafe node options are rejected. Scheduled refresh is not implemented.

Some providers require Happ-compatible device binding before returning a subscription. The option is enabled by default in the editor and can be disabled per subscription. The editor explains that enabled requests send one persistent, randomly generated Hide! installation identifier and macOS metadata before the user imports. The provider may count this as a registered device. The identifier is reused and is not derived from a hardware serial number. Device-bound requests reject cross-origin redirects. Hide! extracts compatible VLESS TLS/Reality endpoints from flat Happ/Xray JSON and standard `vnext` configurations, including TCP, basic WebSocket, gRPC and XHTTP with validated ALPN settings, deduplicates repeated outbounds and ignores provider routing, DNS and listeners. Placeholder responses asking for device binding are rejected. See [Happ device identifier disclosure](https://happ.info/main/privacy-policy) and [Happ HWID configuration](https://github.com/HappDev/happ_su/blob/main/dev-docs/app-management.md) and the [Mihomo transport reference](https://wiki.metacubex.one/en/config/proxies/transport/).

The server library stores subscription links, node credentials, ownership and route preferences together in a descriptive macOS Keychain item. Older flat lists are migrated once; the saved legacy subscription adopts matching existing node IDs on its first successful refresh. Other nodes remain in Manual. macOS may request the login keychain password when granting access, including after an ad hoc preview rebuild. The app shows an explanation before first access. The security dialog and authorization belong to macOS.

**Servers → Profile routes** saves independent TCP and UDP choices for each identity in Keychain. Overview uses the TCP choice for VPN or Tor over VPN, and the UDP choice for VPN or hybrid routing. A manual selection never falls back. Replacing a subscription keeps an unchanged entry selected. A missing or changed entry requires a new selection or Auto. With custom DNS, choose a numeric server for a manual route. Inspector reachability checks and subscription refresh can override their initial selection for one operation.

**Auto** in Inspector and subscription refresh tries up to three eligible servers in saved order. It stops on the first successful check or download. A manual selection uses only that server. This fallback applies to the requested operation only. It does not switch system traffic.

**Settings** saves a DNS-over-HTTPS resolver for each identity in Keychain. Automatic connection DNS uses `https://1.1.1.1/dns-query`. Choose your own numeric HTTPS resolver in Settings. For carrier hostnames, Hide! prefers a numeric VPN server as the bootstrap path. The connection dialog permits encrypted DoH bootstrap over the current network when no eligible numeric VPN exists, and this option can be turned off. It applies only before connection and only to carrier names. Hide! requests A and, if needed, AAAA records through a saved numeric VPN server. It keeps the chosen address for this check only and preserves TLS identity. A failed custom lookup never triggers a system resolver retry. With a custom resolver, HTTPS checks and subscription refresh also resolve the destination through the selected VPN. They use the returned IP for the connection and keep the original hostname for TLS. A named manual server can be pinned when encrypted bootstrap is allowed. A change to the observed VPN route invalidates the result. The profile connection uses the automatic protected DNS endpoint when no custom DNS is saved. The preview leaves system DNS unchanged.

### Tor bridge settings

Paste vanilla, obfs4 or WebTunnel entries in **Tor Bridges**. The app stores the list for the selected identity and shows transport counts outside the input editor. **Request from Tor Project** opens the official bridge distribution page. Tor over VPN accepts vanilla and obfs4 bridges. Direct Tor checks, including the Tor side of Hybrid, support bundled Lyrebird and Homebrew obfs4proxy. WebTunnel entries can be saved but cannot be launched.

In **Overview** or **Tor Bridges**, Automatic fetches the Tor Browser 15.0 [public catalog](https://gitlab.torproject.org/tpo/applications/tor-browser-build/-/blob/maint-15.0/projects/tor-expert-bundle/pt_config.json) by default when checking or connecting. Direct Tor uses the current network. Tor over VPN fetches through its selected carrier, with no direct retry. Saved bridges take priority, followed by distinct discovered or bundled candidates. Public discovery can be disabled for a check. Direct Tor reconnecting under a retained block uses the saved or bundled entries; an active identity switch can discover entries through the existing protected connection. Staged Tor over VPN can request the catalog through its permitted VPN. The packaged Tor and Lyrebird completed live HTTPS over a bundled public bridge in a separate unprivileged check. System-wide Tor routing and the live catalog fetch through a real selected VPN carrier remain unverified.

## Contributing

Design feedback is welcome. Use fictional server names and addresses in examples. Keep subscription links, credentials, bridge details and packet captures private.

The project is intended for open-source release. The application license selection is pending. The packaged Apple Silicon preview uses the unmodified Mihomo v1.19.35 binary (GPL-3.0) and Tor Expert Bundle 16.0.4. Build scripts pin SHA-256 hashes and include upstream license notices and source links. The Tor archive hash comes from the official release checksum file. The package includes DB-IP City Lite December 2026 under CC BY 4.0, with attribution in the globe. It uses vendored Apache-2.0 libmaxminddb 1.13.3 and Natural Earth public-domain coastlines for the map. Detached signature verification and distribution signing remain pending.
