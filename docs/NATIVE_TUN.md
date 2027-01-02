# Native TUN on macOS

Hide! is evaluating Mihomo's native `utun` backend. The UI and packet reader run as the normal user. Startup requests administrator approval for the helper. The scoped [fixture](../Tests/Fixtures/native_tun_lab.yaml) covers one documentation address in each IP family. The unit test invokes Mihomo's configuration checker with `-t` and does not create an interface or change the system's DNS.

Inspector can validate the initial blocking configuration against the pinned Apple Silicon engine. Hide! checks the binary digest and runs a private copy in configuration test mode. The configuration declares IPv4 and IPv6 default coverage, rejects all routed traffic, and exposes no proxy or controller listener. The live test still needs to confirm which traffic macOS captures and whether a separate guard prevents egress if the engine exits.

## Experimental system launch

### Independent session observations

For a VPN connection the app first checks a DNS reply on the prepared primary packet-reader profile with the reserved TUN resolver address. During an active guarded session it automatically checks numeric DoH reachability, the tunnel DNS address, macOS hostname lookup and ordinary HTTPS against the selected check endpoint. The status panel distinguishes a failed internet check from a successful exchange. Inspector provides optional PF packet counter deltas for the labeled carrier, tunnel and block rules. The latest redacted observations remain in `~/Library/Caches/org.hideclient.preview/last-tunnel-check.json` after disconnect. A missing administrator readback is shown as unavailable. These checks do not replace the independent acceptance test.

On a compatible host, the combined acceptance launcher builds the preview, installs or updates the matching helper, obtains administrator authorization, opens Hide and starts the independent observer in the same terminal:

```sh
./scripts/system-lab.sh --acceptance --cycles 4
```

Use `--cycles 1` for one selected identity. Alternatively, use a second terminal after launching the experimental app with `./scripts/system-lab.sh --resume` and run the observer before connecting:

```sh
sudo -v
python3 scripts/system-observe.py
```

Follow its prompts to connect the selected identity, observe ordinary HTTPS and system DNS traffic, disconnect with the firewall block retained, and explicitly unlock. Ordinary UDP is exercised with one bounded STUN binding request per resolved address family to [Cloudflare's public STUN server](https://developers.cloudflare.com/realtime/sfu/get-started/connection-patterns/); the matching transaction establishes a reply and the mapped address is discarded. Use `--udp-echo ADDRESS PORT` to substitute an owned echo receiver with a fresh random payload. A UDP reply is unexpected with a Tor-only UDP-blocking policy; a timeout alone cannot establish blocking. The optional blocked-phase HTTPS probe discloses that the endpoint could receive the current IP if the block fails. Other checks send no probes unless the Hide interface, sampled routes, DNS configuration and marked PF anchor are observed. Only sanitized statuses and byte deltas are printed; no addresses, DNS settings or credentials are included in the observer's report. The observer changes no settings, does not disconnect any existing VPN and exits before probing if another VPN owns a default route. Four-cycle mode repeats the workflow for VPN, Tor over VPN, Tor-only and Hybrid, stopping if the baseline is not restored. These bounded observations do not prove system-wide coverage or an absence of transition leaks.

The packaged app requests administrator approval through macOS at startup for a session worker that diagnoses the network, supervises the profile and performs explicit recovery. The app keeps the authenticated socket until exit and sends a fresh private channel for each operation. Each profile still has its own engine lifetime pipe. It stages the bundled worker, checks its digest and code signature and verifies both peers on a private Unix socket. On a controlled Mac with a recovery terminal, the opt-in launcher is `./scripts/system-lab.sh --launch`. It stops on an existing tunnel default or a split-route conflict, runs the scoped checks, and requires an already enabled PF firewall. It installs a root-owned, non-setuid helper in `/Library/PrivilegedHelperTools/org.hideclient.system` and starts the UI as the current user. After administrator authentication, both launch and resume run a read-only diagnosis of PF and routing prerequisites. The helper reports specific firewall, address, route and descriptor failures to the session terminal and the application. If terminal authorization expires, the app can request fresh approval. The launcher never edits sudoers.

In **Connection**, select the VPN profile and choose **Connect** to run endpoint checks and use the authorized worker. The VPN and Tor system profiles use gVisor, numeric carrier addresses, an Ethernet or Wi-Fi uplink and numeric HTTPS DNS. The system helper accepts the caller UID from sudo or the GUI authorization request, checks the local channel peer, holds an exclusive lock and owns the fixed PF anchor `com.apple/000-hide.system`. The menu bar and window share the session and Disconnect action. The guard loads bidirectional no-state filters, then clears existing PF states while blocked so pre-existing connections cannot bypass the new policy. It rejects earlier populated wildcard anchors or non-loopback interfaces marked skip. This deliberately interrupts existing connections. During startup and while connected, DHCP and IPv6 neighbor/router discovery on the physical uplink are permitted as narrow network control exceptions. No live PF state-clearing test has been performed. Legacy marked anchors can be recovered with the same explicit recovery command.

PF reports normalization directives such as `scrub-anchor "com.apple/*" all fragment reassemble` before filter rules on standard macOS. Compatibility checks consider the first actual filter rule and require the unrestricted Apple wildcard anchor there. Normalization-only child anchors do not determine the filter verdict. Earlier filter rules and skipped non-loopback interfaces still stop activation, with separate diagnostics.

**Recovery** — An engine crash, quitting without disconnecting or a failed transition can leave the Mac offline. After the session and its interface stop, run `./scripts/system-lab.sh --recover` from the checkout. It checks ownership, obtains the same exclusive lock and verifies that Hide's reserved interface addresses are absent before recovering DNS and clearing only the marked Hide anchor. An unrelated VPN can remain connected during this explicit recovery. Keep the installed helper for recovery.

No live system session has been verified. State clearing, filter precedence, interface-specific traffic and system services still require live evidence. Do not rely on this lab for privacy. Run it only on a controlled test host where temporary loss of connectivity is acceptable.

## System route ownership

Inspector reads the Darwin routing table locally after the configuration check. It reports an unscoped utun default or a collision with any required IPv4 or IPv6 half-default. Interface-scoped routes do not count as global defaults. This check cannot rule out more specific routes, application exclusions or existing firewall states.

Only the experimental launcher requests system installation. It derives the interface from a newly opened descriptor, checks the guard before every add and after the last one, and verifies all four unscoped prefixes against that interface index. It refuses to replace another route. On error the sender closes the untransferred descriptor. Live route removal, transport reachability, guard enforcement and recovery remain unverified.

## System guard lifecycle

The system helper prepares a private PF anchor in blocking mode. Startup permits only the selected transport endpoints. The interface owner supplies the new tunnel index, and the guard checks its four routes and lease before and after adding the tunnel exception, then at 500 ms intervals. A failed transition, changed rule listing or closed lease requests blocking rules again. Failed readback leaves protection unverified. A verified disconnect retains the marked blocking anchor. The separate Unlock Internet action clears it.

The combined offline test runs `--check-system-guard` as the ordinary user. It parses the transitions with `pfctl -nv` and simulates readback and engine loss. No system guard is installed. Live activation is confined to the experimental launcher. Verify existing PF states, rule precedence, real anchor readback, engine lease ownership, route cleanup and independent recovery before general use. A UID exception alone cannot isolate the engine from other processes under that account.

## Native packet engine

The UDP check in **Connection** launches the pinned Mihomo binary as the current user. The launcher passes the packet socket on descriptor 3 and closes unrelated descriptors on exec. It disables automatic route installation, DNS changes and Darwin batched socket operations. The isolated socket pair has no assigned interface address, so this check uses gVisor and the profile MTU. The launcher waits for the core to set the socket nonblocking and consume an empty local frame. It sends a random IPv4 or IPv6 UDP echo and can retry the same datagram at one and three seconds within the five-second deadline. A reply must match the reversed addresses, ports, lengths and payload. For IPv6, the reader also checks the UDP checksum. Enter an unbracketed global unicast or unique local IPv6 address without a zone identifier. The pinned engine runs without a SOCKS inbound or a separate packet adapter on this path.

The socket pair emulates the four-byte Darwin address family prefix. It does not create an operating system tunnel. The privileged lab can now test handoff separately. System traffic still requires guarded route installation and independent verification of DNS, interface ownership and recovery on process loss.

### Descriptor handoff

The offline suite passes a local datagram descriptor between processes on a private Unix socket using SCM_RIGHTS. It checks the marker, launches the pinned core as the ordinary user, and observes its descriptor setup. The live receiver rejects local datagram substitutes.

The combined `--scoped` lab runs the interface handoff before its packet tests. The standalone `--handoff` diagnostic performs only the handoff stage after offline checks. The privileged sender creates a new utun without assigning addresses or routes and exits after passing it to the caller. It accepts no profile or interface name. The unprivileged receiver checks the kernel interface index, starts the pinned engine with blocking rules, closes its own descriptor and checks interface lifetime before and after engine shutdown. This live step has not been verified. A failed transfer stops the lab before any packet routes are installed.

## Independent engine lifetime

The offline worker and the local handoff check start a separate guard process. Mihomo inherits a dedicated pipe writer on descriptor 4. The owner closes its own copy immediately after spawning the core. The guard observes the pipe and the owner control socket independently, so a stopped owner cannot hide core exit. The owner waits for acknowledgement of the blocking transition. Loss of the guard aborts the run.

Inspector uses a fixed blocking gVisor configuration on a local socket. The Connection screen uses the prepared profile for gVisor with numeric carriers, and the blocking configuration otherwise. The offline worker tests also suspend the owner and kill the core, and test the blocking acknowledgement with the control socket still open. The engine and processes are real. PF changes, interface identity and routes are simulated in this test. The privileged lab still uses its separate scoped guard.

## Prepared VPN session

After successful VPN checks, the app sends a bounded request containing only the uplink, MTU and one or two numeric transport endpoints to the offline guard. The helper validates those fields and hands back a local packet descriptor on the same control channel. The ordinary user process starts the selected gVisor configuration and waits for the packet reader before requesting the tunnel exception. This stage tests the combined configuration and startup. It does not repeat the traffic probes inside that instance.

During explicit shutdown the helper acknowledges blocking first. The app then stops Mihomo and requests release. The helper requires EOF on the independent engine pipe before release. An unsolicited disconnect or early release fails the session. The ordinary preview dispatches the unprivileged local variant. The experimental system variant additionally requires interface disappearance and a route check. Privileged authorization and recovery still need live tests and independent traffic evidence.

## Profile handoff

The preview embeds `HideTUNWorker` in `Contents/Helpers`. Inspector and Connection pass the generated profile to its unprivileged `--check-profile` mode on standard input. The app opens a private file and unlinks it before writing profile contents. The worker accepts only an unlinked, owner-only regular file of at most 16 MiB. It validates the requested dual-stack route ranges, then uses the packet engine’s serializer to replace automatic routing with descriptor 3 and remove route directives. It runs the pinned Mihomo copy with `-t` in a temporary private directory. The profile is never passed in command arguments or printed. An abrupt loss of the checker can still leave its temporary directory on disk.

This input is for syntax checks only. The privileged lab refuses this mode and continues to generate its own fixed settings. A successful exit confirms that the engine accepted the configuration. It does not indicate a running tunnel.

### DNS inside the packet reader

A profile with protected DNS requests interception of UDP and TCP port 53 on packets that enter the reader. The generated configuration points at the selected VPN outbound. The loopback fixture passes the generated TUN settings into the pinned core with a synthetic SOCKS server and a temporary DoH endpoint. It checks a UDP/IPv4 DNS reply, rejects a second SOCKS connection and watches the DoH listener for three seconds for direct fallback. Only this local fixture uses a self-signed certificate. TCP and IPv6 DNS, encrypted resolvers inside other apps and system-wide DNS coverage remain unverified.

## Application routing

Mihomo can match the executable path of a connection's owning process. A TUN interface receives IP packets and has no built-in application selection. Select actual executable paths and account for separate helper processes. Test TCP and UDP individually. A matching name or path is routing metadata and does not establish a code-signing identity.

The strict app rules give each recognized executable its own TCP and UDP policy. When a matching outbound cannot carry the requested transport, an explicit rule rejects it. A final rule rejects unknown or unlisted processes. The standard system routing profile remains separate.

On macOS 27.2.1, the unprivileged loopback check observed `process not found` and verified that the engine rejected the connection. The December 19 live check with the current unprivileged Mihomo v1.19.35 reader confirmed TCP and UDP over IPv4 and IPv6 using destination rules. The scoped PF guard counted blocked datagrams before and after the probes. Both intended process rules fell through to `REJECT` in both families. Application-specific routing remains unavailable in this configuration. Earlier privileged IPv4 research showed process matching, but the current architecture limits administrator rights to route and firewall operations. The system profile uses transport and destination rules independently of process attribution.

[Mihomo TUN settings](https://wiki.metacubex.one/en/config/inbound/tun/) · [Process routing rules](https://wiki.metacubex.one/en/config/rules/) · [Upstream macOS process lookup investigation](https://github.com/MetaCubeX/mihomo/issues/3355)

## Run the two-address administrator lab

Use a local Mac or VM with a recovery path. The lab uses the pinned [Mihomo v1.19.35 Apple Silicon binary](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) at `.build/mihomo-check/mihomo`. Only the syntax check accepts a different engine path. The unprivileged worker checks the binary digest, copies it to a private temporary directory and generates a fixed test configuration there.

Start with the unprivileged configuration check:

```sh
/usr/bin/python3 -B scripts/native-tun-lab.py --check
```

The live scoped test requires PF to be enabled already and an active `com.apple/*` filter anchor. It refuses to enable PF or replace the main rules. Only run it on an isolated test Mac with a recovery path. The password prompt belongs to macOS.

```sh
./scripts/check-tun-worker.sh --scoped
```

The launcher starts a loopback test relay and a temporary root worker. The launcher picks an unused documentation address in each family. It skips any candidate with an existing host route. The worker uses exclusive route additions, which fail on conflicting routes, avoiding a second privileged lookup that can create a cloned host route. If a conflicting entry appears before the addition, the launcher can retry with another reserved address after verifying cleanup. It verifies both documentation-address routes resolve to a newly created `utun`, checks that the default routes and DNS match their initial state, and sends TCP and UDP probes from selected executables. For each selected IP family it also checks that Mihomo logs its rejection of a TCP connection from an unlisted process to that family's test address. The lab has no default route, external test target or persistent privileged service. The worker stops after the launcher disconnects or after 35 seconds, whichever comes first. Before reporting readiness, the engine owner checks both test routes against the leased descriptor’s kernel index. It repeats this check at roughly half-second intervals and stops the reader on a mismatch or lookup failure. This polling cannot block traffic between observations. The launcher checks cleanup before reporting success.

If the Mac already routes its default traffic through another `utun`, the lab reports that interface before startup. An existing VPN may claim a test address. Use a host or VM without a competing VPN for an independent test. A failed run prints the probe errors and individual differences for the default routes, test routes and DNS seen after stop. It leaves routes owned by other services alone.

### Scoped guard lifecycle

The launcher starts a separate privileged guard before starting the reader. A fresh `com.apple/hide.<random>` anchor contains two outbound drop rules, one per selected documentation host. No pass rule is added. The helper prints its anchor name for recovery. It checks rule syntax and reads back the installed rules. The lab does not flush existing states.

Once the leased interface is ready, the launcher binds a UDP socket to it and sends a test datagram while the destination is blocked. Each requested family needs both a missing reply and an increase in its own outbound block counter. The guard checks both kernel routes before limiting the two blocks to traffic outside the new utun. The launcher repeats the blocking check before stopping a healthy reader. The guard stays separate from the reader, restores the blocks on observed route loss and removes its private rules when the launcher closes the control pipe. The guard has a 60-second supervision limit. Abrupt termination can leave scoped blocks behind. Verify the reported anchor and both test routes after an interrupted run.

Offline checks exercise the pipe protocol and normalized PF syntax with `pfctl -n -v`, including an engine crash. No guard is loaded in this mode. Live counters, rule ordering, route removal and crash recovery remain unverified. This lab cannot demonstrate system-wide protection.

## Diagnose interface setup separately

Use the interface-only mode if the combined test cannot find the correct route. The temporary privileged helper assigns fixed lab addresses to a new interface without adding test host routes. It passes the descriptor to the unprivileged worker. The launcher waits for the packet reader to report the same kernel interface index before checking addresses. It sends no traffic probes in this mode.

```sh
./scripts/check-tun-worker.sh --offline
./scripts/check-tun-worker.sh --interface-only
```

Run either command as a normal user. The offline check builds the Swift worker, validates the fixed interface configuration with the pinned engine and tests child shutdown with a local datagram socket in place of utun. The second command repeats these checks, requests administrator authorization and creates a temporary root-only directory under `/Library/PrivilegedHelperTools/org.hideclient.lab`. It refuses an existing directory and removes its own files on normal exit.

Only the helper is installed in the temporary directory. The helper accepts no engine path, profile, relay port, process path or interface name. For scoped tests it checks a fixed allowlist of documentation addresses and uses route additions that fail on conflicting entries. It derives the new utun name from the kernel, assigns the lab addresses and adds only two host routes. The packet engine runs as the normal user with automatic routes disabled. The unprivileged worker supervises it. It stops the engine on pipe closure, a termination signal or a 35-second deadline. A separate engine owner watches a private pipe held by the outer worker. If the outer worker dies, the owner stops Mihomo and removes its staging directory. The offline test kills the outer worker while keeping the client pipe open and checks both outcomes. Killing the engine owner itself or the whole process group can still interrupt cleanup. The interface-only mode does not use PF. The scoped test uses the separate two-host guard. The December 19 live system-scoped check confirmed descriptor handoff and both reserved route families, observed TCP and UDP relay replies and PF blocking in both families, rejected unresolved and unlisted process probes, and verified restoration of the initial routes and DNS. The matching root-owned system helper was installed and the packaged system preview launched. Application-specific matching remains unavailable with the unprivileged reader.

If interface setup succeeds, use `--scoped --probe-family ipv4` or `--scoped --probe-family ipv6` to check packet delivery for one family at a time. Both reserved host routes remain in the config, because sing-tun may install broad routes for an enabled IP family when its explicit route list is missing. The launcher checks both default routes and DNS in each mode. A packet is sent only after the selected test route resolves to the new interface with the expected lab addresses.

The strict `--scoped` lab requires application matching to succeed. The system acceptance launcher uses `--scoped-system` and requires successful address-rule TCP and UDP probes, fresh `REJECT` decisions for any unavailable process probes, rejection of the unlisted executable, PF blocking evidence and route cleanup. An unexpected reply or an unobserved rejection still fails the check. Full-system coverage, DNS interception and kill-switch behavior require separate live tests.

Each traffic run compares a destination-and-port control on `48407` with the executable rules on `48406`. Both ports target the same local relay and both policies are restricted to the two reserved test addresses. The report lists each TCP and UDP result and includes the engine decisions for those addresses. The launcher stops sending probes if the selected test route leaves the lab interface.

If an ordinary probe times out, the launcher continues the other transport checks and repeats the control with sockets explicitly bound to the lab interface and its source address. This compares the normal path with an interface-specific diagnostic. A response only on the bound socket does not establish system-wide coverage.

## Packet filter research

Inspector runs the macOS [pfctl syntax check](https://man.freebsd.org/cgi/man.cgi?manpath=macOS+26.7&query=pfctl&sektion=8) with `-n` on a private file. The blocking policy allows local loopback and ends with an outbound block. With numeric VPN endpoints, Inspector also checks the startup and connected policies using the observed network interface and a sample TUN. Startup adds the selected outer transport addresses, ports and protocols on the observed uplink. Connected adds the example TUN. Server names are never resolved by the route lookup.

For numeric VPN servers, Hide! reads the kernel route with `RTM_GET` before and after each successful probe. The generated proxy binds to the observed interface. Overview and Inspector compare the interface name, index and gateway before and after checking the configuration. The selected servers must share one supported uplink (`enN` or `utunN`). An existing VPN may supply that route. These snapshots cannot detect a change that reverses between observations. For a hostname that remains unresolved, PF checks blocking syntax only. Overview can first obtain a numeric address through the identity’s custom DNS-over-HTTPS resolver using a saved numeric VPN server. This lookup runs outside the route socket and does not change the stored server. Run `HIDE_TEST_SYSTEM_ROUTE=1 swift test --filter systemRouteMatchesKernelUtility` to compare a documentation address with the system route utility without sending packets to the address.

These are syntax checks only. The rules use the effective UID of the ordinary user running the engine. Other apps under the same account share that UID, so the exception cannot identify Mihomo alone. An observed route does not establish device ownership. Before live use, isolate the engine transport, verify actual interfaces, account for existing PF states and earlier rules, and verify recovery on an isolated Mac. No rules are installed by Inspector.

The [PF fixture](../Tests/Fixtures/pf_scoped_lab.conf) contains only reserved test destinations. Validate its syntax with `pfctl -n -f Tests/Fixtures/pf_scoped_lab.conf`. This check does not install rules or establish a kill switch. A live guard needs an anchor connected to the active ruleset, ownership of the PF enable reference, and verified recovery that preserves other software's rules. Existing states, bootstrap exceptions, DNS, IPv6 and engine termination need separate observation on an isolated host.

Run `python3 scripts/pf-lab-check.py` to validate generated host-specific IPv4 and IPv6 blocking rules with `pfctl -n`. The generator accepts only documentation addresses and does not load rules.

Run `python3 scripts/pf-route-preflight.py` for read-only PF and default-route observations. Depending on system permissions, some information may be unavailable. This diagnostic does not establish guard compatibility, modify the firewall or prove traffic protection.

### Live observations

The system packet reader enables the Mihomo API on a Unix socket below its private 0700 session directory. No TCP controller listener is configured. The app retrieves a bounded local connections snapshot every two seconds and retains only total uploaded/downloaded bytes and counts grouped by transport and recognized outbound. It does not persist the connection destination or process fields. Unknown outbound paths are shown as unclassified. These are core observations and do not establish system-wide capture or geographic location. Inspector also compares four separate HTTPS exit-address witnesses across Russian and international domain names after the guarded system connectivity check. Outgoing requests require verified TUN route ownership and protected system DNS. Each returned public address describes that request, and the app uses the offline location database for its estimate. The redacted diagnostic keeps per-site success flags only.

### Guarded identity transition and DNS

An explicit disconnect stops the current engine after blocking, verifies descriptor and route removal, and leaves the marked block installed. Unlock Internet invokes the administrator recovery action. Selecting another identity during a running system session resolves the next selected carrier names over the current tunnel before retiring the old engine. A staged request adopts only the exact marked blocked ruleset with no conflicting TUN routes and opens the bounded new carrier allowlist for scoped checks. The worker holds the interface handoff until preparation completes. Cancellation or a failed check closes the lease and retains blocking. Direct Tor needs a numeric bridge for a staged transition. Bridge-free direct Tor can be started independently when the user explicitly unlocks.

The system helper first observes each permitted numeric carrier’s physical gateway using the same structured RTM_GET routing socket lookup as app preflight. It can confirm a scoped gateway when the effective unscoped route already selects the expected physical interface but has no usable gateway representation. An unavailable or conflicting unscoped route stops preparation. With ordinary traffic still blocked, it installs the split routes, then examines the actual remaining exact host routes before handing the interface to the core. This avoids borrowing transient cloned entries that the split route change can remove. Missing entries are added using the previously verified physical interface and a scoped route lookup. If the split prefixes change that destination’s scoped lookup, the helper verifies that the original next hop is still directly reachable on its physical interface. The effective unscoped route must use the exact verified path before interface handoff. Existing matching entries are retained, and new routes carry ownership flags and a bounded root-only recovery record. The helper confirms the effective routes before handoff and checks their ownership during the session. On stop or recovery it removes only verified owned routes. PF still restricts the allowed carrier ports, protocols, interface and user.

The system DNS lease owns a temporary SystemConfiguration store service pointing at Mihomo’s loopback DNS listener (127.0.0.1:15553). This avoids a macOS interface-scoped resolver lookup escaping the TUN route. That listener and the TUN port-53 interception use the same protected DNS configuration. The helper verifies the first unscoped resolver specifies exactly the loopback address and port, the loopback route belongs to lo0, and 198.18.25.2 belongs to the active utun. If the temporary service is ignored, the helper journals the original primary network service DNS address and port in a root-only recovery file. On stop it restores the original settings if the applied values still belong to Hide. Recovery also supports DNS journals from the previous helper. These live macOS operations require the combined administrator test.
