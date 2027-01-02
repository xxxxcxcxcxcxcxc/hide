# macOS acceptance session

The packaged Apple Silicon build must pass local integration checks and then a real administrator session before it can be considered a working system-wide privacy client.

## Start once

From the project directory on a controlled Mac with an administrator account, a recovery terminal and an enabled PF firewall, run:

```sh
./scripts/acceptance.sh --live
```

The launcher preserves an existing VPN and stops if it detects a conflicting default tunnel. If the current Mac must keep another VPN connected, use a separate test Mac or macOS VM for the live session. Avoid running the live test on a remote-only host. The app deliberately interrupts existing connections when installing its firewall block.

The command builds the app, verifies the bundled components, runs the local integration suite and scoped administrator test, installs the matching helper, and opens Hide! with system routing enabled. The current system profile routes by transport and destination. If process attribution is unavailable, the scoped test must independently observe Mihomo rejecting the application probes and still pass the required system traffic and PF checks. The administrator authentication prompt belongs to macOS. Keep the recovery terminal available. Do not paste real subscription URLs, VPN keys or private bridge information into reports.

If the local suite passed and the scoped administrator check stopped, resume with the rebuilt preview and the scoped live check only:

```sh
./scripts/system-lab.sh --retry
```

On December 19, 2026, the scoped system check completed on the Apple Silicon test Mac. Both address families and transports reached the local relay, PF counted blocked packets, unknown and unlisted process probes were rejected, and route and DNS snapshots returned to their initial values. The matching helper was installed and the packaged application launched. A subsequent unprivileged real-provider test passed both TCP and native UDP on two carriers, protected DNS, prepared native profile startup and standby selection. A Tor-over-VPN HTTPS check also passed. On December 20, a separate direct-mode check using public obfs4 bridge discovery completed HTTPS after two bridge attempts timed out. This check used the bundled Tor binary and Homebrew obfs4proxy through the current network. The following full-system cases still require a real profile connection. If the app was closed or its terminal administrator session expired, quit other Hide windows and resume the installed preview without repeating the scoped test. The administrator ticket is refreshed only while this terminal launch remains active. After verifying the bundle, the launcher can atomically replace an older installed worker while existing guard rules, DNS recovery state and locks remain intact. An existing VPN permits editing and profile checks; the privileged system connection still requires a compatible default route:

```sh
./scripts/system-lab.sh --resume
```

## Verify the packaged app authorization path

On a clean test Mac, use the packaged app outside the terminal launcher. Check the startup prompt and cancellation before installation, installation and replacement of the helper, and recovery after a failed launch. Confirm the worker is root-owned, the reader runs as the signed-in user and the private socket disappears after handoff. Verify a single approval across Connect, Disconnect, Unlock Internet and a second connection. Quit and verify the worker exits. Reopen, approve the new session and test Unlock Internet after a retained block. Record any remaining routes, DNS overrides or PF rules. Repeat with a conflicting default tunnel and verify that the existing VPN stays connected.

## Verify automatic preparation

1. Launch the packaged app with a test identity. Approve access and leave **Connection** untouched. Check that the public IP lookup and eligible server checks finish without starting a tunnel. Confirm that only due subscriptions with daily refresh enabled attempt a VPN update.
2. In **Connection**, pin one server and filter the list. Select **Ping all**. Verify that the check covers eligible servers across all lists, leaves the pin in place and shows milliseconds or an explicit failure for each tested transport. Select **Latency** and confirm the saved order stays unchanged.
3. Select Connect during a scan. Cancel it, then repeat while switching profiles and identities. In each case verify that no previous selection starts a tunnel. Repeat with an unavailable pinned UDP route and confirm that a TCP reply alone cannot trigger the queued start.
4. Use a working profile and select Connect once during preparation. Verify reuse of fresh results, packet checks for the selected routes and the resulting system session. Repeat with advanced options and a different HTTPS endpoint to exercise a fresh scan.
5. Open **Subscriptions & Tor → Saved bridges**. Run a saved bridge speed test. Record the bootstrap, HTTPS and download outcomes separately. Check the ten-second download budget, the 100 MB ceiling and teardown on cancellation. Confirm that startup alone never schedules this download.
6. Compare VPN, Tor over VPN, Tor only and Hybrid. Verify that the moving marker appears only during a requested start, remains still with Reduce Motion on and stops after cancellation. Check the TCP and UDP paths independently.

## Run the live cases in the same session

Use saved profiles and test destinations you control. Confirm the expected behavior independently of the UI, recording a pass, fail or unavailable result for each applicable case.

| Case | Expected result |
| --- | --- |
| Import a real VPN subscription and connect with its supported TCP and UDP carrier | The tunnel starts, the independent test endpoint observes the selected VPN path, and ordinary GUI and CLI connections use it. |
| IPv4, IPv6 and DNS | Each applicable address family reaches the selected path or is blocked. The first unscoped system resolver is 127.0.0.1 port 15553 while connected. The TUN address 198.18.25.2 still responds to intercepted port-53 queries. Both use the profile's encrypted DNS policy. |
| Destination-specific exit IP | In **Subscriptions & Tor → Manage servers**, use the globe action on a saved gateway. Compare Russian and international witness addresses. While connected, compare the separate Inspector results. A gateway may select different exits, and a failed witness is reported separately. |
| Scheduled refresh | Enable daily refresh on a test subscription. Verify the protected TCP path, DNS and device preference. Test a failed download, disabling refresh during a request and a changed URL. Confirm no direct retry. |
| Server scanning | Check a list with numeric and named endpoints in Parallel mode. Confirm that checks start together, results appear as they arrive and a stalled server times out independently. Repeat in One at a time mode and verify saved order. Compare exit observations with the address reported before connection. |
| VPN-only UDP | A controlled UDP receiver receives the expected datagram through the VPN. |
| Tor-only and Tor over VPN | The TCP endpoint sees a Tor exit. General application UDP is blocked. Test saved or automatic bridges as applicable, including WebTunnel with bundled Lyrebird through a VPN, then request a new circuit. |
| Hybrid | TCP follows Tor and UDP follows the chosen VPN. The two observations are independent. |
| GeoIP/GeoSite | With a controlled destination matching a local list, the selected alternate VPN or block action applies. An unmatched destination retains its default route. |
| Split Tor | Use selected addresses, a verified primary VPN and Tor. Confirm matching TCP uses Tor and matching UDP is rejected. Test Tor loss, DNS and unmatched VPN traffic. |
| Switching identities | Select a second configured identity while connected. Verify that the previous flows retire, the firewall holds traffic between sessions, and new connections use the new policy. Use a bridge for a staged direct Tor switch. |
| Physical link | Compare GUI and CLI TCP, UDP, QUIC and DNS on both address families with the receiver and physical interface during startup, switching and shutdown. Record control traffic and any OS exceptions. |
| Fallback and failure | Interrupt the selected carrier or stop the current engine on the controlled host. Verify independently that no ordinary traffic reaches the physical link unexpectedly. A verified permitted fallback may replace the failed carrier. |
| Sleep, wake and network change | Verify the tunnel's observed route or retained block. No route should silently become direct. |
| Disconnect and unlock | Disconnect retains the firewall block. Unlock Internet explicitly releases it. The original macOS DNS and routes return. |

The globe and flow counters are observations rather than proof of full-system interception. Geographic positions are estimates. A Tor circuit request is rate limited by Tor and does not guarantee a distinct exit IP or a fresh browser identity.

If recovery is needed after closing the app and its tunnel, use the recovery terminal:

```sh
./scripts/system-lab.sh --recover
```

This restores a stranded DNS override and removes the marked Hide firewall anchor after its safety checks. If recovery refuses, keep the terminal available and record the exact redacted error for investigation.

## Local acceptance

```sh
./scripts/acceptance.sh --offline
```

The local command builds the app, runs the Swift integration tests with the prepared engines and city database, and exercises the unprivileged native worker. The live cases remain pending until observed on macOS. Optional tests for a separately installed tun2socks adapter and an unlocked Keychain report their own availability.
