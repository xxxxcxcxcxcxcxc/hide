![Hide! · macOS network client for Apple Silicon](.design/brand/header.svg)

# hide!

A native macOS client for **VPN, Tor and Tor over VPN**. Choose an identity, decide where TCP and UDP go, and inspect the route each one takes.

[Builds](https://github.com/xxxxcxcxcxcxcxc/hide/actions/workflows/macos.yml) &nbsp; / &nbsp; [User guide](docs/GUIDE.md) &nbsp; / &nbsp; [Native TUN](docs/NATIVE_TUN.md) &nbsp; / &nbsp; [Test matrix](docs/ACCEPTANCE.md)

> [!IMPORTANT]
> Development build for Apple Silicon. Connecting changes system routes, DNS and packet filtering. A failed session can leave traffic blocked. Keep a local recovery terminal available. System-wide leak prevention still needs [live validation](docs/SECURITY_AUDIT.md).

![Hide! showing separate transport controls and an illustrative Tor circuit](.design/brand/overview.png)

*Test session with synthetic addresses. The globe shows estimated locations and logical hops. Bridge locations stay hidden.*

## Run on your Mac

Use macOS 14 or later, Xcode with Swift 6, and an administrator account. The build downloads pinned copies of Mihomo, the Tor Expert Bundle and DB-IP City Lite.

```sh
git clone https://github.com/xxxxcxcxcxcxcxc/hide.git
cd hide
./scripts/run-preview.sh
```

1. **Import** a subscription or server in **Servers**, or choose Tor only. Each identity keeps its own credentials, DNS and bridge policy in Keychain.
2. **Choose** an identity and profile in Overview. Hide! checks eligible servers automatically. Daily subscription refresh is opt-in and uses a VPN.
3. **Connect** once. If a scan is running, Hide! waits for the required routes. Changing your selection cancels that request. Open Inspector for DNS, HTTPS and traffic observations.

The app runs under your account. macOS requests administrator approval for the network helper. An existing default VPN can prevent tunnel activation.

The sidebar, **Go** menu and Hide! status icon give direct access to every page. See the [navigation guide](docs/GUIDE.md#find-a-control) for shortcuts to each task.

## Pick a route

| Profile | TCP path | UDP |
| --- | --- | --- |
| VPN | Mac → VPN → destination | VPN |
| Tor only | Mac → Tor → destination | Blocked |
| Tor over VPN | Mac → VPN → Tor → destination | Blocked by default |
| Hybrid | Mac → Tor → destination | Separate VPN |

A manual server selection stays pinned. Hybrid can expose different public IPs for TCP and UDP. Use **Profiles → Edit profile…** for custom combinations.

- **Servers** compares eligible routes in parallel or one at a time. Connect reuses matching results for two minutes and verifies the selected packet routes.
- **Routing → Exit IPs** shows per-destination exit observations. Different IPs can indicate provider routing. They cannot reveal hidden server rules. Use **GeoIP & GeoSite** to choose another VPN, Tor over VPN or Block.
- **Tor Bridges** supports automatic discovery and saved entries. The speed test in **Route tests** measures the entire Tor route for up to 10 seconds or 100 MB after bootstrap.
- **Settings → General** offers English, Russian and the system language, three base themes and five Dock icons. **Follow the seasons** automatically applies a seasonal palette and [animated landscape](docs/GUIDE.md#seasonal-appearance).
- **Settings → Servers** controls scanning, server selection and subscription preferences. **Network** holds DNS and tunnel options. **Tor** controls bridge policy. Optional checks live in **Inspector**.

<p align="center">
  <img src="Sources/Hide/Resources/AppIcons/Alias.svg" width="92" alt="Alias">
  <img src="Sources/Hide/Resources/AppIcons/Ink.svg" width="92" alt="Ink">
  <img src="Sources/Hide/Resources/AppIcons/Ember.svg" width="92" alt="Ember">
  <img src="Sources/Hide/Resources/AppIcons/Frost.svg" width="92" alt="Frost">
  <img src="Sources/Hide/Resources/AppIcons/Mono.svg" width="92" alt="Mono">
</p>

## Build and verify

Push a version tag such as `v0.5.0` to publish a GitHub Release after the build passes. A suffix such as `-beta.1` marks a prerelease. The release includes the same ZIP and SHA-256 checksum as the tested build. Ordinary pushes to main only produce temporary Actions artifacts.

[GitHub Actions](.github/workflows/macos.yml) builds on pushes to main, pull requests and manual runs. Download **Hide-macOS-arm64** from a successful run. Extract the artifact and check the enclosed ZIP before opening it.

```sh
shasum -a 256 -c Hide-macOS-arm64.zip.sha256
```

The app is ad hoc signed. Developer ID signing and notarization are pending. To reproduce the optimized build and offline checks locally, run the following from the repository root.

```sh
HIDE_CONFIGURATION=release ./scripts/acceptance.sh --offline
```

## Recovery

If a session leaves traffic blocked, use **Unlock Internet** to deliberately restore direct access. If the app is unavailable, stop the tunnel and follow the [recovery procedure](docs/NATIVE_TUN.md) from the local terminal.

```sh
./scripts/system-lab.sh --recover
```

## Contributing

Use synthetic profiles and reserved addresses in reports. Remove subscription URLs, keys, private bridge lines and real IPs from logs and screenshots. See the [contributor notes](AGENTS.md), [connection design](docs/connections.md) and [component licenses](docs/GUIDE.md#components-and-licensing). The project license is still undecided.
