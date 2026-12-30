![Hide! — VPN and Tor for macOS](.design/brand/header.svg)

<p align="center">
  <a href="https://github.com/xxxxcxcxcxcxcxc/hide/releases/download/v0.5.0-beta.2/Hide-macOS-arm64.dmg"><b>Download macOS beta · DMG</b></a>
  &nbsp; · &nbsp; <a href="https://github.com/xxxxcxcxcxcxcxc/hide/releases/tag/v0.5.0-beta.2">Release notes</a>
  &nbsp; · &nbsp; <a href="docs/GUIDE.md">User guide</a>
  &nbsp; · &nbsp; <a href="docs/NATIVE_TUN.md">Tunnel internals</a>
  &nbsp; · &nbsp; <a href="docs/SECURITY_AUDIT.md">Test coverage</a>
</p>

Hide! lets you choose where TCP and UDP go on your Mac. For example, you can send TCP through Tor and block UDP, or give UDP its own VPN server. Save each setup under a separate identity.

![Hide! Overview with a Tor circuit from Dublin through Amsterdam and Stockholm to Vienna](.design/brand/overview.png)

*Sample session. The lines show the order of the hops. Locations are estimates. Private bridges stay off the map.*

## Try it on your Mac

> [!WARNING]
> This is a development build. Connecting changes system routes, DNS and packet filtering. A failed session can leave traffic blocked. Read [Recovery](#recovery) before connecting. System-wide leak prevention still needs [live testing](docs/SECURITY_AUDIT.md).

**macOS 14 or later · Apple Silicon · Administrator access for the network helper**

Beta 2 fixes a startup crash in the installed app. If beta 1 closes before the window opens, replace it with this build.

Download the [0.5.0 beta 2 installer](https://github.com/xxxxcxcxcxcxcxc/hide/releases/download/v0.5.0-beta.2/Hide-macOS-arm64.dmg) and its [SHA-256 checksum](https://github.com/xxxxcxcxcxcxcxc/hide/releases/download/v0.5.0-beta.2/Hide-macOS-arm64.dmg.sha256). Run this in the folder containing both files.

```sh
shasum -a 256 -c Hide-macOS-arm64.dmg.sha256
```

Open **Hide-macOS-arm64.dmg**, drag **Hide.app** to **Applications**, then eject the disk. The [release page](https://github.com/xxxxcxcxcxcxcxc/hide/releases/tag/v0.5.0-beta.2) also offers a ZIP of the same app. The build is ad hoc signed. Developer ID signing and notarization are pending.

1. In **Servers**, add an HTTPS subscription or import a server. Skip this step for Tor only.
2. In **Overview**, select an identity and profile. Hide! checks eligible servers automatically. If another VPN owns the default route, disconnect it before starting the tunnel.
3. Click **Connect** once. If checks are still running, Hide! waits for the selected routes. Open **Inspector** (under **Settings** on the main branch) to see which DNS and HTTPS checks passed.

## Choose a route

| Profile | TCP path | UDP |
| --- | --- | --- |
| VPN | Mac → VPN → destination | VPN |
| Tor only | Mac → Tor → destination | Blocked |
| Tor over VPN | Mac → VPN → Tor → destination | Blocked by default |
| Hybrid | Mac → Tor → destination | Separate VPN |

On the main branch, choose **Overview → Choose…** to search by country and pin one server for **TCP + UDP**. For **Tor over VPN**, this selects the VPN entry. Tor chooses the exit. In beta 2, the server pickers are in **Settings → Servers**.

<table>
  <tr>
    <td width="50%"><a href=".design/brand/profiles.png"><img alt="Profiles with Tor over VPN selected" src=".design/brand/profiles.png"></a></td>
    <td width="50%"><a href=".design/brand/inspector.png"><img alt="Inspector showing the configured policy and available local checks" src=".design/brand/inspector.png"></a></td>
  </tr>
  <tr>
    <td><b>Profiles</b><br>Choose a preset or edit the TCP and UDP paths separately.</td>
    <td><b>Inspector</b><br>Compare the saved policy with what macOS and the test sites report.</td>
  </tr>
</table>

### When two sites see different IPs

Open **Routing** (under **Settings** on the main branch) and expand the server. Each row shows the address that site saw. Two different replies can indicate destination-based routing. A missing reply leaves the comparison incomplete. Neither result proves that traffic bypassed the tunnel.

For selected addresses, you can choose a different VPN, use Tor over VPN or block the connection. See [destination rules](docs/GUIDE.md#check-a-vpn-profile) for supported formats and DNS limitations.

### Subscriptions

Hide! accepts Mihomo YAML, Xray/Happ JSON, VLESS and Hysteria2 links, WireGuard and Amnezia configurations. A subscription can be up to **32 MiB** and contain **512 entries**. Each identity can store **1,024 servers** across up to 32 subscriptions and a manual list.

The first download uses the current network after confirmation. Daily refresh is opt-in and uses a saved VPN. If a refresh fails, Hide! keeps the saved servers. [Import formats and refresh behavior](docs/GUIDE.md#preview-import-formats)

<details>
<summary><b>Appearance and language</b></summary>

Choose English, Russian or the system language in **Settings → General**. Turn on **Follow the seasons** to use the current season. Turn it off to return to your previous theme. The landscape stays still when Reduce Motion is enabled.

![Winter theme with snow, a lit tree and the five Dock icon choices](.design/brand/winter.png)

</details>

## Build from source

Use Xcode with Swift 6. The build script downloads pinned versions of Mihomo, the Tor Expert Bundle and DB-IP City Lite.

```sh
git clone https://github.com/xxxxcxcxcxcxcxc/hide.git
cd hide
./scripts/run-preview.sh
```

Run the same offline checks as [GitHub Actions](.github/workflows/macos.yml) with the following command.

```sh
HIDE_CONFIGURATION=release ./scripts/acceptance.sh --offline
```

To create and verify the installer, run `./scripts/build-dmg.sh` after packaging. This installs dmgbuild into a local Python environment under `.build`.

Pushes to `main` produce temporary build artifacts. Version tags such as `v0.5.0` publish a GitHub Release after the checks pass. A suffix such as `-beta.1` marks a prerelease.

## Recovery

**Unlock Internet** restores direct access. If the app is unavailable, stop the tunnel and follow the [recovery procedure](docs/NATIVE_TUN.md) from a local terminal in the repository.

```sh
./scripts/system-lab.sh --recover
```

## Contributing

Use synthetic profiles and reserved addresses in reports. Remove subscription URLs, keys, private bridge lines and real IPs from logs and screenshots. Read the [contributor notes](AGENTS.md), [connection design](docs/connections.md) and [component licenses](docs/GUIDE.md#components-and-licensing). The project license is still undecided.
