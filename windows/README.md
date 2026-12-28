# Hide! for Windows x64

**Development build.** Connect changes Windows routing and can interrupt remote access. Test from a local console. If a failed session leaves the network blocked, choose **Inspector → Unlock Internet**. A restart clears the temporary Windows filtering policy. Disconnect before uninstalling or upgrading.

## Install

Download **Hide-Windows-x64** from a successful [Windows run](https://github.com/xxxxcxcxcxcxcxc/hide/actions/workflows/windows.yml). Extract the artifact and compare `Get-FileHash .\Hide-Setup-x64.exe -Algorithm SHA256` against `Hide-Setup-x64.exe.sha256`. The installer is unsigned and includes the .NET desktop runtime, Mihomo, Tor and DB-IP City Lite. Installing does not start a tunnel.

## Set up a route

1. Create an identity, then open **Servers** to import VLESS or Hysteria2 links as text or Base64. Xray JSON supports VLESS TCP over TLS or Reality with flat settings or `vnext`. Provider DNS, listeners and routing are discarded. Limits are 512 entries and 32 MiB per file, 1,024 servers per identity.
2. Select TCP and UDP servers. An unpinned VPN path uses the first saved server. A missing pinned server stops setup. The outer transport requires IPv4. Hostname lookup for the selected server happens on the current network before activation.
3. Choose VPN, Tor only, Tor over VPN or Hybrid. Direct Tor requires numeric IPv4 bridges. Automatic uses saved lines or the bundled obfs4 catalog. Tor over VPN uses a password-protected local SOCKS entry. Mixed direct and VPN-backed Tor entry policies are rejected.
4. Review the configured route in **Overview**. The optional pre-connection address lookup contacts api.ipify.org on the current network. **Connect** requests UAC for a separate worker. The worker must run under the same Windows account as the UI. Connection checks use www.gstatic.com and api.ipify.org. Locations are estimates from [DB-IP](https://db-ip.com).
5. **Disconnect** stops the engines and removes the traffic block. On an unexpected worker exit, the base filtering rules remain until recovery or restart.

Windows DPAPI protects saved profiles under `%LOCALAPPDATA%\Hide\Preview` for the current user. Original import files remain where you put them. Uninstalling keeps the saved profiles.

## What has been tested

The scoped Windows test adds one temporary /32 route to 198.18.98.67 on a test adapter. It checks Wintun, gVisor, TCP and UDP through a loopback SOCKS relay and denial of a new TCP connection with a scoped WFP block. It does not activate the system-wide policy. The installer test uses a clean Windows runner, renders eight pages with synthetic profiles, checks Tor and Mihomo configuration and uninstalls.

System-wide routing, DNS and IPv6 leak prevention, VPN and Tor egress, behavior across network changes and recovery from an abrupt failure still require live verification. The client does not yet include the Mac subscription scheduler, live Tor circuit tracing or full server comparison. HTTPS success describes one request.

## Build

Use the .NET 10 SDK, PowerShell 7 and Inno Setup 6 on Windows x64. Run from the repository root in a clean checkout.

```powershell
dotnet run --project windows/Tests -c Release -- --configs .build/winplans
dotnet publish windows/Hide/Hide.csproj -c Release -r win-x64 --self-contained true -o .build/windows
./windows/Installer/Package.ps1
```

The installer is under `.build/installer-win`. See [component notices](Installer/Components.txt). Normal pushes produce temporary artifacts. A separate Windows version tag is required to publish a Windows prerelease.
