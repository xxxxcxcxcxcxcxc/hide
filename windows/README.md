# Hide! for Windows

**Offline preview for Windows x64.** This build edits local profiles. It leaves your existing network, DNS and firewall settings in place. It does not provide VPN or Tor protection.

Download the artifact from a successful [Windows preview run](https://github.com/xxxxcxcxcxcxcxc/hide/actions/workflows/windows.yml). Extract it and compare `Get-FileHash .\Hide.exe -Algorithm SHA256` with `Hide.exe.sha256`. The executable is self-contained and unsigned.

- Create separate identities and switch between VPN, Tor only, Tor over VPN and Hybrid profiles. Choose TCP and UDP independently.
- Import local VLESS or Hysteria2 links, one per line, as text or Base64. Xray JSON supports VLESS TCP with TLS or Reality, using flat settings or `vnext`. The importer discards provider DNS, listeners and routing. A file can contain up to 512 entries and 32 MiB. Each identity holds up to 1,024 servers.
- Pin saved servers, edit destination rules and save a bridge policy. Inspector shows configured paths. Server checks, subscription refresh, Tor, system routing and traffic blocking are still pending.
- Drag the globe or use the arrow keys. Settings offers English, Russian, three palettes and an optional seasonal accent.

Changes are saved under `%LOCALAPPDATA%\Hide\Preview` using Windows DPAPI for the current account. Original import files stay where you put them.

## Build and test

Use the .NET 10 SDK from the repository root.

```powershell
dotnet run --project windows/Tests -c Release
dotnet publish windows/Hide/Hide.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -o .build/windows
Set-Location .build/windows
Start-Process .\Hide.exe -ArgumentList '--smoke-test' -Wait -PassThru
```

The smoke test runs on Windows with a temporary profile. It checks storage, lays out all eight pages in two languages and three palettes, and writes eight PNGs with synthetic data to the working directory. A successful run returns zero. The Windows workflow only creates temporary artifacts and has read-only repository permissions.
