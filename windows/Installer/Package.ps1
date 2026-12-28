# Run with PowerShell 7 from the repository root on Windows x64.
$ErrorActionPreference = 'Stop'
$stage = Join-Path $PWD '.build/windows'
$cache = Join-Path $PWD '.build/win-download'
New-Item -ItemType Directory -Force $cache | Out-Null
function CheckFile($file,$expected) {
    if ((Get-FileHash $file -Algorithm SHA256).Hash -ne $expected) { throw "Unexpected digest for $file" }
}
function FetchFile($url,$file,$expected) {
    if (!(Test-Path $file)) { Invoke-WebRequest -Uri $url -OutFile $file -MaximumRetryCount 3 }
    CheckFile $file $expected
}
FetchFile 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-v1-v1.19.35.zip' "$cache/mihomo.zip" '41c6bb95874d4975a4438e7afbebbb148cfc3167bf81d421a7243ceb9a338962'
Expand-Archive "$cache/mihomo.zip" "$cache/mihomo" -Force
Copy-Item "$cache/mihomo/mihomo-windows-amd64-v1.exe" "$stage/mihomo.exe" -Force
CheckFile "$stage/mihomo.exe" '91252a65f22b21fe9185872f38b58e793c994bd2a3749df2327612c827eef292'
FetchFile 'https://raw.githubusercontent.com/MetaCubeX/mihomo/v1.19.35/LICENSE' "$stage/Mihomo-LICENSE.txt" '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986'
FetchFile 'https://dist.torproject.org/torbrowser/16.0.4/tor-expert-bundle-windows-x86_64-16.0.4.tar.gz' "$cache/tor.tar.gz" 'a604c095282582fb7a466a47c945715f0ea148cbe8bbfe71a070970c702dbbd9'
tar.exe -xzf "$cache/tor.tar.gz" -C $stage
if ($LASTEXITCODE) { throw 'Cannot extract Tor' }
FetchFile 'https://download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz' "$cache/city.gz" '9d04994aff5295a26485012de9ef78510b62d2855f23b770f6934235afc12ae4'
$city = [IO.File]::Create("$stage/city.mmdb")
$gzip = [IO.Compression.GZipStream]::new([IO.File]::OpenRead("$cache/city.gz"),[IO.Compression.CompressionMode]::Decompress)
try { $gzip.CopyTo($city) } finally { $city.Dispose(); $gzip.Dispose() }
CheckFile "$stage/city.mmdb" 'dc396b232a99182db699de768ac8348556b8c6a4c7c5b2bd50620c521560a9dd'
Copy-Item "$PSScriptRoot/Components.txt" $stage
$compiler = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe'
& $compiler /Qp "$PSScriptRoot/Hide.iss"
if ($LASTEXITCODE) { throw 'Installer build failed' }
