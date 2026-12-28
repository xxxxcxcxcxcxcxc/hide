# Run only on an isolated Windows build runner.
$ErrorActionPreference = 'Stop'
function RunChecked($file,$arguments) {
    $process = Start-Process -FilePath $file -ArgumentList $arguments -PassThru
    if (!$process.WaitForExit(120000)) { $process.Kill($true); throw "$file timed out" }
    if ($process.ExitCode -ne 0) {
        if (Test-Path Hide-smoke-error.txt) { Get-Content Hide-smoke-error.txt }
        throw "$file failed with exit code $($process.ExitCode)"
    }
}
$installed = Join-Path $env:RUNNER_TEMP 'Hide Test'
$setup = Resolve-Path '.build/installer-win/Hide-Setup-x64.exe'
$plans = Resolve-Path '.build/winplans'
RunChecked $setup "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=`"$installed`""
try {
    Set-Location $env:RUNNER_TEMP
    RunChecked "$installed/Hide.exe" '--smoke-test'
    if ((Get-ChildItem -Filter 'Hide-?.png').Count -ne 8) { throw 'Missing screen captures' }
    RunChecked "$installed/Hide.exe" '--check-tor'
    Get-ChildItem "$plans/*.json" | ForEach-Object {
        & "$installed/mihomo.exe" -t -d "$plans" -f $_.FullName
        if ($LASTEXITCODE) { throw 'Invalid Mihomo policy' }
    }
} finally {
    RunChecked "$installed/unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
}
if (Test-Path "$installed/Hide.exe") { throw 'Uninstall failed' }
Set-Location (Split-Path $setup)
$digest = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLowerInvariant()
"$digest  Hide-Setup-x64.exe`n" | Set-Content Hide-Setup-x64.exe.sha256 -NoNewline -Encoding ascii
