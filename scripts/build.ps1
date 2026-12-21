$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$backendScript = Join-Path $PSScriptRoot 'build-backend.ps1'
$desktopDir = Join-Path $repoRoot 'apps\desktop'
$stagedExe = Join-Path $desktopDir 'src-tauri\resources\ghost-backend.exe'

Write-Host 'Building GHOST for Windows (release)...' -ForegroundColor Cyan
& $backendScript
if ($LASTEXITCODE -ne 0) {
    throw "Backend packaging failed (exit code $LASTEXITCODE)."
}
if (-not (Test-Path $stagedExe) -or (Get-Item $stagedExe).Length -le 0) {
    throw "Staged backend resource missing or empty at '$stagedExe'."
}

Push-Location $desktopDir
try {
    npx tauri build --config src-tauri/tauri.release.conf.json
    if ($LASTEXITCODE -ne 0) {
        throw "Tauri release build failed (exit code $LASTEXITCODE)."
    }
} finally {
    Pop-Location
}

Write-Host 'Release build complete. Check apps/desktop/src-tauri/target/release/bundle for installer output.' -ForegroundColor Green
