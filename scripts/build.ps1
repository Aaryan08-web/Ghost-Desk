$ErrorActionPreference = 'Stop'
Write-Host 'Building GHOST for Windows...' -ForegroundColor Cyan
& .\scripts\build-backend.ps1
if ($LASTEXITCODE -ne 0) { throw 'Backend packaging failed.' }
Push-Location apps/desktop
try {
    npx tauri build --config src-tauri/tauri.release.conf.json
    if ($LASTEXITCODE -ne 0) { throw 'Tauri desktop build failed.' }
} finally {
    Pop-Location
}
Write-Host 'Build complete. Check apps/desktop/src-tauri/target/release/bundle for installer output.' -ForegroundColor Green
