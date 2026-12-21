$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
$backendDir = Join-Path $repoRoot 'backend'
$venvPython = Join-Path $backendDir '.venv\Scripts\python.exe'
$requirementsBuild = Join-Path $backendDir 'requirements-build.txt'
$specFile = Join-Path $backendDir 'ghost-backend.spec'
$distExe = Join-Path $backendDir 'dist\ghost-backend.exe'
$resourcesDir = Join-Path $repoRoot 'apps\desktop\src-tauri\resources'
$targetExe = Join-Path $resourcesDir 'ghost-backend.exe'

if (-not (Test-Path $venvPython)) {
    throw "Backend virtual environment not found at '$venvPython'. Run .\scripts\install.ps1 first."
}
if (-not (Test-Path $requirementsBuild)) {
    throw "Build requirements file not found at '$requirementsBuild'."
}
if (-not (Test-Path $specFile)) {
    throw "PyInstaller spec file not found at '$specFile'."
}

Push-Location $backendDir
try {
    Write-Host 'Verifying backend runtime dependencies...' -ForegroundColor Cyan
    & $venvPython -c "import fastapi, starlette, uvicorn, pydantic, pydantic_settings, httpx, openai"
    if ($LASTEXITCODE -ne 0) {
        throw "Required backend runtime dependencies are missing in backend/.venv. Run .\scripts\install.ps1 first."
    }

    Write-Host 'Installing pinned build dependencies...' -ForegroundColor Cyan
    & $venvPython -m pip install -r $requirementsBuild
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install build requirements (exit code $LASTEXITCODE)."
    }

    $pyInstallerVersion = (& $venvPython -m PyInstaller --version).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($pyInstallerVersion)) {
        throw 'Failed to determine PyInstaller version.'
    }
    Write-Host "Using PyInstaller $pyInstallerVersion" -ForegroundColor Cyan

    Write-Host 'Building ghost-backend.exe from backend/ghost-backend.spec...' -ForegroundColor Cyan
    & $venvPython -m PyInstaller --clean --noconfirm $specFile
    if ($LASTEXITCODE -ne 0) {
        throw "PyInstaller build failed (exit code $LASTEXITCODE)."
    }
} finally {
    Pop-Location
}

if (-not (Test-Path $distExe)) {
    throw "Expected packaged executable not found at '$distExe'."
}
$distSize = (Get-Item $distExe).Length
if ($distSize -le 0) {
    throw "Packaged executable at '$distExe' is empty."
}

New-Item -ItemType Directory -Force $resourcesDir | Out-Null
Copy-Item -Path $distExe -Destination $targetExe -Force

if (-not (Test-Path $targetExe)) {
    throw "Failed to copy packaged executable to '$targetExe'."
}
$targetSize = (Get-Item $targetExe).Length
if ($targetSize -ne $distSize) {
    throw "Copied executable size mismatch (dist=$distSize, target=$targetSize)."
}

Write-Host "Backend packaged successfully (PyInstaller $pyInstallerVersion, $targetSize bytes)" -ForegroundColor Green
Write-Host "Output: $targetExe" -ForegroundColor Green
