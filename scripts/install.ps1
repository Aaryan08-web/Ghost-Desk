$ErrorActionPreference = 'Stop'

function Resolve-SupportedPython {
    $supportedVersions = @('3.13', '3.12', '3.11')
    $pyCmd = Get-Command py -ErrorAction SilentlyContinue
    if ($pyCmd) {
        foreach ($ver in $supportedVersions) {
            try {
                $detected = & $pyCmd.Source "-$ver" -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')" 2>$null
                if ($LASTEXITCODE -eq 0 -and "$detected".Trim() -eq $ver) {
                    return @{ Command = $pyCmd.Source; Args = @("-$ver"); Version = $ver }
                }
            } catch {
                continue
            }
        }
    }

    $pythonCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pythonCmd) {
        try {
            $detected = & $pythonCmd.Source -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}')" 2>$null
            $ver = "$detected".Trim()
            if ($LASTEXITCODE -eq 0 -and ($supportedVersions -contains $ver)) {
                return @{ Command = $pythonCmd.Source; Args = @(); Version = $ver }
            }
        } catch {
            # Fall through to actionable error below.
        }
    }

    throw 'No supported Python version found (requires Python 3.11, 3.12, or 3.13). Install Python 3.11-3.13 from https://www.python.org/downloads/windows/ (including the py launcher) and rerun .\scripts\install.ps1.'
}

Write-Host 'Installing GHOST developer prerequisites...' -ForegroundColor Cyan
$python = Resolve-SupportedPython
Write-Host "Using Python $($python.Version) ($($python.Command))" -ForegroundColor Cyan
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js not found. Install Node.js LTS.' }
if (-not (Get-Command rustc -ErrorAction SilentlyContinue)) { throw 'Rust not found. Install Rust via rustup, then reopen PowerShell.' }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Cargo not found. Install Rust via rustup.' }
Push-Location backend
if (-not (Test-Path '.venv')) { & $python.Command @($python.Args) -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path '.env')) { Copy-Item .env.example .env }
Pop-Location
Push-Location apps/desktop
npm install
Pop-Location
Write-Host 'GHOST developer setup complete. Run .\scripts\run.ps1' -ForegroundColor Green
