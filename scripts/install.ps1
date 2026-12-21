$ErrorActionPreference = 'Stop'
Write-Host 'Installing GHOST developer prerequisites...' -ForegroundColor Cyan
if (-not (Get-Command py -ErrorAction SilentlyContinue)) { throw 'Python launcher not found. Install Python 3.11+.' }
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'Node.js not found. Install Node.js LTS.' }
if (-not (Get-Command rustc -ErrorAction SilentlyContinue)) { throw 'Rust not found. Install Rust via rustup, then reopen PowerShell.' }
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { throw 'Cargo not found. Install Rust via rustup.' }
Push-Location backend
if (-not (Test-Path '.venv')) { py -3.13 -m venv .venv }
& .\.venv\Scripts\python.exe -m pip install --upgrade pip
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (-not (Test-Path '.env')) { Copy-Item .env.example .env }
Pop-Location
Push-Location apps/desktop
npm install
Pop-Location
Write-Host 'GHOST developer setup complete. Run .\scripts\run.ps1' -ForegroundColor Green
